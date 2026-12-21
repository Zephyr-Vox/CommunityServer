package image

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"zephyr.vox/server/ce/internal/config"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/oss"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/snowflake"
	"zephyr.vox/server/ce/internal/store"
)

// AvatarBucket is the object storage bucket holding user avatar and server
// icon files. The public GET route (/api/v2/media/:file) is mounted against it.
const AvatarBucket = "avatars"

// AvatarService implements the avatar feature: upload (transcode + SHA-256
// digest + store + update users.avatar and users.avatar_hash), reset, and
// ZephyrPass edge-cache mirroring.
type AvatarService struct {
	users          *store.UserStore
	objects        *oss.LocalObjectStorage
	idGen          *snowflake.IDGenerator
	cfg            config.AvatarConfig
	conv           ImageConverter
	transcode      func(src io.Reader, conv ImageConverter, size, maxDim int) ([]byte, error)
	transcodeSlots chan struct{}
	userLocks      *avatarUserLocks
	afterMetadata  func()
	gate           MutationGate
	executeState   StateMutationExecutor
	prepareState   StateMutationPreparer
}

// MutationGate serializes avatar metadata writes with their following
// persistent StateStore publication.
type MutationGate interface {
	Acquire(context.Context) (func(), error)
}

// SetStateMutationGate installs the process-wide persistent mutation gate.
func (s *AvatarService) SetStateMutationGate(gate MutationGate) { s.gate = gate }

// StateMutationFunc applies one avatar metadata update to a transaction-bound
// store and returns the domain value (for example the updated *db.User). It
// must not commit or perform object-storage cleanup.
type StateMutationFunc func(context.Context, *store.Stores) (any, error)

// StateMutationExecutor commits one avatar metadata update together with its
// account state projection. The object bytes are already durable when this
// callback runs, while the user-row update remains rollbackable.
type StateMutationExecutor func(context.Context, int64, StateMutationFunc) (any, error)

// StateMutationPreparer looks up a completed durable HTTP command before an
// avatar upload or reset performs object-storage work.
type StateMutationPreparer func(context.Context, realtime.HTTPMutationCommand) (context.Context, realtime.DurableReplay, bool, error)

// SetStateMutationExecutor installs the application-owned ordered account
// mutation callback. It is configured before avatar routes are exposed.
func (s *AvatarService) SetStateMutationExecutor(executor StateMutationExecutor) {
	s.executeState = executor
}

// SetStateMutationPreparer installs the application-owned durable replay
// lookup used by avatar HTTP handlers.
func (s *AvatarService) SetStateMutationPreparer(preparer StateMutationPreparer) {
	s.prepareState = preparer
}

var (
	// ErrTranscodeBusy is returned when all concurrent avatar transcode slots are occupied.
	ErrTranscodeBusy = errors.New("image: transcode capacity exhausted")
	// ErrManagedExternally is returned when a ZephyrPass-backed user attempts a local avatar mutation.
	ErrManagedExternally = errors.New("image: profile managed externally")
)

// AvatarOption configures an AvatarService after its defaults are applied.
type AvatarOption func(*AvatarService)

// WithConverter replaces the default JPEGConverter (configured quality).
func WithConverter(conv ImageConverter) AvatarOption {
	return func(s *AvatarService) { s.conv = conv }
}

// WithTranscode replaces the default Transcode pipeline.
func WithTranscode(fn func(src io.Reader, conv ImageConverter, size, maxDim int) ([]byte, error)) AvatarOption {
	return func(s *AvatarService) { s.transcode = fn }
}

// WithAfterMetadataCommit installs a callback invoked after SetAvatar commits
// and before Upload performs stale-object cleanup.
func WithAfterMetadataCommit(fn func()) AvatarOption {
	return func(s *AvatarService) { s.afterMetadata = fn }
}

// NewAvatarService returns an AvatarService using JPEGConverter at the
// configured quality and the standard Transcode pipeline.
func NewAvatarService(users *store.UserStore, objects *oss.LocalObjectStorage, idGen *snowflake.IDGenerator, cfg config.AvatarConfig, opts ...AvatarOption) *AvatarService {
	s := &AvatarService{
		users:          users,
		objects:        objects,
		idGen:          idGen,
		cfg:            cfg,
		conv:           JPEGConverter{Quality: cfg.Quality},
		transcode:      Transcode,
		transcodeSlots: make(chan struct{}, cfg.MaxConcurrentTranscodes),
		userLocks:      newAvatarUserLocks(),
	}
	for _, opt := range opts {
		opt(s)
	}
	return s
}

// MaxUploadSize returns the configured byte limit for image upload requests.
func (s *AvatarService) MaxUploadSize() int64 {
	if s == nil {
		return 0
	}
	return s.cfg.MaxUploadSize
}

// TranscodeAndStore validates src as an image, transcodes it into the
// configured square format under the bounded concurrency limiter, computes its
// SHA-256 hex digest, and stores it as an immutable object in AvatarBucket.
// Callers own deleting the returned object name if a subsequent metadata commit
// rolls back or replays.
func (s *AvatarService) TranscodeAndStore(ctx context.Context, src io.Reader) (name, hash string, err error) {
	select {
	case s.transcodeSlots <- struct{}{}:
	default:
		return "", "", ErrTranscodeBusy
	}
	data, err := func() ([]byte, error) {
		defer func() { <-s.transcodeSlots }()
		contentType, reader, err := oss.DetectContentType(src)
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(contentType, "image/") {
			return nil, ErrNotAnImage
		}
		return s.transcode(reader, s.conv, s.cfg.TargetSize, s.cfg.MaxDimension)
	}()
	if err != nil {
		return "", "", err
	}

	id, err := s.idGen.Next()
	if err != nil {
		return "", "", err
	}

	sum := sha256.Sum256(data)
	hash = hex.EncodeToString(sum[:])
	name = oss.NewName(id, s.conv.Extension())
	if _, err := s.objects.Put(ctx, AvatarBucket, name, bytes.NewReader(data), oss.PutOptions{
		ContentType: s.conv.ContentType(),
	}); err != nil {
		return "", "", err
	}
	return name, hash, nil
}

// Upload transcodes src into the configured target format and size, computes
// its SHA-256 hex digest, stores the object, and updates users.avatar and
// users.avatar_hash. It returns the updated *db.User.
func (s *AvatarService) Upload(ctx context.Context, userID int64, src io.Reader) (*db.User, error) {
	return s.upload(ctx, userID, src)
}

// upload performs Upload after the bounded transcode finishes and before object
// or user metadata is changed.
func (s *AvatarService) upload(ctx context.Context, userID int64, src io.Reader) (*db.User, error) {
	unlock := s.userLocks.lock(userID)
	defer unlock()
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user.AuthSource != store.AuthSourceLocal {
		return nil, ErrManagedExternally
	}
	name, hash, err := s.TranscodeAndStore(ctx, src)
	if err != nil {
		return nil, err
	}

	var updated *db.User
	if s.executeState != nil {
		val, err := s.executeState(ctx, userID, func(commandCtx context.Context, txStores *store.Stores) (any, error) {
			return txStores.Users.SetAvatar(commandCtx, userID, &name, &hash)
		})
		if err != nil {
			if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Committed {
				return nil, err
			}
			if errors.Is(err, realtime.ErrSequencerFailed) || errors.Is(err, realtime.ErrCommandPanic) {
				return nil, err
			}
			_ = s.objects.Delete(ctx, AvatarBucket, name)
			return nil, err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			_ = s.objects.Delete(ctx, AvatarBucket, name)
			return nil, nil
		}
		u, ok := val.(*db.User)
		if !ok || u == nil {
			return nil, errors.New("image: avatar state runtime returned invalid user")
		}
		updated = u
	} else {
		release, err := acquireMutation(ctx, s.gate)
		if err != nil {
			_ = s.objects.Delete(ctx, AvatarBucket, name)
			return nil, err
		}
		defer release()
		u, err := s.users.SetAvatar(ctx, userID, &name, &hash)
		if err != nil {
			_ = s.objects.Delete(ctx, AvatarBucket, name)
			return nil, err
		}
		updated = u
	}
	if s.afterMetadata != nil {
		s.afterMetadata()
	}

	if user.Avatar.Valid && user.Avatar.String != name {
		_ = s.objects.Delete(ctx, AvatarBucket, user.Avatar.String)
	}
	return updated, nil
}

// Reset clears the user's avatar and avatar_hash. The stored object, if any, is
// deleted best-effort after the metadata commit.
func (s *AvatarService) Reset(ctx context.Context, userID int64) error {
	unlock := s.userLocks.lock(userID)
	defer unlock()
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.AuthSource != store.AuthSourceLocal {
		return ErrManagedExternally
	}

	if s.executeState != nil {
		if _, err := s.executeState(ctx, userID, func(commandCtx context.Context, txStores *store.Stores) (any, error) {
			return txStores.Users.SetAvatar(commandCtx, userID, nil, nil)
		}); err != nil {
			return err
		}
		if state, ok := realtime.HTTPMutationStateFromContext(ctx); ok && state.Replay != nil {
			return nil
		}
	} else {
		release, err := acquireMutation(ctx, s.gate)
		if err != nil {
			return err
		}
		defer release()
		if _, err := s.users.SetAvatar(ctx, userID, nil, nil); err != nil {
			return err
		}
	}
	if user.Avatar.Valid {
		_ = s.objects.Delete(ctx, AvatarBucket, user.Avatar.String)
	}
	return nil
}

var (
	errMirroredAvatarStale     = errors.New("image: mirrored avatar version superseded")
	errMirroredAvatarUnchanged = errors.New("image: mirrored avatar already current")
)

// StoreMirroredAvatar stores an already-verified JPEG avatar fetched from
// ZephyrPass under the immutable content-addressed filename
// "<userID>-<hash16>.jpg", commits users.avatar, users.avatar_hash, and
// zephyrpass_accounts.avatar_hash in one transaction, and cleans up the old
// cached object best-effort. If profileVersion > 0 and the database already
// recorded a newer profile_version, the write is ignored so delayed mirrors
// cannot overwrite newer avatars.
func (s *AvatarService) StoreMirroredAvatar(ctx context.Context, userID, profileVersion int64, avatarHash string, data []byte) (string, error) {
	unlock := s.userLocks.lock(userID)
	defer unlock()
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return "", err
	}
	if user.AuthSource != store.AuthSourceZephyrPass {
		return "", ErrManagedExternally
	}
	hash := strings.ToLower(strings.TrimSpace(avatarHash))
	if len(hash) != 64 {
		return "", errors.New("image: invalid mirrored avatar hash")
	}
	name := fmt.Sprintf("%d-%s.jpg", userID, hash[:16])
	uploadedNewObject := false
	if !user.Avatar.Valid || user.Avatar.String != name {
		if _, err := s.objects.Put(ctx, AvatarBucket, name, bytes.NewReader(data), oss.PutOptions{
			ContentType: "image/jpeg",
		}); err != nil {
			return "", err
		}
		uploadedNewObject = true
	}
	var oldAvatar string
	if s.executeState != nil {
		_, err = s.executeState(ctx, userID, func(commandCtx context.Context, txStores *store.Stores) (any, error) {
			currentUser, err := txStores.Users.GetUserByID(commandCtx, userID)
			if err != nil {
				return nil, err
			}
			acct, err := txStores.ZephyrPass.GetByUserID(commandCtx, userID)
			if err != nil {
				return nil, err
			}
			if profileVersion > 0 && acct.ProfileVersion > profileVersion {
				return nil, errMirroredAvatarStale
			}
			if currentUser.Avatar.Valid && currentUser.Avatar.String == name &&
				currentUser.AvatarHash.Valid && strings.EqualFold(currentUser.AvatarHash.String, hash) &&
				acct.AvatarHash.Valid && strings.EqualFold(acct.AvatarHash.String, hash) {
				return name, errMirroredAvatarUnchanged
			}
			if currentUser.Avatar.Valid && currentUser.Avatar.String != name {
				oldAvatar = currentUser.Avatar.String
			}
			if _, err := txStores.Users.SetAvatar(commandCtx, userID, &name, &hash); err != nil {
				return nil, err
			}
			return name, txStores.ZephyrPass.UpdateAvatarHash(commandCtx, userID, &hash)
		})
		if err != nil {
			if errors.Is(err, errMirroredAvatarUnchanged) {
				return name, nil
			}
			if errors.Is(err, errMirroredAvatarStale) {
				if uploadedNewObject {
					_ = s.objects.Delete(ctx, AvatarBucket, name)
				}
				return "", nil
			}
			if uploadedNewObject && !errors.Is(err, realtime.ErrSequencerFailed) && !errors.Is(err, realtime.ErrCommandPanic) {
				_ = s.objects.Delete(ctx, AvatarBucket, name)
			}
			return "", err
		}
	} else {
		if !uploadedNewObject && user.AvatarHash.Valid && strings.EqualFold(user.AvatarHash.String, hash) {
			return name, nil
		}
		if user.Avatar.Valid && user.Avatar.String != name {
			oldAvatar = user.Avatar.String
		}
		release, err := acquireMutation(ctx, s.gate)
		if err != nil {
			if uploadedNewObject {
				_ = s.objects.Delete(ctx, AvatarBucket, name)
			}
			return "", err
		}
		defer release()
		if _, err := s.users.SetAvatar(ctx, userID, &name, &hash); err != nil {
			if uploadedNewObject {
				_ = s.objects.Delete(ctx, AvatarBucket, name)
			}
			return "", err
		}
	}
	if oldAvatar != "" && oldAvatar != name {
		_ = s.objects.Delete(ctx, AvatarBucket, oldAvatar)
	}
	return name, nil
}

// ClearMirroredAvatar clears a ZephyrPass user's cached avatar object and
// avatar_hash when the remote profile removes its avatar. If profileVersion > 0
// and a newer profile_version has already been persisted, the clear is ignored.
func (s *AvatarService) ClearMirroredAvatar(ctx context.Context, userID, profileVersion int64) error {
	unlock := s.userLocks.lock(userID)
	defer unlock()
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.AuthSource != store.AuthSourceZephyrPass {
		return ErrManagedExternally
	}
	var oldAvatar string
	if s.executeState != nil {
		_, err = s.executeState(ctx, userID, func(commandCtx context.Context, txStores *store.Stores) (any, error) {
			currentUser, err := txStores.Users.GetUserByID(commandCtx, userID)
			if err != nil {
				return nil, err
			}
			acct, err := txStores.ZephyrPass.GetByUserID(commandCtx, userID)
			if err != nil {
				return nil, err
			}
			if profileVersion > 0 && acct.ProfileVersion > profileVersion {
				return nil, errMirroredAvatarStale
			}
			if !currentUser.Avatar.Valid && !currentUser.AvatarHash.Valid && !acct.AvatarHash.Valid {
				return nil, errMirroredAvatarUnchanged
			}
			if currentUser.Avatar.Valid && currentUser.Avatar.String != "" {
				oldAvatar = currentUser.Avatar.String
			}
			if _, err := txStores.Users.SetAvatar(commandCtx, userID, nil, nil); err != nil {
				return nil, err
			}
			return nil, txStores.ZephyrPass.UpdateAvatarHash(commandCtx, userID, nil)
		})
		if err != nil {
			if errors.Is(err, errMirroredAvatarStale) || errors.Is(err, errMirroredAvatarUnchanged) {
				return nil
			}
			return err
		}
	} else {
		if user.Avatar.Valid && user.Avatar.String != "" {
			oldAvatar = user.Avatar.String
		}
		release, err := acquireMutation(ctx, s.gate)
		if err != nil {
			return err
		}
		defer release()
		if _, err := s.users.SetAvatar(ctx, userID, nil, nil); err != nil {
			return err
		}
	}
	if oldAvatar != "" {
		_ = s.objects.Delete(ctx, AvatarBucket, oldAvatar)
	}
	return nil
}

// DeleteAvatar removes an avatar object by name without touching any user row.
func (s *AvatarService) DeleteAvatar(ctx context.Context, name string) error {
	return s.objects.Delete(ctx, AvatarBucket, name)
}

// acquireMutation returns a no-op release for standalone avatar tests.
func acquireMutation(ctx context.Context, gate MutationGate) (func(), error) {
	if gate == nil {
		return func() {}, nil
	}
	return gate.Acquire(ctx)
}
