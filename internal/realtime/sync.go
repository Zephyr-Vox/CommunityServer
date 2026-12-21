package realtime

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
)

// ErrInvalidStateSync is returned when a sync strategy lacks the immutable
// publication and cursor dependencies required to issue authoritative state.
var ErrInvalidStateSync = errors.New("realtime: invalid state sync strategy")

const maxSyncReplayBytes = 256 << 10

// StateSyncStrategy supplies the immutable per-server HTTP snapshot and
// WebSocket sync.subscribe/unsubscribe handoff for one process epoch.
type StateSyncStrategy interface {
	ServerID() string
	CaptureSnapshot(userID int64) (StateSnapshot, error)
	CaptureSelf(userID int64) (SnapshotSelf, error)
	OnSubscribe(connection StateSyncConnection, subGen uint64, commandID, serverID, cursor string, onReplyWritten func()) (SyncSubscribeResult, error)
	OnUnsubscribe(ref ControlConnectionRef)
	OnDisconnect(ref ControlConnectionRef)
}

// StateSnapshot is the complete Protocol v2 per-server snapshot response
// returned by GET /api/v2/servers/:server_id/snapshot.
type StateSnapshot struct {
	ServerID     string        `json:"server_id"`
	Cursor       string        `json:"cursor"`
	StreamEpoch  string        `json:"stream_epoch"`
	GEID         string        `json:"geid"`
	StateVersion string        `json:"state_version"`
	ServerTime   int64         `json:"server_time"`
	State        SnapshotState `json:"state"`
}

// SnapshotState is the fixed Protocol v2 authoritative server state DTO.
type SnapshotState struct {
	Server           SnapshotServer            `json:"server"`
	Self             SnapshotSelf              `json:"self"`
	Users            []SnapshotUserPresence    `json:"users"`
	Roles            []SnapshotRole            `json:"roles"`
	Groups           []SnapshotGroup           `json:"groups"`
	Channels         []SnapshotChannel         `json:"channels"`
	VoiceMemberships []SnapshotVoiceMembership `json:"voice_memberships"`
}

// SnapshotServer is server-global profile metadata retained by the state DTO,
// returned by GET/PATCH /api/v2/servers/:server_id and POST .../icon, and
// emitted flat in server.updated events.
type SnapshotServer struct {
	ID       string  `json:"id"`
	Name     string  `json:"name"`
	Icon     *string `json:"icon"`
	IconHash *string `json:"icon_hash"`
	Version  int64   `json:"version"`
	ETag     string  `json:"etag"`
}

// SnapshotServerFor builds the canonical Protocol v2 server profile DTO from
// version, falling back to serverID when a synthetic test projection omits
// installation metadata.
func SnapshotServerFor(serverID string, version *StateVersion) SnapshotServer {
	profile := version.Server()
	id := serverID
	if id == "" {
		id = profile.ID
	}
	name := profile.Name
	if name == "" {
		name = "ZephyrVox"
	}
	ver := profile.Version
	if ver < 1 {
		ver = 1
	}
	etag, _ := EntityETag("server", id, ver)
	return SnapshotServer{
		ID:       id,
		Name:     name,
		Icon:     profile.Icon,
		IconHash: profile.IconHash,
		Version:  ver,
		ETag:     etag,
	}
}

// SnapshotScopedPermission pairs a uniform ScopeDTO with the effective
// permissions granted at that scope when they differ from its parent scope.
type SnapshotScopedPermission struct {
	Scope       ScopeDTO `json:"scope"`
	Permissions []string `json:"permissions"`
}

// SnapshotSelf is the recipient's per-server authority, sparse scoped
// permissions, active mutes, and voice authority projection (also returned by
// GET /api/v2/servers/:server_id/me and self.updated).
type SnapshotSelf struct {
	UserID            string                     `json:"user_id"`
	AuthSource        string                     `json:"auth_source"`
	Username          string                     `json:"username"`
	ServerRoleKeys    []string                   `json:"server_role_keys"`
	ServerPermissions []string                   `json:"server_permissions"`
	ScopedPermissions []SnapshotScopedPermission `json:"scoped_permissions"`
	ActiveMutes       []SnapshotActiveMute       `json:"active_mutes"`
	VoiceAuthority    *SnapshotVoiceAuthority    `json:"voice_authority"`
}

// SnapshotActiveMute describes one currently active moderation mute affecting
// the recipient user.
type SnapshotActiveMute struct {
	ID        string   `json:"id"`
	Scope     ScopeDTO `json:"scope"`
	Kind      string   `json:"kind"`
	Reason    string   `json:"reason"`
	ExpiresAt *int64   `json:"expires_at"`
}

// SnapshotPresence is the server-global presence representation. Activity is
// serialized as null when absent.
type SnapshotPresence struct {
	Status   string            `json:"status"`
	Activity *PresenceActivity `json:"activity"`
}

// SnapshotUserPresence is one user's privacy-projected identity, server roles,
// and live presence.
type SnapshotUserPresence struct {
	ID             string           `json:"id"`
	Username       string           `json:"username"`
	Nickname       string           `json:"nickname"`
	Avatar         *string          `json:"avatar"`
	AvatarHash     *string          `json:"avatar_hash"`
	ServerRoleKeys []string         `json:"server_role_keys"`
	Presence       SnapshotPresence `json:"presence"`
}

// SnapshotRole is one role definition visible to all authenticated users,
// matching the HTTP REST Role DTO verbatim.
type SnapshotRole struct {
	Key         string `json:"key"`
	DisplayName string `json:"display_name"`
	Rank        int64  `json:"rank"`
	Builtin     bool   `json:"builtin"`
	Immutable   bool   `json:"immutable"`
	Version     int64  `json:"version"`
	ETag        string `json:"etag"`
}

// SnapshotGroup is one visible channel group, matching the HTTP REST Group DTO.
type SnapshotGroup struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Position   int64  `json:"position"`
	Visibility string `json:"visibility"`
	Version    int64  `json:"version"`
	ETag       string `json:"etag"`
}

// SnapshotChannel is one visible channel, matching the HTTP REST Channel DTO.
type SnapshotChannel struct {
	ID         string  `json:"id"`
	GroupID    *string `json:"group_id"`
	Name       string  `json:"name"`
	Mode       string  `json:"mode"`
	Temporary  bool    `json:"temporary"`
	Visibility string  `json:"visibility"`
	Capacity   int64   `json:"capacity"`
	Position   int64   `json:"position"`
	Pinned     bool    `json:"pinned"`
	Version    int64   `json:"version"`
	ETag       string  `json:"etag"`
}

// SnapshotVoiceMembership is one visible runtime voice membership carrying
// the public effective mute/deafen projection.
type SnapshotVoiceMembership struct {
	UserID    string `json:"user_id"`
	ChannelID string `json:"channel_id"`
	JoinedAt  int64  `json:"joined_at"`
	Muted     bool   `json:"muted"`
	Deafened  bool   `json:"deafened"`
}

// SnapshotVoiceMembershipFor builds the public effective voice membership
// projection for authority at nowMillis.
func SnapshotVoiceMembershipFor(authority VoiceAuthority, version *StateVersion, nowMillis int64) SnapshotVoiceMembership {
	muted := authority.SelfMuted || (version != nil && version.EffectiveMute(authority.UserID, authority.ChannelID, "voice", nowMillis))
	return SnapshotVoiceMembership{
		UserID:    strconv.FormatInt(authority.UserID, 10),
		ChannelID: strconv.FormatInt(authority.ChannelID, 10),
		JoinedAt:  authority.JoinedAt,
		Muted:     muted,
		Deafened:  authority.SelfDeafened,
	}
}

// SnapshotVoiceAuthority is the recipient-owned complete authority tuple.
type SnapshotVoiceAuthority struct {
	ChannelID                string  `json:"channel_id"`
	VoiceSessionID           string  `json:"voice_session_id"`
	VoiceAuthorityGeneration string  `json:"voice_authority_generation"`
	DeviceID                 string  `json:"device_id"`
	State                    string  `json:"state"`
	ControlConnectionID      *string `json:"control_connection_id"`
	DetachExpiresAt          *int64  `json:"detach_expires_at"`
}

// SyncSubscribeResult reports whether sync.subscribe requires a replacement
// HTTP snapshot. A successful result has RequiredReason == "" because the
// strategy already atomically admitted replay frames, the sync.subscribe ok
// reply, and post-replay state events to the ordered sink.
type SyncSubscribeResult struct {
	RequiredReason string
	StreamEpoch    string
	GEID           uint64
	StateVersion   uint64
	Cursor         string
}

// SyncStage identifies a deterministic hook point in replay/live handoff tests.
type SyncStage uint8

const (
	// SyncAfterRegistration runs after the connection is registered as syncing
	// and StatePublication has released its capture lock, before replay encoding.
	SyncAfterRegistration SyncStage = iota + 1
)

// SyncHook observes a deterministic sync stage for concurrency tests.
type SyncHook func(SyncStage)

// FullSnapshotSyncStrategy implements Protocol v2 full HTTP snapshots and
// ring-backed WebSocket sync.subscribe replay.
type FullSnapshotSyncStrategy struct {
	publication *StatePublication
	signer      *CursorSigner
	visibility  *VisibilityResolver
	eventBus    *EventBus

	hookMu              sync.RWMutex
	hook                SyncHook
	lastSnapshotLatency atomic.Int64
}

// NewFullSnapshotSyncStrategy creates a Protocol v2 sync strategy backed by
// one process publication boundary, EventBus, and matching cursor signer.
func NewFullSnapshotSyncStrategy(publication *StatePublication, signer *CursorSigner, visibility *VisibilityResolver, eventBus *EventBus) (*FullSnapshotSyncStrategy, error) {
	if publication == nil || signer == nil || visibility == nil || eventBus == nil || publication.visibility != visibility || eventBus.signer != signer || eventBus.visibility != visibility {
		return nil, ErrInvalidStateSync
	}
	if err := publication.BindEventBus(eventBus); err != nil {
		return nil, err
	}
	return &FullSnapshotSyncStrategy{
		publication: publication,
		signer:      signer,
		visibility:  visibility,
		eventBus:    eventBus,
	}, nil
}

// ServerID returns the community server's identifier bound to cursors and frames.
func (s *FullSnapshotSyncStrategy) ServerID() string {
	if s == nil || s.signer == nil {
		return ""
	}
	return s.signer.ServerID()
}

// SetHook replaces the deterministic replay/live handoff test hook.
func (s *FullSnapshotSyncStrategy) SetHook(hook SyncHook) {
	if s == nil {
		return
	}
	s.hookMu.Lock()
	s.hook = hook
	s.hookMu.Unlock()
}

// CaptureSnapshot serializes one user-visible server projection from a single
// publication capture and issues a cursor bound to that capture's checkpoint.
func (s *FullSnapshotSyncStrategy) CaptureSnapshot(userID int64) (StateSnapshot, error) {
	if s == nil || userID <= 0 {
		return StateSnapshot{}, ErrInvalidStateSync
	}
	started := time.Now()
	defer func() {
		s.lastSnapshotLatency.Store(time.Since(started).Nanoseconds())
	}()
	version := s.publication.CaptureVersion()
	if version == nil {
		return StateSnapshot{}, ErrInvalidStateSync
	}
	if _, ok := version.User(userID); !ok {
		return StateSnapshot{}, ErrInvalidStateSync
	}
	checkpoint := version.Checkpoint()
	cursor, err := s.signer.Issue(userID, checkpoint, version.VisibilityEpoch(userID))
	if err != nil {
		return StateSnapshot{}, err
	}
	nowMS := s.publication.now()
	return StateSnapshot{
		ServerID:     s.signer.ServerID(),
		Cursor:       cursor,
		StreamEpoch:  checkpoint.StreamEpoch,
		GEID:         strconv.FormatUint(checkpoint.GEID, 10),
		StateVersion: strconv.FormatUint(version.Number(), 10),
		ServerTime:   nowMS,
		State:        snapshotStateFor(s.signer.ServerID(), userID, version, s.visibility, nowMS),
	}, nil
}

// CaptureSelf serializes the authenticated member's per-server self authority
// view for GET /api/v2/servers/:server_id/me.
func (s *FullSnapshotSyncStrategy) CaptureSelf(userID int64) (SnapshotSelf, error) {
	if s == nil || userID <= 0 {
		return SnapshotSelf{}, ErrInvalidStateSync
	}
	version := s.publication.CaptureVersion()
	if version == nil {
		return SnapshotSelf{}, ErrInvalidStateSync
	}
	if _, ok := version.User(userID); !ok {
		return SnapshotSelf{}, ErrInvalidStateSync
	}
	return snapshotStateFor(s.signer.ServerID(), userID, version, s.visibility, s.publication.now()).Self, nil
}

// SnapshotLatency returns the duration of the most recent HTTP snapshot capture.
func (s *FullSnapshotSyncStrategy) SnapshotLatency() time.Duration {
	if s == nil {
		return 0
	}
	return time.Duration(s.lastSnapshotLatency.Load())
}

// OnSubscribe validates cursor for serverID and registers connection under one
// publication capture for subGen, atomically streaming sync.replay frames and
// the sync.subscribe op:"ok" reply before any post-capture live events.
func (s *FullSnapshotSyncStrategy) OnSubscribe(
	connection StateSyncConnection,
	subGen uint64,
	commandID, serverID, cursor string,
	onReplyWritten func(),
) (SyncSubscribeResult, error) {
	if s == nil || connection == nil || subGen == 0 || commandID == "" {
		return SyncSubscribeResult{}, ErrInvalidStateSync
	}
	ref := connection.ControlRef()
	if !validConnectionRef(ref) {
		return SyncSubscribeResult{}, ErrInvalidConnection
	}
	streamEpoch := s.signer.StreamEpoch()
	// Stop any prior Live subscription immediately before validating cursor so
	// old-generation events cannot race an in-place resync attempt.
	s.eventBus.unsubscribe(ref)
	connection.ClearStateLane()

	userID := ref.UserID
	parsed, err := s.signer.Parse(userID, serverID, cursor)
	if err != nil {
		return SyncSubscribeResult{
			RequiredReason: syncRequiredReason(err),
			StreamEpoch:    streamEpoch,
		}, nil
	}
	capture, attempt, requiredReason, err := s.beginSync(connection, subGen, parsed)
	if err != nil {
		return SyncSubscribeResult{}, err
	}
	if requiredReason != "" {
		return SyncSubscribeResult{
			RequiredReason: requiredReason,
			StreamEpoch:    streamEpoch,
		}, nil
	}
	defer func() {
		if attempt != nil {
			s.eventBus.abortSync(attempt)
		}
	}()
	s.callHook(SyncAfterRegistration)
	frames, err := s.replayFrames(commandID, userID, capture.version, capture.events, capture.visibilityEpoch)
	if err != nil {
		if errors.Is(err, ErrReplayTooLarge) {
			return SyncSubscribeResult{
				RequiredReason: "replay_too_large",
				StreamEpoch:    streamEpoch,
			}, nil
		}
		return SyncSubscribeResult{}, err
	}
	completeCursor, err := s.signer.Issue(userID, Checkpoint{
		StreamEpoch: capture.version.Checkpoint().StreamEpoch,
		GEID:        capture.highWater,
	}, capture.visibilityEpoch)
	if err != nil {
		return SyncSubscribeResult{}, err
	}
	okFrame, err := syncSubscribeOKFrame(
		commandID,
		s.signer.ServerID(),
		completeCursor,
		capture.version.Checkpoint().StreamEpoch,
		capture.highWater,
		capture.version.Number(),
		s.publication.now(),
	)
	if err != nil {
		return SyncSubscribeResult{}, err
	}
	if err := s.eventBus.completeSync(attempt, frames, okFrame, onReplyWritten); err != nil {
		if errors.Is(err, ErrReplayTooLarge) {
			return SyncSubscribeResult{
				RequiredReason: "replay_too_large",
				StreamEpoch:    streamEpoch,
			}, nil
		}
		if errors.Is(err, ErrVisibilityChangedDuringSync) {
			return SyncSubscribeResult{
				RequiredReason: "visibility_changed",
				StreamEpoch:    streamEpoch,
			}, nil
		}
		return SyncSubscribeResult{}, err
	}
	attempt = nil
	return SyncSubscribeResult{
		StreamEpoch:  capture.version.Checkpoint().StreamEpoch,
		GEID:         capture.highWater,
		StateVersion: capture.version.Number(),
		Cursor:       completeCursor,
	}, nil
}

// OnUnsubscribe stops event delivery for ref without closing the WebSocket.
func (s *FullSnapshotSyncStrategy) OnUnsubscribe(ref ControlConnectionRef) {
	if s == nil || s.eventBus == nil {
		return
	}
	s.eventBus.unsubscribe(ref)
}

// OnDisconnect removes ref's syncing or live EventBus subscription.
func (s *FullSnapshotSyncStrategy) OnDisconnect(ref ControlConnectionRef) {
	if s == nil || s.eventBus == nil {
		return
	}
	s.eventBus.unsubscribe(ref)
}

type syncPublicationCapture struct {
	version         *StateVersion
	events          []StateEvent
	highWater       uint64
	visibilityEpoch uint64
}

func (s *FullSnapshotSyncStrategy) beginSync(connection StateSyncConnection, subGen uint64, cursor Cursor) (syncPublicationCapture, *eventSyncAttempt, string, error) {
	s.publication.mu.RLock()
	defer s.publication.mu.RUnlock()
	if s.publication.eventBus != s.eventBus {
		return syncPublicationCapture{}, nil, "", ErrInvalidStateSync
	}
	version := s.publication.state.Current()
	events, highWater := s.publication.ring.snapshotRefs()
	if version == nil || version.Checkpoint().GEID != highWater {
		return syncPublicationCapture{}, nil, "", ErrInvalidStateSync
	}
	userID := connection.ControlRef().UserID
	visibilityEpoch := version.VisibilityEpoch(userID)
	if cursor.VisibilityEpoch != visibilityEpoch {
		return syncPublicationCapture{}, nil, "visibility_changed", nil
	}
	if cursor.Checkpoint.GEID > highWater {
		return syncPublicationCapture{}, nil, "invalid_cursor", nil
	}
	replay, replayable := eventsAfterCapture(events, highWater, cursor.Checkpoint.GEID)
	if !replayable {
		return syncPublicationCapture{}, nil, "ring_miss", nil
	}
	attempt, err := s.eventBus.beginSync(connection, subGen, version)
	if err != nil {
		return syncPublicationCapture{}, nil, "", err
	}
	return syncPublicationCapture{
		version:         version,
		events:          replay,
		highWater:       highWater,
		visibilityEpoch: visibilityEpoch,
	}, attempt, "", nil
}

// replayFrames groups cursor-free materialized events into bounded Protocol v2
// sync.replay op:"event" frames carrying meta.server_id and meta.cursor after
// each batch.
func (s *FullSnapshotSyncStrategy) replayFrames(commandID string, userID int64, version *StateVersion, events []StateEvent, visibilityEpoch uint64) ([][]byte, error) {
	var frames [][]byte
	var batch []json.RawMessage
	var batchLastGEID uint64
	batchBytes := 0
	frameBytes := 0
	serverID := s.signer.ServerID()
	streamEpoch := version.Checkpoint().StreamEpoch

	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		batchCursor, err := s.signer.Issue(userID, Checkpoint{
			StreamEpoch: streamEpoch,
			GEID:        batchLastGEID,
		}, visibilityEpoch)
		if err != nil {
			return err
		}
		encoded, err := syncReplayFrame(serverID, batchCursor, commandID, batch, s.publication.now())
		if err != nil {
			return err
		}
		if len(encoded) > maxSyncReplayBytes {
			return ErrStateEventTooLarge
		}
		if len(frames)+1 >= MaxWebSocketStateItems || frameBytes+len(encoded) > MaxWebSocketStateBytes {
			return ErrReplayTooLarge
		}
		frames = append(frames, encoded)
		frameBytes += len(encoded)
		batch = nil
		batchBytes = 0
		batchLastGEID = 0
		return nil
	}
	for _, event := range events {
		if !eventVisibleTo(userID, event, version, s.visibility) {
			continue
		}
		encoded, err := encodeReplayEventForRecipient(event, userID, version)
		if err != nil {
			return nil, err
		}
		candidateBytes := batchBytes + len(encoded)
		candidateCount := len(batch) + 1
		if len(batch) != 0 && syncReplayEstimatedSize(serverID, commandID, candidateBytes, candidateCount) > maxSyncReplayBytes {
			if err := flush(); err != nil {
				return nil, err
			}
			candidateBytes = len(encoded)
			candidateCount = 1
		}
		if syncReplayEstimatedSize(serverID, commandID, candidateBytes, candidateCount) > maxSyncReplayBytes {
			return nil, ErrStateEventTooLarge
		}
		batch = append(batch, json.RawMessage(encoded))
		batchBytes = candidateBytes
		batchLastGEID = event.GEID
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return frames, nil
}

func syncReplayEstimatedSize(serverID, commandID string, eventBytes, eventCount int) int {
	const overhead = len(`{"op":"event","name":"sync.replay","meta":{"server_id":"","cursor":"","ts":1765864900000},"body":{"command_id":"","events":[]}}`) + MaxStateEventCursorBytes + 16
	commas := 0
	if eventCount > 1 {
		commas = eventCount - 1
	}
	return overhead + len(serverID) + len(commandID) + eventBytes + commas
}

func syncReplayFrame(serverID, cursor, commandID string, events []json.RawMessage, ts int64) ([]byte, error) {
	return encodeWSFrame("event", "", "sync.replay", &WSFrameMeta{
		ServerID: serverID,
		Cursor:   cursor,
		TS:       ts,
	}, struct {
		CommandID string            `json:"command_id"`
		Events    []json.RawMessage `json:"events"`
	}{
		CommandID: commandID,
		Events:    events,
	})
}

func syncSubscribeOKFrame(commandID, serverID, cursor, streamEpoch string, geid, stateVersion uint64, ts int64) ([]byte, error) {
	return encodeWSFrame("ok", commandID, "sync.subscribe", &WSFrameMeta{
		ServerID:    serverID,
		StreamEpoch: streamEpoch,
		GEID:        strconv.FormatUint(geid, 10),
		Cursor:      cursor,
		TS:          ts,
	}, struct {
		StateVersion string `json:"state_version"`
	}{
		StateVersion: strconv.FormatUint(stateVersion, 10),
	})
}

func (s *FullSnapshotSyncStrategy) callHook(stage SyncStage) {
	s.hookMu.RLock()
	hook := s.hook
	s.hookMu.RUnlock()
	if hook != nil {
		hook(stage)
	}
}

// SnapshotHandler handles authenticated GET /api/v2/servers/:server_id/snapshot.
func SnapshotHandler(strategy func() StateSyncStrategy) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		if strategy == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "state sync unavailable", 2)
		}
		current := strategy()
		if current == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "state sync unavailable", 2)
		}
		snapshot, err := current.CaptureSnapshot(principal.UserID)
		if err != nil {
			return err
		}
		c.Response().Header().Set(echo.HeaderCacheControl, "private, no-store")
		return api.OK(c, http.StatusOK, snapshot)
	})
}

// MemberSelfHandler handles authenticated GET /api/v2/servers/:server_id/me.
func MemberSelfHandler(strategy func() StateSyncStrategy) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, principal *rbac.Principal) error {
		if strategy == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "state sync unavailable", 2)
		}
		current := strategy()
		if current == nil {
			return api.NewRetryableError(api.CodeUnavailable, http.StatusServiceUnavailable, "state sync unavailable", 2)
		}
		self, err := current.CaptureSelf(principal.UserID)
		if err != nil {
			return err
		}
		c.Response().Header().Set(echo.HeaderCacheControl, "private, no-store")
		return api.OK(c, http.StatusOK, self)
	})
}

func snapshotStateFor(serverID string, userID int64, version *StateVersion, visibility *VisibilityResolver, nowMillis int64) SnapshotState {
	selfUser, _ := version.User(userID)
	serverRoles := serverRoleKeysFor(userID, version)
	serverPerms := snapshotServerPermissions(serverRoles, version)
	isOwner := slices.Contains(serverRoles, "owner")

	state := SnapshotState{
		Server: SnapshotServerFor(serverID, version),
		Self: SnapshotSelf{
			UserID:            strconv.FormatInt(selfUser.ID, 10),
			AuthSource:        selfUser.AuthSource,
			Username:          selfUser.Username,
			ServerRoleKeys:    serverRoles,
			ServerPermissions: serverPerms,
			ScopedPermissions: []SnapshotScopedPermission{},
			ActiveMutes:       snapshotActiveMutesFor(userID, version, nowMillis),
			VoiceAuthority:    snapshotVoiceAuthorityFor(userID, version),
		},
		Users:            []SnapshotUserPresence{},
		Roles:            []SnapshotRole{},
		Groups:           []SnapshotGroup{},
		Channels:         []SnapshotChannel{},
		VoiceMemberships: []SnapshotVoiceMembership{},
	}

	for _, user := range version.Users() {
		state.Users = append(state.Users, snapshotUserPresenceFor(userID, user.ID, version))
	}
	for _, role := range version.Roles() {
		etag, _ := EntityETag("role", role.Key, role.Version)
		state.Roles = append(state.Roles, SnapshotRole{
			Key:         role.Key,
			DisplayName: role.DisplayName,
			Rank:        role.Rank,
			Builtin:     role.Builtin,
			Immutable:   role.Immutable,
			Version:     role.Version,
			ETag:        etag,
		})
	}

	groups := version.Groups()
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
	visibleGroups := make([]Group, 0, len(groups))
	for _, group := range groups {
		if visibility.CanSeeGroup(userID, group.ID, version) {
			etag, _ := NumericEntityETag("group", group.ID, group.Version)
			state.Groups = append(state.Groups, SnapshotGroup{
				ID:         strconv.FormatInt(group.ID, 10),
				Name:       group.Name,
				Position:   group.Position,
				Visibility: group.Visibility,
				Version:    group.Version,
				ETag:       etag,
			})
			visibleGroups = append(visibleGroups, group)
		}
	}

	channels := version.Channels()
	sort.Slice(channels, func(i, j int) bool { return channels[i].ID < channels[j].ID })
	visibleChannels := make([]Channel, 0, len(channels))
	for _, channel := range channels {
		if !visibility.CanAccessChannel(userID, channel.ID, version) {
			continue
		}
		var groupID *string
		if channel.GroupID != nil {
			id := strconv.FormatInt(*channel.GroupID, 10)
			groupID = &id
		}
		etag, _ := NumericEntityETag("channel", channel.ID, channel.Version)
		state.Channels = append(state.Channels, SnapshotChannel{
			ID:         strconv.FormatInt(channel.ID, 10),
			GroupID:    groupID,
			Name:       channel.Name,
			Mode:       channel.Mode,
			Temporary:  channel.Temporary,
			Visibility: channel.Visibility,
			Capacity:   channel.Capacity,
			Position:   channel.Position,
			Pinned:     channel.Pinned,
			Version:    channel.Version,
			ETag:       etag,
		})
		visibleChannels = append(visibleChannels, channel)
	}

	if !isOwner {
		state.Self.ScopedPermissions = snapshotScopedPermissions(userID, serverPerms, visibleGroups, visibleChannels, version)
	}

	for _, authority := range version.VoiceAuthorities() {
		if visibility.CanAccessChannel(userID, authority.ChannelID, version) {
			state.VoiceMemberships = append(state.VoiceMemberships, SnapshotVoiceMembershipFor(authority, version, nowMillis))
		}
	}
	return state
}

func snapshotActiveMutesFor(userID int64, version *StateVersion, nowMillis int64) []SnapshotActiveMute {
	mutes := make([]SnapshotActiveMute, 0)
	if version == nil || userID <= 0 {
		return mutes
	}
	for _, mute := range version.persistent.mutesByUser[userID] {
		if mute.ExpiresAt != nil && nowMillis > 0 && *mute.ExpiresAt <= nowMillis {
			continue
		}
		mutes = append(mutes, SnapshotActiveMute{
			ID:        strconv.FormatInt(mute.ID, 10),
			Scope:     ScopeToDTO(mute.Scope),
			Kind:      mute.Kind,
			Reason:    mute.Reason,
			ExpiresAt: cloneInt64(mute.ExpiresAt),
		})
	}
	return mutes
}

func snapshotScopedPermissions(userID int64, serverPerms []string, groups []Group, channels []Channel, version *StateVersion) []SnapshotScopedPermission {
	scoped := make([]SnapshotScopedPermission, 0)
	bindings := version.Bindings(userID)
	serverGroupPerms := filterScopePermissions("group", serverPerms)
	serverChanPerms := filterScopePermissions("channel", serverPerms)
	groupEffective := make(map[int64][]string, len(groups))

	for _, group := range groups {
		scope := Scope{Type: "group", ID: group.ID}
		perms := resolveScopePermissions(scope, bindings, version)
		groupEffective[group.ID] = perms
		if !slices.Equal(perms, serverGroupPerms) {
			scoped = append(scoped, SnapshotScopedPermission{
				Scope:       ScopeToDTO(scope),
				Permissions: perms,
			})
		}
	}
	for _, channel := range channels {
		scope := Scope{Type: "channel", ID: channel.ID}
		perms := resolveScopePermissions(scope, bindings, version)
		parentPerms := serverChanPerms
		if channel.GroupID != nil {
			if gp, ok := groupEffective[*channel.GroupID]; ok {
				parentPerms = filterScopePermissions("channel", gp)
			} else {
				parentPerms = filterScopePermissions("channel", resolveScopePermissions(Scope{Type: "group", ID: *channel.GroupID}, bindings, version))
			}
		}
		if !slices.Equal(perms, parentPerms) {
			scoped = append(scoped, SnapshotScopedPermission{
				Scope:       ScopeToDTO(scope),
				Permissions: perms,
			})
		}
	}
	return scoped
}

func resolveScopePermissions(target Scope, bindings []RoleBinding, version *StateVersion) []string {
	config, ok := effectiveScopeConfig(target, version)
	if !ok {
		return []string{}
	}
	var grants map[string][]string
	if json.Unmarshal([]byte(config.Config), &grants) != nil || grants == nil {
		return []string{}
	}
	seen := make(map[string]struct{})
	perms := make([]string, 0)
	var parentGroupID *int64
	if target.Type == "channel" {
		if ch, exists := version.Channel(target.ID); exists {
			parentGroupID = ch.GroupID
		}
	}
	for _, binding := range bindings {
		applies := binding.Scope.Type == "server"
		if !applies && target.Type == "group" {
			applies = binding.Scope.Type == "group" && binding.Scope.ID == target.ID
		}
		if !applies && target.Type == "channel" {
			applies = (binding.Scope.Type == "channel" && binding.Scope.ID == target.ID) ||
				(binding.Scope.Type == "group" && parentGroupID != nil && binding.Scope.ID == *parentGroupID)
		}
		if !applies {
			continue
		}
		for _, raw := range grants[binding.RoleKey] {
			p := rbac.Permission(raw)
			if !rbac.IsKnown(p) || !rbac.AllowedAtScope(target.Type, p) {
				continue
			}
			if _, dup := seen[raw]; dup {
				continue
			}
			seen[raw] = struct{}{}
			perms = append(perms, raw)
		}
	}
	sort.Strings(perms)
	return perms
}

func effectiveScopeConfig(target Scope, version *StateVersion) (PermissionConfig, bool) {
	if config, ok := version.Config(target); ok {
		return config, true
	}
	if target.Type == "channel" {
		if ch, ok := version.Channel(target.ID); ok && ch.GroupID != nil {
			if config, ok := version.Config(Scope{Type: "group", ID: *ch.GroupID}); ok {
				return config, true
			}
		}
	}
	return version.Config(Scope{Type: "server"})
}

func filterScopePermissions(scopeType string, perms []string) []string {
	filtered := make([]string, 0, len(perms))
	for _, raw := range perms {
		p := rbac.Permission(raw)
		if rbac.IsKnown(p) && rbac.AllowedAtScope(scopeType, p) {
			filtered = append(filtered, raw)
		}
	}
	sort.Strings(filtered)
	return filtered
}

func snapshotVoiceAuthorityFor(userID int64, version *StateVersion) *SnapshotVoiceAuthority {
	authority, ok := version.VoiceAuthority(userID)
	if !ok {
		return nil
	}
	return snapshotVoiceAuthorityValue(&authority)
}

func snapshotVoiceAuthorityValue(authority *VoiceAuthority) *SnapshotVoiceAuthority {
	if authority == nil {
		return nil
	}
	state := authority.State
	if state == "" {
		state = VoiceAuthorityAttached
	}
	var controlID *string
	if state == VoiceAuthorityAttached && authority.ControlConnectionID != [16]byte{} {
		v := hex.EncodeToString(authority.ControlConnectionID[:])
		controlID = &v
	}
	var detachExpiresAt *int64
	if state == VoiceAuthorityDetached && authority.DetachExpiresAt > 0 {
		v := authority.DetachExpiresAt
		detachExpiresAt = &v
	}
	return &SnapshotVoiceAuthority{
		ChannelID:                strconv.FormatInt(authority.ChannelID, 10),
		VoiceSessionID:           hex.EncodeToString(authority.VoiceSessionID[:]),
		VoiceAuthorityGeneration: strconv.FormatUint(authority.VoiceAuthorityGeneration, 10),
		DeviceID:                 authority.DeviceID,
		State:                    state,
		ControlConnectionID:      controlID,
		DetachExpiresAt:          detachExpiresAt,
	}
}

// SnapshotUserPresenceFor exposes the canonical privacy projection used by
// snapshot serialization and user/presence event materialization.
func SnapshotUserPresenceFor(recipientID, subjectID int64, version *StateVersion) SnapshotUserPresence {
	return snapshotUserPresenceFor(recipientID, subjectID, version)
}

// SnapshotSelfFor returns the complete recipient-owned MemberSelf projection
// evaluated at the current wall-clock time for targeted self.updated events.
func SnapshotSelfFor(userID int64, version *StateVersion) SnapshotSelf {
	return SnapshotSelfForAt(userID, version, time.Now().UnixMilli())
}

// SnapshotSelfForAt returns the complete recipient-owned MemberSelf projection
// evaluated at nowMillis so callers with an injectable store/publication clock
// observe consistent timed-mute visibility.
func SnapshotSelfForAt(userID int64, version *StateVersion, nowMillis int64) SnapshotSelf {
	return snapshotStateFor("", userID, version, NewVisibilityResolver(), nowMillis).Self
}

func serverRoleKeysFor(userID int64, version *StateVersion) []string {
	roles := make([]string, 0)
	if version == nil || userID <= 0 {
		return roles
	}
	for _, binding := range version.Bindings(userID) {
		if binding.Scope.Type == "server" {
			roles = append(roles, binding.RoleKey)
		}
	}
	sort.Strings(roles)
	return roles
}

func snapshotUserPresenceFor(recipientID, subjectID int64, version *StateVersion) SnapshotUserPresence {
	user, _ := version.User(subjectID)
	return snapshotUserPresenceFromState(recipientID, eventSubjectState{
		user:           user,
		presence:       version.Presence(subjectID),
		serverRoleKeys: serverRoleKeysFor(subjectID, version),
	})
}

func snapshotUserPresenceFromState(recipientID int64, state eventSubjectState) SnapshotUserPresence {
	roleKeys := make([]string, len(state.serverRoleKeys))
	copy(roleKeys, state.serverRoleKeys)
	return SnapshotUserPresence{
		ID:             strconv.FormatInt(state.user.ID, 10),
		Username:       state.user.Username,
		Nickname:       state.user.Nickname,
		Avatar:         cloneString(state.user.Avatar),
		AvatarHash:     cloneString(state.user.AvatarHash),
		ServerRoleKeys: roleKeys,
		Presence:       snapshotPresenceValue(recipientID, state.user.ID, state.presence),
	}
}

func snapshotPresenceValue(recipientID, subjectID int64, presence Presence) SnapshotPresence {
	if recipientID != subjectID && presence.Status == "invisible" {
		return SnapshotPresence{Status: "offline"}
	}
	projected := SnapshotPresence{Status: presence.Status}
	if presence.Activity != nil && (recipientID == subjectID || presence.Activity.Privacy == "public") {
		activity := *presence.Activity
		projected.Activity = &activity
	}
	return projected
}

func snapshotServerPermissions(roleKeys []string, version *StateVersion) []string {
	for _, roleKey := range roleKeys {
		if roleKey == "owner" {
			return []string{"*"}
		}
	}
	config, ok := version.Config(Scope{Type: "server"})
	if !ok {
		return []string{}
	}
	var grants map[string][]string
	if json.Unmarshal([]byte(config.Config), &grants) != nil {
		return []string{}
	}
	seen := make(map[string]struct{})
	permissions := make([]string, 0)
	for _, roleKey := range roleKeys {
		for _, permission := range grants[roleKey] {
			if _, exists := seen[permission]; exists {
				continue
			}
			seen[permission] = struct{}{}
			permissions = append(permissions, permission)
		}
	}
	sort.Strings(permissions)
	return permissions
}

// ProjectedPayloadFor returns the Protocol v2 wire JSON payload for e when
// delivered or replayed to recipientID against version.
func (e StateEvent) ProjectedPayloadFor(recipientID int64, version *StateVersion) (json.RawMessage, error) {
	return projectedEventPayload(e, recipientID, version)
}

// projectedEventPayload applies Protocol v2's flat privacy-projected payload
// for user.created, user.updated, and presence.updated events.
func projectedEventPayload(event StateEvent, recipientID int64, version *StateVersion) (json.RawMessage, error) {
	if event.SubjectUserID > 0 && (event.EventType == "user.created" || event.EventType == "user.updated" || event.EventType == "presence.updated") {
		var projectedUser SnapshotUserPresence
		if event.subjectState != nil {
			projectedUser = snapshotUserPresenceFromState(recipientID, *event.subjectState)
		} else {
			projectedUser = SnapshotUserPresenceFor(recipientID, event.SubjectUserID, version)
		}
		return json.Marshal(projectedUser)
	}
	return event.Data, nil
}

func encodeEventForRecipient(serverID string, event StateEvent, recipientID int64, version *StateVersion, cursor string) ([]byte, error) {
	data, err := projectedEventPayload(event, recipientID, version)
	if err != nil {
		return nil, err
	}
	return event.EncodedWithDataAndCursor(serverID, data, cursor)
}

func encodeReplayEventForRecipient(event StateEvent, recipientID int64, version *StateVersion) ([]byte, error) {
	data, err := projectedEventPayload(event, recipientID, version)
	if err != nil {
		return nil, err
	}
	return event.EncodedReplayItem(data)
}

func eventsAfterCapture(events []StateEvent, highWater, geid uint64) ([]StateEvent, bool) {
	if geid > highWater {
		return nil, false
	}
	if len(events) == 0 {
		return nil, geid == highWater
	}
	if geid < events[0].GEID-1 {
		return nil, false
	}
	start := len(events)
	for i, event := range events {
		if event.GEID > geid {
			start = i
			break
		}
	}
	return events[start:], true
}

func eventVisibleTo(userID int64, event StateEvent, version *StateVersion, visibility *VisibilityResolver) bool {
	if event.DeliveryPolicy == StateDeliveryUserTargeted {
		return event.RecipientUserID == userID
	}
	if event.DeliveryPolicy == StateDeliveryVisibleBefore {
		for _, visibleUserID := range event.VisibleBeforeUserIDs {
			if visibleUserID == userID {
				return true
			}
		}
		return false
	}
	switch event.Scope.Type {
	case "server":
		_, ok := version.User(userID)
		return ok
	case "group":
		return visibility.CanSeeGroup(userID, event.Scope.ID, version)
	case "channel":
		return visibility.CanAccessChannel(userID, event.Scope.ID, version)
	default:
		return false
	}
}

func syncRequiredReason(err error) string {
	switch {
	case errors.Is(err, ErrCursorEpoch):
		return "epoch_changed"
	case errors.Is(err, ErrCursorSchema):
		return "schema_changed"
	default:
		return "invalid_cursor"
	}
}
