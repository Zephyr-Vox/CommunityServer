package image

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"os"

	"github.com/labstack/echo/v5"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/commandhttp"
	"zephyr.vox/server/ce/internal/db"
	"zephyr.vox/server/ce/internal/rbac"
	rbacecho "zephyr.vox/server/ce/internal/rbac/echo"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

// avatarMultipartField is the unified multipart form field name across
// CommunityServer and ZephyrPass.
const avatarMultipartField = "avatar"

// SpooledUpload holds one multipart file part streamed to a private temporary
// file along with its raw SHA-256 digest and upload metadata. Call Close when
// finished to remove the temporary file.
type SpooledUpload struct {
	File        *os.File
	SHA256      string
	FileName    string
	ContentType string
}

// Close closes and removes the backing temporary spool file.
func (u *SpooledUpload) Close() {
	if u == nil || u.File == nil {
		return
	}
	name := u.File.Name()
	_ = u.File.Close()
	_ = os.Remove(name)
	u.File = nil
}

// SpoolMultipartFile enforces maxBytes over the complete multipart body, spools
// the first part matching field to a private temporary file, computes its raw
// SHA-256 hex digest, and drains all remaining parts through the same bounded
// reader so trailing multipart data cannot bypass the upload limit.
func SpoolMultipartFile(c *echo.Context, field string, maxBytes int64) (*SpooledUpload, error) {
	c.Request().Body = http.MaxBytesReader(c.Response(), c.Request().Body, maxBytes)

	multipartReader, err := c.Request().MultipartReader()
	if err != nil {
		return nil, api.InvalidField(field, "missing "+field)
	}
	for {
		part, nextErr := multipartReader.NextPart()
		if errors.Is(nextErr, io.EOF) {
			break
		}
		if nextErr != nil {
			if isMaxBytesError(nextErr) {
				return nil, api.NewError(api.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "payload too large")
			}
			return nil, api.InvalidField(field, "missing "+field)
		}
		if part.FormName() == field {
			fileName := part.FileName()
			contentType := part.Header.Get("Content-Type")
			spool, spoolErr := os.CreateTemp("", "zephyr-upload-*")
			if spoolErr != nil {
				_ = part.Close()
				return nil, spoolErr
			}
			cleanup := func() {
				_ = spool.Close()
				_ = os.Remove(spool.Name())
			}
			digest := sha256.New()
			if _, readErr := io.Copy(io.MultiWriter(spool, digest), part); readErr != nil {
				_ = part.Close()
				cleanup()
				if isMaxBytesError(readErr) {
					return nil, api.NewError(api.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "payload too large")
				}
				return nil, api.InvalidField(field, "missing "+field)
			}
			if drainErr := drainMultipart(multipartReader, part); drainErr != nil {
				_ = part.Close()
				cleanup()
				if isMaxBytesError(drainErr) {
					return nil, api.NewError(api.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "payload too large")
				}
				return nil, api.InvalidField(field, "missing "+field)
			}
			if closeErr := part.Close(); closeErr != nil {
				cleanup()
				return nil, api.InvalidField(field, "missing "+field)
			}
			if _, err := spool.Seek(0, io.SeekStart); err != nil {
				cleanup()
				return nil, err
			}
			return &SpooledUpload{
				File:        spool,
				SHA256:      hex.EncodeToString(digest.Sum(nil)),
				FileName:    fileName,
				ContentType: contentType,
			}, nil
		}
		_ = part.Close()
	}
	return nil, api.InvalidField(field, "missing "+field)
}

// MapImageUploadError maps image transcode and upload sentinel errors to
// Protocol v2 API errors, returning nil when err is not an image upload error.
func MapImageUploadError(err error, field, tooLargeCode string) error {
	switch {
	case errors.Is(err, ErrImageTooLarge):
		return api.NewError(tooLargeCode, http.StatusBadRequest, "image dimensions exceed limit")
	case errors.Is(err, ErrTranscodeBusy):
		return api.NewRetryableError(api.CodeOverloaded, http.StatusServiceUnavailable, "image transcode busy", 2)
	case isMaxBytesError(err):
		return api.NewError(api.CodePayloadTooLarge, http.StatusRequestEntityTooLarge, "payload too large")
	case errors.Is(err, errUnreadableMultipart):
		return api.InvalidField(field, "missing "+field)
	case errors.Is(err, ErrNotAnImage):
		return api.NewError(api.CodeUnsupportedMedia, http.StatusUnsupportedMediaType, "unsupported media type")
	default:
		return nil
	}
}

// UploadAvatarHandler handles POST /api/v2/me/avatar. The route must be
// mounted behind AuthN; no specific permission is required (self-service).
func UploadAvatarHandler(svc *AvatarService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		spooled, err := SpoolMultipartFile(c, avatarMultipartField, svc.cfg.MaxUploadSize)
		if err != nil {
			return err
		}
		defer spooled.Close()

		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodPost, "/api/v2/me/avatar", nil, nil, avatarIdentity{
			SHA256: spooled.SHA256, Name: spooled.FileName, ContentType: spooled.ContentType,
		})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAvatarHTTPMutation(c, svc, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = realtime.WithHTTPMutationResponseBuilder(ctx, func(value any) (realtime.HTTPMutationResponse, error) {
			user, ok := value.(*db.User)
			if !ok || user == nil {
				return realtime.HTTPMutationResponse{}, errors.New("image: invalid avatar response")
			}
			return realtime.HTTPMutationResponse{Status: http.StatusOK, Data: newAvatarAccountResponse(user)}, nil
		})
		user, err := svc.upload(ctx, p.UserID, spooled.File)
		if err != nil {
			if mapped := MapImageUploadError(err, avatarMultipartField, api.CodeAvatarTooLarge); mapped != nil {
				return mapped
			}
			switch {
			case errors.Is(err, store.ErrNotFound):
				return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "user not found")
			case errors.Is(err, ErrManagedExternally):
				return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "profile managed by zephyrpass")
			default:
				return err
			}
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		return commandhttp.OK(c, http.StatusOK, newAvatarAccountResponse(user))
	})
}

var errUnreadableMultipart = errors.New("image: unreadable multipart body")

// drainMultipart consumes the selected part and every following part so the
// MaxBytesReader limit applies to the complete request before avatar commit.
func drainMultipart(reader *multipart.Reader, selected *multipart.Part) error {
	if _, err := io.Copy(io.Discard, selected); err != nil {
		if isMaxBytesError(err) {
			return err
		}
		return errors.Join(errUnreadableMultipart, err)
	}
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			if isMaxBytesError(err) {
				return err
			}
			return errors.Join(errUnreadableMultipart, err)
		}
		_, copyErr := io.Copy(io.Discard, part)
		closeErr := part.Close()
		if copyErr != nil {
			if isMaxBytesError(copyErr) {
				return copyErr
			}
			return errors.Join(errUnreadableMultipart, copyErr)
		}
		if closeErr != nil {
			return errors.Join(errUnreadableMultipart, closeErr)
		}
	}
}

// isMaxBytesError reports whether reading the bounded request body exceeded
// its configured limit.
func isMaxBytesError(err error) bool {
	_, ok := errors.AsType[*http.MaxBytesError](err)
	return ok
}

// DeleteAvatarHandler handles DELETE /api/v2/me/avatar. The route must be
// mounted behind AuthN; no specific permission is required. It is idempotent:
// a user without an avatar still gets 204.
func DeleteAvatarHandler(svc *AvatarService) echo.HandlerFunc {
	return rbacecho.WithPrincipal(func(c *echo.Context, p *rbac.Principal) error {
		key, err := idempotencyKey(c)
		if err != nil {
			return err
		}
		identity, err := realtime.NewHTTPCommandIdentity(p.UserID, http.MethodDelete, "/api/v2/me/avatar", nil, nil, struct{}{})
		if err != nil {
			return err
		}
		ctx, state, replayed, err := prepareAvatarHTTPMutation(c, svc, key, identity)
		if err != nil {
			return err
		}
		if replayed {
			return nil
		}
		ctx = realtime.WithHTTPMutationResponseBuilder(ctx, func(any) (realtime.HTTPMutationResponse, error) {
			return realtime.HTTPMutationResponse{Status: http.StatusNoContent}, nil
		})
		if err := svc.Reset(ctx, p.UserID); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return api.NewError(api.CodeUnauthorized, http.StatusUnauthorized, "user not found")
			}
			if errors.Is(err, ErrManagedExternally) {
				return api.NewError(api.CodeManagedExternally, http.StatusForbidden, "profile managed by zephyrpass")
			}
			return err
		}
		if state != nil && state.Replay != nil {
			return commandhttp.ReplayDurable(c, *state.Replay)
		}
		return api.NoContent(c, http.StatusNoContent)
	})
}

// avatarIdentity is the canonical validated identity of one uploaded file.
// The content digest prevents reusing one retry key for different bytes.
type avatarIdentity struct {
	SHA256      string `json:"sha256"`
	Name        string `json:"name"`
	ContentType string `json:"content_type"`
}

// idempotencyKey validates the single retry key required by avatar mutations.
func idempotencyKey(c *echo.Context) (string, error) {
	values := c.Request().Header.Values("Idempotency-Key")
	if len(values) != 1 || !realtime.IdempotencyKeyValid(values[0]) {
		return "", api.InvalidField("Idempotency-Key", "must be 16-64 characters using letters, digits, underscore, or hyphen")
	}
	return values[0], nil
}

// prepareAvatarHTTPMutation performs completed replay before image processing
// or object storage and attaches a request-local state carrier for new work.
func prepareAvatarHTTPMutation(c *echo.Context, svc *AvatarService, key string, identity realtime.HTTPCommandIdentity) (context.Context, *realtime.HTTPMutationState, bool, error) {
	if svc != nil && svc.prepareState == nil {
		return c.Request().Context(), nil, false, nil
	}
	if svc == nil || svc.prepareState == nil {
		return nil, nil, false, errors.New("image: avatar mutation runtime unavailable")
	}
	command, err := realtime.NewHTTPMutationCommand(identity, key)
	if err != nil {
		return nil, nil, false, err
	}
	ctx, replay, found, err := svc.prepareState(c.Request().Context(), command)
	if errors.Is(err, realtime.ErrIdempotencyMismatch) {
		return nil, nil, false, api.NewError(api.CodeIdempotencyMismatch, http.StatusConflict, "idempotency key reused with different request")
	}
	if err != nil {
		return nil, nil, false, err
	}
	if found {
		return nil, nil, true, commandhttp.ReplayDurable(c, replay)
	}
	state := &realtime.HTTPMutationState{}
	return realtime.WithHTTPMutationState(ctx, state), state, false, nil
}
