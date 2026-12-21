package server

import (
	"context"
	"fmt"
	"time"
)

const (
	avatarMirrorTimeout        = 15 * time.Second
	syncAvatarMirrorTimeout    = 3 * time.Second
	maxConcurrentAvatarMirrors = 8
	initialDirectorySyncDelay  = 15 * time.Second
	defaultProfileSyncInterval = 5 * time.Minute
	ticketCleanupInterval      = 5 * time.Minute
)

// currentServerFP returns the active TLS leaf certificate SPKI SHA-256
// fingerprint (64 lowercase hex chars), or empty when TLS is disabled or not
// yet loaded.
func (a *App) currentServerFP() string {
	if a == nil {
		return ""
	}
	v := a.serverFP.Load()
	fp, _ := v.(string)
	return fp
}

// syncMirrorAvatar executes bounded-timeout inline avatar mirroring for an
// explicit POST /api/v2/me/profile/sync request so the response returns the
// updated mirrored avatar immediately when ZephyrPass responds within budget.
func (a *App) syncMirrorAvatar(ctx context.Context, userID, profileVersion int64, avatarURL, avatarHash *string) error {
	if a == nil || a.zpClient == nil || a.avatar == nil {
		return nil
	}
	var urlCopy, hashCopy string
	if avatarURL != nil {
		urlCopy = *avatarURL
	}
	if avatarHash != nil {
		hashCopy = *avatarHash
	}
	a.avatarMu.Lock()
	if a.avatarClosing || a.avatarCtx == nil {
		a.avatarMu.Unlock()
		return context.Canceled
	}
	parentCtx := a.avatarCtx
	a.avatarWG.Add(1)
	a.avatarMu.Unlock()
	defer a.avatarWG.Done()

	mirrorCtx, cancel := context.WithTimeout(ctx, syncAvatarMirrorTimeout)
	defer cancel()
	stopLink := context.AfterFunc(parentCtx, cancel)
	defer stopLink()

	if a.avatarMirrorSem != nil {
		select {
		case a.avatarMirrorSem <- struct{}{}:
			defer func() { <-a.avatarMirrorSem }()
		case <-mirrorCtx.Done():
			return mirrorCtx.Err()
		}
	}

	if err := a.mirrorAvatar(mirrorCtx, userID, profileVersion, urlCopy, hashCopy); err != nil {
		if ctx.Err() == nil && parentCtx.Err() == nil {
			a.logger.Warn("inline zephyrpass avatar mirror fell back to background", "module", "zephyrpass", "user_id", userID, "err", err)
		}
		return err
	}
	return nil
}

// scheduleAvatarMirror fetches and caches one ZephyrPass user's avatar in the
// background so login and batch sync requests never block on remote image I/O.
func (a *App) scheduleAvatarMirror(userID, profileVersion int64, avatarURL, avatarHash *string) {
	if a == nil || a.zpClient == nil || a.avatar == nil {
		return
	}
	var urlCopy, hashCopy string
	if avatarURL != nil {
		urlCopy = *avatarURL
	}
	if avatarHash != nil {
		hashCopy = *avatarHash
	}
	a.avatarMu.Lock()
	if a.avatarClosing || a.avatarCtx == nil {
		a.avatarMu.Unlock()
		return
	}
	parentCtx := a.avatarCtx
	a.avatarWG.Add(1)
	a.avatarMu.Unlock()

	go func() {
		defer a.avatarWG.Done()
		if a.avatarMirrorSem != nil {
			select {
			case a.avatarMirrorSem <- struct{}{}:
				defer func() { <-a.avatarMirrorSem }()
			case <-parentCtx.Done():
				return
			}
		}
		ctx, cancel := context.WithTimeout(parentCtx, avatarMirrorTimeout)
		defer cancel()
		if err := a.mirrorAvatar(ctx, userID, profileVersion, urlCopy, hashCopy); err != nil && parentCtx.Err() == nil {
			a.logger.Warn("zephyrpass avatar mirror failed", "module", "zephyrpass", "user_id", userID, "err", err)
		}
	}()
}

// mirrorAvatar fetches one avatar from ZephyrPass and commits it to local edge
// storage, or clears the cached avatar when the remote profile removed it.
func (a *App) mirrorAvatar(ctx context.Context, userID, profileVersion int64, avatarURL, avatarHash string) error {
	if avatarURL == "" || avatarHash == "" {
		return a.avatar.ClearMirroredAvatar(ctx, userID, profileVersion)
	}
	data, err := a.zpClient.FetchAvatar(ctx, avatarURL, avatarHash)
	if err != nil {
		return err
	}
	_, err = a.avatar.StoreMirroredAvatar(ctx, userID, profileVersion, avatarHash, data)
	return err
}

// runZephyrPassSyncLoop periodically reconciles offline ZephyrPass members
// against POST /api/v1/users/batch when confidential credentials are configured.
func (a *App) runZephyrPassSyncLoop(ctx context.Context) error {
	interval := a.cfg.ZephyrPass.ProfileSyncInterval
	if interval <= 0 {
		interval = defaultProfileSyncInterval
	}
	// Run an initial catch-up pass shortly after startup instead of waiting a full interval.
	initialDelay := min(initialDirectorySyncDelay, interval)
	initialTimer := time.NewTimer(initialDelay)
	select {
	case <-ctx.Done():
		initialTimer.Stop()
		return nil
	case <-initialTimer.C:
		if err := a.syncZephyrPassDirectory(ctx); err != nil && ctx.Err() == nil {
			a.logger.Warn("zephyrpass initial directory sync failed", "module", "zephyrpass", "err", err)
		}
	}
	if ctx.Err() != nil {
		return nil
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if err := a.syncZephyrPassDirectory(ctx); err != nil && ctx.Err() == nil {
				a.logger.Warn("zephyrpass directory sync failed", "module", "zephyrpass", "err", err)
			}
		}
	}
}

// syncZephyrPassDirectory fetches one directory snapshot for all local
// ZephyrPass accounts and applies profile/status updates.
func (a *App) syncZephyrPassDirectory(ctx context.Context) error {
	accts, err := a.stores.ZephyrPass.List(ctx)
	if err != nil {
		return err
	}
	if len(accts) == 0 {
		return nil
	}
	ids := make([]string, 0, len(accts))
	for _, acct := range accts {
		ids = append(ids, acct.Sub)
	}
	remoteUsers, err := a.zpClient.BatchPublicUsers(ctx, ids)
	if err != nil {
		return err
	}
	return a.zpSvc.ApplyRemoteUsers(ctx, remoteUsers)
}

// runTicketJTICleanupLoop periodically purges expired replay markers stored in
// zero-config mode.
func (a *App) runTicketJTICleanupLoop(ctx context.Context) error {
	ticker := time.NewTicker(ticketCleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			if _, err := a.stores.ZephyrPass.DeleteExpiredTicketJTIs(ctx, time.Now().UnixMilli()); err != nil && ctx.Err() == nil {
				a.logger.Warn(fmt.Sprintf("cleanup expired ticket jtis: %v", err), "module", "zephyrpass")
			}
		}
	}
}
