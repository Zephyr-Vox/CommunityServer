package realtime

import (
	"errors"

	"zephyr.vox/server/ce/internal/protocol"
)

// VoiceAuthority returns userID's current attached or detached voice authority
// as an independent copy.
func (c *ConnectionCoordinator) VoiceAuthority(userID int64) (VoiceAuthority, bool) {
	if c == nil || userID <= 0 {
		return VoiceAuthority{}, false
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if user.voice == nil {
		return VoiceAuthority{}, false
	}
	return *user.voice, true
}

// RecentVoiceOutcome reports whether sessionID recently ended for userID with
// "expired" (detach_timeout / udp_timeout) or "revoked".
func (c *ConnectionCoordinator) RecentVoiceOutcome(userID int64, sessionID [16]byte) string {
	if c == nil || userID <= 0 || sessionID == [16]byte{} {
		return ""
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	return user.voiceOutcomes[sessionID]
}

// PendingVoiceAuthorityTombstone returns the exact authority transition that
// has been removed from the coordinator but may still be queued for immutable
// state publication.
func (c *ConnectionCoordinator) PendingVoiceAuthorityTombstone(userID int64) (VoiceAuthority, string, bool) {
	if c == nil || userID <= 0 {
		return VoiceAuthority{}, "", false
	}
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if user.voiceTombstone == nil {
		return VoiceAuthority{}, "", false
	}
	return user.voiceTombstone.authority, user.voiceTombstone.reason, true
}

// ClearPendingVoiceAuthorityTombstone removes only the matching teardown
// marker after a sequenced runtime command folds that pending teardown into
// its own StatePublication.
func (c *ConnectionCoordinator) ClearPendingVoiceAuthorityTombstone(authority VoiceAuthority) {
	c.clearPendingVoiceAuthorityTombstone(&authority)
}

func (c *ConnectionCoordinator) clearPendingVoiceAuthorityTombstone(authority *VoiceAuthority) {
	if c == nil || authority == nil {
		return
	}
	user := c.acquireUser(authority.UserID)
	defer c.releaseUser(authority.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if user.voiceTombstone != nil && user.voiceTombstone.authority == *authority {
		user.voiceTombstone = nil
		user.updateVoicePinLocked()
	}
}

// StageVoiceReplacement validates a proposed voice replacement or same-owner
// channel move without changing runtime state.
func (c *ConnectionCoordinator) StageVoiceReplacement(owner ControlConnectionRef, expected *VoiceAuthority, channelID int64, prepared *protocol.PreparedSession, joinedAt int64, selfState VoiceSelfState) (*VoiceAuthorityStage, error) {
	if c == nil || !validConnectionRef(owner) || channelID <= 0 || joinedAt < 0 {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if expected != nil && (!expected.Valid() || expected.UserID != owner.UserID) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if prepared == nil && expected == nil {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if prepared != nil {
		info := prepared.Info()
		if info.ID == [16]byte{} || info.UserID != owner.UserID {
			return nil, ErrVoiceAuthorityPrecondition
		}
	}
	user := c.acquireUser(owner.UserID)
	defer c.releaseUser(owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(owner) || !sameVoiceAuthority(user.voice, expected) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if prepared == nil && (expected.State == VoiceAuthorityDetached || expected.ControlConnectionID != owner.ControlConnectionID || expected.ConnectionGeneration != owner.Generation) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	return &VoiceAuthorityStage{
		coordinator: c,
		owner:       owner,
		expected:    cloneVoiceAuthority(expected),
		channelID:   channelID,
		prepared:    prepared,
		generation:  user.nextVoice + 1,
		joinedAt:    joinedAt,
		selfState:   selfState.Normalized(),
	}, nil
}

// StageVoiceStateUpdate validates an in-place voluntary mute/deafen update on
// owner's attached voice authority without mutating runtime state.
func (c *ConnectionCoordinator) StageVoiceStateUpdate(owner ControlConnectionRef, expected VoiceAuthority, selfState VoiceSelfState) (*VoiceAuthorityStateStage, error) {
	if c == nil || !validConnectionRef(owner) || !expected.Valid() || expected.UserID != owner.UserID {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if expected.State == VoiceAuthorityDetached || expected.ControlConnectionID != owner.ControlConnectionID || expected.ConnectionGeneration != owner.Generation {
		return nil, ErrVoiceAuthorityPrecondition
	}
	user := c.acquireUser(owner.UserID)
	defer c.releaseUser(owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(owner) || !sameVoiceAuthority(user.voice, &expected) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	return &VoiceAuthorityStateStage{
		coordinator: c,
		owner:       owner,
		expected:    expected,
		selfState:   selfState.Normalized(),
	}, nil
}

// ProposedAuthority returns the exact updated authority tuple that
// VoiceAuthorityStateStage.ApplyForPublicationWithGate will install.
func (s *VoiceAuthorityStateStage) ProposedAuthority() (VoiceAuthority, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) || !s.expected.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	proposed := s.expected
	normalized := s.selfState.Normalized()
	proposed.SelfMuted = normalized.SelfMuted
	proposed.SelfDeafened = normalized.SelfDeafened
	if !proposed.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	return proposed, nil
}

// ApplyForPublicationWithGate atomically updates the attached authority's
// voluntary mute/deafen flags while the caller holds the per-user relay gate.
func (s *VoiceAuthorityStateStage) ApplyForPublicationWithGate() (VoiceAuthorityCommit, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	user := s.coordinator.acquireUser(s.owner.UserID)
	defer s.coordinator.releaseUser(s.owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(s.owner) || !sameVoiceAuthority(user.voice, &s.expected) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	previous := cloneVoiceAuthority(user.voice)
	current := s.expected
	normalized := s.selfState.Normalized()
	current.SelfMuted = normalized.SelfMuted
	current.SelfDeafened = normalized.SelfDeafened
	user.voice = &current
	return VoiceAuthorityCommit{Previous: previous, Current: current}, nil
}

// StageVoiceAttach validates a same-device voice.attach claim for a currently
// detached authority without mutating runtime state. When selfState is non-nil,
// voluntary mute/deafen preferences are reconciled atomically on reattach.
func (c *ConnectionCoordinator) StageVoiceAttach(owner ControlConnectionRef, expected VoiceAuthority, selfState *VoiceSelfState) (*VoiceAuthorityAttachStage, error) {
	if c == nil || !validConnectionRef(owner) || !expected.Valid() || expected.UserID != owner.UserID {
		return nil, ErrVoiceAuthorityPrecondition
	}
	if expected.State != VoiceAuthorityDetached || expected.LoginSessionID != owner.LoginSessionID {
		return nil, ErrVoiceAuthorityPrecondition
	}
	user := c.acquireUser(owner.UserID)
	defer c.releaseUser(owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(owner) || !sameVoiceAuthority(user.voice, &expected) {
		return nil, ErrVoiceAuthorityPrecondition
	}
	var clonedState *VoiceSelfState
	if selfState != nil {
		n := selfState.Normalized()
		clonedState = &n
	}
	return &VoiceAuthorityAttachStage{
		coordinator: c,
		owner:       owner,
		expected:    expected,
		generation:  user.nextVoice + 1,
		selfState:   clonedState,
	}, nil
}

// ProposedAuthority returns the exact attached authority tuple that
// VoiceAuthorityAttachStage.ApplyForPublicationWithGate will install.
func (s *VoiceAuthorityAttachStage) ProposedAuthority() (VoiceAuthority, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) || s.generation == 0 {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	proposed := s.expected
	proposed.State = VoiceAuthorityAttached
	proposed.ControlConnectionID = s.owner.ControlConnectionID
	proposed.ConnectionGeneration = s.owner.Generation
	proposed.VoiceAuthorityGeneration = s.generation
	proposed.DetachExpiresAt = 0
	if s.owner.DeviceID != "" {
		proposed.DeviceID = s.owner.DeviceID
	}
	if s.selfState != nil {
		proposed.SelfMuted = s.selfState.SelfMuted
		proposed.SelfDeafened = s.selfState.SelfDeafened
	}
	if !proposed.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	return proposed, nil
}

// ApplyForPublicationWithGate atomically transfers a detached authority back to
// s.owner while canceling its detach grace timer and applying any requested
// mute/deafen reconciliation.
func (s *VoiceAuthorityAttachStage) ApplyForPublicationWithGate(manager *protocol.Manager) (VoiceAuthorityCommit, error) {
	if s == nil || s.coordinator == nil || manager == nil || !validConnectionRef(s.owner) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	user := s.coordinator.acquireUser(s.owner.UserID)
	defer s.coordinator.releaseUser(s.owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(s.owner) || !sameVoiceAuthority(user.voice, &s.expected) || user.nextVoice+1 != s.generation {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	snapshot, ok := manager.Get(s.expected.VoiceSessionID)
	if !ok || snapshot.UserID != s.owner.UserID {
		return VoiceAuthorityCommit{}, protocol.ErrSessionExpired
	}
	previous := cloneVoiceAuthority(user.voice)
	user.stopDetachTimerLocked()
	user.nextVoice = s.generation
	current := s.expected
	current.State = VoiceAuthorityAttached
	current.ControlConnectionID = s.owner.ControlConnectionID
	current.ConnectionGeneration = s.owner.Generation
	current.VoiceAuthorityGeneration = s.generation
	current.DetachExpiresAt = 0
	if s.owner.DeviceID != "" {
		current.DeviceID = s.owner.DeviceID
	}
	if s.selfState != nil {
		current.SelfMuted = s.selfState.SelfMuted
		current.SelfDeafened = s.selfState.SelfDeafened
	}
	user.voice = &current
	user.voiceTombstone = nil
	user.updateVoicePinLocked()
	return VoiceAuthorityCommit{Previous: previous, Current: current}, nil
}

// ProposedAuthority returns the exact authority tuple that Apply will install.
func (s *VoiceAuthorityStage) ProposedAuthority() (VoiceAuthority, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) || s.channelID <= 0 || s.generation == 0 || s.joinedAt < 0 {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	var sessionID [16]byte
	if s.prepared != nil {
		info := s.prepared.Info()
		if info.ID == [16]byte{} || info.UserID != s.owner.UserID {
			return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
		}
		sessionID = info.ID
	} else if s.expected != nil {
		sessionID = s.expected.VoiceSessionID
	}
	normalized := s.selfState.Normalized()
	proposed := VoiceAuthority{
		UserID:                   s.owner.UserID,
		ChannelID:                s.channelID,
		LoginSessionID:           s.owner.LoginSessionID,
		DeviceID:                 s.owner.DeviceID,
		State:                    VoiceAuthorityAttached,
		ControlConnectionID:      s.owner.ControlConnectionID,
		ConnectionGeneration:     s.owner.Generation,
		VoiceSessionID:           sessionID,
		VoiceAuthorityGeneration: s.generation,
		JoinedAt:                 s.joinedAt,
		SelfMuted:                normalized.SelfMuted,
		SelfDeafened:             normalized.SelfDeafened,
	}
	if !proposed.Valid() {
		return VoiceAuthority{}, ErrVoiceAuthorityPrecondition
	}
	return proposed, nil
}

// Apply commits the staged authority under the coordinator user lock.
func (s *VoiceAuthorityStage) Apply(manager *protocol.Manager) (VoiceAuthorityCommit, error) {
	commit, err := s.apply(manager, true, true)
	if err != nil {
		return VoiceAuthorityCommit{}, err
	}
	if commit.Drain != nil {
		commit.Drain()
	}
	if commit.Release != nil {
		commit.Release()
	}
	s.coordinator.notifyVoiceAuthority(commit.Previous, &commit.Current, "replaced")
	return commit, nil
}

// ApplyForPublication commits the staged authority without enqueueing the
// coordinator's asynchronous observer.
func (s *VoiceAuthorityStage) ApplyForPublication(manager *protocol.Manager, allowNaturalExpiry bool) (VoiceAuthorityCommit, error) {
	return s.apply(manager, allowNaturalExpiry, true)
}

// ApplyForPublicationWithGate commits the staged authority while the caller's
// per-user relay gate is already held.
func (s *VoiceAuthorityStage) ApplyForPublicationWithGate(manager *protocol.Manager, allowNaturalExpiry bool) (VoiceAuthorityCommit, error) {
	return s.apply(manager, allowNaturalExpiry, false)
}

func (s *VoiceAuthorityStage) apply(manager *protocol.Manager, allowNaturalExpiry, acquireRelay bool) (VoiceAuthorityCommit, error) {
	if s == nil || s.coordinator == nil || !validConnectionRef(s.owner) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	if s.prepared != nil && manager == nil {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	if s.prepared == nil && (manager == nil || s.expected == nil) {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}
	var releaseRelay func()
	if acquireRelay {
		releaseRelay = s.coordinator.AcquireVoiceRelayGate(s.owner.UserID)
	} else {
		releaseRelay = func() {}
	}
	releaseOnError := acquireRelay
	defer func() {
		if acquireRelay && releaseOnError {
			releaseRelay()
		}
	}()
	user := s.coordinator.acquireUser(s.owner.UserID)
	defer s.coordinator.releaseUser(s.owner.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !user.connectionActiveLocked(s.owner) || !sameVoiceAuthority(user.voice, s.expected) || user.nextVoice+1 != s.generation {
		return VoiceAuthorityCommit{}, ErrVoiceAuthorityPrecondition
	}

	previous := cloneVoiceAuthority(user.voice)
	var sessionID [16]byte
	var drain protocol.SessionSendDrain
	var cleanup protocol.ActivationCleanup
	if s.prepared != nil {
		var expectedSessionID *[16]byte
		if s.expected != nil {
			id := s.expected.VoiceSessionID
			expectedSessionID = &id
		}
		var info protocol.SessionInfo
		var stagedDrain protocol.SessionSendDrain
		var stagedCleanup protocol.ActivationCleanup
		var err error
		if allowNaturalExpiry {
			info, stagedDrain, stagedCleanup, err = manager.ActivatePreparedStagedAfterNaturalExpiry(s.prepared, expectedSessionID)
		} else {
			info, stagedDrain, stagedCleanup, err = manager.ActivatePreparedStaged(s.prepared, expectedSessionID)
		}
		if err != nil {
			return VoiceAuthorityCommit{}, err
		}
		sessionID = info.ID
		drain = stagedDrain
		cleanup = stagedCleanup
		if previous != nil && previous.VoiceSessionID != sessionID {
			if allowNaturalExpiry {
				user.recordVoiceOutcomeLocked(previous.VoiceSessionID, "expired")
			} else {
				user.recordVoiceOutcomeLocked(previous.VoiceSessionID, "revoked")
			}
		}
	} else {
		snapshot, ok := manager.Get(s.expected.VoiceSessionID)
		if !ok || snapshot.UserID != s.owner.UserID {
			return VoiceAuthorityCommit{}, protocol.ErrSessionPrecondition
		}
		sessionID = s.expected.VoiceSessionID
	}
	user.stopDetachTimerLocked()
	user.nextVoice = s.generation
	normalized := s.selfState.Normalized()
	current := VoiceAuthority{
		UserID:                   s.owner.UserID,
		ChannelID:                s.channelID,
		LoginSessionID:           s.owner.LoginSessionID,
		DeviceID:                 s.owner.DeviceID,
		State:                    VoiceAuthorityAttached,
		ControlConnectionID:      s.owner.ControlConnectionID,
		ConnectionGeneration:     s.owner.Generation,
		VoiceSessionID:           sessionID,
		VoiceAuthorityGeneration: s.generation,
		JoinedAt:                 s.joinedAt,
		SelfMuted:                normalized.SelfMuted,
		SelfDeafened:             normalized.SelfDeafened,
	}
	user.voice = &current
	user.voiceTombstone = nil
	user.updateVoicePinLocked()
	releaseOnError = false
	var release func()
	if acquireRelay {
		release = releaseRelay
	}
	return VoiceAuthorityCommit{Previous: previous, Current: current, Drain: drain, Cleanup: cleanup, Release: release}, nil
}

// BeginVoiceDisconnect conditionally clears expected authority and deactivates
// its UDP session.
func (c *ConnectionCoordinator) BeginVoiceDisconnect(expected VoiceAuthority, manager *protocol.Manager) (VoiceAuthority, bool, error) {
	return c.BeginVoiceDisconnectReason(expected, manager, "revoked")
}

// BeginVoiceDisconnectReason conditionally clears one complete voice authority
// tuple and records the lifecycle reason for the ordered StatePublication.
func (c *ConnectionCoordinator) BeginVoiceDisconnectReason(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, error) {
	return c.beginVoiceDisconnectReason(expected, manager, reason, true)
}

// BeginVoiceDisconnectForPublication clears one exact authority and suppresses
// the asynchronous observer.
func (c *ConnectionCoordinator) BeginVoiceDisconnectForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, error) {
	return c.beginVoiceDisconnectForPublication(expected, manager, reason, true)
}

// BeginVoiceDisconnectForPublicationWithGate clears one exact authority while
// the caller's relay gate is already held before StatePublication.
func (c *ConnectionCoordinator) BeginVoiceDisconnectForPublicationWithGate(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, error) {
	return c.beginVoiceDisconnectForPublication(expected, manager, reason, false)
}

func (c *ConnectionCoordinator) beginVoiceDisconnectForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string, acquireRelay bool) (VoiceAuthority, bool, protocol.SessionSendDrain, error) {
	if c == nil || !expected.Valid() {
		return VoiceAuthority{}, false, nil, ErrVoiceAuthorityPrecondition
	}
	var releaseRelay func()
	if acquireRelay {
		releaseRelay = c.AcquireVoiceRelayGate(expected.UserID)
	} else {
		releaseRelay = func() {}
	}
	releaseOnReturn := acquireRelay
	defer func() {
		if acquireRelay && releaseOnReturn {
			releaseRelay()
		}
	}()
	user := c.acquireUser(expected.UserID)
	defer c.releaseUser(expected.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	if !sameVoiceAuthority(user.voice, &expected) {
		return VoiceAuthority{}, false, nil, nil
	}
	var drain protocol.SessionSendDrain
	if manager != nil {
		stagedDrain, err := manager.DeleteStaged(expected.VoiceSessionID, expected.UserID)
		if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
			return VoiceAuthority{}, false, nil, err
		}
		drain = stagedDrain
	}
	user.stopDetachTimerLocked()
	removed := *user.voice
	if outcome := outcomeForReason(reason); outcome != "" {
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, outcome)
	}
	user.voice = nil
	user.updateVoicePinLocked()
	returnDrain := func() {
		if drain != nil {
			drain()
		}
		if acquireRelay {
			releaseRelay()
		}
		releaseOnReturn = false
	}
	releaseOnReturn = false
	return removed, true, returnDrain, nil
}

// BeginVoiceRevokeForPublication clears one exact authority without the
// observer and returns staged UDP revocation cleanup.
func (c *ConnectionCoordinator) BeginVoiceRevokeForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, protocol.RevocationCleanup, error) {
	return c.beginVoiceRevokeForPublication(expected, manager, reason, true)
}

// BeginVoiceRevokeForPublicationWithGate clears one exact authority while the
// caller's relay gate is already held before StatePublication. Works for both
// attached and detached authorities so channel deletion and access loss revoke
// UDP at 0ms even during detach grace.
func (c *ConnectionCoordinator) BeginVoiceRevokeForPublicationWithGate(expected VoiceAuthority, manager *protocol.Manager, reason string) (VoiceAuthority, bool, protocol.SessionSendDrain, protocol.RevocationCleanup, error) {
	return c.beginVoiceRevokeForPublication(expected, manager, reason, false)
}

func (c *ConnectionCoordinator) beginVoiceRevokeForPublication(expected VoiceAuthority, manager *protocol.Manager, reason string, acquireRelay bool) (VoiceAuthority, bool, protocol.SessionSendDrain, protocol.RevocationCleanup, error) {
	if c == nil || !expected.Valid() || manager == nil {
		return VoiceAuthority{}, false, nil, nil, ErrVoiceAuthorityPrecondition
	}
	var releaseRelay func()
	if acquireRelay {
		releaseRelay = c.AcquireVoiceRelayGate(expected.UserID)
	} else {
		releaseRelay = func() {}
	}
	releaseOnReturn := acquireRelay
	defer func() {
		if acquireRelay && releaseOnReturn {
			releaseRelay()
		}
	}()
	user := c.acquireUser(expected.UserID)
	defer c.releaseUser(expected.UserID, user)
	user.mu.Lock()
	defer user.mu.Unlock()
	sameSessionInChannel := user.voice != nil &&
		user.voice.VoiceSessionID == expected.VoiceSessionID &&
		user.voice.ChannelID == expected.ChannelID
	if !sameVoiceAuthority(user.voice, &expected) && !sameSessionInChannel {
		if user.voiceTombstone == nil || user.voiceTombstone.authority != expected {
			return VoiceAuthority{}, false, nil, nil, nil
		}
		drain, cleanup, err := manager.RevokeStagedForPublication(expected.VoiceSessionID, expected.UserID, VoiceRevocationReason(reason))
		if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
			return VoiceAuthority{}, false, nil, nil, err
		}
		removed := user.voiceTombstone.authority
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "revoked")
		user.voiceTombstone = nil
		user.updateVoicePinLocked()
		returnDrain := func() {
			if drain != nil {
				drain()
			}
			if acquireRelay {
				releaseRelay()
			}
			releaseOnReturn = false
		}
		releaseOnReturn = false
		return removed, true, returnDrain, cleanup, nil
	}
	drain, cleanup, err := manager.RevokeStagedForPublication(expected.VoiceSessionID, expected.UserID, VoiceRevocationReason(reason))
	if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
		return VoiceAuthority{}, false, nil, nil, err
	}
	user.stopDetachTimerLocked()
	removed := *user.voice
	user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "revoked")
	user.voice = nil
	user.updateVoicePinLocked()
	returnDrain := func() {
		if drain != nil {
			drain()
		}
		if acquireRelay {
			releaseRelay()
		}
		releaseOnReturn = false
	}
	releaseOnReturn = false
	return removed, true, returnDrain, cleanup, nil
}

func (c *ConnectionCoordinator) beginVoiceDisconnectReason(expected VoiceAuthority, manager *protocol.Manager, reason string, notify bool) (VoiceAuthority, bool, error) {
	if c == nil || !expected.Valid() {
		return VoiceAuthority{}, false, ErrVoiceAuthorityPrecondition
	}
	releaseRelay := c.AcquireVoiceRelayGate(expected.UserID)
	defer releaseRelay()
	user := c.acquireUser(expected.UserID)
	user.mu.Lock()
	if !sameVoiceAuthority(user.voice, &expected) {
		user.mu.Unlock()
		c.releaseUser(expected.UserID, user)
		return VoiceAuthority{}, false, nil
	}
	var drain protocol.SessionSendDrain
	if manager != nil {
		stagedDrain, err := manager.DeleteStaged(expected.VoiceSessionID, expected.UserID)
		if err != nil && !errors.Is(err, protocol.ErrSessionNotFound) {
			user.mu.Unlock()
			c.releaseUser(expected.UserID, user)
			return VoiceAuthority{}, false, err
		}
		drain = stagedDrain
	}
	user.stopDetachTimerLocked()
	removed := *user.voice
	if outcome := outcomeForReason(reason); outcome != "" {
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, outcome)
	}
	user.voice = nil
	user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: reason}
	user.updateVoicePinLocked()
	user.mu.Unlock()
	c.releaseUser(expected.UserID, user)
	if drain != nil {
		drain()
	}
	if notify {
		c.notifyVoiceAuthority(&removed, nil, reason)
	}
	return removed, true, nil
}

// expireDetachedVoice runs when a detached authority's grace window elapses
// without a matching voice.attach. It matches the exact detached generation so
// an intervening attach, leave, or revoke makes the timer a harmless no-op.
func (c *ConnectionCoordinator) expireDetachedVoice(expected VoiceAuthority) {
	if c == nil || !expected.Valid() || expected.State != VoiceAuthorityDetached {
		return
	}
	user := c.acquireUser(expected.UserID)
	defer c.releaseUser(expected.UserID, user)
	user.mu.Lock()
	if !sameVoiceAuthority(user.voice, &expected) {
		user.mu.Unlock()
		return
	}
	removed := *user.voice
	user.voice = nil
	user.voiceDetachTimer = nil
	user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: "expired"}
	user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "expired")
	user.updateVoicePinLocked()
	plan := connectionClosePlan{
		reason:         "expired",
		voiceAuthority: &removed,
		voiceReason:    "expired",
	}
	if stop := c.voiceAuthorityStop.Load(); stop != nil {
		plan.voiceAuthorityStop = stop.stop
	}
	if observer := c.voiceObserver.Load(); observer != nil {
		plan.voiceObserver = observer.observe
	}
	user.mu.Unlock()
	c.runClosePlan(plan)
}

// shouldDetachVoice reports whether closing the owning WS should move its live
// voice authority into the 15s detached grace window rather than revoking UDP.
func (c *ConnectionCoordinator) shouldDetachVoice(statusCode int, reason string, suppressVoiceObserver bool) bool {
	if suppressVoiceObserver || c.voiceDetachGrace.Load() <= 0 {
		return false
	}
	switch statusCode {
	case websocketCloseExpired, websocketCloseBackpressure, websocketCloseSync:
		return reason != "normal_closure"
	default:
		return false
	}
}

// outcomeForReason classifies terminal voice reasons for voice.attach feedback.
func outcomeForReason(reason string) string {
	switch reason {
	case "left":
		return ""
	case "expired", "udp_timeout", "detach_timeout":
		return "expired"
	default:
		return "revoked"
	}
}

func (c *ConnectionCoordinator) notifyVoiceAuthority(previous, current *VoiceAuthority, reason string) {
	if c == nil {
		return
	}
	if observer := c.voiceObserver.Load(); observer != nil && observer.observe != nil {
		observer.observe(cloneVoiceAuthority(previous), cloneVoiceAuthority(current), reason)
	}
}

func sameVoiceAuthority(left, right *VoiceAuthority) bool {
	if left == nil || right == nil {
		return left == right
	}
	return *left == *right
}

func cloneVoiceAuthority(authority *VoiceAuthority) *VoiceAuthority {
	if authority == nil {
		return nil
	}
	copy := *authority
	return &copy
}
