package realtime

import (
	"context"
	"time"
)

// ExpireAuthLease conditionally begins a 4001 close when expected is still the
// current lease and nowMillis has reached its expiry.
func (c *ConnectionCoordinator) ExpireAuthLease(ref ControlConnectionRef, expected AuthLease, nowMillis int64) bool {
	if c == nil || !validConnectionRef(ref) || expected.Revision == 0 || expected.ExpiresAt <= 0 || nowMillis < expected.ExpiresAt {
		return false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state != ConnectionActive || record.lease != expected {
		user.mu.Unlock()
		return false
	}
	plan, ok := c.beginDisconnectLocked(user, ref, websocketCloseExpired, "token_expired", false)
	user.mu.Unlock()
	c.runClosePlan(plan)
	if ok {
		c.notifyClosed(ref, false)
	}
	return ok
}

// BeginDisconnect changes ref from opening or active to closing. The first
// caller returns true and owns the terminal-close request; later or stale calls
// return false without disturbing a newer generation.
func (c *ConnectionCoordinator) BeginDisconnect(ref ControlConnectionRef, statusCode int, reason string) bool {
	if c == nil || !validConnectionRef(ref) {
		return false
	}
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	plan, ok := c.beginDisconnectLocked(user, ref, statusCode, reason, false)
	user.mu.Unlock()
	c.runClosePlan(plan)
	if ok {
		c.notifyClosed(ref, isImmediateOfflineClose(statusCode, reason))
	}
	return ok
}

// FinishDisconnect removes a connection already placed in closing.
func (c *ConnectionCoordinator) FinishDisconnect(ref ControlConnectionRef) {
	if c == nil || !validConnectionRef(ref) {
		return
	}
	c.finish(ref)
}

// DisconnectLoginSession marks every opening or active connection for one
// login session closing AND immediately revokes any detached voice authority
// belonging to that login session.
func (c *ConnectionCoordinator) DisconnectLoginSession(userID, loginSessionID int64, reason string) {
	if c == nil || userID <= 0 || loginSessionID <= 0 {
		return
	}
	c.disconnectMatchingWithGate(
		userID,
		reason,
		func(ref ControlConnectionRef) bool { return ref.LoginSessionID == loginSessionID },
		func(voiceLoginSessionID int64) bool { return voiceLoginSessionID == loginSessionID },
		false,
		false,
	)
}

// DisconnectUser marks every opening or active control connection of userID
// closing AND immediately revokes any detached voice authority.
func (c *ConnectionCoordinator) DisconnectUser(userID int64, reason string) {
	if c == nil || userID <= 0 {
		return
	}
	c.disconnectMatchingWithGate(
		userID,
		reason,
		func(ControlConnectionRef) bool { return true },
		func(int64) bool { return true },
		false,
		false,
	)
}

// DisconnectUserForPublication marks every opening or active control
// connection of userID closing and revokes any detached voice authority while
// assuming that the caller already holds userID's relay gate.
func (c *ConnectionCoordinator) DisconnectUserForPublication(userID int64, reason string) {
	if c == nil || userID <= 0 {
		return
	}
	c.disconnectMatchingWithGate(
		userID,
		reason,
		func(ControlConnectionRef) bool { return true },
		func(int64) bool { return true },
		true,
		true,
	)
}

// PrepareAccountTeardown removes the target user's runtime presence and voice
// authority from candidate, emitting channel.member.left strictly before
// voice.authority.updated per Protocol v1.
func (c *ConnectionCoordinator) PrepareAccountTeardown(userID int64, reason string, candidate *StateCandidate) (AccountTeardownPlan, error) {
	if c == nil || userID <= 0 || candidate == nil || candidate.Version() == nil {
		return AccountTeardownPlan{}, ErrInvalidConnection
	}
	var previous *VoiceAuthority
	if authority, ok := c.VoiceAuthority(userID); ok {
		previous = &authority
	} else if authority, ok := candidate.Version().VoiceAuthority(userID); ok {
		previous = &authority
	}
	if err := candidate.ClearPresence(userID); err != nil {
		return AccountTeardownPlan{}, err
	}
	if err := candidate.SetVoiceAuthority(userID, nil); err != nil {
		return AccountTeardownPlan{}, err
	}
	var events []StateEventTemplate
	var afterPublish func()
	if previous != nil {
		if projection := c.voiceProjection.Load(); projection != nil && projection.project != nil {
			membershipEvents, cleanup, projectionErr := projection.project(candidate, previous, nil, reason)
			if projectionErr != nil {
				return AccountTeardownPlan{}, projectionErr
			}
			events = append(events, membershipEvents...)
			afterPublish = cleanup
		}
	}
	authorityEvents, err := voiceAuthorityEventTemplates(previous, nil, reason)
	if err != nil {
		return AccountTeardownPlan{}, err
	}
	events = append(events, authorityEvents...)
	return AccountTeardownPlan{
		Events: events,
		AfterPublish: func(context.Context) error {
			if afterPublish != nil {
				afterPublish()
			}
			return nil
		},
		BeforePublish: func(context.Context) error {
			c.DisconnectUserForPublication(userID, reason)
			return nil
		},
	}, nil
}

// DisconnectAll marks every opening or active control connection closing and
// cancels any detached voice grace timers during graceful shutdown.
func (c *ConnectionCoordinator) DisconnectAll(statusCode int, reason string) {
	if c == nil {
		return
	}
	users := c.acquireAllUsers()
	for _, user := range users {
		plans := make([]connectionClosePlan, 0)
		refs := make([]ControlConnectionRef, 0)
		user.mu.Lock()
		for _, record := range user.connections {
			plan, ok := c.beginDisconnectLocked(user, record.ref, statusCode, reason, false)
			if ok {
				plans = append(plans, plan)
				refs = append(refs, record.ref)
			}
		}
		if user.voice != nil && user.voice.State == VoiceAuthorityDetached {
			user.stopDetachTimerLocked()
			removed := *user.voice
			user.voice = nil
			user.updateVoicePinLocked()
			plan := connectionClosePlan{reason: reason, voiceAuthority: &removed, voiceReason: reason}
			if stop := c.voiceAuthorityStop.Load(); stop != nil {
				plan.voiceAuthorityStop = stop.stop
			}
			plans = append(plans, plan)
		}
		user.mu.Unlock()
		for _, plan := range plans {
			c.runClosePlan(plan)
		}
		for _, ref := range refs {
			c.notifyClosed(ref, true)
		}
		c.releaseUser(user.userID, user)
	}
}

// isImmediateOfflineClose reports whether a close code/reason represents an
// intentional logout/close/revocation/shutdown that bypasses presence grace.
func isImmediateOfflineClose(statusCode int, reason string) bool {
	if reason == "normal_closure" {
		return true
	}
	switch statusCode {
	case 1000, websocketCloseShutdown, websocketCloseRevoked:
		return true
	default:
		return false
	}
}

// beginDisconnectLocked claims one connection's teardown. Caller must hold
// user.mu. Abnormal disconnects detach the owned voice authority into the 15s
// grace window instead of destroying its live UDP session; voluntary closures,
// revocations, and shutdowns revoke UDP at 0ms.
func (c *ConnectionCoordinator) beginDisconnectLocked(user *connectionUser, ref ControlConnectionRef, statusCode int, reason string, suppressVoiceObserver bool) (connectionClosePlan, bool) {
	record := user.connections[ref.ControlConnectionID]
	if record == nil || record.ref != ref || record.state == ConnectionClosing {
		return connectionClosePlan{}, false
	}
	record.state = ConnectionClosing
	plan := connectionClosePlan{transport: record.transport, status: statusCode, reason: reason}
	if user.voice != nil && user.voice.State != VoiceAuthorityDetached && user.voice.ControlConnectionID == ref.ControlConnectionID && user.voice.ConnectionGeneration == ref.Generation {
		if c.shouldDetachVoice(statusCode, reason, suppressVoiceObserver) {
			user.stopDetachTimerLocked()
			previous := cloneVoiceAuthority(user.voice)
			user.nextVoice++
			grace := time.Duration(c.voiceDetachGrace.Load())
			detached := *user.voice
			detached.State = VoiceAuthorityDetached
			detached.ControlConnectionID = [16]byte{}
			detached.ConnectionGeneration = 0
			detached.VoiceAuthorityGeneration = user.nextVoice
			detached.DetachExpiresAt = time.Now().Add(grace).UnixMilli()
			user.voice = &detached
			user.voiceDetachTimer = time.AfterFunc(grace, func() {
				c.expireDetachedVoice(detached)
			})
			user.updateVoicePinLocked()
			plan.voiceAuthority = previous
			plan.voiceNext = cloneVoiceAuthority(&detached)
			plan.voiceReason = "detached"
			if observer := c.voiceObserver.Load(); observer != nil {
				plan.voiceObserver = observer.observe
			}
		} else {
			user.stopDetachTimerLocked()
			removed := *user.voice
			if outcome := outcomeForReason(reason); outcome != "" {
				user.recordVoiceOutcomeLocked(removed.VoiceSessionID, outcome)
			}
			plan.voiceAuthority = cloneVoiceAuthority(&removed)
			plan.voiceReason = reason
			if stop := c.voiceAuthorityStop.Load(); stop != nil {
				plan.voiceAuthorityStop = stop.stop
			}
			if !suppressVoiceObserver {
				user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: reason}
				if observer := c.voiceObserver.Load(); observer != nil {
					plan.voiceObserver = observer.observe
				}
			}
			user.voice = nil
			user.updateVoicePinLocked()
		}
	}
	return plan, true
}

func (c *ConnectionCoordinator) runClosePlan(plan connectionClosePlan) {
	c.runClosePlanWithGate(plan, false)
}

func (c *ConnectionCoordinator) runClosePlanWithGate(plan connectionClosePlan, relayGateHeld bool) {
	if plan.voiceAuthorityStop != nil && plan.voiceAuthority != nil {
		releaseRelay := func() {}
		if !relayGateHeld {
			releaseRelay = c.AcquireVoiceRelayGate(plan.voiceAuthority.UserID)
		}
		plan.voiceAuthorityStop(*plan.voiceAuthority, plan.reason)
		releaseRelay()
	}
	if plan.voiceObserver != nil {
		plan.voiceObserver(plan.voiceAuthority, plan.voiceNext, plan.voiceReason)
	}
	if plan.authRevoked {
		if transport, ok := plan.transport.(AuthRevocationTransport); ok {
			transport.RequestAuthRevoked(plan.reason, plan.status)
			return
		}
	}
	if plan.transport != nil {
		plan.transport.RequestClose(plan.status, plan.reason)
	}
}

func (c *ConnectionCoordinator) notifyClosed(ref ControlConnectionRef, immediateOffline bool) {
	if c == nil {
		return
	}
	if observer := c.closeObserver.Load(); observer != nil && observer.observe != nil {
		observer.observe(ref, immediateOffline)
	}
}

func (c *ConnectionCoordinator) disconnectMatchingWithGate(userID int64, reason string, match func(ControlConnectionRef) bool, matchDetachedVoice func(int64) bool, relayGateHeld, suppressVoiceObserver bool) {
	user := c.acquireUser(userID)
	defer c.releaseUser(userID, user)
	plans := make([]connectionClosePlan, 0)
	refs := make([]ControlConnectionRef, 0)
	user.mu.Lock()
	for _, record := range user.connections {
		if match(record.ref) {
			plan, ok := c.beginDisconnectLocked(user, record.ref, websocketCloseRevoked, reason, suppressVoiceObserver)
			if ok {
				plan.authRevoked = true
				plans = append(plans, plan)
				refs = append(refs, record.ref)
			}
		}
	}
	// Security redline: revocation (logout/kick/ban/password_changed/delete)
	// must also revoke any matching detached voice session at 0ms.
	if user.voice != nil && user.voice.State == VoiceAuthorityDetached && matchDetachedVoice != nil && matchDetachedVoice(user.voice.LoginSessionID) {
		user.stopDetachTimerLocked()
		removed := *user.voice
		user.recordVoiceOutcomeLocked(removed.VoiceSessionID, "revoked")
		plan := connectionClosePlan{
			reason:         reason,
			voiceAuthority: cloneVoiceAuthority(&removed),
			voiceReason:    reason,
		}
		if stop := c.voiceAuthorityStop.Load(); stop != nil {
			plan.voiceAuthorityStop = stop.stop
		}
		if !suppressVoiceObserver {
			user.voiceTombstone = &voiceAuthorityTombstone{authority: removed, reason: reason}
			if observer := c.voiceObserver.Load(); observer != nil {
				plan.voiceObserver = observer.observe
			}
		}
		user.voice = nil
		user.updateVoicePinLocked()
		plans = append(plans, plan)
	}
	user.mu.Unlock()
	for _, plan := range plans {
		c.runClosePlanWithGate(plan, relayGateHeld)
	}
	for _, ref := range refs {
		c.notifyClosed(ref, true)
	}
}

func (c *ConnectionCoordinator) finish(ref ControlConnectionRef) {
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	record := user.connections[ref.ControlConnectionID]
	if record != nil && record.ref == ref && record.state == ConnectionClosing {
		c.removeLocked(user, record)
	}
	user.mu.Unlock()
}

func (c *ConnectionCoordinator) abort(ref ControlConnectionRef) {
	user := c.acquireUser(ref.UserID)
	defer c.releaseUser(ref.UserID, user)
	user.mu.Lock()
	record := user.connections[ref.ControlConnectionID]
	removed := false
	if record != nil && record.ref == ref && record.transport == nil {
		c.removeLocked(user, record)
		removed = true
	}
	user.mu.Unlock()
	if removed {
		c.notifyClosed(ref, false)
	}
}

func (c *ConnectionCoordinator) removeLocked(user *connectionUser, record *connectionRecord) {
	c.releaseAdmissionLocked(user, record)
	delete(user.connections, record.ref.ControlConnectionID)
	user.live.Add(-1)
	c.wg.Done()
}

func (c *ConnectionCoordinator) releaseAdmissionLocked(user *connectionUser, record *connectionRecord) {
	if !record.admitted {
		return
	}
	record.admitted = false
	user.admitted--
	c.admissionMu.Lock()
	c.admitted--
	if record.sourceIP.IsValid() {
		c.sources[record.sourceIP]--
		if c.sources[record.sourceIP] == 0 {
			delete(c.sources, record.sourceIP)
		}
	}
	c.admissionMu.Unlock()
}
