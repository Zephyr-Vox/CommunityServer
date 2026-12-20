package channel

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/protocol"
	"zephyr.vox/server/ce/internal/rbac"
	"zephyr.vox/server/ce/internal/realtime"
	"zephyr.vox/server/ce/internal/store"
)

var (
	// ErrVoiceNotConnected is returned when the supplied control connection is
	// not an active, unexpired WS owned by the authenticated principal.
	ErrVoiceNotConnected = errors.New("channel: voice control connection not active")
	// ErrVoiceNotChannel is returned when a visible target is not a voice
	// channel.
	ErrVoiceNotChannel = errors.New("channel: target channel is not voice")
	// ErrVoiceFull is returned when projected target occupancy reaches capacity.
	ErrVoiceFull = errors.New("channel: voice channel is full")
	// ErrVoiceStale is returned when the expected session no longer matches the
	// current authority or the current session disappeared during validation.
	ErrVoiceStale = errors.New("channel: stale voice session")
	// ErrVoiceCreateRateLimit is returned only when a new UDP session would be
	// allocated and the user/IP create budget is exhausted.
	ErrVoiceCreateRateLimit = errors.New("channel: voice session create rate limited")
	// ErrVoiceNotInChannel is returned when a kicked user has no active or
	// pending voice membership in the target voice channel.
	ErrVoiceNotInChannel = errors.New("channel: user is not in voice channel")
	// ErrVoiceKickSelf is returned when an actor attempts to kick themselves.
	ErrVoiceKickSelf = errors.New("channel: cannot kick yourself")
	// ErrVoiceKickUserNotFound is returned when the kick target user does not
	// exist in the immutable state projection.
	ErrVoiceKickUserNotFound = errors.New("channel: kick target user not found")
	// ErrVoiceRankProtected is returned when the kick target is owner or holds
	// a role rank at or above the actor's effective rank in the channel scope.
	ErrVoiceRankProtected = errors.New("channel: kick target is protected by role rank")
)

const (
	voiceCreateWindow = time.Minute
	voiceCreateLimit  = 10
	voiceCreateKeyCap = 8192
)

// voiceCreateLimiter applies the new-session budget independently for each
// user and source IP. It records only timestamps and never stores secrets.
type voiceCreateLimiter struct {
	mu      sync.Mutex
	entries map[voiceCreateKey][]time.Time
}

type voiceCreateKey struct {
	userID int64
	ip     string
}

func newVoiceCreateLimiter() *voiceCreateLimiter {
	return &voiceCreateLimiter{entries: make(map[voiceCreateKey][]time.Time)}
}

// Allow consumes one new-session slot when the rolling one-minute window has
// fewer than ten prior allocations for the same user and source IP.
func (l *voiceCreateLimiter) Allow(userID int64, sourceIP string, now time.Time) bool {
	if l == nil || userID <= 0 || now.IsZero() {
		return false
	}
	key := voiceCreateKey{userID: userID, ip: sourceIP}
	cutoff := now.Add(-voiceCreateWindow)
	l.mu.Lock()
	defer l.mu.Unlock()
	entries := l.entries[key]
	first := 0
	for first < len(entries) && !entries[first].After(cutoff) {
		first++
	}
	entries = entries[first:]
	if len(entries) == 0 {
		delete(l.entries, key)
	}
	if len(entries) == 0 && len(l.entries) >= voiceCreateKeyCap {
		l.pruneExpiredLocked(cutoff)
		if len(l.entries) >= voiceCreateKeyCap {
			return false
		}
	}
	if len(entries) >= voiceCreateLimit {
		l.entries[key] = entries
		return false
	}
	l.entries[key] = append(entries, now)
	return true
}

func (l *voiceCreateLimiter) pruneExpiredLocked(cutoff time.Time) {
	for key, entries := range l.entries {
		if len(entries) == 0 || !entries[len(entries)-1].After(cutoff) {
			delete(l.entries, key)
		}
	}
}

type voiceTemporarySchedule struct {
	channelID int64
	schedule  realtime.ExpirySchedule
}

type wsVoiceJoinOutcome struct {
	reply         realtime.VoiceJoinReply
	schedules     []voiceTemporarySchedule
	cancellations []temporaryExpiryCancellation
}

type wsVoiceLeaveOutcome struct {
	channelID int64
	schedule  *realtime.ExpirySchedule
}

// VoiceAuthorityProjection returns the channel-specific part of a coordinator
// teardown. The generic realtime publisher performs the authority transition;
// this hook emits channel.member.left only on terminal removal (current == nil,
// not on detached grace) and arms the temporary-channel empty timer.
func (s *Service) VoiceAuthorityProjection() realtime.VoiceAuthorityProjection {
	return func(candidate *realtime.StateCandidate, previous, current *realtime.VoiceAuthority, _ string) ([]realtime.StateEventTemplate, func(), error) {
		if s == nil || candidate == nil || previous == nil || current != nil {
			return nil, nil, nil
		}
		channel, exists := candidate.Version().Channel(previous.ChannelID)
		if !exists {
			return nil, nil, nil
		}
		before := candidate.Base()
		left, err := voiceMemberEvent(*previous, false, before, s.voiceNowMillis(), s.visibility)
		if err != nil {
			return nil, nil, err
		}
		oldSchedule, shouldCancel := candidate.ClearTemporaryExpiry(previous.ChannelID)
		var schedule *realtime.ExpirySchedule
		if channel.Temporary && activeChannelMembers(previous.ChannelID, candidate.Version()) == 0 {
			value, scheduleErr := candidate.ScheduleTemporaryExpiry(previous.ChannelID, s.voiceNowMillis()+30_000)
			if scheduleErr != nil {
				return nil, nil, scheduleErr
			}
			schedule = &value
		}
		if schedule == nil && !shouldCancel {
			return []realtime.StateEventTemplate{left}, nil, nil
		}
		return []realtime.StateEventTemplate{left}, func() {
			if shouldCancel {
				s.cancelTemporaryExpiry(temporaryExpiryCancellation{channelID: previous.ChannelID, generation: oldSchedule.Generation})
			}
			s.scheduleTemporary(previous.ChannelID, schedule)
		}, nil
	}
}

// PrepareVoiceAccessLoss removes every authority (attached or detached) that
// is no longer visible in the candidate projection and returns one
// publication-time Manager/coordinator revoke. Emits channel.member.left
// strictly before voice.authority.updated using unified Protocol v2 reasons.
func (s *Service) PrepareVoiceAccessLoss(candidate *realtime.StateCandidate) ([]realtime.StateEventTemplate, func() (func(), error), error) {
	if s == nil || candidate == nil || s.voiceManager == nil || s.connections == nil || s.visibility == nil {
		return nil, nil, nil
	}
	before := candidate.Base()
	after := candidate.Version()
	if before == nil || after == nil {
		return nil, nil, realtime.ErrInvalidProjection
	}
	type revokePlan struct {
		authority realtime.VoiceAuthority
		reason    string
	}
	plans := make([]revokePlan, 0)
	events := make([]realtime.StateEventTemplate, 0)
	schedules := make(map[int64]realtime.ExpirySchedule)
	cancellations := make(map[int64]uint64)
	clearedTemporary := make(map[int64]struct{})
	for _, authority := range before.VoiceAuthorities() {
		channel, exists := after.Channel(authority.ChannelID)
		lost := !exists || !s.visibility.CanAccessChannel(authority.UserID, authority.ChannelID, after)
		if !lost {
			continue
		}
		oldSchedule, hadSchedule := before.TemporaryExpiry(authority.ChannelID)
		if hadSchedule && oldSchedule.Generation > 0 && oldSchedule.Deadline > 0 {
			if previous, exists := cancellations[authority.ChannelID]; !exists || previous < oldSchedule.Generation {
				cancellations[authority.ChannelID] = oldSchedule.Generation
			}
		}
		if err := candidate.SetVoiceAuthority(authority.UserID, nil); err != nil {
			return nil, nil, err
		}
		reason := "access_lost"
		if !exists {
			reason = "channel_deleted"
		} else {
			if channel.Temporary || hadSchedule {
				if _, cleared := clearedTemporary[channel.ID]; !cleared {
					candidate.ClearTemporaryExpiry(channel.ID)
					clearedTemporary[channel.ID] = struct{}{}
				}
			}
			if channel.Temporary && activeChannelMembers(channel.ID, after) == 0 {
				schedule, scheduleErr := candidate.ScheduleTemporaryExpiry(channel.ID, s.voiceNowMillis()+30_000)
				if scheduleErr != nil {
					return nil, nil, scheduleErr
				}
				schedules[channel.ID] = schedule
			}
		}
		if exists {
			left, err := voiceMemberEvent(authority, false, before, s.voiceNowMillis(), s.visibility)
			if err != nil {
				return nil, nil, err
			}
			events = append(events, left)
		}
		authorityEvents, err := realtime.VoiceAuthorityEventTemplates(&authority, nil, reason)
		if err != nil {
			return nil, nil, err
		}
		events = append(events, authorityEvents...)
		plans = append(plans, revokePlan{authority: authority, reason: reason})
	}
	if len(plans) == 0 {
		return nil, nil, nil
	}
	return events, func() (func(), error) {
		drains := make([]protocol.SessionSendDrain, 0, len(plans))
		cleanups := make([]protocol.RevocationCleanup, 0, len(plans))
		for _, plan := range plans {
			_, removed, drain, cleanup, err := s.connections.BeginVoiceRevokeForPublicationWithGate(plan.authority, s.voiceManager, plan.reason)
			if err != nil {
				for _, pending := range drains {
					pending()
				}
				return nil, err
			}
			if removed && drain != nil {
				drains = append(drains, drain)
			}
			if removed && cleanup != nil {
				cleanups = append(cleanups, cleanup)
			}
		}
		for _, drain := range drains {
			drain()
		}
		return func() {
			for channelID, generation := range cancellations {
				s.cancelTemporaryExpiry(temporaryExpiryCancellation{channelID: channelID, generation: generation})
			}
			for channelID, schedule := range schedules {
				s.scheduleTemporary(channelID, &schedule)
			}
			for _, cleanup := range cleanups {
				cleanup()
			}
		}, nil
	}, nil
}

// JoinVoiceWS executes the Protocol v2 WebSocket voice.join command for one
// live control connection. Same-connection channel moves reuse the active UDP
// session (action: "moved", no key); same-channel rejoins return action:
// "reused"; new allocations return action: "created" with key (when encrypted).
// Cross-device conflicts without force_new return voice.takeover_required.
func (s *Service) JoinVoiceWS(ctx context.Context, ref realtime.ControlConnectionRef, sourceIP string, req realtime.VoiceJoinRequest) (realtime.VoiceJoinReply, error) {
	if ctx == nil || s == nil || s.stores == nil || s.principals == nil || s.gate == nil || s.state == nil || s.sequencer == nil || s.connections == nil || s.voiceManager == nil || ref.UserID <= 0 || req.ChannelID <= 0 {
		return realtime.VoiceJoinReply{}, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "voice service unavailable", Retryable: true}
	}
	actorID := ref.UserID
	channelID := req.ChannelID

	completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			unlock := s.principals.LockMutation(actorID)
			release, acquireErr := s.gate.Acquire(commandCtx)
			if acquireErr != nil {
				unlock()
				return nil, acquireErr
			}
			releaseRelay := s.connections.AcquireVoiceRelayGate(actorID)
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Execute: func(_ context.Context, commandID int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			joinedAt := s.voiceNowMillis()
			version, err := s.currentVersion()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			owner, ok := s.connections.ActiveConnection(actorID, ref.ControlConnectionID)
			if !ok || owner != ref || !s.connections.LeaseActive(owner, joinedAt) {
				return realtime.CommandOutput{}, realtime.ErrConnectionNotActive
			}
			channel, exists := version.Channel(channelID)
			if !exists || !s.visibility.CanAccessChannel(actorID, channelID, version) {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeChannelNotFound, Message: "channel not found"}
			}
			if channel.Mode != "voice" {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeChannelNotVoice, Message: "channel is not a voice channel"}
			}

			current, hasCurrent := s.connections.VoiceAuthority(actorID)
			var previousProjected *realtime.VoiceAuthority
			if projected, projectedOK := version.VoiceAuthority(actorID); projectedOK {
				previousProjected = &projected
			}
			var pendingTeardown *realtime.VoiceAuthority
			pendingTeardownReason := "expired"
			if !hasCurrent && previousProjected != nil {
				if tombstone, reason, ok := s.connections.PendingVoiceAuthorityTombstone(actorID); ok && tombstone.VoiceSessionID == previousProjected.VoiceSessionID && tombstone.ChannelID == previousProjected.ChannelID {
					pending := tombstone
					pendingTeardown = &pending
					if reason != "" {
						pendingTeardownReason = reason
					}
				}
			}

			ownedBySelf := hasCurrent && current.State != realtime.VoiceAuthorityDetached &&
				current.ControlConnectionID == owner.ControlConnectionID &&
				current.ConnectionGeneration == owner.Generation

			// Another device or another active connection currently holds voice.
			if hasCurrent && !ownedBySelf {
				sameDeviceDetached := current.State == realtime.VoiceAuthorityDetached && current.LoginSessionID == owner.LoginSessionID
				if !sameDeviceDetached && !req.ForceNew {
					return realtime.CommandOutput{}, &realtime.WSCommandError{
						Code:    api.CodeVoiceTakeoverRequired,
						Message: "voice session is active on another device",
						Details: map[string]string{
							"active_device_id": current.DeviceID,
							"channel_id":       strconv.FormatInt(current.ChannelID, 10),
						},
					}
				}
			}

			// Resolve desired voluntary mute/deafen flags: same-connection moves/rejoins
			// preserve existing self state when omitted, while explicit fields override.
			var targetSelfState realtime.VoiceSelfState
			if ownedBySelf {
				targetSelfState = realtime.VoiceSelfState{
					SelfMuted:    current.SelfMuted,
					SelfDeafened: current.SelfDeafened,
				}
			}
			if req.SelfMuted != nil {
				targetSelfState.SelfMuted = *req.SelfMuted
			}
			if req.SelfDeafened != nil {
				targetSelfState.SelfDeafened = *req.SelfDeafened
			}
			targetSelfState = targetSelfState.Normalized()

			// Idempotent rejoin to the same channel on the same active connection
			// when voluntary mute/deafen state is unchanged.
			if ownedBySelf && current.ChannelID == channelID && !req.ForceNew &&
				current.SelfMuted == targetSelfState.SelfMuted &&
				current.SelfDeafened == targetSelfState.SelfDeafened {
				if snapshot, snapshotOK := s.voiceManager.Get(current.VoiceSessionID); snapshotOK && snapshot.UserID == actorID {
					if err := execution.MarkNoop(); err != nil {
						return realtime.CommandOutput{}, err
					}
					return realtime.CommandOutput{Value: wsVoiceJoinOutcome{
						reply: s.buildVoiceJoinReply(commandID, "reused", channelID, protocol.SessionInfo{
							ID:        snapshot.ID,
							UserID:    snapshot.UserID,
							Encrypted: snapshot.Encrypted,
							ExpiresAt: snapshot.ExpiresAt,
						}, targetSelfState),
					}}, nil
				}
			}

			if activeChannelMembers(channelID, version) >= channel.Capacity && (previousProjected == nil || previousProjected.ChannelID != channelID) {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeChannelFull, Message: "voice channel is full"}
			}

			var prepared *protocol.PreparedSession
			created := false
			var reusedInfo protocol.SessionInfo
			var naturalExpiryDrain protocol.SessionSendDrain
			naturalExpiry := false

			needNewSession := !hasCurrent || !ownedBySelf || req.ForceNew
			if hasCurrent && !needNewSession {
				snapshot, expiryDrain, snapshotOK := s.voiceManager.GetStaged(current.VoiceSessionID)
				if !snapshotOK || snapshot.UserID != actorID {
					// Own UDP session expired naturally; seamlessly allocate a fresh one.
					needNewSession = true
					naturalExpiry = true
					naturalExpiryDrain = expiryDrain
				} else {
					reusedInfo = protocol.SessionInfo{
						ID:        snapshot.ID,
						UserID:    snapshot.UserID,
						Encrypted: snapshot.Encrypted,
						ExpiresAt: snapshot.ExpiresAt,
					}
				}
			} else if hasCurrent {
				_, expiryDrain, snapshotOK := s.voiceManager.GetStaged(current.VoiceSessionID)
				if !snapshotOK {
					naturalExpiry = true
					naturalExpiryDrain = expiryDrain
				}
			}

			if needNewSession {
				if !s.voiceCreateLimiter.Allow(actorID, sourceIP, time.UnixMilli(joinedAt)) {
					return realtime.CommandOutput{}, &realtime.WSCommandError{
						Code:         api.CodeRateLimited,
						Message:      "voice session creation rate limited",
						Retryable:    true,
						RetryAfterMS: 5000,
					}
				}
				prepared, err = s.voiceManager.Prepare(actorID, owner.DeviceID, s.voiceEncrypted)
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				created = true
			}

			var expected *realtime.VoiceAuthority
			if hasCurrent {
				expected = &current
			}
			stage, err := s.connections.StageVoiceReplacement(owner, expected, channelID, prepared, joinedAt, targetSelfState)
			if err != nil {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice authority precondition failed"}
			}
			proposed, err := stage.ProposedAuthority()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate, err := s.state.BuildRuntimeCandidate()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := candidate.SetVoiceAuthority(actorID, &proposed); err != nil {
				return realtime.CommandOutput{}, err
			}

			schedules := make([]voiceTemporarySchedule, 0, 1)
			cancellations := make([]temporaryExpiryCancellation, 0, 2)
			if channel.Temporary {
				if schedule, shouldCancel := candidate.ClearTemporaryExpiry(channel.ID); shouldCancel {
					cancellations = append(cancellations, temporaryExpiryCancellation{channelID: channel.ID, generation: schedule.Generation})
				}
			}
			if previousProjected != nil && previousProjected.ChannelID != proposed.ChannelID {
				if previousChannel, previousExists := version.Channel(previousProjected.ChannelID); previousExists && previousChannel.Temporary {
					if activeChannelMembers(previousChannel.ID, candidate.Version()) == 0 {
						schedule, scheduleErr := candidate.ScheduleTemporaryExpiry(previousChannel.ID, joinedAt+30_000)
						if scheduleErr != nil {
							return realtime.CommandOutput{}, scheduleErr
						}
						schedules = append(schedules, voiceTemporarySchedule{channelID: previousChannel.ID, schedule: schedule})
					} else if oldSchedule, shouldCancel := candidate.ClearTemporaryExpiry(previousChannel.ID); shouldCancel {
						cancellations = append(cancellations, temporaryExpiryCancellation{channelID: previousChannel.ID, generation: oldSchedule.Generation})
					}
				}
			}

			// Emit channel.member.* strictly before voice.authority.updated.
			events := make([]realtime.StateEventTemplate, 0, 4)
			memberLeft := false
			if pendingTeardown != nil {
				left, leftErr := voiceMemberEvent(*pendingTeardown, false, version, joinedAt, s.visibility)
				if leftErr != nil {
					return realtime.CommandOutput{}, leftErr
				}
				events = append(events, left)
				teardownEvents, teardownErr := realtime.VoiceAuthorityEventTemplates(pendingTeardown, nil, pendingTeardownReason)
				if teardownErr != nil {
					return realtime.CommandOutput{}, teardownErr
				}
				events = append(events, teardownEvents...)
				memberLeft = true
			}
			if naturalExpiry && hasCurrent && !memberLeft {
				left, leftErr := voiceMemberEvent(current, false, version, joinedAt, s.visibility)
				if leftErr != nil {
					return realtime.CommandOutput{}, leftErr
				}
				events = append(events, left)
				expiryEvents, expiryErr := realtime.VoiceAuthorityEventTemplates(expected, nil, "expired")
				if expiryErr != nil {
					return realtime.CommandOutput{}, expiryErr
				}
				events = append(events, expiryEvents...)
				memberLeft = true
			}
			if previousProjected != nil && previousProjected.ChannelID != proposed.ChannelID && !memberLeft {
				left, err := voiceMemberEvent(*previousProjected, false, version, joinedAt, s.visibility)
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				events = append(events, left)
				memberLeft = true
			}
			if previousProjected == nil || previousProjected.ChannelID != proposed.ChannelID || memberLeft {
				joined, err := voiceMemberEvent(proposed, true, candidate.Version(), joinedAt, s.visibility)
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				events = append(events, joined)
			}

			authorityReason := "joined"
			if hasCurrent && !naturalExpiry {
				if current.VoiceSessionID != proposed.VoiceSessionID {
					authorityReason = "replaced"
				} else if current.ChannelID != proposed.ChannelID {
					authorityReason = "moved"
				}
			}
			var authorityEvents []realtime.StateEventTemplate
			if naturalExpiry && hasCurrent {
				authorityEvents, err = realtime.VoiceAuthorityEventTemplates(nil, &proposed, "joined")
			} else {
				authorityEvents, err = realtime.VoiceAuthorityEventTemplates(expected, &proposed, authorityReason)
			}
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			events = append(events, authorityEvents...)

			action := "reused"
			info := reusedInfo
			if created && prepared != nil {
				action = "created"
				info = prepared.Info()
			} else if hasCurrent && current.ChannelID != channelID {
				action = "moved"
			}
			reply := s.buildVoiceJoinReply(commandID, action, channelID, info, targetSelfState)

			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate: candidate,
				Events:    events,
				CommitRuntime: func() (func(), error) {
					if naturalExpiryDrain != nil {
						naturalExpiryDrain()
					}
					commit, commitErr := stage.ApplyForPublicationWithGate(s.voiceManager, naturalExpiry)
					if commitErr != nil {
						if errors.Is(commitErr, protocol.ErrSessionPrecondition) || errors.Is(commitErr, protocol.ErrSessionExpired) || errors.Is(commitErr, realtime.ErrVoiceAuthorityPrecondition) {
							return nil, fmt.Errorf("%w: %w", context.Canceled, ErrVoiceStale)
						}
						return nil, commitErr
					}
					if commit.Current != proposed {
						if commit.Drain != nil {
							commit.Drain()
						}
						if commit.Release != nil {
							commit.Release()
						}
						return nil, realtime.ErrVoiceAuthorityPrecondition
					}
					if commit.Drain != nil {
						commit.Drain()
					}
					cleanup := commit.Cleanup
					return func() {
						if commit.Release != nil {
							commit.Release()
						}
						if cleanup != nil {
							cleanup()
						}
					}, nil
				},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{Value: wsVoiceJoinOutcome{
				reply:         reply,
				schedules:     schedules,
				cancellations: cancellations,
			}}, nil
		},
	})
	if err != nil {
		if errors.Is(err, ErrVoiceStale) {
			return realtime.VoiceJoinReply{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session state changed concurrently", Retryable: true}
		}
		return realtime.VoiceJoinReply{}, err
	}
	outcome, ok := completion.Value.(wsVoiceJoinOutcome)
	if !ok {
		return realtime.VoiceJoinReply{}, &realtime.WSCommandError{Code: api.CodeInternal, Message: "invalid voice join outcome", Retryable: true}
	}
	s.cancelTemporaryExpiries(outcome.cancellations)
	for _, schedule := range outcome.schedules {
		s.scheduleTemporary(schedule.channelID, &schedule.schedule)
	}
	return outcome.reply, nil
}

// AttachVoiceWS executes the Protocol v2 WebSocket voice.attach command,
// reclaiming a detached voice authority belonging to the same LoginSessionID
// while optionally reconciling voluntary self_muted/self_deafened atomically.
func (s *Service) AttachVoiceWS(ctx context.Context, ref realtime.ControlConnectionRef, req realtime.VoiceAttachRequest) (realtime.VoiceAttachReply, error) {
	if ctx == nil || s == nil || s.stores == nil || s.principals == nil || s.gate == nil || s.state == nil || s.sequencer == nil || s.connections == nil || s.voiceManager == nil || ref.UserID <= 0 {
		return realtime.VoiceAttachReply{}, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "voice service unavailable", Retryable: true}
	}
	actorID := ref.UserID
	targetID, err := parseVoiceSessionID(req.VoiceSessionID)
	if err != nil || targetID == ([16]byte{}) {
		return realtime.VoiceAttachReply{}, &realtime.WSCommandError{Code: api.CodeInvalidParameters, Message: "invalid voice_session_id"}
	}

	completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			unlock := s.principals.LockMutation(actorID)
			release, acquireErr := s.gate.Acquire(commandCtx)
			if acquireErr != nil {
				unlock()
				return nil, acquireErr
			}
			releaseRelay := s.connections.AcquireVoiceRelayGate(actorID)
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Execute: func(_ context.Context, commandID int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			nowMillis := s.voiceNowMillis()
			version, err := s.currentVersion()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			owner, ok := s.connections.ActiveConnection(actorID, ref.ControlConnectionID)
			if !ok || owner != ref || !s.connections.LeaseActive(owner, nowMillis) {
				return realtime.CommandOutput{}, realtime.ErrConnectionNotActive
			}

			current, hasCurrent := s.connections.VoiceAuthority(actorID)
			if !hasCurrent {
				if s.connections.RecentVoiceOutcome(actorID, targetID) == "revoked" {
					return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionRevoked, Message: "voice session was revoked"}
				}
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionExpired, Message: "voice session has expired"}
			}
			if current.VoiceSessionID != targetID {
				if s.connections.RecentVoiceOutcome(actorID, targetID) == "revoked" {
					return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionRevoked, Message: "voice session was revoked"}
				}
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session does not match active authority"}
			}
			if current.LoginSessionID != owner.LoginSessionID {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionRevoked, Message: "voice session belongs to another device"}
			}

			desiredState := realtime.VoiceSelfState{
				SelfMuted:    current.SelfMuted,
				SelfDeafened: current.SelfDeafened,
			}
			stateSpecified := req.SelfMuted != nil || req.SelfDeafened != nil
			if req.SelfMuted != nil {
				desiredState.SelfMuted = *req.SelfMuted
			}
			if req.SelfDeafened != nil {
				desiredState.SelfDeafened = *req.SelfDeafened
			}
			desiredState = desiredState.Normalized()

			if current.State != realtime.VoiceAuthorityDetached {
				if current.ControlConnectionID == owner.ControlConnectionID && current.ConnectionGeneration == owner.Generation {
					snapshot, snapshotOK := s.voiceManager.Get(current.VoiceSessionID)
					if !snapshotOK || snapshot.UserID != actorID {
						return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionExpired, Message: "voice session has expired"}
					}
					if desiredState.SelfMuted == current.SelfMuted && desiredState.SelfDeafened == current.SelfDeafened {
						if err := execution.MarkNoop(); err != nil {
							return realtime.CommandOutput{}, err
						}
						return realtime.CommandOutput{Value: s.buildVoiceAttachReply(commandID, current, snapshot.Encrypted)}, nil
					}
					stage, err := s.connections.StageVoiceStateUpdate(owner, current, desiredState)
					if err != nil {
						return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice authority precondition failed"}
					}
					proposed, err := stage.ProposedAuthority()
					if err != nil {
						return realtime.CommandOutput{}, err
					}
					candidate, err := s.state.BuildRuntimeCandidate()
					if err != nil {
						return realtime.CommandOutput{}, err
					}
					if err := candidate.SetVoiceAuthority(actorID, &proposed); err != nil {
						return realtime.CommandOutput{}, err
					}
					if _, err := execution.Reserve(realtime.PublicationRequest{
						Candidate: candidate,
						CommitRuntime: func() (func(), error) {
							commit, commitErr := stage.ApplyForPublicationWithGate()
							if commitErr != nil {
								if errors.Is(commitErr, realtime.ErrVoiceAuthorityPrecondition) {
									return nil, fmt.Errorf("%w: %w", context.Canceled, ErrVoiceStale)
								}
								return nil, commitErr
							}
							if commit.Current != proposed {
								return nil, realtime.ErrVoiceAuthorityPrecondition
							}
							return nil, nil
						},
					}); err != nil {
						return realtime.CommandOutput{}, err
					}
					if err := execution.MarkRuntimeReady(); err != nil {
						return realtime.CommandOutput{}, err
					}
					return realtime.CommandOutput{Value: s.buildVoiceAttachReply(commandID, proposed, snapshot.Encrypted)}, nil
				}
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session is attached to another connection"}
			}

			if _, exists := version.Channel(current.ChannelID); !exists || !s.visibility.CanAccessChannel(actorID, current.ChannelID, version) {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionRevoked, Message: "channel is no longer accessible"}
			}
			snapshot, snapshotOK := s.voiceManager.Get(current.VoiceSessionID)
			if !snapshotOK || snapshot.UserID != actorID {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionExpired, Message: "voice session has expired"}
			}

			var optSelfState *realtime.VoiceSelfState
			if stateSpecified {
				optSelfState = &desiredState
			}
			stage, err := s.connections.StageVoiceAttach(owner, current, optSelfState)
			if err != nil {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice attach precondition failed"}
			}
			proposed, err := stage.ProposedAuthority()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate, err := s.state.BuildRuntimeCandidate()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := candidate.SetVoiceAuthority(actorID, &proposed); err != nil {
				return realtime.CommandOutput{}, err
			}
			// StatePublication derives channel.member.updated if reconciled self
			// state changed effective mute/deafen; zero join/leave events occur.
			events, err := realtime.VoiceAuthorityEventTemplates(&current, &proposed, "attached")
			if err != nil {
				return realtime.CommandOutput{}, err
			}

			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate: candidate,
				Events:    events,
				CommitRuntime: func() (func(), error) {
					if _, attachErr := stage.ApplyForPublicationWithGate(s.voiceManager); attachErr != nil {
						if errors.Is(attachErr, protocol.ErrSessionExpired) {
							return nil, fmt.Errorf("%w: %w", context.Canceled, protocol.ErrSessionExpired)
						}
						if errors.Is(attachErr, realtime.ErrVoiceAuthorityPrecondition) {
							return nil, fmt.Errorf("%w: %w", context.Canceled, ErrVoiceStale)
						}
						return nil, attachErr
					}
					return nil, nil
				},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{Value: s.buildVoiceAttachReply(commandID, proposed, snapshot.Encrypted)}, nil
		},
	})
	if err != nil {
		if errors.Is(err, protocol.ErrSessionExpired) {
			return realtime.VoiceAttachReply{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionExpired, Message: "voice session has expired"}
		}
		if errors.Is(err, ErrVoiceStale) {
			return realtime.VoiceAttachReply{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice authority changed concurrently"}
		}
		return realtime.VoiceAttachReply{}, err
	}
	reply, ok := completion.Value.(realtime.VoiceAttachReply)
	if !ok {
		return realtime.VoiceAttachReply{}, &realtime.WSCommandError{Code: api.CodeInternal, Message: "invalid voice attach outcome", Retryable: true}
	}
	return reply, nil
}

// LeaveVoiceWS executes the Protocol v2 WebSocket voice.leave command.
// voice_session_id is optional: omitting it leaves the active session owned by
// ref, while supplying a mismatched ID returns voice.session_stale. Active
// leave destroys the UDP session at 0ms and returns the command ID.
func (s *Service) LeaveVoiceWS(ctx context.Context, ref realtime.ControlConnectionRef, req realtime.VoiceLeaveRequest) (int64, error) {
	if ctx == nil || s == nil || s.stores == nil || s.principals == nil || s.gate == nil || s.state == nil || s.sequencer == nil || s.connections == nil || s.voiceManager == nil || ref.UserID <= 0 {
		return 0, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "voice service unavailable", Retryable: true}
	}
	actorID := ref.UserID
	var expectedID [16]byte
	if req.VoiceSessionID != "" {
		parsed, err := parseVoiceSessionID(req.VoiceSessionID)
		if err != nil || parsed == ([16]byte{}) {
			return 0, &realtime.WSCommandError{Code: api.CodeInvalidParameters, Message: "invalid voice_session_id"}
		}
		expectedID = parsed
	}

	completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			unlock := s.principals.LockMutation(actorID)
			release, acquireErr := s.gate.Acquire(commandCtx)
			if acquireErr != nil {
				unlock()
				return nil, acquireErr
			}
			releaseRelay := s.connections.AcquireVoiceRelayGate(actorID)
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			nowMillis := s.voiceNowMillis()
			version, err := s.currentVersion()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			owner, ok := s.connections.ActiveConnection(actorID, ref.ControlConnectionID)
			if !ok || owner != ref || !s.connections.LeaseActive(owner, nowMillis) {
				return realtime.CommandOutput{}, realtime.ErrConnectionNotActive
			}

			current, hasCurrent := s.connections.VoiceAuthority(actorID)
			if !hasCurrent {
				if previousProjected, hasProjected := version.VoiceAuthority(actorID); hasProjected {
					if tombstone, reason, ok := s.connections.PendingVoiceAuthorityTombstone(actorID); ok && tombstone.VoiceSessionID == previousProjected.VoiceSessionID && tombstone.ChannelID == previousProjected.ChannelID {
						if reason == "" {
							reason = "expired"
						}
						candidate, err := s.state.BuildRuntimeCandidate()
						if err != nil {
							return realtime.CommandOutput{}, err
						}
						if err := candidate.SetVoiceAuthority(actorID, nil); err != nil {
							return realtime.CommandOutput{}, err
						}
						events := make([]realtime.StateEventTemplate, 0, 2)
						var schedule *realtime.ExpirySchedule
						if channel, exists := version.Channel(tombstone.ChannelID); exists {
							left, err := voiceMemberEvent(tombstone, false, version, nowMillis, s.visibility)
							if err != nil {
								return realtime.CommandOutput{}, err
							}
							events = append(events, left)
							if channel.Temporary && activeChannelMembers(channel.ID, version) <= 1 {
								value, scheduleErr := candidate.ScheduleTemporaryExpiry(channel.ID, nowMillis+30_000)
								if scheduleErr != nil {
									return realtime.CommandOutput{}, scheduleErr
								}
								schedule = &value
							}
						}
						authorityEvents, err := realtime.VoiceAuthorityEventTemplates(&tombstone, nil, reason)
						if err != nil {
							return realtime.CommandOutput{}, err
						}
						events = append(events, authorityEvents...)
						if _, err := execution.Reserve(realtime.PublicationRequest{
							Candidate: candidate,
							Events:    events,
							CommitRuntime: func() (func(), error) {
								s.connections.ClearPendingVoiceAuthorityTombstone(tombstone)
								return nil, nil
							},
						}); err != nil {
							return realtime.CommandOutput{}, err
						}
						if err := execution.MarkRuntimeReady(); err != nil {
							return realtime.CommandOutput{}, err
						}
						return realtime.CommandOutput{Value: wsVoiceLeaveOutcome{channelID: tombstone.ChannelID, schedule: schedule}}, nil
					}
				}
				if err := execution.MarkNoop(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: wsVoiceLeaveOutcome{}}, nil
			}

			if expectedID != ([16]byte{}) && current.VoiceSessionID != expectedID {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session does not match active authority"}
			}
			sameOwner := current.State != realtime.VoiceAuthorityDetached &&
				current.ControlConnectionID == owner.ControlConnectionID &&
				current.ConnectionGeneration == owner.Generation
			sameDeviceDetached := current.State == realtime.VoiceAuthorityDetached &&
				current.LoginSessionID == owner.LoginSessionID
			if !sameOwner && !sameDeviceDetached {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "connection does not own this voice session"}
			}

			channel, exists := version.Channel(current.ChannelID)
			if !exists {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeChannelNotFound, Message: "channel no longer exists"}
			}
			candidate, err := s.state.BuildRuntimeCandidate()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := candidate.SetVoiceAuthority(actorID, nil); err != nil {
				return realtime.CommandOutput{}, err
			}
			left, err := voiceMemberEvent(current, false, version, nowMillis, s.visibility)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			authorityEvents, err := realtime.VoiceAuthorityEventTemplates(&current, nil, "left")
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			eventPlan := append([]realtime.StateEventTemplate{left}, authorityEvents...)

			var schedule *realtime.ExpirySchedule
			if channel.Temporary && activeChannelMembers(channel.ID, version) <= 1 {
				value, scheduleErr := candidate.ScheduleTemporaryExpiry(channel.ID, nowMillis+30_000)
				if scheduleErr != nil {
					return realtime.CommandOutput{}, scheduleErr
				}
				schedule = &value
			}
			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate: candidate,
				Events:    eventPlan,
				CommitRuntime: func() (func(), error) {
					_, removed, drain, disconnectErr := s.connections.BeginVoiceDisconnectForPublicationWithGate(current, s.voiceManager, "left")
					if disconnectErr != nil {
						return nil, disconnectErr
					}
					if !removed {
						return nil, fmt.Errorf("%w: %w", context.Canceled, ErrVoiceStale)
					}
					if drain != nil {
						drain()
					}
					return nil, nil
				},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{Value: wsVoiceLeaveOutcome{channelID: channel.ID, schedule: schedule}}, nil
		},
	})
	if err != nil {
		if errors.Is(err, ErrVoiceStale) {
			return 0, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session state changed concurrently"}
		}
		return 0, err
	}
	if outcome, ok := completion.Value.(wsVoiceLeaveOutcome); ok && outcome.schedule != nil {
		s.scheduleTemporary(outcome.channelID, outcome.schedule)
	}
	return completion.CommandID, nil
}

// SetVoiceStateWS executes the Protocol v2 WebSocket voice.state.set partial
// patch command for the active connection holding actorID's attached voice
// authority. self_deafened: true implies self_muted: true.
func (s *Service) SetVoiceStateWS(ctx context.Context, ref realtime.ControlConnectionRef, req realtime.VoiceStateSetRequest) (realtime.VoiceStateSetReply, error) {
	if ctx == nil || s == nil || s.principals == nil || s.gate == nil || s.state == nil || s.sequencer == nil || s.connections == nil || ref.UserID <= 0 {
		return realtime.VoiceStateSetReply{}, &realtime.WSCommandError{Code: api.CodeUnavailable, Message: "voice service unavailable", Retryable: true}
	}
	actorID := ref.UserID
	var expectedID [16]byte
	if req.VoiceSessionID != "" {
		parsed, err := parseVoiceSessionID(req.VoiceSessionID)
		if err != nil || parsed == ([16]byte{}) {
			return realtime.VoiceStateSetReply{}, &realtime.WSCommandError{Code: api.CodeInvalidParameters, Message: "invalid voice_session_id"}
		}
		expectedID = parsed
	}

	completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			unlock := s.principals.LockMutation(actorID)
			release, acquireErr := s.gate.Acquire(commandCtx)
			if acquireErr != nil {
				unlock()
				return nil, acquireErr
			}
			releaseRelay := s.connections.AcquireVoiceRelayGate(actorID)
			return func() {
				releaseRelay()
				release()
				unlock()
			}, nil
		},
		Execute: func(_ context.Context, commandID int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			nowMillis := s.voiceNowMillis()
			owner, ok := s.connections.ActiveConnection(actorID, ref.ControlConnectionID)
			if !ok || owner != ref || !s.connections.LeaseActive(owner, nowMillis) {
				return realtime.CommandOutput{}, realtime.ErrConnectionNotActive
			}
			current, hasCurrent := s.connections.VoiceAuthority(actorID)
			ownedBySelf := hasCurrent && current.State != realtime.VoiceAuthorityDetached &&
				current.ControlConnectionID == owner.ControlConnectionID &&
				current.ConnectionGeneration == owner.Generation
			if !ownedBySelf {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceNotInChannel, Message: "connection does not hold an active voice session"}
			}
			if expectedID != ([16]byte{}) && current.VoiceSessionID != expectedID {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session does not match active authority"}
			}

			targetState := realtime.VoiceSelfState{
				SelfMuted:    current.SelfMuted,
				SelfDeafened: current.SelfDeafened,
			}
			if req.SelfMuted != nil {
				targetState.SelfMuted = *req.SelfMuted
			}
			if req.SelfDeafened != nil {
				targetState.SelfDeafened = *req.SelfDeafened
			}
			targetState = targetState.Normalized()

			reply := realtime.VoiceStateSetReply{
				CommandID:    commandID,
				SelfMuted:    targetState.SelfMuted,
				SelfDeafened: targetState.SelfDeafened,
			}
			if current.SelfMuted == targetState.SelfMuted && current.SelfDeafened == targetState.SelfDeafened {
				if err := execution.MarkNoop(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: reply}, nil
			}
			stage, err := s.connections.StageVoiceStateUpdate(owner, current, targetState)
			if err != nil {
				return realtime.CommandOutput{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice authority precondition failed"}
			}
			proposed, err := stage.ProposedAuthority()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate, err := s.state.BuildRuntimeCandidate()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := candidate.SetVoiceAuthority(actorID, &proposed); err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Reserve(realtime.PublicationRequest{
				Candidate: candidate,
				CommitRuntime: func() (func(), error) {
					commit, commitErr := stage.ApplyForPublicationWithGate()
					if commitErr != nil {
						if errors.Is(commitErr, realtime.ErrVoiceAuthorityPrecondition) {
							return nil, fmt.Errorf("%w: %w", context.Canceled, ErrVoiceStale)
						}
						return nil, commitErr
					}
					if commit.Current != proposed {
						return nil, realtime.ErrVoiceAuthorityPrecondition
					}
					return nil, nil
				},
			}); err != nil {
				return realtime.CommandOutput{}, err
			}
			if err := execution.MarkRuntimeReady(); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{Value: reply}, nil
		},
	})
	if err != nil {
		if errors.Is(err, ErrVoiceStale) {
			return realtime.VoiceStateSetReply{}, &realtime.WSCommandError{Code: api.CodeVoiceSessionStale, Message: "voice session state changed concurrently"}
		}
		return realtime.VoiceStateSetReply{}, err
	}
	reply, _ := completion.Value.(realtime.VoiceStateSetReply)
	return reply, nil
}

// KickVoiceMember evicts targetUserID from voice channelID inside the ordered
// sequencer, revoking only their UDP session and voice authority without
// touching their WebSocket control connections or login sessions. The kicked
// user remains able to rejoin immediately via voice.join.
func (s *Service) KickVoiceMember(ctx context.Context, actorID, channelID, targetUserID int64) (StateCommand, error) {
	if s == nil || s.voiceManager == nil || s.connections == nil {
		return StateCommand{}, ErrRealtimeUnavailable
	}
	if channelID <= 0 {
		return StateCommand{}, ErrTargetNotFound
	}
	if targetUserID <= 0 {
		return StateCommand{}, ErrVoiceKickUserNotFound
	}
	result, err := s.runMutationWithVoiceGate(ctx, actorID, voiceGateTarget{kind: voiceGateUser, userID: targetUserID}, func(mutationValue) (int, any, store.IdempotencyHeaders) {
		return http.StatusNoContent, nil, store.IdempotencyHeaders{}
	}, func(commandCtx context.Context, _ *store.Stores, execution *realtime.CommandExecution) (mutationValue, error) {
		version, err := s.currentVersion()
		if err != nil {
			return mutationValue{}, err
		}
		channel, decision, err := s.authorizeChannelTarget(commandCtx, actorID, channelID, rbac.PermMemberKick, version)
		if err != nil {
			return mutationValue{}, err
		}
		if !decision.Allow {
			return mutationValue{}, ErrPermissionRequired
		}
		if channel.Mode != "voice" {
			return mutationValue{}, ErrVoiceNotChannel
		}
		if actorID == targetUserID {
			return mutationValue{}, ErrVoiceKickSelf
		}
		if _, exists := version.User(targetUserID); !exists {
			return mutationValue{}, ErrVoiceKickUserNotFound
		}
		targetAuthority, err := s.authorizer.Authority(targetUserID, realtime.Scope{Type: "channel", ID: channelID}, version)
		if err != nil {
			return mutationValue{}, err
		}
		if targetAuthority.Owner || (!decision.Authority.Owner && decision.Authority.Rank <= targetAuthority.Rank) {
			return mutationValue{}, ErrVoiceRankProtected
		}

		nowMillis := s.voiceNowMillis()
		current, hasCurrent := s.connections.VoiceAuthority(targetUserID)
		var authority realtime.VoiceAuthority
		isTombstone := false
		if hasCurrent {
			if current.ChannelID != channelID {
				return mutationValue{}, ErrVoiceNotInChannel
			}
			authority = current
		} else if projected, hasProjected := version.VoiceAuthority(targetUserID); hasProjected && projected.ChannelID == channelID {
			if tombstone, _, ok := s.connections.PendingVoiceAuthorityTombstone(targetUserID); ok &&
				tombstone.VoiceSessionID == projected.VoiceSessionID &&
				tombstone.ChannelID == projected.ChannelID {
				authority = tombstone
				isTombstone = true
			}
		}
		if !authority.Valid() {
			return mutationValue{}, ErrVoiceNotInChannel
		}

		candidate, err := s.state.BuildRuntimeCandidate()
		if err != nil {
			return mutationValue{}, err
		}
		if err := candidate.SetVoiceAuthority(targetUserID, nil); err != nil {
			return mutationValue{}, err
		}
		left, err := voiceMemberEvent(authority, false, version, nowMillis, s.visibility)
		if err != nil {
			return mutationValue{}, err
		}
		authorityEvents, err := realtime.VoiceAuthorityEventTemplates(&authority, nil, "kicked")
		if err != nil {
			return mutationValue{}, err
		}
		// Protocol v2: channel.member.left strictly before voice.authority.updated.
		eventPlan := append([]realtime.StateEventTemplate{left}, authorityEvents...)

		oldSchedule, shouldCancel := candidate.ClearTemporaryExpiry(channelID)
		var schedule *realtime.ExpirySchedule
		if channel.Temporary && activeChannelMembers(channelID, candidate.Version()) == 0 {
			value, scheduleErr := candidate.ScheduleTemporaryExpiry(channelID, nowMillis+30_000)
			if scheduleErr != nil {
				return mutationValue{}, scheduleErr
			}
			schedule = &value
		}

		if _, err := execution.Reserve(realtime.PublicationRequest{
			Candidate: candidate,
			Events:    eventPlan,
			CommitRuntime: func() (func(), error) {
				var cleanup protocol.RevocationCleanup
				if isTombstone {
					s.connections.ClearPendingVoiceAuthorityTombstone(authority)
				} else {
					_, removed, drain, revokeCleanup, revokeErr := s.connections.BeginVoiceRevokeForPublicationWithGate(authority, s.voiceManager, "kicked")
					if revokeErr != nil {
						return nil, revokeErr
					}
					if removed && drain != nil {
						drain()
					}
					if removed {
						cleanup = revokeCleanup
					}
				}
				return func() {
					if shouldCancel {
						s.cancelTemporaryExpiry(temporaryExpiryCancellation{channelID: channelID, generation: oldSchedule.Generation})
					}
					if schedule != nil {
						s.scheduleTemporary(channelID, schedule)
					}
					if cleanup != nil {
						cleanup()
					}
				}, nil
			},
		}); err != nil {
			return mutationValue{}, err
		}
		return mutationValue{}, nil
	})
	if err != nil {
		return StateCommand{}, err
	}
	return result.state, nil
}

func (s *Service) buildVoiceJoinReply(commandID int64, action string, channelID int64, info protocol.SessionInfo, selfState realtime.VoiceSelfState) realtime.VoiceJoinReply {
	reply := realtime.VoiceJoinReply{
		CommandID:      commandID,
		Action:         action,
		VoiceSessionID: hex.EncodeToString(info.ID[:]),
		ChannelID:      strconv.FormatInt(channelID, 10),
		Endpoint:       s.voiceEndpoint,
		Encrypted:      info.Encrypted,
		MaxPayload:     protocol.MaxPayload(info.Encrypted),
		SelfMuted:      selfState.SelfMuted,
		SelfDeafened:   selfState.SelfDeafened,
	}
	if action == "created" && info.Encrypted && len(info.MasterKey) > 0 {
		reply.Key = base64.StdEncoding.EncodeToString(info.MasterKey)
	}
	return reply
}

func (s *Service) buildVoiceAttachReply(commandID int64, authority realtime.VoiceAuthority, encrypted bool) realtime.VoiceAttachReply {
	return realtime.VoiceAttachReply{
		CommandID:      commandID,
		VoiceSessionID: hex.EncodeToString(authority.VoiceSessionID[:]),
		ChannelID:      strconv.FormatInt(authority.ChannelID, 10),
		Endpoint:       s.voiceEndpoint,
		Encrypted:      encrypted,
		MaxPayload:     protocol.MaxPayload(encrypted),
		SelfMuted:      authority.SelfMuted,
		SelfDeafened:   authority.SelfDeafened,
	}
}

// voiceMemberEvent creates one flat channel-scoped membership join or leave
// event. Left events carry the before-visible recipient set so losing access
// cannot expose a stale private-channel payload.
func voiceMemberEvent(authority realtime.VoiceAuthority, joined bool, version *realtime.StateVersion, nowMillis int64, visibility *realtime.VisibilityResolver) (realtime.StateEventTemplate, error) {
	if !authority.Valid() || version == nil || visibility == nil {
		return realtime.StateEventTemplate{}, realtime.ErrInvalidProjection
	}
	if joined {
		membership := realtime.SnapshotVoiceMembershipFor(authority, version, nowMillis)
		data, err := json.Marshal(membership)
		if err != nil {
			return realtime.StateEventTemplate{}, err
		}
		return realtime.StateEventTemplate{
			EventType:      "channel.member.joined",
			Scope:          realtime.Scope{Type: "channel", ID: authority.ChannelID},
			Data:           data,
			DeliveryPolicy: realtime.StateDeliveryVisibleAfter,
		}, nil
	}
	data, err := json.Marshal(struct {
		UserID    string `json:"user_id"`
		ChannelID string `json:"channel_id"`
	}{
		UserID:    strconv.FormatInt(authority.UserID, 10),
		ChannelID: strconv.FormatInt(authority.ChannelID, 10),
	})
	if err != nil {
		return realtime.StateEventTemplate{}, err
	}
	return realtime.StateEventTemplate{
		EventType:            "channel.member.left",
		Scope:                realtime.Scope{Type: "channel", ID: authority.ChannelID},
		Data:                 data,
		DeliveryPolicy:       realtime.StateDeliveryVisibleBefore,
		VisibleBeforeUserIDs: visibleChannelUsers(authority.ChannelID, version, visibility),
	}, nil
}

func parseVoiceSessionID(raw string) ([16]byte, error) {
	if raw == "" {
		return [16]byte{}, nil
	}
	if len(raw) != 32 || strings.ToLower(raw) != raw {
		return [16]byte{}, ErrVoiceStale
	}
	var result [16]byte
	if _, err := hex.Decode(result[:], []byte(raw)); err != nil || result == [16]byte{} {
		return [16]byte{}, ErrVoiceStale
	}
	return result, nil
}

func (s *Service) voiceNowMillis() int64 {
	if s != nil && s.voiceNow != nil {
		return s.voiceNow()
	}
	return time.Now().UnixMilli()
}

var _ realtime.VoiceCommandHandler = (*Service)(nil)
