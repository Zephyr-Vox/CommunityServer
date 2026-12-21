package realtime

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

var (
	// ErrInvalidPublication is returned when a publication lacks a candidate or
	// uses a candidate that cannot be the immediate successor of current state.
	ErrInvalidPublication = errors.New("realtime: invalid state publication")
	// ErrStaleStateCandidate is returned when another publication made the
	// candidate's base version obsolete before it reached the commit boundary.
	ErrStaleStateCandidate = errors.New("realtime: stale state candidate")
)

// PublicationStage identifies a test hook point inside StatePublication's
// commit lock.
type PublicationStage uint8

const (
	// PublicationBeforeRingAppend runs after candidate validation and before the
	// newly allocated events become visible in the ring.
	PublicationBeforeRingAppend PublicationStage = iota
	// PublicationAfterRingAppend runs after ring append but before StateStore's
	// current pointer is swapped to the candidate version.
	PublicationAfterRingAppend
	// PublicationBeforeStateSwap runs immediately before the current pointer is
	// made visible to lock-free StateStore readers.
	PublicationBeforeStateSwap
	// PublicationAfterStateSwap runs after StateStore has the new current
	// pointer, while this publication's capture lock is still held.
	PublicationAfterStateSwap
)

// PublicationHook observes one locked publication stage.
type PublicationHook func(PublicationStage)

// PublicationCaptureStage identifies a deterministic capture hook point.
type PublicationCaptureStage uint8

const (
	// PublicationBeforeCaptureLock runs immediately before Capture calls RLock.
	PublicationBeforeCaptureLock PublicationCaptureStage = iota
	// PublicationAfterCaptureLock runs while Capture holds the read lock.
	PublicationAfterCaptureLock
)

// PublicationCaptureHook observes Capture's read-lock progress.
type PublicationCaptureHook func(PublicationCaptureStage)

// PublicationObserver observes committed immutable state transitions in strict
// causal publication order. It runs after StatePublication releases its commit
// lock and must not block the sequencer goroutine on I/O.
type PublicationObserver func(before, after *StateVersion, events []StateEvent)

type publicationCaptureHookValue struct {
	hook PublicationCaptureHook
}

type publicationObserverValue struct {
	observer PublicationObserver
}

// PublicationRequest supplies the complete unpublished state and event work
// for one linearized state command.
type PublicationRequest struct {
	Candidate         *StateCandidate
	Events            []StateEventTemplate
	VisibilityUserIDs []int64
	CommitRuntime     func() (cleanup func(), err error)
}

// PublicationResult describes the immutable state and replayable events made
// visible by one successful StatePublication commit.
type PublicationResult struct {
	Version           *StateVersion
	Checkpoint        Checkpoint
	Events            []StateEvent
	VisibilityChanges map[int64]VisibilityChange
}

// PublicationReservation holds StatePublication's commit lock after all final
// event IDs, visibility epochs, and the successor checkpoint have been
// calculated.
type PublicationReservation struct {
	publication   *StatePublication
	before        *StateVersion
	result        PublicationResult
	runtimeCommit func() (cleanup func(), err error)

	mu        sync.Mutex
	completed bool
}

// PublicationSnapshot is one coherent capture of StateStore and ring state.
type PublicationSnapshot struct {
	Version   *StateVersion
	Events    []StateEvent
	HighWater uint64
}

// StatePublication owns the sole in-process state commit boundary.
type StatePublication struct {
	state      *StateStore
	ring       *StateRing
	visibility *VisibilityResolver
	eventBus   *EventBus
	now        func() int64

	mu                 sync.RWMutex
	hook               PublicationHook
	captureHook        atomic.Pointer[publicationCaptureHookValue]
	observer           atomic.Pointer[publicationObserverValue]
	lastLatency        atomic.Int64
	intervalMaxLatency atomic.Int64
}

// BindEventBus attaches the process-local live delivery registry to p.
func (p *StatePublication) BindEventBus(eventBus *EventBus) error {
	if p == nil || eventBus == nil || eventBus.visibility != p.visibility {
		return ErrInvalidPublication
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.eventBus != nil && p.eventBus != eventBus {
		return ErrInvalidPublication
	}
	p.eventBus = eventBus
	return nil
}

// NewStatePublication creates the state commit boundary over state and ring.
func NewStatePublication(state *StateStore, ring *StateRing, visibility *VisibilityResolver, now func() int64) (*StatePublication, error) {
	if state == nil || state.Current() == nil || ring == nil || visibility == nil {
		return nil, ErrInvalidPublication
	}
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	if ring.HighWater() != state.Current().checkpoint.GEID {
		return nil, ErrInvalidPublication
	}
	return &StatePublication{state: state, ring: ring, visibility: visibility, now: now}, nil
}

// SetHook replaces the deterministic test hook.
func (p *StatePublication) SetHook(hook PublicationHook) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hook = hook
}

// SetCaptureHook installs a deterministic read-side hook.
func (p *StatePublication) SetCaptureHook(hook PublicationCaptureHook) {
	if hook == nil {
		p.captureHook.Store(nil)
		return
	}
	p.captureHook.Store(&publicationCaptureHookValue{hook: hook})
}

// SetObserver installs or clears the post-commit transition observer. The
// observer is invoked only after a reservation commits and releases p.mu.
func (p *StatePublication) SetObserver(observer PublicationObserver) {
	if p == nil {
		return
	}
	if observer == nil {
		p.observer.Store(nil)
		return
	}
	p.observer.Store(&publicationObserverValue{observer: observer})
}

// Commit reserves and immediately publishes request as the immediate successor
// to StateStore's current version.
func (p *StatePublication) Commit(request PublicationRequest) (PublicationResult, error) {
	reservation, err := p.Reserve(request)
	if err != nil {
		return PublicationResult{}, err
	}
	return reservation.Publish()
}

// Reserve calculates request's final StatePublication result and keeps the
// publication lock held without making it visible.
func (p *StatePublication) Reserve(request PublicationRequest) (*PublicationReservation, error) {
	p.mu.Lock()
	before, result, err := p.reserveLocked(request)
	if err != nil {
		p.mu.Unlock()
		return nil, err
	}
	return &PublicationReservation{publication: p, before: before, result: result, runtimeCommit: request.CommitRuntime}, nil
}

// Result returns an independent copy of the final, still-unpublished result.
func (r *PublicationReservation) Result() PublicationResult {
	if r == nil {
		return PublicationResult{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return clonePublicationResult(r.result)
}

// Abort discards r's unpublished work and releases its publication lock.
func (r *PublicationReservation) Abort() {
	if !r.claimCompletion() {
		return
	}
	r.publication.mu.Unlock()
}

// Publish makes r's precomputed state, ring entries, and visibility epochs
// visible as one atomic publication.
func (r *PublicationReservation) Publish() (PublicationResult, error) {
	result, _, err := r.publish(context.TODO(), false)
	return result, err
}

// PublishRuntime publishes a runtime-only reservation unless ctx was canceled
// before the first ring mutation.
func (r *PublicationReservation) PublishRuntime(ctx context.Context) (PublicationResult, error) {
	if ctx == nil {
		return PublicationResult{}, ErrInvalidPublication
	}
	result, _, err := r.publish(ctx, false)
	return result, err
}

func (r *PublicationReservation) publishForSequencer(runtimeCtx context.Context) (PublicationResult, func(), error) {
	return r.publish(runtimeCtx, true)
}

func (r *PublicationReservation) publish(runtimeCtx context.Context, deferResync bool) (result PublicationResult, deferred func(), err error) {
	if !r.claimCompletion() {
		return PublicationResult{}, nil, ErrInvalidPublication
	}

	p := r.publication
	started := time.Now()
	var resyncs []eventResyncTarget
	var cleanup func()
	var published bool
	defer func() {
		elapsed := time.Since(started).Nanoseconds()
		p.lastLatency.Store(elapsed)
		p.recordIntervalLatency(elapsed)
		p.mu.Unlock()
		if published {
			if obs := p.observer.Load(); obs != nil && obs.observer != nil {
				obs.observer(r.before, r.result.Version, r.result.Events)
			}
		}
		if len(resyncs) != 0 {
			notify := func() {
				for _, target := range resyncs {
					target.connection.RequireResync(target.subGen, target.reason, target.jitterMS, target.streamEpoch)
				}
			}
			if deferResync {
				deferred = notify
			} else {
				notify()
			}
		}
		if cleanup != nil {
			cleanup()
		}
	}()
	p.callHook(PublicationBeforeRingAppend)
	if runtimeCtx != nil {
		if err = runtimeCtx.Err(); err != nil {
			return PublicationResult{}, nil, err
		}
	}
	if r.runtimeCommit != nil {
		cleanup, err = r.runtimeCommit()
		if err != nil {
			return PublicationResult{}, nil, err
		}
	}
	if err = p.ring.Append(r.result.Events); err != nil {
		return PublicationResult{}, nil, err
	}
	p.callHook(PublicationAfterRingAppend)
	p.callHook(PublicationBeforeStateSwap)
	p.state.current.Store(r.result.Version)
	p.callHook(PublicationAfterStateSwap)
	if p.eventBus != nil {
		resyncs, err = p.eventBus.fanout(r.result.Version, r.result.Events, r.result.VisibilityChanges)
		if err != nil {
			return PublicationResult{}, nil, err
		}
	}
	published = true
	return clonePublicationResult(r.result), nil, nil
}

// LastPublishLatency returns the most recent StatePublication critical-section duration.
func (p *StatePublication) LastPublishLatency() time.Duration {
	if p == nil {
		return 0
	}
	return time.Duration(p.lastLatency.Load())
}

// ConsumePublishLatency returns and resets the maximum StatePublication
// critical-section duration observed since the previous call.
func (p *StatePublication) ConsumePublishLatency() time.Duration {
	if p == nil {
		return 0
	}
	return time.Duration(p.intervalMaxLatency.Swap(0))
}

func (p *StatePublication) recordIntervalLatency(elapsed int64) {
	for {
		current := p.intervalMaxLatency.Load()
		if elapsed <= current {
			return
		}
		if p.intervalMaxLatency.CompareAndSwap(current, elapsed) {
			return
		}
	}
}

func (r *PublicationReservation) claimCompletion() bool {
	if r == nil || r.publication == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.completed {
		return false
	}
	r.completed = true
	return true
}

func (p *StatePublication) reserveLocked(request PublicationRequest) (*StateVersion, PublicationResult, error) {
	if request.Candidate == nil || request.Candidate.base == nil || request.Candidate.version == nil {
		return nil, PublicationResult{}, ErrInvalidPublication
	}
	before := p.state.Current()
	if request.Candidate.base != before {
		return nil, PublicationResult{}, ErrStaleStateCandidate
	}
	serverTime := p.now()
	after := &StateVersion{
		number:      request.Candidate.version.number,
		checkpoint:  request.Candidate.version.checkpoint,
		publishedAt: serverTime,
		persistent:  request.Candidate.version.persistent,
		runtime:     request.Candidate.version.runtime.clone(),
	}
	if after.number != before.number+1 || after.checkpoint.StreamEpoch != before.checkpoint.StreamEpoch || p.ring.HighWater() != before.checkpoint.GEID {
		return nil, PublicationResult{}, ErrInvalidPublication
	}

	changes, epochs, err := p.visibilityChanges(before, after, request.VisibilityUserIDs)
	if err != nil {
		return nil, PublicationResult{}, err
	}
	for userID, epoch := range epochs {
		after.runtime.visibilityEpochs[userID] = epoch
	}
	eventsToMaterialize, err := mergeDerivedVoiceMemberUpdates(before, after, request.Events, serverTime)
	if err != nil {
		return nil, PublicationResult{}, err
	}
	events, err := p.materializeEvents(eventsToMaterialize, before.checkpoint.GEID, after, serverTime)
	if err != nil {
		return nil, PublicationResult{}, err
	}
	if len(events) != 0 {
		after.checkpoint.GEID = events[len(events)-1].GEID
	}
	if err := p.ring.ValidateAppend(events); err != nil {
		return nil, PublicationResult{}, err
	}
	return before, PublicationResult{
		Version:           after,
		Checkpoint:        after.checkpoint,
		Events:            cloneStateEvents(events),
		VisibilityChanges: cloneVisibilityChanges(changes),
	}, nil
}

// Capture returns one version/ring pair while excluding a concurrent commit.
func (p *StatePublication) Capture() PublicationSnapshot {
	hookValue := p.captureHook.Load()
	if hookValue != nil {
		hookValue.hook(PublicationBeforeCaptureLock)
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if hookValue != nil {
		hookValue.hook(PublicationAfterCaptureLock)
	}
	events, highWater := p.ring.Snapshot()
	return PublicationSnapshot{Version: p.state.Current(), Events: events, HighWater: highWater}
}

// CaptureVersion returns the current immutable StateVersion under the
// publication read lock without deep-copying the StateRing.
func (p *StatePublication) CaptureVersion() *StateVersion {
	if p == nil {
		return nil
	}
	hookValue := p.captureHook.Load()
	if hookValue != nil {
		hookValue.hook(PublicationBeforeCaptureLock)
	}
	p.mu.RLock()
	defer p.mu.RUnlock()
	if hookValue != nil {
		hookValue.hook(PublicationAfterCaptureLock)
	}
	return p.state.Current()
}

func (p *StatePublication) visibilityChanges(before, after *StateVersion, userIDs []int64) (map[int64]VisibilityChange, map[int64]uint64, error) {
	ids := sortedUniqueUserIDs(userIDs)
	changes := make(map[int64]VisibilityChange)
	epochs := make(map[int64]uint64)
	for _, userID := range ids {
		if userID <= 0 {
			return nil, nil, ErrInvalidPublication
		}
		change := p.visibility.Diff(userID, before, after)
		if !change.Changed() {
			continue
		}
		changes[userID] = change
		epochs[userID] = before.runtime.visibilityEpochs[userID] + 1
	}
	return changes, epochs, nil
}

var maxCursorPlaceholder = func() string {
	buf := make([]byte, MaxStateEventCursorBytes)
	for i := range buf {
		buf[i] = 'a'
	}
	return string(buf)
}()

const maxServerIDPlaceholder = "0000000000000000000000000000000000000000000000000000000000000000"

func (p *StatePublication) materializeEvents(templates []StateEventTemplate, baseGEID uint64, version *StateVersion, serverTime int64) ([]StateEvent, error) {
	serverID := maxServerIDPlaceholder
	if p.eventBus != nil && p.eventBus.signer != nil && p.eventBus.signer.ServerID() != "" {
		serverID = p.eventBus.signer.ServerID()
	}
	events := make([]StateEvent, len(templates))
	for i, template := range templates {
		event, err := stateEventFromTemplate(template, baseGEID+uint64(i)+1, serverTime)
		if err != nil {
			return nil, err
		}
		if template.SubjectUserID > 0 {
			if user, ok := version.User(template.SubjectUserID); ok {
				event.subjectState = &eventSubjectState{
					user:           user,
					presence:       version.Presence(template.SubjectUserID),
					serverRoleKeys: serverRoleKeysFor(template.SubjectUserID, version),
				}
			}
			if event.EventType == "user.created" || event.EventType == "user.updated" || event.EventType == "presence.updated" {
				if _, err := encodeEventForRecipient(serverID, event, template.SubjectUserID, version, maxCursorPlaceholder); err != nil {
					return nil, err
				}
			}
		}
		events[i] = event
	}
	return events, nil
}

func (p *StatePublication) callHook(stage PublicationStage) {
	if p.hook != nil {
		p.hook(stage)
	}
}

func sortedUniqueUserIDs(userIDs []int64) []int64 {
	ids := append([]int64(nil), userIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) == 0 {
		return nil
	}
	unique := ids[:1]
	for _, userID := range ids[1:] {
		if userID != unique[len(unique)-1] {
			unique = append(unique, userID)
		}
	}
	return unique
}

func cloneVisibilityChanges(changes map[int64]VisibilityChange) map[int64]VisibilityChange {
	cloned := make(map[int64]VisibilityChange, len(changes))
	for userID, change := range changes {
		cloned[userID] = VisibilityChange{
			Granted: append([]Scope(nil), change.Granted...),
			Revoked: append([]Scope(nil), change.Revoked...),
		}
	}
	return cloned
}

func clonePublicationResult(result PublicationResult) PublicationResult {
	return PublicationResult{
		Version:           result.Version,
		Checkpoint:        result.Checkpoint,
		Events:            cloneStateEvents(result.Events),
		VisibilityChanges: cloneVisibilityChanges(result.VisibilityChanges),
	}
}

// mergeDerivedVoiceMemberUpdates compares effective voice membership projections
// across before (evaluated at its publishedAt timestamp) and after (evaluated
// at nowMillis) and synthesizes flat channel.member.updated events whenever a
// user remaining in the same voice channel changes effective (Muted, Deafened).
// Using EffectiveMute eliminates timed-mute expiry drift against snapshots.
func mergeDerivedVoiceMemberUpdates(before, after *StateVersion, templates []StateEventTemplate, nowMillis int64) ([]StateEventTemplate, error) {
	if before == nil || after == nil {
		return templates, nil
	}
	type memberKey struct {
		userID    int64
		channelID int64
	}
	var alreadyJoined map[memberKey]struct{}
	for _, tpl := range templates {
		if tpl.EventType != "channel.member.joined" {
			continue
		}
		var membership SnapshotVoiceMembership
		if json.Unmarshal(tpl.Data, &membership) != nil {
			continue
		}
		uid, err := strconv.ParseInt(membership.UserID, 10, 64)
		if err != nil || uid <= 0 {
			continue
		}
		if alreadyJoined == nil {
			alreadyJoined = make(map[memberKey]struct{})
		}
		alreadyJoined[memberKey{userID: uid, channelID: tpl.Scope.ID}] = struct{}{}
	}

	beforeTime := before.publishedAt
	if beforeTime <= 0 {
		if nowMillis > 1 {
			beforeTime = nowMillis - 1
		} else {
			beforeTime = nowMillis
		}
	}

	var derived []StateEventTemplate
	for _, afterAuth := range after.VoiceAuthorities() {
		beforeAuth, existedBefore := before.VoiceAuthority(afterAuth.UserID)
		if !existedBefore || beforeAuth.ChannelID != afterAuth.ChannelID {
			continue
		}
		if alreadyJoined != nil {
			if _, ok := alreadyJoined[memberKey{userID: afterAuth.UserID, channelID: afterAuth.ChannelID}]; ok {
				continue
			}
		}
		prevMuted := beforeAuth.SelfMuted || before.EffectiveMute(beforeAuth.UserID, beforeAuth.ChannelID, "voice", beforeTime)
		nextMuted := afterAuth.SelfMuted || after.EffectiveMute(afterAuth.UserID, afterAuth.ChannelID, "voice", nowMillis)
		if prevMuted == nextMuted && beforeAuth.SelfDeafened == afterAuth.SelfDeafened {
			continue
		}
		membership := SnapshotVoiceMembership{
			UserID:    strconv.FormatInt(afterAuth.UserID, 10),
			ChannelID: strconv.FormatInt(afterAuth.ChannelID, 10),
			JoinedAt:  afterAuth.JoinedAt,
			Muted:     nextMuted,
			Deafened:  afterAuth.SelfDeafened,
		}
		data, err := json.Marshal(membership)
		if err != nil {
			return nil, err
		}
		derived = append(derived, StateEventTemplate{
			EventType:      "channel.member.updated",
			Scope:          Scope{Type: "channel", ID: afterAuth.ChannelID},
			Data:           data,
			DeliveryPolicy: StateDeliveryVisibleAfter,
		})
	}
	if len(derived) == 0 {
		return templates, nil
	}

	insertAt := len(templates)
	for i, tpl := range templates {
		if tpl.EventType == "voice.authority.updated" {
			insertAt = i
			break
		}
	}
	merged := make([]StateEventTemplate, 0, len(templates)+len(derived))
	merged = append(merged, templates[:insertAt]...)
	merged = append(merged, derived...)
	merged = append(merged, templates[insertAt:]...)
	return merged, nil
}
