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
// commit lock. Hooks must not re-enter the publication and are intended only
// for deterministic barriers around otherwise atomic publication work.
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

// PublicationHook observes one locked publication stage. It is called while
// StatePublication's lock is held and therefore must not call Commit, Capture,
// or SetHook on the same publication.
type PublicationHook func(PublicationStage)

// PublicationCaptureStage identifies a deterministic capture hook point. The
// before stage runs immediately before Capture attempts the publication read
// lock; the after stage runs after that lock has been acquired.
type PublicationCaptureStage uint8

const (
	// PublicationBeforeCaptureLock runs immediately before Capture calls RLock.
	PublicationBeforeCaptureLock PublicationCaptureStage = iota
	// PublicationAfterCaptureLock runs while Capture holds the read lock.
	PublicationAfterCaptureLock
)

// PublicationCaptureHook observes Capture's read-lock progress. It exists for
// deterministic concurrency tests; the after-lock callback must not call
// Capture or Commit on the same publication.
type PublicationCaptureHook func(PublicationCaptureStage)

type publicationCaptureHookValue struct {
	hook PublicationCaptureHook
}

// PublicationRequest supplies the complete unpublished state and event work
// for one linearized state command. VisibilityUserIDs must contain every user
// whose visible-scope set may change for this mutation.
type PublicationRequest struct {
	Candidate         *StateCandidate
	Events            []StateEventTemplate
	VisibilityUserIDs []int64
	// CommitRuntime applies a staged coordinator transition while the
	// publication lock excludes half-published state. It must not perform socket
	// I/O or UDP sends; it may wait for a previously captured session send
	// barrier. Any returned cleanup runs after publication and delivery locks
	// have been released.
	CommitRuntime func() (cleanup func(), err error)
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
// calculated. Persistent commands use Result while their database transaction
// is still rollbackable, then publish only after that transaction commits.
// Exactly one of Publish, PublishRuntime, or Abort releases the reservation.
type PublicationReservation struct {
	publication   *StatePublication
	result        PublicationResult
	runtimeCommit func() (cleanup func(), err error)

	mu        sync.Mutex
	completed bool
}

// PublicationSnapshot is one coherent capture of StateStore and ring state.
// It is the required read path for snapshot and replay code that must not pair
// a version with a different ring high-water mark.
type PublicationSnapshot struct {
	Version   *StateVersion
	Events    []StateEvent
	HighWater uint64
}

// StatePublication owns the sole in-process state commit boundary. It makes a
// candidate version, its checkpoint, ring entries and visibility epochs visible
// under one lock; immutable StateStore reads remain lock-free outside Capture.
type StatePublication struct {
	state      *StateStore
	ring       *StateRing
	visibility *VisibilityResolver
	eventBus   *EventBus
	now        func() int64

	mu                 sync.RWMutex
	hook               PublicationHook
	captureHook        atomic.Pointer[publicationCaptureHookValue]
	lastLatency        atomic.Int64
	intervalMaxLatency atomic.Int64
}

// BindEventBus attaches the process-local live delivery registry to p. It must
// be called before connections may begin synchronization. A publication may
// only ever use one EventBus because its ring, cursor signer and live handoff
// share one stream epoch.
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
// now is injectable for deterministic event timestamps; nil uses wall-clock
// Unix milliseconds.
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

// SetHook replaces the deterministic test hook. It waits for any in-flight
// publication, so a newly installed hook cannot observe a partial commit.
func (p *StatePublication) SetHook(hook PublicationHook) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.hook = hook
}

// SetCaptureHook installs a deterministic read-side hook. It is safe to call
// concurrently with Capture; an in-flight capture keeps the hook value it
// loaded before attempting the publication lock.
func (p *StatePublication) SetCaptureHook(hook PublicationCaptureHook) {
	if hook == nil {
		p.captureHook.Store(nil)
		return
	}
	p.captureHook.Store(&publicationCaptureHookValue{hook: hook})
}

// Commit reserves and immediately publishes request as the immediate successor
// to StateStore's current version. Persistent commands must instead Reserve
// before their database commit so their durable result can contain this exact
// checkpoint and a cursor signed from the final visibility epoch.
func (p *StatePublication) Commit(request PublicationRequest) (PublicationResult, error) {
	reservation, err := p.Reserve(request)
	if err != nil {
		return PublicationResult{}, err
	}
	return reservation.Publish()
}

// Reserve calculates request's final StatePublication result and keeps the
// publication lock held without making it visible. The caller must use the
// returned result only to persist facts that belong to the same database
// transaction, then call Publish after commit or Abort on every rollback path.
func (p *StatePublication) Reserve(request PublicationRequest) (*PublicationReservation, error) {
	p.mu.Lock()
	result, err := p.reserveLocked(request)
	if err != nil {
		p.mu.Unlock()
		return nil, err
	}
	return &PublicationReservation{publication: p, result: result, runtimeCommit: request.CommitRuntime}, nil
}

// Result returns an independent copy of the final, still-unpublished result.
// Its Version carries the final visibility epochs needed to issue response
// cursors in the enclosing rollbackable transaction.
func (r *PublicationReservation) Result() PublicationResult {
	if r == nil {
		return PublicationResult{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return clonePublicationResult(r.result)
}

// Abort discards r's unpublished work and releases its publication lock. It is
// idempotent so transaction rollback defers may safely call it after errors.
func (r *PublicationReservation) Abort() {
	if !r.claimCompletion() {
		return
	}
	r.publication.mu.Unlock()
}

// Publish makes r's precomputed state, ring entries, and visibility epochs
// visible as one atomic publication. It must run only after the enclosing
// persistent transaction commits; callers treat an error as process-fatal.
func (r *PublicationReservation) Publish() (PublicationResult, error) {
	result, _, err := r.publish(context.TODO(), false)
	return result, err
}

// PublishRuntime publishes a runtime-only reservation unless ctx was canceled
// before the first ring mutation. The cancellation check immediately before
// ring append is the runtime command's commit linearization point; cancellation
// after that point cannot roll back an already-started atomic publication.
func (r *PublicationReservation) PublishRuntime(ctx context.Context) (PublicationResult, error) {
	if ctx == nil {
		return PublicationResult{}, ErrInvalidPublication
	}
	result, _, err := r.publish(ctx, false)
	return result, err
}

// publishForSequencer completes r while returning any deferred resync
// notifications for the sequencer to invoke after its command-scoped Acquire
// locks (including voiceRelayGates) have been released.
func (r *PublicationReservation) publishForSequencer(runtimeCtx context.Context) (PublicationResult, func(), error) {
	return r.publish(runtimeCtx, true)
}

// publish completes one reservation. The context is checked after the
// before-append test hook and immediately before any externally observable
// mutation; persistent publications use a non-cancelable TODO context because
// their database commit is already final.
func (r *PublicationReservation) publish(runtimeCtx context.Context, deferResync bool) (result PublicationResult, deferred func(), err error) {
	if !r.claimCompletion() {
		return PublicationResult{}, nil, ErrInvalidPublication
	}

	p := r.publication
	started := time.Now()
	var resyncs []eventResyncTarget
	var cleanup func()
	defer func() {
		elapsed := time.Since(started).Nanoseconds()
		p.lastLatency.Store(elapsed)
		p.recordIntervalLatency(elapsed)
		p.mu.Unlock()
		if len(resyncs) != 0 {
			notify := func() {
				for _, target := range resyncs {
					target.connection.RequireResync(target.syncID, target.reason, target.jitterMS)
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
	return clonePublicationResult(r.result), nil, nil
}

// LastPublishLatency returns the most recent StatePublication critical-section
// duration for metrics reporting. It is not part of the replay state.
func (p *StatePublication) LastPublishLatency() time.Duration {
	if p == nil {
		return 0
	}
	return time.Duration(p.lastLatency.Load())
}

// ConsumePublishLatency returns and resets the maximum StatePublication
// critical-section duration observed since the previous call. LoadController
// uses this interval signal so a single slow publication decays cleanly once
// control-plane mutations become idle.
func (p *StatePublication) ConsumePublishLatency() time.Duration {
	if p == nil {
		return 0
	}
	return time.Duration(p.intervalMaxLatency.Swap(0))
}

// recordIntervalLatency updates the per-interval maximum publish duration
// lock-free so concurrent LoadController sampling cannot lose a peak sample.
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

// claimCompletion grants the one release operation for r. The corresponding
// StatePublication lock is intentionally acquired by Reserve and released by
// the winning caller, preventing another state command from changing its final
// checkpoint between durable persistence and publication.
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

// reserveLocked calculates one final publication while p.mu is held. Protocol
// v1 bumps affected users' visibility epochs without writing per-user
// visibility.* fragment events into the global ring; live subscribers receive
// sync.required("visibility_changed") directly from EventBus.fanout.
func (p *StatePublication) reserveLocked(request PublicationRequest) (PublicationResult, error) {
	if request.Candidate == nil || request.Candidate.base == nil || request.Candidate.version == nil {
		return PublicationResult{}, ErrInvalidPublication
	}
	before := p.state.Current()
	if request.Candidate.base != before {
		return PublicationResult{}, ErrStaleStateCandidate
	}
	after := &StateVersion{
		number:     request.Candidate.version.number,
		checkpoint: request.Candidate.version.checkpoint,
		persistent: request.Candidate.version.persistent,
		runtime:    request.Candidate.version.runtime.clone(),
	}
	if after.number != before.number+1 || after.checkpoint.StreamEpoch != before.checkpoint.StreamEpoch || p.ring.HighWater() != before.checkpoint.GEID {
		return PublicationResult{}, ErrInvalidPublication
	}

	changes, epochs, err := p.visibilityChanges(before, after, request.VisibilityUserIDs)
	if err != nil {
		return PublicationResult{}, err
	}
	for userID, epoch := range epochs {
		after.runtime.visibilityEpochs[userID] = epoch
	}
	serverTime := p.now()
	eventsToMaterialize, err := mergeDerivedVoiceMemberUpdates(before, after, request.Events)
	if err != nil {
		return PublicationResult{}, err
	}
	events, err := p.materializeEvents(eventsToMaterialize, before.checkpoint.GEID, after, serverTime)
	if err != nil {
		return PublicationResult{}, err
	}
	if len(events) != 0 {
		after.checkpoint.GEID = events[len(events)-1].GEID
	}
	if err := p.ring.ValidateAppend(events); err != nil {
		return PublicationResult{}, err
	}
	return PublicationResult{
		Version:           after,
		Checkpoint:        after.checkpoint,
		Events:            cloneStateEvents(events),
		VisibilityChanges: cloneVisibilityChanges(changes),
	}, nil
}

// Capture returns one version/ring pair while excluding a concurrent commit.
// Snapshot and replay callers must use it instead of separately reading
// StateStore.Current and StateRing.Snapshot.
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
// publication read lock without deep-copying the StateRing. Snapshot handlers
// that do not inspect ring entries use this path to avoid unnecessary copying.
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

// visibilityChanges calculates the requested transitions and the next epochs
// without mutating the unpublished candidate until every publication check has
// succeeded.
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

// maxCursorPlaceholder is a valid maximum-length base64url cursor used during
// Reserve to validate worst-case recipient-projected event wire sizes before
// any transaction commits or enters the ring.
var maxCursorPlaceholder = func() string {
	buf := make([]byte, MaxStateEventCursorBytes)
	for i := range buf {
		buf[i] = 'a'
	}
	return string(buf)
}()

// materializeEvents assigns publication-owned GEIDs and one event timestamp to
// each event in request. The all-or-nothing result is validated before ring
// mutation, so invalid event data cannot consume a GEID.
func (p *StatePublication) materializeEvents(templates []StateEventTemplate, baseGEID uint64, version *StateVersion, serverTime int64) ([]StateEvent, error) {
	events := make([]StateEvent, len(templates))
	for i, template := range templates {
		event, err := stateEventFromTemplate(template, baseGEID+uint64(i)+1, serverTime)
		if err != nil {
			return nil, err
		}
		if template.SubjectUserID > 0 {
			if user, ok := version.User(template.SubjectUserID); ok {
				event.subjectState = &eventSubjectState{user: user, presence: version.Presence(template.SubjectUserID)}
			}
			if event.EventType == "user.created" || event.EventType == "user.updated" || event.EventType == "presence.updated" {
				if _, err := encodeEventForRecipient(event, template.SubjectUserID, version, maxCursorPlaceholder); err != nil {
					return nil, err
				}
			}
		}
		events[i] = event
	}
	return events, nil
}

// callHook invokes the current hook while the publication lock is held.
func (p *StatePublication) callHook(stage PublicationStage) {
	if p.hook != nil {
		p.hook(stage)
	}
}

// sortedUniqueUserIDs creates the deterministic mutation target set used for
// visibility updates. The caller's slice is never retained or reordered.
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

// cloneVisibilityChanges returns independent scope slices for publication
// callers that retain results beyond subsequent command processing.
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

// clonePublicationResult copies collection fields that callers may retain or
// mutate. StateVersion is immutable by contract and is therefore shared.
func clonePublicationResult(result PublicationResult) PublicationResult {
	return PublicationResult{
		Version:           result.Version,
		Checkpoint:        result.Checkpoint,
		Events:            cloneStateEvents(result.Events),
		VisibilityChanges: cloneVisibilityChanges(result.VisibilityChanges),
	}
}

// mergeDerivedVoiceMemberUpdates compares effective voice membership projections
// across before and after and synthesizes channel.member.updated events for any
// user remaining in the same voice channel whose public (Muted, Deafened) tuple
// changed (due to voice.state.set, moderation mute create/update/delete/expiry,
// or ownership transfer). Derived events are inserted before any
// voice.authority.updated template to preserve Protocol v1 §4.6 ordering.
func mergeDerivedVoiceMemberUpdates(before, after *StateVersion, templates []StateEventTemplate) ([]StateEventTemplate, error) {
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
		var payload struct {
			Membership SnapshotVoiceMembership `json:"membership"`
		}
		if json.Unmarshal(tpl.Data, &payload) != nil {
			continue
		}
		uid, err := strconv.ParseInt(payload.Membership.UserID, 10, 64)
		if err != nil || uid <= 0 {
			continue
		}
		if alreadyJoined == nil {
			alreadyJoined = make(map[memberKey]struct{})
		}
		alreadyJoined[memberKey{userID: uid, channelID: tpl.Scope.ID}] = struct{}{}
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
		prevMuted := beforeAuth.SelfMuted || before.HasStoredMute(beforeAuth.UserID, beforeAuth.ChannelID, "voice")
		nextMuted := afterAuth.SelfMuted || after.HasStoredMute(afterAuth.UserID, afterAuth.ChannelID, "voice")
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
		data, err := json.Marshal(struct {
			Membership SnapshotVoiceMembership `json:"membership"`
		}{Membership: membership})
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
