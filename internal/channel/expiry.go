package channel

import (
	"context"
	"time"

	"zephyr.vox/server/ce/internal/realtime"
)

// temporaryExpiryCancellation identifies one scheduler slot and the newest
// generation that an invalidating publication may cancel.
type temporaryExpiryCancellation struct {
	channelID  int64
	generation uint64
}

// scheduleTemporary arms one deadline only after its runtime schedule was
// published. A nil scheduler is permitted in focused service tests.
func (s *Service) scheduleTemporary(channelID int64, schedule *realtime.ExpirySchedule) {
	if s.scheduler == nil || schedule == nil {
		return
	}
	s.scheduler.Schedule(realtime.DeadlineTask{Kind: "temporary", ID: channelID, Generation: schedule.Generation, Deadline: schedule.Deadline})
}

// cancelTemporaryExpiry stops an older timer for one channel after the
// publication that invalidated it becomes visible. Generation ordering keeps
// a newly scheduled grace period safe from an older cancellation.
func (s *Service) cancelTemporaryExpiry(cancellation temporaryExpiryCancellation) {
	if s == nil || s.scheduler == nil || cancellation.generation == 0 {
		return
	}
	s.scheduler.Cancel("temporary", cancellation.channelID, cancellation.generation)
}

// cancelTemporaryExpiries applies all exact-generation timer cancellations.
func (s *Service) cancelTemporaryExpiries(cancellations []temporaryExpiryCancellation) {
	for _, cancellation := range cancellations {
		s.cancelTemporaryExpiry(cancellation)
	}
}

// temporaryExpiryCleanup finds timers invalidated by a persistent candidate,
// including channels removed by a transaction before the candidate is built.
// It returns work for after publication so an old timer cannot race a still
// visible channel state.
func (s *Service) temporaryExpiryCleanup(base, after *realtime.StateVersion) func() {
	if s == nil || s.scheduler == nil || base == nil || after == nil {
		return nil
	}
	cancellations := make([]temporaryExpiryCancellation, 0)
	for _, channel := range base.Channels() {
		previous, scheduled := base.TemporaryExpiry(channel.ID)
		if !scheduled || previous.Generation == 0 || previous.Deadline == 0 {
			continue
		}
		current, currentScheduled := after.TemporaryExpiry(channel.ID)
		if currentScheduled && current == previous {
			continue
		}
		cancellations = append(cancellations, temporaryExpiryCancellation{channelID: channel.ID, generation: previous.Generation})
	}
	if len(cancellations) == 0 {
		return nil
	}
	return func() { s.cancelTemporaryExpiries(cancellations) }
}

// RestoreTemporarySchedules reconstructs generation-guarded initial-empty
// timers for persisted temporary channels after process startup.
func (s *Service) RestoreTemporarySchedules(ctx context.Context) error {
	version, err := s.currentVersion()
	if err != nil {
		return err
	}
	for _, channel := range version.Channels() {
		if !channel.Temporary {
			continue
		}
		completion, err := s.sequencer.Submit(ctx, realtime.PostCommitCommand{
			QueueBytes: 1,
			Acquire:    func(commandCtx context.Context) (func(), error) { return s.gate.Acquire(commandCtx) },
			Execute: func(_ context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
				candidate, err := s.state.BuildRuntimeCandidate()
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				schedule, err := candidate.ScheduleTemporaryExpiry(channel.ID, s.stores.Channels.Now()+30_000)
				if err != nil {
					return realtime.CommandOutput{}, err
				}
				if _, err := execution.Reserve(realtime.PublicationRequest{Candidate: candidate}); err != nil {
					return realtime.CommandOutput{}, err
				}
				if err := execution.MarkRuntimeReady(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: schedule}, nil
			},
		})
		if err != nil {
			return err
		}
		schedule, ok := completion.Value.(realtime.ExpirySchedule)
		if !ok {
			return ErrRealtimeUnavailable
		}
		s.scheduleTemporary(channel.ID, &schedule)
	}
	return nil
}

// temporaryExpiryReschedule carries a still-pending schedule and remaining
// store-clock delay when a monotonic timer fires before wall-clock deadline.
type temporaryExpiryReschedule struct {
	schedule realtime.ExpirySchedule
	delay    time.Duration
}

// ExpireTemporary deletes an initial-empty temporary channel only when its
// expected runtime generation/deadline still matches and no voice authority has
// joined it. Timer callers use the control reserve so normal command load cannot
// strand temporary resources past their grace period.
func (s *Service) ExpireTemporary(ctx context.Context, channelID int64, generation uint64, deadline int64) error {
	completion, err := s.sequencer.SubmitControl(ctx, realtime.PostCommitCommand{
		QueueBytes: 1,
		Acquire: func(commandCtx context.Context) (func(), error) {
			// ExpireTemporary only deletes empty temporary channels (zero active
			// voice members), so it never revokes any voice authority or stalls
			// unrelated voice channels' relay gates.
			return s.gate.Acquire(commandCtx)
		},
		Execute: func(commandCtx context.Context, _ int64, execution *realtime.CommandExecution) (realtime.CommandOutput, error) {
			version, err := s.currentVersion()
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			schedule, scheduled := version.TemporaryExpiry(channelID)
			channel, exists := version.Channel(channelID)
			if !scheduled || !exists || !channel.Temporary || schedule.Generation != generation || schedule.Deadline != deadline || activeChannelMembers(channelID, version) != 0 {
				return realtime.CommandOutput{}, execution.MarkNoop()
			}
			if now := s.stores.Channels.Now(); now < deadline {
				if err := execution.MarkNoop(); err != nil {
					return realtime.CommandOutput{}, err
				}
				return realtime.CommandOutput{Value: temporaryExpiryReschedule{
					schedule: schedule,
					delay:    time.Duration(deadline-now) * time.Millisecond,
				}}, nil
			}
			tx, err := s.stores.BeginTx(commandCtx)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			defer tx.Rollback()
			txStores := s.stores.WithTx(tx)
			beforeUsers := visibleChannelUsers(channelID, version, s.visibility)
			if err := txStores.Channels.Delete(commandCtx, channelID); err != nil {
				return realtime.CommandOutput{}, err
			}
			candidate, err := s.state.BuildPersistentCandidateFrom(commandCtx, txStores)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			events, err := channelDeletedEvents(channel, beforeUsers)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			events, err = appendModerationUpdatedEvent(events, realtime.Scope{Type: "channel", ID: channel.ID}, version, candidate, beforeUsers)
			if err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := s.executionReserve(execution, candidate, events, nil); err != nil {
				return realtime.CommandOutput{}, err
			}
			if _, err := execution.Commit(tx); err != nil {
				return realtime.CommandOutput{}, err
			}
			return realtime.CommandOutput{}, nil
		},
	})
	if err != nil {
		return err
	}
	if reschedule, ok := completion.Value.(temporaryExpiryReschedule); ok && s.scheduler != nil {
		s.scheduler.ScheduleAfter(realtime.DeadlineTask{
			Kind:       "temporary",
			ID:         channelID,
			Generation: reschedule.schedule.Generation,
			Deadline:   reschedule.schedule.Deadline,
		}, reschedule.delay)
	}
	return nil
}
