package realtime

import (
	"context"
	"strconv"
	"sync"
	"time"
)

// DeadlineTask identifies one generation-guarded runtime deadline.
type DeadlineTask struct {
	Kind       string
	ID         int64
	Generation uint64
	Deadline   int64
}

// DeadlineScheduler owns replacement timers for persistent resources and pumps
// due tasks through one ordered worker goroutine. Funneling expired tasks
// through a single consumer prevents a burst of simultaneous expirations (for
// example thousands of mutes expiring on the same second) from spawning
// unbounded goroutines or overflowing the sequencer's control reserve.
type DeadlineScheduler struct {
	mu        sync.Mutex
	closed    bool
	timers    map[string]scheduledTimer
	due       map[string]DeadlineTask
	dueOrder  []string
	dueSignal chan struct{}
	stop      chan struct{}
	done      chan struct{}
	callback  func(DeadlineTask)
}

// scheduledTimer keeps the task associated with a timer so a callback can
// prove that it still owns the active slot before moving it to the due queue.
type scheduledTimer struct {
	task  DeadlineTask
	timer *time.Timer
}

// NewDeadlineScheduler creates a scheduler with one background pump that
// invokes callback in order as deadlines expire. A nil callback produces a nil
// scheduler.
func NewDeadlineScheduler(callback func(DeadlineTask)) *DeadlineScheduler {
	if callback == nil {
		return nil
	}
	scheduler := &DeadlineScheduler{
		timers:    make(map[string]scheduledTimer),
		due:       make(map[string]DeadlineTask),
		dueSignal: make(chan struct{}, 1),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
		callback:  callback,
	}
	go scheduler.run()
	return scheduler
}

// Schedule replaces the active timer for task's kind and ID when task is newer
// than the currently active or queued task. Generation validation still belongs
// to the callback command because an already-running old callback cannot be
// synchronously cancelled without blocking publication or shutdown.
func (s *DeadlineScheduler) Schedule(task DeadlineTask) {
	if s == nil || task.Kind == "" || task.ID <= 0 || task.Generation == 0 || task.Deadline <= 0 {
		return
	}
	s.ScheduleAfter(task, time.Until(time.UnixMilli(task.Deadline)))
}

// ScheduleAfter replaces the active timer for task's kind and ID using an
// explicit relative delay. Expiry commands use it to re-arm a task when the
// monotonic timer fires before the store's wall clock reaches task.Deadline.
func (s *DeadlineScheduler) ScheduleAfter(task DeadlineTask, delay time.Duration) {
	if s == nil || task.Kind == "" || task.ID <= 0 || task.Generation == 0 || task.Deadline <= 0 {
		return
	}
	if delay < 0 {
		delay = 0
	}
	key := deadlineTaskKey(task.Kind, task.ID)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	if active, ok := s.timers[key]; ok {
		if task.Generation <= active.task.Generation {
			s.mu.Unlock()
			return
		}
		active.timer.Stop()
	}
	if queued, ok := s.due[key]; ok {
		if task.Generation <= queued.Generation {
			s.mu.Unlock()
			return
		}
		delete(s.due, key)
	}
	timer := time.AfterFunc(delay, func() {
		s.mu.Lock()
		active, ok := s.timers[key]
		if s.closed || !ok || active.task != task {
			s.mu.Unlock()
			return
		}
		delete(s.timers, key)
		if _, alreadyDue := s.due[key]; !alreadyDue {
			s.dueOrder = append(s.dueOrder, key)
		}
		s.due[key] = task
		s.mu.Unlock()
		select {
		case s.dueSignal <- struct{}{}:
		default:
		}
	})
	s.timers[key] = scheduledTimer{task: task, timer: timer}
	s.mu.Unlock()
}

// Cancel stops the pending timer or queued due task for kind and ID when its
// generation is not newer than generation.
func (s *DeadlineScheduler) Cancel(kind string, id int64, generation uint64) {
	if s == nil || kind == "" || id <= 0 || generation == 0 {
		return
	}
	key := deadlineTaskKey(kind, id)
	s.mu.Lock()
	if active, ok := s.timers[key]; ok && active.task.Generation <= generation {
		active.timer.Stop()
		delete(s.timers, key)
	}
	if queued, ok := s.due[key]; ok && queued.Generation <= generation {
		delete(s.due, key)
	}
	s.mu.Unlock()
}

// Close stops later timer admission, cancels pending timers and unstarted due
// tasks, and waits for any in-flight callback to finish until ctx expires.
func (s *DeadlineScheduler) Close(ctx context.Context) error {
	if s == nil || ctx == nil {
		return nil
	}
	s.mu.Lock()
	if !s.closed {
		s.closed = true
		for key, active := range s.timers {
			active.timer.Stop()
			delete(s.timers, key)
		}
		clear(s.due)
		s.dueOrder = nil
		close(s.stop)
	}
	s.mu.Unlock()
	select {
	case <-s.done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// run sequentially dispatches expired tasks from s.due until Close stops it.
func (s *DeadlineScheduler) run() {
	defer close(s.done)
	for {
		select {
		case <-s.dueSignal:
		case <-s.stop:
			return
		}
		for {
			task, ok := s.popDue()
			if !ok {
				break
			}
			s.callback(task)
		}
	}
}

// popDue removes and returns the next uncancelled due task unless closed.
func (s *DeadlineScheduler) popDue() (DeadlineTask, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return DeadlineTask{}, false
	}
	for len(s.dueOrder) > 0 {
		key := s.dueOrder[0]
		s.dueOrder = s.dueOrder[1:]
		task, ok := s.due[key]
		if !ok {
			continue
		}
		delete(s.due, key)
		if len(s.dueOrder) == 0 {
			s.dueOrder = nil
		}
		return task, true
	}
	s.dueOrder = nil
	return DeadlineTask{}, false
}

// deadlineTaskKey returns one active timer slot key.
func deadlineTaskKey(kind string, id int64) string { return kind + ":" + strconv.FormatInt(id, 10) }
