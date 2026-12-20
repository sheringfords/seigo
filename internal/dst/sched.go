package dst

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"
)

// ErrStepLimit is returned by Scheduler.Run when tasks did not finish within
// the step budget (livelock, or a task blocked outside the scheduler).
var ErrStepLimit = errors.New("dst: scheduler step limit exceeded")

// ErrTaskPanic wraps a panic raised inside a scheduled task.
var ErrTaskPanic = errors.New("dst: scheduled task panicked")

type taskState uint8

const (
	taskRunnable taskState = iota
	taskSleeping
	taskDone
)

type taskEvent struct {
	t     *Task
	state taskState
	wake  time.Time
	err   error
}

// Task is one cooperatively scheduled simulated goroutine (a lease renewer, a
// dispatcher, a client retry loop). Exactly one task runs at a time; control
// changes hands only at Yield or Sleep, at points chosen by the seeded
// Scheduler, so interleavings are both adversarial and reproducible.
//
// A task must not block on anything the scheduler cannot see (real mutexes
// held across Yield, channels, wall-clock timers); use SimMutex and Sleep.
type Task struct {
	name   string
	id     int
	s      *Scheduler
	resume chan struct{}
	state  taskState
	wake   time.Time
}

// Name returns the task name.
func (t *Task) Name() string { return t.name }

// Yield hands control back to the scheduler, which may run any other
// runnable task before resuming this one.
func (t *Task) Yield() {
	t.s.events <- taskEvent{t: t, state: taskRunnable}
	<-t.resume
}

// Sleep suspends the task for d of virtual time. When no task is runnable,
// the scheduler advances the SimClock to the earliest wake-up.
func (t *Task) Sleep(d time.Duration) {
	if d <= 0 {
		t.Yield()
		return
	}
	t.s.events <- taskEvent{t: t, state: taskSleeping, wake: t.s.clock.Now().Add(d)}
	<-t.resume
}

// Go spawns a child task from inside a running task.
func (t *Task) Go(name string, fn func(*Task)) { t.s.Go(name, fn) }

// Scheduler is a deterministic cooperative scheduler driven by a SimRNG.
type Scheduler struct {
	rng    *SimRNG
	clock  *SimClock
	events chan taskEvent

	mu      sync.Mutex
	tasks   []*Task
	pending []*Task // spawned but not yet started
	trace   []string
	errs    []error
}

// NewScheduler returns a scheduler whose interleaving choices derive from
// seed. clock may be nil (a fresh SimClock is created).
func NewScheduler(seed uint64, clock *SimClock) *Scheduler {
	if clock == nil {
		clock = NewSimClock(time.Time{})
	}
	return &Scheduler{rng: NewSimRNG(seed).Fork("dst.scheduler"), clock: clock, events: make(chan taskEvent)}
}

// Clock returns the scheduler's virtual clock.
func (s *Scheduler) Clock() *SimClock { return s.clock }

// Go registers a task. It may be called before Run or from a running task.
func (s *Scheduler) Go(name string, fn func(*Task)) {
	s.mu.Lock()
	t := &Task{name: name, id: len(s.tasks) + len(s.pending), s: s, resume: make(chan struct{})}
	s.pending = append(s.pending, t)
	s.mu.Unlock()
	go func() {
		<-t.resume
		var err error
		func() {
			defer func() {
				if r := recover(); r != nil {
					err = fmt.Errorf("%w: task %q: %v", ErrTaskPanic, t.name, r)
				}
			}()
			fn(t)
		}()
		s.events <- taskEvent{t: t, state: taskDone, err: err}
	}()
}

// Run executes tasks until all are done, choosing the next runnable task
// uniformly at random from the seeded stream at every step. It returns the
// first task panic, or ErrStepLimit after maxSteps scheduling steps.
func (s *Scheduler) Run(maxSteps int) error {
	for step := 0; ; step++ {
		s.mu.Lock()
		s.tasks = append(s.tasks, s.pending...)
		s.pending = nil
		var runnable []*Task
		var sleepers []*Task
		for _, t := range s.tasks {
			switch t.state {
			case taskRunnable:
				runnable = append(runnable, t)
			case taskSleeping:
				sleepers = append(sleepers, t)
			}
		}
		s.mu.Unlock()

		if len(runnable) == 0 {
			if len(sleepers) == 0 {
				return errors.Join(s.errs...)
			}
			wake := sleepers[0].wake
			for _, t := range sleepers[1:] {
				if t.wake.Before(wake) {
					wake = t.wake
				}
			}
			s.clock.AdvanceTo(wake)
			for _, t := range sleepers {
				if !t.wake.After(wake) {
					t.state = taskRunnable
				}
			}
			continue
		}
		if step >= maxSteps {
			return fmt.Errorf("%w (%d steps)", ErrStepLimit, maxSteps)
		}
		t := runnable[s.rng.Intn(len(runnable))]
		s.mu.Lock()
		s.trace = append(s.trace, t.name)
		s.mu.Unlock()
		t.resume <- struct{}{}
		ev := <-s.events
		ev.t.state, ev.t.wake = ev.state, ev.wake
		if ev.err != nil {
			s.errs = append(s.errs, ev.err)
		}
	}
}

// Trace returns the sequence of task names in the order they were resumed.
func (s *Scheduler) Trace() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.trace)
}

// TraceHash returns the hex SHA-256 of the interleaving.
func (s *Scheduler) TraceHash() string {
	sum := sha256.Sum256([]byte(strings.Join(s.Trace(), "\n")))
	return hex.EncodeToString(sum[:])
}

// SimMutex is a scheduler-aware mutex: Lock yields instead of blocking.
type SimMutex struct{ held bool }

// Lock acquires m, yielding to other tasks while it is held.
func (m *SimMutex) Lock(t *Task) {
	for m.held {
		t.Yield()
	}
	m.held = true
}

// Unlock releases m.
func (m *SimMutex) Unlock() { m.held = false }
