// Package backlog does small jobs, such as counting and recording, behind the
// calls that cause them. A call never waits for a job, for the store that a job
// writes to, or for the terminal that hears about a failure.
package backlog

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

const (
	// MaxItems and MaxBytes bound what waits. A full queue drops new jobs: a
	// record is worth less than the call.
	MaxItems = 256
	MaxBytes = 32 << 20
	jobLimit = 5 * time.Second
)

// Queue does jobs one at a time and in order. Its goroutine lives only while
// there is something to do. Set the exported fields before the first Add.
type Queue struct {
	Warnings io.Writer // may be nil
	What     string    // what the jobs record, for warnings

	mu      sync.Mutex
	items   []job
	bytes   int
	running bool
	stopped bool
	added   int                // how many were ever queued
	done    int                // how many of those are finished or given up
	round   int                // grows when Flush gives up what is left
	abort   context.CancelFunc // ends the job that runs now
	writing int                // warnings on their way
	moved   chan struct{}      // closed when done grows or a warning is out, if somebody waits
	dropped int
	failed  int
}

type job struct {
	size int
	do   func(context.Context) error
}

// safely keeps a surprising answer from ending the process.
func (j job) safely(ctx context.Context) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return j.do(ctx)
}

// Add queues a job that holds size bytes, or drops it.
func (q *Queue) Add(size int, do func(context.Context) error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.stopped || len(q.items) >= MaxItems || q.bytes+size > MaxBytes {
		if q.dropped++; q.dropped == 1 {
			q.warn(fmt.Sprintf("seigo: the %s queue is full; some are not recorded (reported once)\n", q.What))
		}
		return
	}
	q.items, q.bytes, q.added = append(q.items, job{size, do}), q.bytes+size, q.added+1
	if !q.running {
		q.running = true
		go q.run()
	}
}

// warn writes in a goroutine of its own: neither the caller of Add, nor the
// jobs, nor whoever wants the lock waits for a terminal that does not read. At
// most two are ever started. The caller holds the lock.
func (q *Queue) warn(text string) {
	if q.Warnings == nil {
		return
	}
	q.writing++
	go func() {
		_, _ = io.WriteString(q.Warnings, text)
		q.mu.Lock()
		defer q.mu.Unlock()
		q.writing--
		q.wake()
	}()
}

// wake tells those who wait to look again. The caller holds the lock.
func (q *Queue) wake() {
	if q.moved != nil {
		close(q.moved)
		q.moved = nil
	}
}

func (q *Queue) run() {
	for {
		q.mu.Lock()
		if len(q.items) == 0 {
			q.running, q.items = false, nil
			q.mu.Unlock()
			return
		}
		item, round := q.items[0], q.round
		q.items[0], q.items = job{}, q.items[1:]
		ctx, cancel := context.WithTimeout(context.Background(), jobLimit)
		q.abort = cancel
		q.mu.Unlock()

		err := item.safely(ctx)
		cancel()

		q.mu.Lock()
		if q.round == round { // else Flush has counted it as lost
			q.bytes, q.done = q.bytes-item.size, q.done+1
			if err != nil {
				if q.failed++; q.failed == 1 {
					q.warn(fmt.Sprintf("seigo: recording %s failed (reported once): %v\n", q.What, err))
				}
			}
			q.wake()
		}
		q.mu.Unlock()
	}
}

// Settle waits until everything that is queued now is done and every warning is
// written, or ctx ends. It reports whether it is.
func (q *Queue) Settle(ctx context.Context) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	for until := q.added; q.done < until || q.writing > 0; {
		if q.moved == nil {
			q.moved = make(chan struct{})
		}
		moved := q.moved
		q.mu.Unlock()
		select {
		case <-moved:
		case <-ctx.Done():
		}
		q.mu.Lock()
		if ctx.Err() != nil {
			return q.done >= until && q.writing == 0
		}
	}
	return true
}

// Stop makes Add drop everything from now on.
func (q *Queue) Stop() {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.stopped = true
}

// Flush does what is queued until ctx ends, and gives up the rest, which then
// counts as lost. Call it before the store is closed.
func (q *Queue) Flush(ctx context.Context) {
	if q.Settle(ctx) {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if left := q.added - q.done; left > 0 {
		q.dropped, q.done = q.dropped+left, q.added
		q.items, q.bytes = nil, 0
		q.round++
		if q.abort != nil {
			q.abort()
		}
		q.wake()
	}
}

// Waiting is how many jobs have not started.
func (q *Queue) Waiting() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

// Lost is how many jobs were dropped, given up or failed.
func (q *Queue) Lost() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped + q.failed
}
