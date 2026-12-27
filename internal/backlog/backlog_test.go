package backlog

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// stuck is a terminal that does not read until it is told to.
type stuck struct {
	release chan struct{}
	text    chan string
}

func newStuck() *stuck { return &stuck{make(chan struct{}), make(chan string, 8)} }

func (s *stuck) Write(p []byte) (int, error) {
	<-s.release
	s.text <- string(p)
	return len(p), nil
}

// soon fails the test if f does not return.
func soon(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(20 * time.Second):
		t.Fatal(what + " waited")
	}
}

func expired() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestStuckWarningsHoldUpNobody(t *testing.T) {
	w := newStuck()
	q := &Queue{Warnings: w, What: "test"}
	hold := make(chan struct{})
	started := make(chan struct{})
	q.Add(0, func(context.Context) error { close(started); <-hold; return errors.New("disk full") })
	<-started
	var ran atomic.Int32
	job := func(context.Context) error { ran.Add(1); return nil }
	soon(t, "a caller", func() {
		for range MaxItems + 3 {
			q.Add(0, job)
		}
	})
	if q.Waiting() != MaxItems || q.Lost() != 3 {
		t.Fatalf("%d wait, %d lost", q.Waiting(), q.Lost())
	}
	// A failure is reported too, and the jobs behind it go on.
	close(hold)
	soon(t, "a job", func() {
		for ran.Load() != MaxItems {
			time.Sleep(time.Millisecond)
		}
	})
	if q.Settle(expired()) {
		t.Error("settled, although no warning is out")
	}
	close(w.release)
	if !q.Settle(t.Context()) || q.Lost() != 4 {
		t.Errorf("%d lost", q.Lost())
	}
	if text := <-w.text + <-w.text; len(w.text) != 0 || !strings.Contains(text, "queue is full") || !strings.Contains(text, "disk full") {
		t.Errorf("%q", text)
	}
}

func TestFlushGivesUp(t *testing.T) {
	q := &Queue{What: "test"}
	started := make(chan struct{})
	q.Add(0, func(ctx context.Context) error { close(started); <-ctx.Done(); return ctx.Err() })
	<-started
	var ran atomic.Int32
	job := func(context.Context) error { ran.Add(1); return nil }
	q.Add(1, job)
	q.Add(1, job)
	soon(t, "Flush", func() { q.Flush(expired()) })
	if q.Lost() != 3 || q.Waiting() != 0 {
		t.Fatalf("%d lost, %d wait", q.Lost(), q.Waiting())
	}
	// Unless it was stopped, it goes on afterwards.
	q.Add(1, job)
	q.Flush(t.Context())
	if ran.Load() != 1 || q.Lost() != 3 {
		t.Fatalf("%d ran, %d lost", ran.Load(), q.Lost())
	}
	q.Stop()
	q.Add(1, job)
	if q.Flush(t.Context()); ran.Load() != 1 || q.Lost() != 4 {
		t.Fatalf("after Stop: %d ran, %d lost", ran.Load(), q.Lost())
	}
	q.Add(0, func(context.Context) error { return nil })
}

func TestPanicIsAFailure(t *testing.T) {
	q := &Queue{What: "test"}
	q.Add(0, func(context.Context) error { panic("surprise") })
	if !q.Settle(t.Context()) || q.Lost() != 1 {
		t.Fatal(q.Lost())
	}
}
