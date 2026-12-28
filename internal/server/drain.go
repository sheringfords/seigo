package server

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"time"
)

// How a server stops. Drain and Shutdown never wait longer than their budget and
// these three together. What is still open then is a run that is DISPATCHED: the
// next server finds it by its lease and reports it UNCERTAIN.
const (
	// settleTime is for the requests whose calls were cut off. The store gets 5
	// seconds for the outcome of a call (settleTime of package effectkernel).
	settleTime = 6 * time.Second
	// recordTime is for the records that wait in the queues.
	recordTime = 2 * time.Second
	// closeTime is for the last bytes of the answers.
	closeTime = time.Second
)

// inFlight counts the work that needs the store. A sync.WaitGroup cannot do
// this: its Add must not race with a Wait that sees zero, and new requests
// arrive until the last moment.
type inFlight struct {
	mu     sync.Mutex
	n      int
	closed bool
	idle   chan struct{} // closed when n is 0, if somebody waits
}

// enter counts one more, unless the server is stopping.
func (f *inFlight) enter() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return false
	}
	f.n++
	return true
}

func (f *inFlight) leave() {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.n--; f.n == 0 && f.idle != nil {
		close(f.idle)
		f.idle = nil
	}
}

// close lets nothing more in. It reports whether that is new.
func (f *inFlight) close() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	was := f.closed
	f.closed = true
	return !was
}

// wait returns how many are left when all are done or ctx ends.
func (f *inFlight) wait(ctx context.Context) int {
	f.mu.Lock()
	if f.n == 0 {
		f.mu.Unlock()
		return 0
	}
	if f.idle == nil {
		f.idle = make(chan struct{})
	}
	idle := f.idle
	f.mu.Unlock()
	select {
	case <-idle:
		return 0
	case <-ctx.Done():
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.n
}

// detached returns a context for work that a caller cannot stop by hanging up,
// and that ends when a stopping server runs out of time.
func (s *Server) detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return s.untilCut(context.WithoutCancel(ctx))
}

// untilCut returns a context that also ends when a stopping server runs out of
// time.
func (s *Server) untilCut(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(s.cut, cancel)
	return ctx, func() { stop(); cancel() }
}

// stopAccepting refuses new requests and sweeps, and ends the event streams.
func (s *Server) stopAccepting() {
	if s.active.close() {
		close(s.stopping)
		s.concurrency.StopQueue() // whoever waits for a lock has sent nothing yet
	}
}

// Drain stops the server's work before the store is closed. New requests get a
// 503. The requests in flight have until ctx ends. Then their calls are cut off
// and each is recorded as UNCERTAIN, for which there is a fixed time as well. At
// last the queues are written. Drain returns an error if a request is still at
// work after all of this.
func (s *Server) Drain(ctx context.Context) error { return s.drain(ctx, func() {}) }

func (s *Server) drain(ctx context.Context, hangUp func()) error {
	s.stopAccepting()
	left := s.active.wait(ctx)
	if left > 0 {
		s.cutOff()
		settle, cancel := context.WithTimeout(context.Background(), settleTime)
		left = s.active.wait(settle)
		cancel()
	}
	if left > 0 {
		// Settled, but the caller does not read the answer.
		hangUp()
		last, cancel := context.WithTimeout(context.Background(), closeTime)
		left = s.active.wait(last)
		cancel()
	}
	s.readClient.CloseIdleConnections()
	s.shadowCaptures.Stop()
	s.ruleCatches.Stop()
	record, cancel := context.WithTimeout(context.Background(), recordTime)
	defer cancel()
	s.shadowCaptures.Flush(record)
	s.ruleCatches.Flush(record)
	if left > 0 {
		return fmt.Errorf("%d requests did not end in time; the next start settles what they left", left)
	}
	return nil
}

// Shutdown drains s and closes h, which serves it. The requests in flight have
// budget to end by themselves.
func (s *Server) Shutdown(h *http.Server, budget time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	s.stopAccepting() // first: the event streams would keep h open
	closing, giveUp := context.WithCancel(context.Background())
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		_ = h.Shutdown(closing) // closes the listener at once, and then waits
	}()
	err := s.drain(ctx, func() { _ = h.Close() })
	// The last answers may not be written yet.
	last := time.AfterFunc(closeTime, giveUp)
	<-closed
	last.Stop()
	giveUp()
	_ = h.Close()
	return err
}
