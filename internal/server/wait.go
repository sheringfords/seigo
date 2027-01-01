package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/notify"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	waitDefault = 30 * time.Second
	// waitMost is below the time after which common proxies cut off a silent request.
	waitMost = 55 * time.Second
	// retireBatches bounds what one sweep does after a new incarnation.
	retireBatches = 25
)

// waitTimeout reads the parameters of GET /v1/runs/{id}/wait.
func waitTimeout(raw string) (time.Duration, error) {
	params, err := url.ParseQuery(raw)
	if err != nil {
		return 0, errors.New("the query string cannot be read")
	}
	wait := waitDefault
	for name, values := range params {
		if name != "timeout" || len(values) != 1 {
			return 0, errors.New("the only parameter is timeout, once")
		}
		if wait, err = time.ParseDuration(values[0]); err != nil || wait < 0 || wait > waitMost {
			return 0, errors.New("the timeout is a duration from 0s to " + waitMost.String())
		}
	}
	return wait, nil
}

// movesByItself is false for a state in which a run stays unless its caller acts.
func movesByItself(state string) bool {
	return !store.IsTerminal(state) && state != store.StateRetryableConflict
}

// handleWaitRun answers like GET /v1/runs/{id}, but only once the run has settled or
// the time is over. It changes nothing about the run.
func (s *Server) handleWaitRun(w http.ResponseWriter, r *http.Request) {
	principal, run, ok := s.runToShow(w, r)
	if !ok {
		return
	}
	timeout, err := waitTimeout(r.URL.RawQuery)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if movesByItself(run.State) && timeout > 0 {
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + 10*time.Second))
		if err := s.waitForRun(r.Context(), run.ID, timeout); err != nil {
			if r.Context().Err() != nil {
				return // nobody is there to read an answer
			}
			if errors.Is(err, errOverloaded) {
				writeOverloaded(w)
				return
			}
			s.internalError(w, "wait for the run", err, nil)
			return
		}
		// Read again, with all the checks: they can come out differently by now.
		if principal, run, ok = s.runToShow(w, r); !ok {
			return
		}
	}
	s.showRun(w, r, principal, run, map[string]any{"settled": store.IsTerminal(run.State)})
}

// waitForRun returns when the run stays as it is, the time is over, the server stops
// or ctx ends.
func (s *Server) waitForRun(ctx context.Context, id string, timeout time.Duration) error {
	late := time.NewTimer(timeout)
	defer late.Stop()
	// The order matters. The waiter is there before the state is read, so a change is
	// either in that state or wakes it.
	w := s.waits.join(id)
	if w == nil {
		return errOverloaded
	}
	defer s.waits.leave(w)
	state, err := s.store.RegisterAwakeable(ctx, store.Awakeable{RunID: id, Now: s.nowUTC()})
	for {
		if errors.Is(err, store.ErrNotFound) {
			return nil // the caller hears that when the run is read again
		}
		if err != nil {
			return err
		}
		if !movesByItself(state) {
			return nil
		}
		s.waits.saw(w, state)
		select {
		case <-w.wake:
		case <-late.C:
			return nil
		case <-s.stopping:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
		var states map[string]string
		if states, err = s.store.RunStates(ctx, []string{id}); err == nil && states[id] == "" {
			err = store.ErrNotFound
		} else {
			state = states[id]
		}
	}
}

// readCallback reads X-Seigo-Callback-URL of a call that may get a run. It writes the
// refusal, and nothing was stored or sent by then.
func (p *proxySurface) readCallback() bool {
	values := p.r.Header.Values(protocol.HeaderCallbackURL)
	if len(values) == 0 {
		return true
	}
	err := errors.New("the header is there more than once")
	if len(values) == 1 {
		err = p.s.cfg.AllowsCallback(values[0])
	}
	if err == nil && p.s.callbacks == nil {
		err = errors.New("this server cannot sign callbacks")
	}
	if err != nil {
		writeJSON(p.w, http.StatusBadRequest, map[string]any{"error": feedback.CodeInvalidCallback, "detail": err.Error()})
		return false
	}
	p.callback = values[0]
	return true
}

// tellCallers ends the awakeables of older incarnations and sends the callbacks that
// are due.
func (s *Server) tellCallers(ctx context.Context) error {
	rel, ok := s.store.(store.RelationalStore)
	if !ok || s.callbacks == nil {
		return nil
	}
	retire, send, err := rel.AwakeableWork(ctx, s.now())
	if err != nil {
		return err
	}
	for n := 0; retire && n < retireBatches && err == nil; n++ {
		var gone int
		gone, err = rel.RetireAwakeables(ctx, s.now())
		retire, send = gone > 0, send || gone > 0
	}
	if send {
		// Failures of receivers are in the outbox, and the next sweep goes on.
		if _, err := notify.DrainCallbacks(ctx, rel, s.callbacks, s.now(), s.undelivered); err != nil && !errors.Is(err, context.DeadlineExceeded) {
			s.log.Warn("the callbacks that are due were not all sent; the next sweep goes on", "error", err)
		}
	}
	return err
}
