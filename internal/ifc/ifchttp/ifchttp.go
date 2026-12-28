// Package ifchttp holds back an HTTP answer until its taint is stored. It is
// apart from package ifc so that information-flow control does not link net/http.
package ifchttp

import (
	"context"
	"errors"
	"net/http"
	"sync"
)

// ErrTaintNotPersisted is returned by writes after taint persistence failed.
var ErrTaintNotPersisted = errors.New("ifc: response withheld because taint could not be persisted")

// PersistBeforeStream is an http.ResponseWriter that runs persist exactly
// once before the first status line, body byte or flush reaches the client.
// If persist fails, the agent never sees the (tainted) response: a 503 is
// sent instead and every later write fails with ErrTaintNotPersisted. This
// closes the window where an agent could act on data whose taint was not yet
// durable.
type PersistBeforeStream struct {
	w       http.ResponseWriter
	ctx     context.Context
	persist func(context.Context) error
	once    sync.Once
	err     error
}

// NewPersistBeforeStream wraps w. persist is typically
// ifc.Tracker.PersistOutputFunc or ifc.Tracker.PersistObservationFunc.
func NewPersistBeforeStream(ctx context.Context, w http.ResponseWriter, persist func(context.Context) error) *PersistBeforeStream {
	return &PersistBeforeStream{w: w, ctx: ctx, persist: persist}
}

func (p *PersistBeforeStream) ensure() error {
	p.once.Do(func() {
		if err := p.persist(p.ctx); err != nil {
			p.err = errors.Join(ErrTaintNotPersisted, err)
			h := p.w.Header()
			for k := range h {
				delete(h, k)
			}
			h.Set("Content-Type", "application/json")
			p.w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = p.w.Write([]byte(`{"error":"ifc_taint_persist_failed"}`))
		}
	})
	return p.err
}

// Header returns the underlying header map.
func (p *PersistBeforeStream) Header() http.Header { return p.w.Header() }

// WriteHeader persists taint, then forwards the status code.
func (p *PersistBeforeStream) WriteHeader(code int) {
	if p.ensure() != nil {
		return
	}
	p.w.WriteHeader(code)
}

// Write persists taint, then forwards b.
func (p *PersistBeforeStream) Write(b []byte) (int, error) {
	if err := p.ensure(); err != nil {
		return 0, err
	}
	return p.w.Write(b)
}

// Flush persists taint, then flushes the underlying writer if it can.
func (p *PersistBeforeStream) Flush() {
	if p.ensure() != nil {
		return
	}
	if f, ok := p.w.(http.Flusher); ok {
		f.Flush()
	}
}

// Persist forces persistence now (for handlers that want to fail early).
func (p *PersistBeforeStream) Persist() error { return p.ensure() }

// Err reports the persistence error, if any.
func (p *PersistBeforeStream) Err() error { return p.err }

// Unwrap exposes the underlying writer to http.ResponseController.
func (p *PersistBeforeStream) Unwrap() http.ResponseWriter { return p.w }
