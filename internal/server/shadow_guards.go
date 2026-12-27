package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// Recorded traffic, disengagements and rules of Shadow Production. All of them
// are for operators of the app's tenant, and only its stewards can change them.

func (s *Server) registerShadowGuardRoutes() {
	s.mux.HandleFunc("GET /v1/shadow/traffic", shadowList(s, "traffic", s.shadow.Traffic))
	s.mux.HandleFunc("GET /v1/shadow/disengagements", shadowList(s, "disengagements", s.shadow.Disengagements))
	s.mux.HandleFunc("GET /v1/shadow/rules", shadowList(s, "rules", s.shadow.Rules))
	s.mux.HandleFunc("POST /v1/shadow/traffic", s.handleShadowTraffic)
	s.mux.HandleFunc("DELETE /v1/shadow/traffic/{id}", s.handleShadowTrafficDelete)
	s.mux.HandleFunc("POST /v1/shadow/disengagements", s.handleShadowDisengage)
	s.mux.HandleFunc("POST /v1/shadow/disengagements/{id}/rule", s.handleShadowRule)
	s.mux.HandleFunc("DELETE /v1/shadow/rules/{id}", s.handleShadowRuleRetire)
	s.registerRuleRoutes()
}

// shadowList serves GET ?app=<app>.
func shadowList[T any](s *Server, name string, list func(context.Context, shadow.Caller, string) ([]T, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.requireRole(w, r, RoleOperator)
		if !ok {
			return
		}
		out, err := list(r.Context(), s.shadowCaller(p), r.URL.Query().Get("app"))
		s.writeShadowValue(w, http.StatusOK, map[string]any{name: out}, err)
	}
}

func (s *Server) writeShadowValue(w http.ResponseWriter, status int, v any, err error) {
	if err != nil {
		s.writeShadow(w, 0, nil, err)
		return
	}
	writeJSON(w, status, v)
}

// shadowRequest authenticates an operator and reads the body strictly.
func (s *Server) shadowRequest(w http.ResponseWriter, r *http.Request, into any) (authPrincipal, bool) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return p, false
	}
	body, err := readBodyStrict(w, r, maxShadowBody)
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err == nil {
		err = dec.Decode(into)
	}
	if err != nil || dec.Decode(new(any)) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return p, false
	}
	return p, true
}

func (s *Server) handleShadowTraffic(w http.ResponseWriter, r *http.Request) {
	var req struct {
		App string `json:"app"`
		shadow.Exchange
	}
	p, ok := s.shadowRequest(w, r, &req)
	if !ok {
		return
	}
	item, err := s.shadow.RegisterTraffic(r.Context(), s.shadowCaller(p), req.App, req.Exchange)
	s.writeShadowValue(w, http.StatusCreated, item, err)
}

func (s *Server) handleShadowTrafficDelete(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	err := s.shadow.DeleteTraffic(r.Context(), s.shadowCaller(p), r.URL.Query().Get("app"), r.PathValue("id"))
	s.writeShadowValue(w, http.StatusOK, map[string]any{"deleted": r.PathValue("id")}, err)
}

func (s *Server) handleShadowDisengage(w http.ResponseWriter, r *http.Request) {
	var req shadow.DisengageRequest
	p, ok := s.shadowRequest(w, r, &req)
	if !ok {
		return
	}
	var ref *shadow.RunRef
	if req.RunID != "" {
		run, ok := s.loadVisibleRun(w, r, p, req.RunID)
		if !ok {
			return
		}
		if runTenant(*run) != s.boundTenant(p) { // an operator of every tenant sees more
			s.writeShadow(w, 0, nil, shadow.ErrNotFound)
			return
		}
		ref = s.shadowRunRef(run, p.Principal)
	}
	d, err := s.shadow.Disengage(r.Context(), s.shadowCaller(p), req, ref)
	s.writeShadowValue(w, http.StatusCreated, d, err)
}

func (s *Server) shadowRunRef(run *store.RunRecord, steward string) *shadow.RunRef {
	c := runCall(*run) // a rule compiled from the run is asked about the same call
	in := shadow.Intent{Target: c.Target, Method: c.Method, Path: c.Path, Query: c.Query, ContentType: c.ContentType, Body: c.Body, Key: run.IdempotencyKey}
	return &shadow.RunRef{Author: run.PrincipalID, Intent: in, Deny: func(ctx context.Context) error {
		if run.State != store.StateAwaitingApproval {
			return nil // too late to refuse, but still worth a record
		}
		if denied, err := s.denyRun(ctx, run, steward, "Approval denied by a steward"); !denied {
			return fmt.Errorf("%w: %v", shadow.ErrState, err)
		} else {
			return err
		}
	}}
}

func (s *Server) handleShadowRule(w http.ResponseWriter, r *http.Request) {
	var req shadow.RuleRequest
	p, ok := s.shadowRequest(w, r, &req)
	if !ok {
		return
	}
	rule, err := s.shadow.AddRule(r.Context(), s.shadowCaller(p), r.PathValue("id"), req)
	s.writeShadowValue(w, http.StatusCreated, rule, err)
}

func (s *Server) handleShadowRuleRetire(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleOperator)
	if !ok {
		return
	}
	rule, err := s.shadow.RetireRule(r.Context(), s.shadowCaller(p), r.PathValue("id"))
	s.writeShadowValue(w, http.StatusOK, rule, err)
}

// recordForShadow lets the apps of the caller's tenant record a read-only call
// to a target that they capture. The caller must forward with the returned
// writer and then call record, which only queues the answer: the caller of a
// production read never waits for the recording, nor learns that it failed.
func (s *Server) recordForShadow(w http.ResponseWriter, r *http.Request, p authPrincipal, target, upstream string, body []byte, mcp bool) (http.ResponseWriter, func()) {
	tenant := s.boundTenant(p)
	if s.shadow == nil || !s.shadow.Captures(tenant, target) {
		return w, func() {}
	}
	capture := &passthroughCapture{ResponseWriter: w, limit: shadow.MaxAnswer}
	return capture, func() {
		u, err := url.Parse(upstream)
		if err != nil || capture.overflow || capture.status == 0 {
			return
		}
		x := shadow.Exchange{Kind: "http", Method: r.Method, Path: u.EscapedPath(), Query: u.RawQuery, Headers: map[string]string{}, Body: string(body)}
		if x.Path == "" {
			x.Path = "/"
		}
		if mcp {
			x.Kind = "mcp"
		}
		for k := range r.Header {
			x.Headers[k] = r.Header.Get(k) // the manager keeps only a few harmless ones
		}
		x.Expect.Status = capture.status
		contentType, answer := w.Header().Get("Content-Type"), capture.body.Bytes()
		s.shadowCaptures.add(len(body)+len(answer), func(ctx context.Context) error {
			return s.shadow.Capture(ctx, tenant, p.Principal, target, x, contentType, answer)
		})
	}
}

const (
	maxQueuedCaptures     = 256
	maxQueuedCaptureBytes = 32 << 20
	captureLimit          = 5 * time.Second
)

// captureQueue records traffic in the background, one item at a time and in
// order. A full queue drops new items: a sample is worth less than a read.
// Its goroutine lives only while there is something to record.
type captureQueue struct {
	warnings io.Writer
	what     string // for warnings

	mu      sync.Mutex
	items   []capturedItem
	bytes   int
	running bool
	closed  bool
	added   int           // how many were ever queued
	done    int           // how many of those are finished
	moved   chan struct{} // closed when done grows, if somebody waits
	dropped int
	failed  bool

	lostItems int // failed to record
}

// lost counts what was not recorded.
func (q *captureQueue) lost() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.dropped + q.lostItems
}

type capturedItem struct {
	size int
	do   func(context.Context) error
}

// safely keeps a surprising answer from ending the server.
func (i capturedItem) safely(ctx context.Context) (err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()
	return i.do(ctx)
}

func (q *captureQueue) add(size int, do func(context.Context) error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed || len(q.items) >= maxQueuedCaptures || q.bytes+size > maxQueuedCaptureBytes {
		if q.dropped++; q.dropped == 1 {
			fmt.Fprintf(q.warnings, "seigo: the %s queue is full; some are not recorded (reported once)\n", q.what)
		}
		return
	}
	q.items, q.bytes, q.added = append(q.items, capturedItem{size, do}), q.bytes+size, q.added+1
	if !q.running {
		q.running = true
		go q.run()
	}
}

func (q *captureQueue) run() {
	for {
		q.mu.Lock()
		if len(q.items) == 0 {
			q.running, q.items = false, nil
			q.mu.Unlock()
			return
		}
		item := q.items[0]
		q.items[0], q.items = capturedItem{}, q.items[1:]
		q.mu.Unlock()

		ctx, cancel := context.WithTimeout(context.Background(), captureLimit)
		err := item.safely(ctx)
		cancel()

		q.mu.Lock()
		q.bytes, q.done = q.bytes-item.size, q.done+1
		if err != nil {
			q.lostItems++
		}
		if err != nil && !q.failed {
			q.failed = true
			fmt.Fprintf(q.warnings, "seigo: recording %s failed (reported once): %v\n", q.what, err)
		}
		if q.moved != nil {
			close(q.moved)
			q.moved = nil
		}
		q.mu.Unlock()
	}
}

// settle waits until everything that is queued now is recorded, or ctx ends.
func (q *captureQueue) settle(ctx context.Context) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for until := q.added; q.done < until; {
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
			return
		}
	}
}

// Drain records what is still queued and accepts nothing more. Call it after
// the last request and before the store is closed.
func (s *Server) Drain(ctx context.Context) {
	for _, q := range []*captureQueue{s.shadowCaptures, s.ruleCatches} {
		q.mu.Lock()
		q.closed = true
		q.mu.Unlock()
	}
	s.shadowCaptures.settle(ctx)
	s.ruleCatches.settle(ctx)
}
