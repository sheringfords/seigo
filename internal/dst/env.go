package dst

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

// DeliveredRequest is a request exactly as the simulated target received it.
type DeliveredRequest struct {
	Seq        uint64
	Method     string
	URL        string
	Header     http.Header
	Body       []byte
	AtUnixNano int64
	Late       bool // delivered after the caller already gave up (FaultNetDelay)
}

// SimTransport is a deterministic http.RoundTripper that delivers requests
// in-process to Handler, applying FaultInjector network decisions:
//
//   - net_drop:              not delivered; caller gets ErrNetworkDrop
//   - net_5xx:               not delivered; caller gets a synthesized 5xx
//   - net_timeout:           delivered now; caller gets ErrNetworkTimeout
//   - net_delayed_delivery:  caller gets ErrNetworkTimeout now; the request
//     is delivered DelayedDelivery later (when the SimClock reaches it, or
//     on FlushDelayed), possibly after the caller retried
//
// Every delivered request's bytes are captured for oracles.
type SimTransport struct {
	Handler http.Handler
	Faults  *FaultInjector
	Clock   Clock

	mu        sync.Mutex
	delivered []DeliveredRequest
	delayed   []func()
	seq       uint64
}

var _ http.RoundTripper = (*SimTransport)(nil)

func (t *SimTransport) now() int64 {
	if t.Clock == nil {
		return 0
	}
	return t.Clock.Now().UnixNano()
}

func (t *SimTransport) deliver(method, url string, h http.Header, body []byte, late bool) *httptest.ResponseRecorder {
	t.mu.Lock()
	t.seq++
	t.delivered = append(t.delivered, DeliveredRequest{Seq: t.seq, Method: method, URL: url, Header: h.Clone(), Body: slices.Clone(body), AtUnixNano: t.now(), Late: late})
	t.mu.Unlock()
	req := httptest.NewRequest(method, url, bytes.NewReader(body))
	req.Header = h.Clone()
	rec := httptest.NewRecorder()
	t.Handler.ServeHTTP(rec, req)
	return rec
}

// RoundTrip implements http.RoundTripper.
func (t *SimTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	var body []byte
	if req.Body != nil {
		b, err := io.ReadAll(req.Body)
		_ = req.Body.Close()
		if err != nil {
			return nil, err
		}
		body = b
	}
	method, url, h := req.Method, req.URL.String(), req.Header.Clone()
	nf := NetworkFault{Kind: FaultNone}
	if t.Faults != nil {
		nf = t.Faults.Network(method, req.URL.Path)
	}
	switch nf.Kind {
	case FaultNetDrop:
		return nil, ErrNetworkDrop
	case FaultNet5xx:
		return &http.Response{
			StatusCode: nf.Status, Status: fmt.Sprintf("%d %s", nf.Status, http.StatusText(nf.Status)),
			Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: http.Header{},
			Body: io.NopCloser(bytes.NewReader(nil)), Request: req,
		}, nil
	case FaultNetDelay:
		deliverLate := func() { t.deliver(method, url, h, body, true) }
		if sc, ok := t.Clock.(*SimClock); ok {
			sc.AfterFunc(nf.Delay, deliverLate)
		} else {
			t.mu.Lock()
			t.delayed = append(t.delayed, deliverLate)
			t.mu.Unlock()
		}
		return nil, ErrNetworkTimeout
	}
	rec := t.deliver(method, url, h, body, false)
	if nf.Kind == FaultNetTimeout {
		return nil, ErrNetworkTimeout
	}
	resp := rec.Result()
	resp.Request = req
	return resp, nil
}

// FlushDelayed delivers every queued late request (for non-SimClock clocks).
func (t *SimTransport) FlushDelayed() {
	t.mu.Lock()
	q := t.delayed
	t.delayed = nil
	t.mu.Unlock()
	for _, fn := range q {
		fn()
	}
}

// Delivered returns every request the target received, in delivery order.
func (t *SimTransport) Delivered() []DeliveredRequest {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]DeliveredRequest, len(t.delivered))
	for i, d := range t.delivered {
		d.Header = d.Header.Clone()
		d.Body = slices.Clone(d.Body)
		out[i] = d
	}
	return out
}

// ErrRedirectRefused is returned when a simulated client is redirected.
var ErrRedirectRefused = errors.New("dst: redirects are refused")

// NewSimHTTPClient returns an http.Client over t that never follows
// redirects and never consults wall-clock timeouts.
func NewSimHTTPClient(t *SimTransport) *http.Client {
	return &http.Client{
		Transport:     t,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirectRefused },
	}
}

// ExecRequest describes a subprocess invocation.
type ExecRequest struct {
	Name  string
	Args  []string
	Env   []string
	Stdin []byte
}

// ExecResult is a subprocess outcome.
type ExecResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// Executor runs subprocesses; production code uses an os/exec
// implementation, simulations use SimExecutor.
type Executor interface {
	Run(ctx context.Context, req ExecRequest) (ExecResult, error)
}

// ErrExecKilled is returned when a simulated subprocess is killed.
var ErrExecKilled = errors.New("dst: subprocess killed")

// SimExecutor runs Handler deterministically in-process. An exec_crash fault
// kills the process before (no effect) or after (effect happened, result
// lost) Handler runs.
type SimExecutor struct {
	Handler func(ExecRequest) ExecResult
	Faults  *FaultInjector

	mu  sync.Mutex
	ran []ExecRequest
}

var _ Executor = (*SimExecutor)(nil)

// Run implements Executor.
func (e *SimExecutor) Run(ctx context.Context, req ExecRequest) (ExecResult, error) {
	if err := ctx.Err(); err != nil {
		return ExecResult{}, err
	}
	f := ExecFault{Kind: FaultNone}
	if e.Faults != nil {
		f = e.Faults.Exec(req.Name)
	}
	if f.Kind == FaultExecCrash && f.Phase == PhaseBefore {
		return ExecResult{ExitCode: -1}, ErrExecKilled
	}
	e.mu.Lock()
	e.ran = append(e.ran, ExecRequest{Name: req.Name, Args: slices.Clone(req.Args), Env: slices.Clone(req.Env), Stdin: slices.Clone(req.Stdin)})
	e.mu.Unlock()
	res := e.Handler(req)
	if f.Kind == FaultExecCrash {
		return ExecResult{ExitCode: -1}, ErrExecKilled
	}
	return res, nil
}

// Ran returns the requests whose effect actually executed.
func (e *SimExecutor) Ran() []ExecRequest {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.ran)
}

// SimIdentity derives a deterministic Ed25519 signing identity from rng so
// signed event hashes and signatures are reproducible per seed.
func SimIdentity(rng *SimRNG) (*proof.Identity, error) {
	seed := make([]byte, ed25519.SeedSize)
	_, _ = rng.Read(seed)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &proof.Identity{
		PrivateKey: priv,
		PublicKey:  pub,
		KeyID:      proof.KeyIDFor(pub),
		PublicPEM:  string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
	}, nil
}

// Env bundles every deterministic dependency a component under simulation
// needs: virtual clock, seeded RNG, fault injector, HTTP client (for targets
// and reconciliation probe drivers), subprocess executor and signing
// identity. Two Envs built from the same seed and config behave identically.
type Env struct {
	Seed      uint64
	Clock     *SimClock
	RNG       *SimRNG
	Faults    *FaultInjector
	Transport *SimTransport
	HTTP      *http.Client
	Exec      *SimExecutor
	Identity  *proof.Identity
}

// NewEnv builds an Env. handler serves HTTP targets; exec handles
// subprocesses (either may be nil).
func NewEnv(seed uint64, cfg FaultConfig, handler http.Handler, exec func(ExecRequest) ExecResult) (*Env, error) {
	clock := NewSimClock(time.Time{})
	root := NewSimRNG(seed)
	faults, err := NewFaultInjector(seed, cfg, clock)
	if err != nil {
		return nil, err
	}
	id, err := SimIdentity(root.Fork("dst.identity"))
	if err != nil {
		return nil, err
	}
	if handler == nil {
		handler = http.NotFoundHandler()
	}
	if exec == nil {
		exec = func(ExecRequest) ExecResult { return ExecResult{} }
	}
	tr := &SimTransport{Handler: handler, Faults: faults, Clock: clock}
	return &Env{
		Seed:      seed,
		Clock:     clock,
		RNG:       root.Fork("dst.env"),
		Faults:    faults,
		Transport: tr,
		HTTP:      NewSimHTTPClient(tr),
		Exec:      &SimExecutor{Handler: exec, Faults: faults},
		Identity:  id,
	}, nil
}
