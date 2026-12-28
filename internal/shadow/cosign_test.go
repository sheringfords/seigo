package shadow

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/lease"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

// cosigners is a server and a worker that signs the heads of its sessions.
type cosigners struct {
	t      *testing.T
	m      *Manager
	k      *Worker
	app    config.ShadowApp
	ref    *WorkerRef
	file   string
	answer func(http.ResponseWriter, []byte) bool // true: it answered in the worker's place
	calls  int
}

func newCosigners(t *testing.T) *cosigners {
	t.Helper()
	be, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = be.Close() })
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &cosigners{t: t, file: filepath.Join(t.TempDir(), "chain"),
		m:   &Manager{Options: Options{Store: be, Identity: id, Now: time.Now}},
		k:   &Worker{ID: "w", Incarnation: 1, Key: key, Authority: id.PublicKey},
		ref: &WorkerRef{ID: "w", Incarnation: 1, Thumbprint: lease.KeyThumbprint(key.Public().(ed25519.PublicKey))}}
	c.restart()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.calls++
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		}
		if c.answer != nil && c.answer(w, raw) {
			return
		}
		r.Body = io.NopCloser(strings.NewReader(string(raw)))
		c.k.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	c.app.VerifierURL = srv.URL
	// The worker has answered an order before, so the server has its chain.
	err = be.UpdateKV(t.Context(), chainNamespace, "w", func([]byte, bool) ([]byte, error) { return json.Marshal(workerChain{Incarnation: 1, Seq: 1}) })
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// restart is a worker process that begins with what the last one stored.
func (c *cosigners) restart() {
	c.t.Helper()
	c.k = &Worker{ID: c.k.ID, Incarnation: c.k.Incarnation, Key: c.k.Key, Authority: c.k.Authority}
	if err := c.k.OpenChain(c.file); err != nil {
		c.t.Fatal(err)
	}
}

func (c *cosigners) session(id string, events ...string) *Session {
	c.t.Helper()
	s := &Session{ID: id, App: "app"}
	c.add(s, events...)
	return s
}

func (c *cosigners) add(s *Session, events ...string) {
	c.t.Helper()
	for _, kind := range events {
		if err := c.m.event(s, kind, "seigo", kind, nil); err != nil {
			c.t.Fatal(err)
		}
	}
}

func (c *cosigners) signs(s *Session) {
	c.t.Helper()
	head, err := c.m.cosign(context.Background(), c.app, s, c.ref)
	if err != nil || head.Cosignature == nil || head.Head.Size != len(s.Events) {
		c.t.Fatalf("%+v %v", head, err)
	}
	s.Head = head
}

func (c *cosigners) refuses(s *Session, want error) {
	c.t.Helper()
	if head, err := c.m.cosign(context.Background(), c.app, s, c.ref); !errors.Is(err, want) {
		c.t.Fatalf("signed %+v, %v; want %v", head, err, want)
	}
}

// The verifier follows one history of a session, and no other one.
func TestVerifierSignsOneHistory(t *testing.T) {
	c := newCosigners(t)
	s := c.session("s", "created", "verified")
	c.signs(s)
	c.signs(s) // the same head again
	c.add(s, "rejected", "changed", "verified")
	c.signs(s)

	// The answer was lost, so the server knows an earlier head than the worker.
	early := *s
	early.Head = &CosignedHead{}
	*early.Head = *s.Head
	c.add(s, "verified")
	c.signs(s)
	early.Events = slices.Clone(s.Events)
	c.signs(&early)
	c.calls = 0
	s.Head = nil // a server that forgot it learns it from the worker
	c.signs(s)
	if c.calls != 2 {
		t.Errorf("control: %d calls", c.calls)
	}

	other := func(events ...string) *Session {
		o := c.session("s", events...)
		o.Events[0].EventHash = strings.Repeat("ab", 32)
		return o
	}
	for _, liar := range map[string]*Session{
		"shorter": c.session("s", "created"), "as long": other("1", "2", "3", "4", "5", "6"), "longer": other("1", "2", "3", "4", "5", "6", "7", "8"),
	} {
		c.refuses(liar, ErrHistory)
		liar.Head = s.Head // also if it knows what the worker has
		c.refuses(liar, ErrHistory)
		c.restart() // the worker does not forget
		var log strings.Builder
		c.k.Log = &log
		c.refuses(liar, ErrHistory)
		if n := strings.Count(log.String(), `"signature"`); n != 0 && n != 2 {
			t.Errorf("the log has %d signed heads: %s", n, log.String())
		}
	}
	c.signs(s)
	c.signs(c.session("another", "created")) // sessions do not touch each other

	// A worker that made room, or that took another's place, begins again.
	c.k.heads.Heads = map[string]knownHead{}
	c.add(s, "verified")
	c.signs(s)
	c.k.Incarnation, c.k.heads.Heads = 2, map[string]knownHead{}
	ref := *c.ref
	ref.Incarnation, c.ref = 2, &ref
	c.calls = 0
	c.add(s, "verified")
	if c.signs(s); c.calls != 1 {
		t.Errorf("a new worker: %d calls", c.calls)
	}
}

// A server that lies about what the worker holds gets no signature: the worker
// checks the proof itself.
func TestWorkerChecksTheProof(t *testing.T) {
	c := newCosigners(t)
	s := c.session("s", "1", "2", "3")
	c.signs(s)
	c.add(s, "4", "5")
	ask := func(change func(*cosignRequest)) int {
		t.Helper()
		leaves, err := eventLeaves(s)
		if err != nil {
			t.Fatal(err)
		}
		req := cosignRequest{From: 3}
		if req.Head, err = proof.SignEpochHead(c.m.Identity, headScope("s"), leaves); err != nil {
			t.Fatal(err)
		}
		path, err := proof.ConsistencyProof(leaves, 3)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range path {
			req.Proof = append(req.Proof, hexOf(h))
		}
		change(&req)
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		_, status, _ := c.k.cosign(strings.NewReader(string(raw)))
		return status
	}
	stranger, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]struct {
		status int
		change func(*cosignRequest)
	}{
		"no proof":       {409, func(r *cosignRequest) { r.Proof = nil }},
		"another proof":  {409, func(r *cosignRequest) { r.Proof[0] = strings.Repeat("00", 32) }},
		"half a hash":    {400, func(r *cosignRequest) { r.Proof[0] = "00" }},
		"a new session":  {409, func(r *cosignRequest) { r.From, r.Proof = 0, nil }},
		"another start":  {409, func(r *cosignRequest) { r.From = 2 }},
		"no session":     {409, func(r *cosignRequest) { r.Head, err = proof.SignEpochHead(c.m.Identity, "unknown", [][]byte{{1}}) }},
		"a changed head": {403, func(r *cosignRequest) { r.Head.Size++ }},
		"another history": {409, func(r *cosignRequest) {
			r.Head, err = proof.SignEpochHead(c.m.Identity, headScope("s"), [][]byte{{1}, {2}, {3}, {4}, {5}})
		}},
		"another server": {403, func(r *cosignRequest) {
			r.Head, err = proof.SignEpochHead(stranger, headScope("s"), [][]byte{{1}, {2}, {3}, {4}})
		}},
	} {
		if got := ask(v.change); got != v.status {
			t.Errorf("%s: status %d, want %d", name, got, v.status)
		}
	}
	if got := ask(func(*cosignRequest) {}); got != 200 {
		t.Errorf("control: status %d", got)
	}
}

func hexOf(b []byte) string {
	const digits = "0123456789abcdef"
	var out strings.Builder
	for _, c := range b {
		out.WriteByte(digits[c>>4])
		out.WriteByte(digits[c&15])
	}
	return out.String()
}

// Only the enrolled worker's signature on this very head counts.
func TestServerChecksTheCosignature(t *testing.T) {
	c := newCosigners(t)
	s := c.session("s", "created")
	c.signs(s)
	genuine, err := json.Marshal(s.Head.Cosignature)
	if err != nil {
		t.Fatal(err)
	}
	fresh := c.session("fresh", "created")
	for name, answer := range map[string]string{
		"nothing": `{}`, "no JSON": `x`, "a signature on another head": string(genuine),
		"a changed one": strings.Replace(string(genuine), `"issued_at":"2`, `"issued_at":"3`, 1), "an unknown field": `{"x":1}`,
	} {
		c.answer = func(w http.ResponseWriter, _ []byte) bool { _, _ = io.WriteString(w, answer); return true }
		if head, err := c.m.cosign(t.Context(), c.app, fresh, c.ref); !errors.Is(err, errCosign) {
			t.Errorf("%s: %+v %v", name, head, err)
		}
	}
	c.answer = func(w http.ResponseWriter, _ []byte) bool { w.WriteHeader(500); return true }
	c.refuses(fresh, errCosign)
	// A refusal without a head that this server signed is no reason to prove more.
	c.answer = func(w http.ResponseWriter, _ []byte) bool {
		w.WriteHeader(409)
		_, _ = io.WriteString(w, `{"error":"no","last_head":{"schema":"seigo.epoch_head.v1","scope":"shadow-session:fresh","size":1}}`)
		return true
	}
	c.calls = 0
	c.refuses(fresh, errCosign)
	if c.calls != 1 {
		t.Errorf("%d calls", c.calls)
	}
	c.answer = nil
	other := *c.ref
	other.Incarnation = 2
	if _, err := c.m.cosign(t.Context(), c.app, fresh, &other); !errors.Is(err, errCosign) {
		t.Errorf("another incarnation: %v", err)
	}
}

// A worker of an older version signs no heads. One that did cannot stop.
func TestWorkerCannotUnlearnToCosign(t *testing.T) {
	c := newCosigners(t)
	old := func(w http.ResponseWriter, _ []byte) bool { http.NotFound(w, nil); return true }
	c.answer = old
	s := c.session("s", "created")
	head, err := c.m.cosign(t.Context(), c.app, s, c.ref)
	if err != nil || head.Cosignature != nil {
		t.Fatalf("%+v %v", head, err)
	}
	c.answer = nil
	c.signs(c.session("other", "created"))
	c.answer = old
	c.refuses(s, errCosign)
}

// Promotion needs the events that the verifier has seen, with the verification.
func TestPromotionChecksTheHistory(t *testing.T) {
	c := newCosigners(t)
	verified := func(s *Session, witness string) {
		t.Helper()
		if err := c.m.event(s, "verified", "seigo", "", map[string]any{"witness_digest": witness}); err != nil {
			t.Fatal(err)
		}
	}
	s := c.session("s", "created")
	s.Witness = &Witness{Worker: c.ref}
	verified(s, "one")
	check := func(what string, change func(*Session), ok bool) {
		t.Helper()
		x := *s
		x.Events = slices.Clone(s.Events)
		if change != nil {
			change(&x)
		}
		if err := c.m.checkHistory(t.Context(), &x, "two"); (err == nil) != ok || err != nil && !errors.Is(err, ErrWitness) {
			t.Errorf("%s: %v", what, err)
		}
	}
	check("no head", nil, false)
	c.signs(s)
	verified(s, "two")
	check("a verification that nobody has seen", nil, false)
	c.signs(s)
	c.add(s, "evidence")
	check("control", nil, true)
	check("no worker", func(x *Session) { x.Witness = &Witness{}; x.Head = nil }, true)
	check("a changed event", func(x *Session) { x.Events[0].EventHash = strings.Repeat("0", 64) }, false)
	check("events taken back", func(x *Session) { x.Events = x.Events[:2] }, false)
	check("another worker's word", func(x *Session) { r := *c.ref; r.Thumbprint = "x"; x.Witness = &Witness{Worker: &r} }, false)
	check("no signature, though it signs", func(x *Session) { x.Head = &CosignedHead{Head: s.Head.Head} }, false)
}

// What cannot be stored is not signed, and the worker makes room for new sessions.
func TestWorkerStoresHeadsFirst(t *testing.T) {
	c := newCosigners(t)
	s := c.session("s", "created")
	c.signs(s)
	c.k.headFile = filepath.Join(filepath.Dir(c.file), "none", "heads")
	c.add(s, "verified")
	c.refuses(s, errCosign)
	c.k.headFile = c.file + ".heads"
	c.signs(s) // from the head before

	for i := range maxHeads {
		c.k.heads.Heads["old "+time.Duration(i).String()] = knownHead{Turn: uint64(i + 100)}
	}
	c.k.heads.Turn = maxHeads + 100
	delete(c.k.heads.Heads, "old 1ns")
	c.signs(c.session("new", "created"))
	if _, ok := c.k.heads.Heads["shadow-session:s"]; ok || len(c.k.heads.Heads) != maxHeads {
		t.Errorf("%d heads, and the oldest is there: %v", len(c.k.heads.Heads), ok)
	}
	if info, err := os.Stat(c.file + ".heads"); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("%v %v", info, err)
	}
}
