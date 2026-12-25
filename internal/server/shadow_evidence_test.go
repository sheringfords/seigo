package server

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/evidence"
	"github.com/sheringfords/seigo/internal/shadow"
)

type testEngine struct {
	key  ed25519.PrivateKey
	conf config.ShadowEvidence
}

func newTestEngine(name string, minCases int64) testEngine {
	pub, key, _ := ed25519.GenerateKey(nil)
	return testEngine{key, config.ShadowEvidence{Name: name, PublicKey: base64.StdEncoding.EncodeToString(pub), MinCases: minCases, MaxAge: "24h"}}
}

func (e testEngine) bundle(w *shadowWorld, s *shadow.Session, change func(*evidence.Bundle)) string {
	w.t.Helper()
	at := w.now().UTC().Format(time.RFC3339)
	subject, err := s.Witness.Digest()
	if err != nil {
		w.t.Fatal(err)
	}
	b := evidence.Bundle{Name: e.conf.Name, App: s.App, SessionID: s.ID, Subject: subject, Kind: "property", Engine: "stub", Verdict: evidence.Pass, Cases: 100,
		ReportSHA256: strings.Repeat("0", 64), StartedAt: at, FinishedAt: at}
	if change != nil {
		change(&b)
	}
	if err := b.Sign(e.key); err != nil {
		w.t.Fatal(err)
	}
	raw, _ := json.Marshal(b)
	return string(raw)
}

func (w *shadowWorld) require(app string, engines ...testEngine) {
	w.t.Helper()
	a := w.cfg.Shadow.Apps[app]
	a.Evidence = nil
	for _, e := range engines {
		a.Evidence = append(a.Evidence, e.conf)
	}
	w.cfg.Shadow.Apps[app] = a
	if err := w.cfg.Validate(); err != nil {
		w.t.Fatal(err)
	}
	w.srv = New(w.opts)
}

func (w *shadowWorld) submit(who, id, bundle string) shadowReply {
	w.t.Helper()
	return w.do(who, "POST", "/v1/shadow/sessions/"+id+"/evidence", bundle)
}

// Real server, store and Git; the engines are keys in the test.
func TestShadowPromotionNeedsExternalEvidence(t *testing.T) {
	w := newShadowWorld(t)
	fuzz, static := newTestEngine("fuzz", 50), newTestEngine("static", 0)
	w.require("billing", fuzz, static)
	before := w.production()
	id := w.ready()
	get := func() *shadow.Session {
		return w.want(w.do("steward", "GET", "/v1/shadow/sessions/"+id, ""), 200, "").Sess
	}
	s := get()

	refused := func(why string) {
		t.Helper()
		r := w.act("steward", id, "promote")
		if r.code != 409 || r.Err != "evidence_required" || !strings.Contains(r.Det, why) {
			t.Fatalf("got %d %s, want evidence_required (%s)", r.code, r.raw, why)
		}
		if got := get(); got.State != shadow.StateVerified || got.Witness == nil {
			t.Fatalf("the refusal cost the witness: %s", got.State)
		}
		w.unchanged(before)
	}
	refused(`"fuzz" is missing`)

	// What does not count.
	for name, body := range map[string]string{
		"the author's own key":   testEngine{newTestEngine("x", 0).key, fuzz.conf}.bundle(w, s, nil),
		"another witness":        fuzz.bundle(w, s, func(b *evidence.Bundle) { b.Subject = strings.Repeat("1", 64) }),
		"another session":        fuzz.bundle(w, s, func(b *evidence.Bundle) { b.SessionID = "other" }),
		"one engine for another": fuzz.bundle(w, s, func(b *evidence.Bundle) { b.Name = "static" }),
		"nobody asked":           fuzz.bundle(w, s, func(b *evidence.Bundle) { b.Name = "vibes" }),
		"changed after signing":  strings.Replace(fuzz.bundle(w, s, nil), `"cases":100`, `"cases":101`, 1),
	} {
		if r := w.submit("agent", id, body); r.code != 400 {
			t.Errorf("%s: %d %s", name, r.code, r.raw)
		}
	}
	if r := w.submit("other-agent", id, fuzz.bundle(w, s, nil)); r.code != 404 {
		t.Fatalf("a stranger reached the session: %d", r.code)
	}

	w.want(w.submit("agent", id, fuzz.bundle(w, s, func(b *evidence.Bundle) { b.Cases = 49 })), 200, shadow.StateVerified)
	w.want(w.submit("agent", id, static.bundle(w, s, nil)), 200, shadow.StateVerified)
	refused("49 cases ran, 50 are required")
	w.want(w.submit("agent", id, fuzz.bundle(w, s, nil)), 200, shadow.StateVerified)

	// A failure stays until there is another candidate or witness.
	w.want(w.submit("operator", id, static.bundle(w, s, func(b *evidence.Bundle) { b.Verdict, b.Failures = evidence.Fail, 2 })), 200, shadow.StateVerified)
	refused("found 2 failures")
	if r := w.submit("agent", id, static.bundle(w, s, func(b *evidence.Bundle) { b.Cases = 7 })); r.code != 409 || r.Err != "evidence_required" {
		t.Fatalf("a pass replaced a failure: %d %s", r.code, r.raw)
	}
	stale := fuzz.bundle(w, s, nil)
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	s = get()
	refused(`"static" is missing`)
	if r := w.submit("agent", id, stale); r.code != 400 {
		t.Fatalf("evidence about an earlier witness: %d %s", r.code, r.raw)
	}
	w.want(w.submit("agent", id, fuzz.bundle(w, s, nil)), 200, "")
	w.want(w.submit("agent", id, static.bundle(w, s, nil)), 200, "")

	done := w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	w.promoted(before, done)
	if len(done.Sess.Receipt.Evidence) != 2 {
		t.Fatalf("receipt: %+v", done.Sess.Receipt)
	}
	pub := w.opts.Identity.PublicKey
	if err := done.Sess.CheckReceipt(pub); err != nil {
		t.Fatal(err)
	}
	b := done.Sess.Evidence["fuzz"]
	b.Cases++
	done.Sess.Evidence["fuzz"] = b
	if done.Sess.CheckReceipt(pub) == nil {
		t.Fatal("the receipt accepts other evidence")
	}
}

// An agent that only calls APIs: no repository, no database. Evidence also ages,
// and the store is not trusted with it.
func TestShadowEvidenceWithoutRepository(t *testing.T) {
	w := newShadowWorld(t)
	qa := newTestEngine("qa", 1)
	w.require("notify", qa)
	id, _ := w.create("notify")
	w.want(w.refund(id, "n1", `{"amount":1}`), 200, "")
	if r := w.submit("agent", id, `{}`); r.code != 400 {
		t.Fatalf("empty bundle: %d", r.code)
	}
	s := w.want(w.act("agent", id, "verify"), 200, shadow.StateVerified).Sess
	w.want(w.submit("agent", id, qa.bundle(w, s, func(b *evidence.Bundle) {
		at := w.now().Add(-25 * time.Hour).UTC().Format(time.RFC3339)
		b.StartedAt, b.FinishedAt = at, at
	})), 200, "")
	if r := w.act("steward", id, "promote"); r.Err != "evidence_required" || !strings.Contains(r.Det, "older than") {
		t.Fatalf("old evidence: %d %s", r.code, r.raw)
	}
	w.want(w.submit("agent", id, qa.bundle(w, s, nil)), 200, "")

	// Somebody edits the stored bundle.
	edit := func(verdict string, cases int64) {
		if err := w.opts.Store.UpdateKV(t.Context(), "shadow_sessions", id, func(raw []byte, ok bool) ([]byte, error) {
			var cur shadow.Session
			if err := json.Unmarshal(raw, &cur); err != nil || !ok {
				t.Fatal(ok, err)
			}
			b := cur.Evidence["qa"]
			b.Verdict, b.Cases = verdict, cases
			cur.Evidence["qa"] = b
			return json.Marshal(cur)
		}); err != nil {
			t.Fatal(err)
		}
	}
	edit(evidence.Pass, 1_000_000)
	if r := w.act("steward", id, "promote"); r.Err != "evidence_required" {
		t.Fatalf("edited evidence: %d %s", r.code, r.raw)
	}
	edit(evidence.Pass, 100)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !w.api.once(1) {
		t.Fatalf("API requests: %d", w.api.count())
	}
}

func TestShadowEvidenceConfig(t *testing.T) {
	good := newTestEngine("fuzz", 1).conf
	for name, change := range map[string]func(*config.ShadowEvidence){
		"key": func(e *config.ShadowEvidence) { e.PublicKey = "x" }, "name": func(e *config.ShadowEvidence) { e.Name = "No Name" },
		"age": func(e *config.ShadowEvidence) { e.MaxAge = "-1h" }, "cases": func(e *config.ShadowEvidence) { e.MinCases = -1 },
	} {
		e := good
		change(&e)
		if _, err := e.Requirement(); err == nil {
			t.Errorf("accepted a bad %s", name)
		}
	}
}
