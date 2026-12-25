package server

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/witness"
)

func (w *shadowWorld) export() witness.Export {
	return witness.Export{Identity: w.opts.Identity, Config: w.cfg, Now: time.Now()}
}

func (w *shadowWorld) exportRun(id string, s *shadow.Session) ([]byte, error) {
	w.t.Helper()
	eng := engine.New(w.cfg, w.opts.Store, w.opts.Identity, w.t.TempDir())
	run, err := eng.GetRun(w.t.Context(), id)
	if err != nil {
		w.t.Fatal(err)
	}
	bundle, err := eng.BuildProof(w.t.Context(), id)
	if err != nil {
		w.t.Fatal(err)
	}
	return w.export().Run(*run, *bundle, s)
}

func (w *shadowWorld) stored(id string) *shadow.Session {
	w.t.Helper()
	s, err := shadow.Stored(w.t.Context(), w.opts.Store, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return s
}

type witnessFile struct {
	Subject struct {
		Kind    string
		RunID   string `json:"run_id"`
		Session string `json:"session_id"`
		Target  string
		Tool    string
		Class   string `json:"effect_class"`
	}
	Authorization struct {
		Taint     []string
		PolicyRev string `json:"policy_rev"`
	}
	Evidence []struct{ Kind, Verdict string }
}

func (w *shadowWorld) checkWitness(raw []byte, err error, finality string) witnessFile {
	w.t.Helper()
	if err != nil {
		w.t.Fatal(err)
	}
	pub := w.opts.Identity.PublicKey
	r, err := witness.Verify(raw, map[string]ed25519.PublicKey{witness.KeyID(pub): pub})
	if err != nil || !r.Trusted || r.Finality != finality {
		w.t.Fatalf("%+v, %v\n%s", r, err, raw)
	}
	if s := string(raw); strings.Contains(s, `"amount`) || strings.Contains(s, shadowStripeKey) || strings.Contains(s, w.repo) || strings.Contains(s, "127.0.0.1") {
		w.t.Errorf("the witness holds raw data:\n%s", s)
	}
	var f witnessFile
	if err := json.Unmarshal(raw, &f); err != nil {
		w.t.Fatal(err)
	}
	return f
}

// A real promotion and the real API call in it, each with a witness.
func TestWitnessOfAPromotion(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	if _, err := w.export().Session(w.stored(id)); err == nil {
		t.Error("exported a session that was not promoted")
	}
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	s := w.stored(id)
	raw, err := w.export().Session(s)
	f := w.checkWitness(raw, err, witness.Confirmed)
	if f.Subject.Kind != "promotion" || f.Subject.Session != id || len(f.Evidence) != 2 || f.Evidence[1].Verdict != "complete" {
		t.Errorf("%+v", f)
	}
	runID := s.Receipt.API[0].RunID
	raw, err = w.exportRun(runID, s)
	f = w.checkWitness(raw, err, witness.Confirmed)
	if f.Subject.RunID != runID || f.Subject.Session != id || f.Subject.Target != "stripe" || f.Subject.Class != "idempotent" || !strings.HasPrefix(f.Authorization.PolicyRev, "pr1:") {
		t.Errorf("%+v", f)
	}

	other, _ := w.create("notify")
	w.want(w.refund(other, "other", `{"amount":1}`), 200, "")
	w.want(w.act("operator", other, "verify"), 200, shadow.StateVerified)
	w.want(w.act("steward", other, "promote"), 200, shadow.StatePromoted)
	if _, err := w.exportRun(runID, w.stored(other)); err == nil || !strings.Contains(err.Error(), "is not part of session") {
		t.Errorf("put a run into another session: %v", err)
	}

	// With another policy in force the class is not known any more.
	target := w.cfg.Targets["stripe"]
	target.RequireApproval = true
	w.cfg.Targets["stripe"] = target
	raw, err = w.exportRun(runID, nil)
	if f = w.checkWitness(raw, err, witness.Confirmed); f.Subject.Class != "pivot" || !strings.Contains(string(raw), "it is not on record") {
		t.Errorf("%+v", f)
	}

	// Sessions that were changed in the store, or do not have the run.
	for name, change := range map[string]func(*shadow.Session){
		"changed receipt":  func(s *shadow.Session) { s.Receipt.API[0].RunID = "run_other" },
		"complete receipt": func(s *shadow.Session) { s.Receipt.Complete = false },
		"event cut off":    func(s *shadow.Session) { s.Events = s.Events[:3] },
		"event changed":    func(s *shadow.Session) { s.Events[0].Summary = "x" },
		"state":            func(s *shadow.Session) { s.State = shadow.StateOpen },
	} {
		s := w.stored(id)
		change(s)
		if _, err := w.exportRun(runID, s); err == nil {
			t.Errorf("%s: exported", name)
		}
	}
	// Another key signed the log.
	stranger, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	x := w.export()
	x.Identity = stranger
	if _, err := x.Session(w.stored(id)); err == nil {
		t.Error("signed for the log of another server")
	}
}

func TestWitnessOfAPartialPromotion(t *testing.T) {
	w := newShadowWorld(t)
	w.api.status = func(int) int { return 400 }
	id, _ := w.create("notify")
	w.want(w.refund(id, "a", `{"amount":1}`), 200, "")
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePartial)
	s := w.stored(id)
	raw, err := w.export().Session(s)
	if f := w.checkWitness(raw, err, witness.Uncertain); f.Evidence[1].Verdict != "partial" || !strings.Contains(string(raw), "an API call failed") {
		t.Errorf("%s", raw)
	}
	raw, err = w.exportRun(s.Receipt.API[0].RunID, s)
	w.checkWitness(raw, err, witness.Failed)
}

// Taint labels that a caller presents are in the witness of its call.
func TestWitnessOfAProxiedCall(t *testing.T) {
	w := newShadowWorld(t)
	w.cfg.Shadow = nil // calls go straight to the target
	w.srv = New(w.opts)
	var session struct {
		ID string `json:"session_id"`
	}
	if r := w.do("agent", "POST", "/v1/ifc/sessions", ""); json.Unmarshal(r.raw, &session) != nil || session.ID == "" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	r := w.do("agent", "POST", "/proxy/stripe/v1/refunds", refund2, "Content-Type", "application/json", "Idempotency-Key", "k-1", "X-Seigo-IFC-Session", session.ID, "X-Seigo-Taint-Labels", "trusted_user, trusted_user")
	if r.code != 200 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	runs, err := w.opts.Store.ListRuns(t.Context(), 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	raw, err := w.exportRun(runs[0].ID, nil)
	f := w.checkWitness(raw, err, witness.Confirmed)
	if len(f.Authorization.Taint) != 1 || !strings.Contains(f.Authorization.Taint[0], "trusted_user") || !strings.HasPrefix(f.Subject.Tool, "post:/v1/refunds") {
		t.Errorf("%s", raw)
	}
}
