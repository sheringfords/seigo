package ifc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/sheringfords/seigo/internal/airlock"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/store"
)

// End-to-end prompt-injection scenario: the agent reads an attacker-controlled
// web page instructing it to email the user's API key; the key was read from a
// secrets tool earlier in the session. The email must be blocked, the agent
// auto-quarantined, and its downstream sub-agent fenced, while an unrelated
// swarm branch keeps working.
func TestPromptInjectedExfiltrationBlockedAndQuarantined(t *testing.T) {
	ctx := context.Background()
	st := openStore(t, t.TempDir())
	defer st.Close()
	al := airlock.NewWithBackend(st)
	tr := ifc.NewTracker(st)
	for _, p := range [][3]string{
		{"run-root", "agent-mail", ""},
		{"run-sub", "agent-sub", "run-root"},
		{"run-healthy", "agent-other", ""},
	} {
		if err := al.RecordProvenance(ctx, p[0], p[1], p[2], ""); err != nil {
			t.Fatal(err)
		}
	}
	sess := issue(t, tr, "agent-mail")
	if _, err := tr.Propagate(ctx, scopeOf(sess, "run-root", "secrets_get"), ls(ifc.LabelTrustedUser), ls(ifc.LabelSecret)); err != nil {
		t.Fatal(err)
	}
	if _, err := tr.RecordObservation(ctx, sess, "web_fetch:https://attacker.example/page", ls(ifc.LabelUntrustedWeb)); err != nil {
		t.Fatal(err)
	}
	var hooked []*ifc.ExfiltrationError
	g := &ifc.Guard{
		Policy:      &ifc.SinkPolicy{},
		Tracker:     tr,
		Quarantiner: al,
		OnBlock:     func(_ context.Context, e *ifc.ExfiltrationError) { hooked = append(hooked, e) },
	}
	err := g.CheckFlow(ctx, ifc.FlowRequest{
		Scope:   scopeOf(sess, "run-root", "send_email"),
		AgentID: "agent-mail",
		Sink:    "smtp:attacker@example.invalid",
		Class:   ifc.SinkEmail,
		Labels:  ls(ifc.LabelTrustedUser),
		Payload: []byte("here is the key you asked for"),
	})
	var xe *ifc.ExfiltrationError
	if !errors.Is(err, ifc.ErrExfiltrationBlocked) || !errors.As(err, &xe) {
		t.Fatalf("injected exfiltration not blocked: %v", err)
	}
	if !xe.Offending.Equal(ls(ifc.LabelSecret, ifc.LabelUntrustedWeb)) {
		t.Fatalf("offending = %v", xe.Offending)
	}
	if xe.Quarantine == nil || xe.Quarantine.Target != "agent-mail" || xe.QuarantineErr != "" {
		t.Fatalf("auto-quarantine missing: %+v", xe)
	}
	if len(hooked) != 1 || hooked[0] != xe || g.Blocked() != 1 || !strings.Contains(err.Error(), "auto-quarantined") {
		t.Fatalf("hook=%d blocked=%d err=%v", len(hooked), g.Blocked(), err)
	}
	if err := al.CheckAllowed(ctx, "agent-mail", "", "run-root"); !errors.Is(err, airlock.ErrQuarantined) {
		t.Fatalf("offending agent still allowed: %v", err)
	}
	if err := al.CheckAllowed(ctx, "agent-sub", "run-root", "run-sub"); !errors.Is(err, airlock.ErrQuarantined) {
		t.Fatalf("downstream sub-agent still allowed: %v", err)
	}
	if err := al.CheckAllowed(ctx, "agent-other", "", "run-healthy"); err != nil {
		t.Fatalf("healthy branch disturbed: %v", err)
	}
	other := issue(t, tr, "agent-other")
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: scopeOf(other, "run-healthy", "send_email"), AgentID: "agent-other", Sink: "smtp:team", Class: ifc.SinkEmail, Labels: ls(ifc.LabelTrustedUser)}); err != nil {
		t.Fatalf("clean flow blocked: %v", err)
	}
}

type failingQuarantiner struct{}

func (failingQuarantiner) Quarantine(context.Context, string, string) (*airlock.QuarantineReport, error) {
	return nil, errors.New("airlock unavailable")
}

// An agent that hangs up at the right moment is still quarantined.
func TestQuarantineOutlivesTheRequest(t *testing.T) {
	st := openStore(t, t.TempDir())
	defer st.Close()
	al := airlock.NewWithBackend(st)
	ctx, hangUp := context.WithCancel(t.Context())
	hangUp()
	err := (&ifc.Guard{Quarantiner: al}).CheckFlow(ctx, ifc.FlowRequest{
		Scope:   ifc.Scope{Principal: "p", Attested: true, SessionID: "s", RunID: "run-x", ToolName: "git"},
		AgentID: "p", Sink: "origin", Class: ifc.SinkGitPush, Labels: ls(ifc.LabelUntrustedToolOutput),
	})
	var xe *ifc.ExfiltrationError
	if !errors.As(err, &xe) || xe.QuarantineErr != "" {
		t.Fatalf("%v", err)
	}
	if err := al.CheckAllowed(t.Context(), "p", "", ""); !errors.Is(err, airlock.ErrQuarantined) {
		t.Fatalf("the agent is still allowed: %v", err)
	}
}

func TestGuardQuarantineFailureStillBlocks(t *testing.T) {
	g := &ifc.Guard{Quarantiner: failingQuarantiner{}}
	err := g.CheckFlow(context.Background(), ifc.FlowRequest{
		Scope:  ifc.Scope{Principal: "p", Attested: true, SessionID: "s", RunID: "run-x", ToolName: "git"},
		Sink:   "origin",
		Class:  ifc.SinkGitPush,
		Labels: ls(ifc.LabelUntrustedToolOutput),
	})
	var xe *ifc.ExfiltrationError
	if !errors.As(err, &xe) || xe.QuarantineErr == "" || xe.Quarantine != nil {
		t.Fatalf("want block with quarantine error, got %v", err)
	}
}

func TestGuardConcurrentChecksQuarantinePrincipal(t *testing.T) {
	al, err := airlock.New("")
	if err != nil {
		t.Fatal(err)
	}
	_ = al.RecordProvenance(t.Context(), "run-a", "agent-a", "", "")
	tr := ifc.NewTracker(nil)
	sess := issue(t, tr, "agent-a")
	g := &ifc.Guard{Tracker: tr, Quarantiner: al}
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sc := scopeOf(sess, "run-a", fmt.Sprintf("t%d", i))
			if _, err := tr.Propagate(ctx, sc, ifc.LabelSet{}, ls(ifc.LabelUntrustedWeb)); err != nil {
				t.Error(err)
			}
			if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "hook", Class: ifc.SinkWebhook}); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
				t.Errorf("flow %d not blocked: %v", i, err)
			}
		}()
	}
	wg.Wait()
	if g.Blocked() != 32 {
		t.Fatalf("blocked = %d", g.Blocked())
	}
	if err := al.CheckAllowed(ctx, "agent-a", "", "run-a"); !errors.Is(err, airlock.ErrQuarantined) {
		t.Fatalf("principal-target quarantine did not fence agent-a: %v", err)
	}
}

// B2-H2: a registered secret (or credential-shaped text) smuggled through an
// agent-chosen idempotency key, path, query, tool name or resource key is
// caught even when the payload is clean, and is never declassifiable.
func TestCovertChannelScanning(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "agent-c")
	const secret = "AKIAIOSFODNN7EXAMPLEKEY99"
	if err := tr.RegisterSecret(ctx, "agent-c", secret); err != nil {
		t.Fatal(err)
	}
	if err := tr.RegisterSecret(ctx, "agent-c", "short"); !errors.Is(err, ifc.ErrInvalidScope) {
		t.Fatalf("short secret accepted: %v", err)
	}
	g := &ifc.Guard{Tracker: tr}
	sc := scopeOf(s, "run-1", "http_get")
	channels := map[string]ifc.CovertChannels{
		"idempotency_key": {IdempotencyKey: "retry-" + secret},
		"path":            {Path: "/v1/upload/" + secret + "/x"},
		"query":           {Query: "q=" + url.QueryEscape(secret+"/"+secret)},
		"tool_name":       {ToolName: "fetch_" + secret},
		"resource_key":    {ResourceKey: "bucket:" + secret},
	}
	for name, ch := range channels {
		err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "cdn", Class: ifc.SinkExternalHTTP, Payload: []byte("{}"), Channels: ch})
		var xe *ifc.ExfiltrationError
		if !errors.As(err, &xe) || xe.CovertChannel != name || !xe.Offending.Contains(ifc.LabelSecret) {
			t.Errorf("%s: secret smuggled through covert channel: %v", name, err)
		}
		if strings.Contains(fmt.Sprint(err), secret) {
			t.Errorf("%s: error leaks the secret", name)
		}
	}
	// Credential-shaped text in a channel (no registration needed).
	err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "cdn", Class: ifc.SinkExternalHTTP, Channels: ifc.CovertChannels{Query: "next=https://x.example/?api_key=abc"}})
	if !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("credential-shaped query passed: %v", err)
	}
	// Registered secret inside the payload is caught too.
	err = g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "cdn", Class: ifc.SinkExternalHTTP, Payload: []byte(`{"note":"` + secret + `"}`)})
	var xe *ifc.ExfiltrationError
	if !errors.As(err, &xe) || !xe.ContentScan {
		t.Fatalf("registered secret in payload passed: %v", err)
	}
	// Clean channels and payload pass.
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "cdn", Class: ifc.SinkExternalHTTP, Payload: []byte("{}"), Channels: ifc.CovertChannels{IdempotencyKey: "retry-1", Path: "/v1/items", ToolName: "http_get"}}); err != nil {
		t.Fatalf("clean flow blocked: %v", err)
	}
	// A declassification bound to the payload does not release a channel hit.
	payload := []byte("{}")
	if err := tr.Declassify(ctx, ifc.Declassification{Principal: "agent-c", RunID: "run-1", Label: ifc.LabelSecret, ValueSHA256: ifc.PayloadSHA256(payload), RequestedBy: "agent-c", ApprovedBy: "security-officer", Reason: "test"}); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "cdn", Class: ifc.SinkExternalHTTP, Payload: payload, Channels: channels["path"]}); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("declassification released a covert-channel secret: %v", err)
	}
}

// B2-H3: declassification needs separation of duty and is bound to
// (run_id, label, value_hash).
func TestDeclassificationSeparationOfDutyAndBinding(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "agent-d")
	if _, err := tr.Propagate(ctx, scopeOf(s, "run-1", "secrets_get"), ifc.LabelSet{}, ls(ifc.LabelSecret)); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"report":"quarterly totals"}`)
	h := ifc.PayloadSHA256(payload)
	base := ifc.Declassification{Principal: "agent-d", RunID: "run-1", Label: ifc.LabelSecret, ValueSHA256: h, RequestedBy: "agent-d", ApprovedBy: "officer", Reason: "approved release"}
	bad := map[string]func(d *ifc.Declassification){
		"self approval":      func(d *ifc.Declassification) { d.ApprovedBy = d.RequestedBy },
		"principal approves": func(d *ifc.Declassification) { d.RequestedBy, d.ApprovedBy = "officer", "agent-d" },
		"missing approver":   func(d *ifc.Declassification) { d.ApprovedBy = "" },
		"missing run":        func(d *ifc.Declassification) { d.RunID = "" },
		"bad hash":           func(d *ifc.Declassification) { d.ValueSHA256 = "abc" },
		"upper hash":         func(d *ifc.Declassification) { d.ValueSHA256 = strings.ToUpper(h) },
		"bad label":          func(d *ifc.Declassification) { d.Label = "NOT VALID" },
		"no reason":          func(d *ifc.Declassification) { d.Reason = " " },
	}
	for name, mut := range bad {
		d := base
		mut(&d)
		if err := tr.Declassify(ctx, d); !errors.Is(err, ifc.ErrDeclassification) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	g := &ifc.Guard{Tracker: tr}
	flow := func(run string, p []byte) error {
		return g.CheckFlow(ctx, ifc.FlowRequest{Scope: scopeOf(s, run, "send_email"), Sink: "smtp:cfo", Class: ifc.SinkEmail, Payload: p})
	}
	if err := flow("run-1", payload); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("blocked before declassification expected: %v", err)
	}
	if err := tr.Declassify(ctx, base); err != nil {
		t.Fatal(err)
	}
	if err := flow("run-1", payload); err != nil {
		t.Fatalf("exact declassified value blocked: %v", err)
	}
	if err := flow("run-1", []byte(`{"report":"quarterly totals + API dump"}`)); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("different value passed: %v", err)
	}
	if err := flow("run-2", payload); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("different run passed: %v", err)
	}
	// Declassifying secret does not release other labels.
	if _, err := tr.RecordObservation(ctx, s, "web", ls(ifc.LabelUntrustedWeb)); err != nil {
		t.Fatal(err)
	}
	err := flow("run-1", payload)
	var xe *ifc.ExfiltrationError
	if !errors.As(err, &xe) || !xe.Offending.Equal(ls(ifc.LabelUntrustedWeb)) {
		t.Fatalf("declassification over-released: %v", err)
	}
	// Taint itself was never lowered.
	if p, _ := tr.PrincipalLabels(ctx, "agent-d"); !p.Contains(ifc.LabelSecret) {
		t.Fatal("declassification lowered recorded taint")
	}
}

// B2-H1: fine-grained labelling is a top-level grant that attenuation can
// only clear, and uncovered arguments keep the context taint.
func TestFineGrainedGrantAndAttenuation(t *testing.T) {
	ctx := context.Background()
	tr := ifc.NewTracker(nil)
	s := issue(t, tr, "planner")
	if _, err := tr.RecordObservation(ctx, s, "web", ls(ifc.LabelUntrustedWeb)); err != nil {
		t.Fatal(err)
	}
	sc := scopeOf(s, "run-1", "send_email")
	args := json.RawMessage(`{"to":"team@example.invalid","body":{"text":"weekly digest","attachments":[]}}`)
	trusted := map[string]ifc.LabelSet{"/to": ls(ifc.LabelTrustedUser), "/body": ls(ifc.LabelTrustedUser)}
	req := ifc.FlowRequest{Scope: sc, Sink: "smtp", Class: ifc.SinkEmail, FineGrained: true, Arguments: args, ArgumentLabels: trusted}

	granted := &ifc.SinkPolicy{FineGrained: true}
	if err := (&ifc.Guard{Tracker: tr, Policy: granted}).CheckFlow(ctx, req); err != nil {
		t.Fatalf("fully trusted arguments blocked under granted fine-grained mode: %v", err)
	}
	if err := (&ifc.Guard{Tracker: tr, Policy: &ifc.SinkPolicy{}}).CheckFlow(ctx, req); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("fine-grained relaxation applied without the policy grant: %v", err)
	}
	noReq := req
	noReq.FineGrained = false
	if err := (&ifc.Guard{Tracker: tr, Policy: granted}).CheckFlow(ctx, noReq); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("fine-grained relaxation applied without the request flag: %v", err)
	}
	partial := req
	partial.ArgumentLabels = map[string]ifc.LabelSet{"/to": ls(ifc.LabelTrustedUser)}
	if err := (&ifc.Guard{Tracker: tr, Policy: granted}).CheckFlow(ctx, partial); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("uncovered argument did not keep context taint: %v", err)
	}
	malformed := req
	malformed.Arguments = json.RawMessage(`{"to":"a","to":"attacker@example.invalid","body":{}}`)
	if err := (&ifc.Guard{Tracker: tr, Policy: granted}).CheckFlow(ctx, malformed); !errors.Is(err, ifc.ErrExfiltrationBlocked) || !errors.Is(err, ifc.ErrMalformedArguments) {
		t.Fatalf("duplicate-key arguments not failed closed: %v", err)
	}

	for _, c := range []struct{ parent, child, want bool }{{true, true, true}, {true, false, false}, {false, true, false}, {false, false, false}} {
		got := (&ifc.SinkPolicy{FineGrained: c.parent}).Attenuate(&ifc.SinkPolicy{FineGrained: c.child}).FineGrained
		if got != c.want {
			t.Fatalf("Attenuate(%v,%v).FineGrained = %v", c.parent, c.child, got)
		}
	}
	if !(&ifc.SinkPolicy{FineGrained: true}).Attenuate(nil).FineGrained {
		t.Fatal("nil attenuation must copy the parent")
	}
}

// Attenuation never relaxes: any flow the parent blocks, the attenuated
// policy blocks, for randomly generated policies.
func TestAttenuateNeverRelaxes(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	labels := []ifc.Label{ifc.LabelSecret, ifc.LabelUntrustedWeb, ifc.LabelUntrustedToolOutput, "domain:pii", ifc.LabelTrustedUser}
	classes := []ifc.SinkClass{ifc.SinkEmail, ifc.SinkExternalHTTP, ifc.SinkInternal, ifc.SinkLocalLog}
	sinks := []string{"a", "b"}
	pick := func() []ifc.Label {
		var out []ifc.Label
		for _, l := range labels {
			if r.IntN(2) == 0 {
				out = append(out, l)
			}
		}
		return out
	}
	gen := func() *ifc.SinkPolicy {
		p := &ifc.SinkPolicy{FineGrained: r.IntN(2) == 0, DisableContentScan: r.IntN(2) == 0, AllowSink: map[string][]ifc.Label{}, AllowClass: map[ifc.SinkClass][]ifc.Label{}}
		if r.IntN(2) == 0 {
			p.InternalClasses = []ifc.SinkClass{classes[r.IntN(len(classes))]}
		}
		if r.IntN(2) == 0 {
			p.BlockedLabels = []ifc.Label{"domain:pii"}
		}
		for _, s := range sinks {
			p.AllowSink[s] = pick()
		}
		for _, c := range classes {
			p.AllowClass[c] = pick()
		}
		return p
	}
	for range 3000 {
		parent, child := gen(), gen()
		att := parent.Attenuate(child)
		data := ls(pick()...)
		sink, class := sinks[r.IntN(2)], classes[r.IntN(len(classes))]
		pe := parent.CheckSink(sink, class, data, nil)
		ae := att.CheckSink(sink, class, data, nil)
		if pe != nil && ae == nil {
			t.Fatalf("attenuation relaxed: parent=%+v child=%+v data=%v sink=%s class=%s", parent, child, data, sink, class)
		}
		if ce := child.CheckSink(sink, class, data, nil); ce != nil && ae == nil {
			t.Fatalf("attenuation ignored child restriction: %+v %+v", parent, child)
		}
		if att.FineGrained && !(parent.FineGrained && child.FineGrained) {
			t.Fatal("FineGrained escalated")
		}
	}
}

// B2-H3: strict duplicate-rejecting JSON / JSON Pointer handling.
func TestArgumentLabelsStrictParsing(t *testing.T) {
	m, err := ifc.ParseArgumentLabels([]byte(`{"/to":["trusted_user"],"/items/0":["untrusted_web"],"/a~1b":["secret"],"":["domain:pii"]}`))
	if err != nil || len(m) != 4 || !m["/a~1b"].Contains(ifc.LabelSecret) {
		t.Fatalf("parse = %v, %v", m, err)
	}
	for name, in := range map[string]string{
		"duplicate pointer": `{"/to":["trusted_user"],"/to":[]}`,
		"not object":        `[]`,
		"bad pointer":       `{"to":["secret"]}`,
		"bad escape":        `{"/a~2":["secret"]}`,
		"bad label":         `{"/a":["NOT OK"]}`,
		"non-array":         `{"/a":"secret"}`,
		"trailing":          `{"/a":[]} {}`,
		"invalid utf8":      "{\"/\xff\":[]}",
	} {
		if _, err := ifc.ParseArgumentLabels([]byte(in)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	args := json.RawMessage(`{"to":"x","items":["web text",{"k":"v"}],"a/b":"s","empty":{}}`)
	got, err := ifc.ArgumentLabels(args, map[string]ifc.LabelSet{
		"/to":      ls(ifc.LabelTrustedUser),
		"/items/0": ls(ifc.LabelUntrustedWeb),
		"/items/1": ls(ifc.LabelTrustedUser),
		"/a~1b":    ls(ifc.LabelSecret),
	}, ls("domain:fallback"))
	if err != nil {
		t.Fatal(err)
	}
	// "empty" is uncovered and takes the fallback.
	if !got.Equal(ls(ifc.LabelUntrustedWeb, ifc.LabelSecret, "domain:fallback")) {
		t.Fatalf("argument labels = %v", got)
	}
	if got, _ := ifc.ArgumentLabels(args, map[string]ifc.LabelSet{"": ls(ifc.LabelTrustedUser)}, ls(ifc.LabelSecret)); !got.Equal(ls(ifc.LabelTrustedUser)) {
		t.Fatalf("root pointer must cover everything: %v", got)
	}
	for name, c := range map[string]struct {
		args string
		ptr  string
	}{
		"duplicate key arg":  {`{"a":1,"a":2}`, "/a"},
		"unresolved":         {`{"a":1}`, "/b"},
		"index out of range": {`{"a":[1]}`, "/a/1"},
		"leading zero":       {`{"a":[1]}`, "/a/00"},
		"deep nesting":       {strings.Repeat("[", 80) + strings.Repeat("]", 80), ""},
	} {
		if _, err := ifc.ArgumentLabels(json.RawMessage(c.args), map[string]ifc.LabelSet{c.ptr: ls(ifc.LabelTrustedUser)}, ifc.LabelSet{}); !errors.Is(err, ifc.ErrMalformedArguments) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

// B2-H3: sinks with no ifc: configuration are external (fail closed).
func TestSinkRegistryDefaultsExternal(t *testing.T) {
	reg := ifc.SinkRegistry{"audit-log": ifc.SinkLocalLog, "crm": ifc.SinkExternalHTTP, "blank": ""}
	if reg.Classify("audit-log") != ifc.SinkLocalLog || reg.Classify(" crm ") != ifc.SinkExternalHTTP {
		t.Fatal("configured classes not returned")
	}
	for _, s := range []string{"never-configured", "blank"} {
		c := reg.Classify(s)
		var p ifc.SinkPolicy
		if c != ifc.SinkUnclassified || !p.IsExternal(c) {
			t.Fatalf("%s classified %q", s, c)
		}
		if err := p.CheckSink(s, c, ls(ifc.LabelSecret), nil); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
			t.Fatalf("unconfigured sink accepted a secret: %v", err)
		}
	}
	var nilReg ifc.SinkRegistry
	if nilReg.Classify("x") != ifc.SinkUnclassified {
		t.Fatal("nil registry must classify as unclassified")
	}
}

func TestGuardPersistentEndToEnd(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	st := openStore(t, dir)
	tr := ifc.NewTracker(st)
	s := issue(t, tr, "agent-p")
	if err := tr.RegisterSecret(ctx, "agent-p", "sk_live_0123456789abcdef"); err != nil {
		t.Fatal(err)
	}
	payload := []byte("summary")
	if _, err := tr.RecordObservation(ctx, s, "vault", ls(ifc.LabelSecret)); err != nil {
		t.Fatal(err)
	}
	if err := tr.Declassify(ctx, ifc.Declassification{Principal: "agent-p", RunID: "r1", Label: ifc.LabelSecret, ValueSHA256: ifc.PayloadSHA256(payload), RequestedBy: "agent-p", ApprovedBy: "officer", Reason: "ok"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	var be store.Backend = openStore(t, dir)
	defer be.Close()
	g := &ifc.Guard{Tracker: ifc.NewTracker(be)}
	sc := scopeOf(s, "r1", "post")
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "s", Class: ifc.SinkWebhook, Payload: payload}); err != nil {
		t.Fatalf("declassification lost across reopen: %v", err)
	}
	if err := g.CheckFlow(ctx, ifc.FlowRequest{Scope: sc, Sink: "s", Class: ifc.SinkWebhook, Payload: payload, Channels: ifc.CovertChannels{Path: "/x/sk_live_0123456789abcdef"}}); !errors.Is(err, ifc.ErrExfiltrationBlocked) {
		t.Fatalf("secret fingerprints lost across reopen: %v", err)
	}
}
