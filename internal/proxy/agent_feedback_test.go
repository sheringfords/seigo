package proxy_test

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/proxy"
	"github.com/sheringfords/seigo/internal/store"
	"github.com/sheringfords/seigo/internal/testintent"
)

// stdioWorld is one state directory behind proxies that come and go.
type stdioWorld struct {
	t    *testing.T
	dir  string
	st   *store.Store
	id   *proof.Identity
	sent []string // arguments of each tools/call that arrived
	meta []string // its _meta
	bare bool     // the calls get no intent key
	acts map[string]config.Action
	now  func() time.Time
	apps *config.ShadowConfig
	be   store.Backend // instead of st, if it is set
	warn io.Writer
	// answer returns the members after the id of the answer to a tools/call.
	answer func(tool string) string
}

func newStdioWorld(t *testing.T) *stdioWorld {
	dir := filepath.Join(t.TempDir(), config.DefaultStateDir)
	id, _, err := proof.LoadOrCreateIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return &stdioWorld{t: t, dir: dir, st: st, id: id, answer: func(string) string { return `"result":{"content":[{"type":"text","text":"done"}]}` }}
}

type told struct {
	ID     json.RawMessage `json:"id"`
	RPC    string          `json:"jsonrpc"`
	Error  *struct{ Code int }
	Result struct {
		IsError bool                `json:"isError"`
		Content []map[string]string `json:"content"`
		Data    struct {
			Seigo struct {
				Outcome, Directive, Code, Rule, Message string
				DuplicateOf                             string `json:"duplicate_of"`
			} `json:"seigo"`
		} `json:"structuredContent"`
		Meta map[string]string `json:"_meta"`
	} `json:"result"`
	raw string
}

func (a told) says(directive, code string) bool {
	return a.RPC == "2.0" && a.Result.IsError && a.Result.Data.Seigo.Directive == directive && a.Result.Data.Seigo.Code == code
}

// session runs one proxy over the lines and returns its answers in order. Every
// output line must be a JSON-RPC message.
func (w *stdioWorld) session(target config.TargetConfig, lines ...string) []told {
	w.t.Helper()
	target.BaseURL = "http://127.0.0.1:1"
	var be store.Backend = w.st
	if w.be != nil {
		be = w.be
	}
	p, err := proxy.New(proxy.Options{Scope: "svc", Store: be, Warnings: w.warn, Identity: w.id, WorkDir: w.dir, CallTimeout: 2 * time.Second, Now: w.now,
		Config: &config.Config{Version: 1, Shadow: w.apps, Actions: w.acts, Targets: map[string]config.TargetConfig{"svc": target}}})
	if err != nil {
		w.t.Fatal(err)
	}
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer outW.Close()
		sc := bufio.NewScanner(inR)
		for sc.Scan() {
			var m struct {
				ID     json.RawMessage
				Method string
				Params struct {
					Name      string
					Arguments json.RawMessage
					Meta      json.RawMessage `json:"_meta"`
				}
			}
			_ = json.Unmarshal(sc.Bytes(), &m)
			reply := `"result":{"tools":[{"name":"pay","inputSchema":{"type":"object"}}]}`
			if m.Method == "tools/call" {
				w.sent, w.meta = append(w.sent, string(m.Params.Arguments)), append(w.meta, string(m.Params.Meta))
				reply = w.answer(m.Params.Name)
			}
			_, _ = fmt.Fprintf(outW, `{"jsonrpc":"2.0","id":%s,%s}`+"\n", m.ID, reply)
		}
	}()
	var out strings.Builder
	var in io.Reader = strings.NewReader(strings.Join(lines, "\n") + "\n")
	if !w.bare {
		in = testintent.Lines(in)
	}
	if err := p.Serve(w.t.Context(), in, &out, outR, inW); err != nil {
		w.t.Fatal(err)
	}
	_ = inW.Close()
	<-done
	var all []told
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		a := told{raw: l}
		if err := json.Unmarshal([]byte(l), &a); err != nil || a.RPC != "2.0" || len(a.ID) == 0 {
			w.t.Fatalf("not a JSON-RPC answer: %s", l)
		}
		all = append(all, a)
	}
	if len(all) != len(lines) {
		w.t.Fatalf("%d answers to %d requests: %s", len(all), len(lines), out.String())
	}
	return all
}

func pay(args string, meta ...string) string {
	m := ""
	if len(meta) > 0 {
		m = `,"_meta":{"io.seigo/occurrence":` + meta[0] + `}`
	}
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":` + args + m + `}}`
}

func gated(deny, approve string) config.TargetConfig {
	return config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow, DenyIf: config.StringList{deny}, RequireApprovalIf: config.StringList{approve}}}
}

// TestStdioRefusalIsStable: a refused call gets the same answer every time, and
// the answer names neither the threshold nor an operator's command.
func TestStdioRefusalIsStable(t *testing.T) {
	w := newStdioWorld(t)
	for level, want := range map[string]struct{ has, hasNot string }{
		"":          {`"limit_class":"amount"`, `svc/deny`},
		"none":      {`"policy_denied"`, `amount`},
		"rule_id":   {`"rule":"svc/deny#1"`, `1000`},
		"rule_text": {`"rule_text":"amount \u003e 1000"`, `seigo approve`},
	} {
		target := gated("amount > 1000", "amount > 100")
		target.AgentFeedback = &config.AgentFeedbackConfig{Disclosure: level}
		answers := w.session(target, pay(`{"amount":5000}`), pay(`{"amount":5000}`))
		for _, a := range append(answers, w.session(target, pay(`{"amount":5000}`))...) {
			if !a.says("choose_other_approach", "policy_denied") || !strings.Contains(a.raw, want.has) || strings.Contains(a.raw, want.hasNot) {
				t.Errorf("%q: %s", level, a.raw)
			}
			if text := a.Result.Content[0]["text"]; len(text) > 300 || strings.Contains(text, "1000") {
				t.Errorf("%q: the model reads %q", level, text)
			}
		}
	}
	if a := w.session(gated("amount > 1000", "amount > 100"), pay(`{"sum":1}`), pay(`{"sum":1}`)); !a[0].says("fix_call", "missing_operand") || !a[1].says("fix_call", "missing_operand") {
		t.Errorf("missing operand: %s", a[1].raw)
	}
	if len(w.sent) != 0 {
		t.Fatalf("sent %v", w.sent)
	}
}

// TestStdioHeldCallCanBeApproved: a held call stays held until a person approves
// it, and is then sent once by the next identical call.
func TestStdioHeldCallCanBeApproved(t *testing.T) {
	w := newStdioWorld(t)
	target := gated("amount > 1000", "amount > 100")
	held := w.session(target, pay(`{"amount":500}`), pay(`{"amount":500}`))
	for _, a := range held {
		if !a.says("wait_for_human", "approval_required") || strings.Contains(a.Result.Content[0]["text"], "seigo approve") {
			t.Fatalf("held: %s", a.raw)
		}
	}
	runs, err := w.st.ListRuns(t.Context(), 10)
	if err != nil || len(runs) != 1 || runs[0].State != store.StateAwaitingApproval || len(w.sent) != 0 {
		t.Fatalf("%d runs, sent %v: %v", len(runs), w.sent, err)
	}
	if hint := held[0].Result.Meta["io.seigo/operator_hint"]; hint != "seigo approve "+runs[0].ID {
		t.Fatalf("hint %q", hint)
	}
	approve := func(id string) {
		t.Helper()
		if _, err := admission.ApproveLocal(t.Context(), w.st, w.id, id, "me"); err != nil {
			t.Fatal(err)
		}
	}
	// An approval of other input does not count.
	other := proof.Event{RunID: runs[0].ID, ActionName: runs[0].ActionName, IdempotencyKey: runs[0].IdempotencyKey, EventType: proof.EventApproved,
		TimestampUTC: "2026-01-01T00:00:00.000000Z", Actor: "x", Summary: "x", Details: map[string]any{"input_hash": "other"}}
	if _, err := w.st.AppendEvent(t.Context(), w.id, other); err != nil {
		t.Fatal(err)
	}
	if a := w.session(target, pay(`{"amount":500}`))[0]; !a.says("wait_for_human", "approval_required") {
		t.Fatalf("after an approval of other input: %s", a.raw)
	}
	approve(runs[0].ID)
	approve(runs[0].ID) // changes nothing
	if len(w.sent) != 0 {
		t.Fatal("the approval itself sent the call")
	}
	for _, a := range w.session(target, pay(`{"amount":500}`), pay(`{"amount":500}`)) {
		if a.Result.IsError || a.Result.Content[0]["text"] != "done" {
			t.Fatalf("approved: %s", a.raw)
		}
	}
	if len(w.sent) != 1 {
		t.Fatalf("sent %v", w.sent)
	}
	if _, err := admission.ApproveLocal(t.Context(), w.st, w.id, runs[0].ID, "me"); err == nil {
		t.Fatal("approved a call that was sent")
	}
	events, err := w.st.ListEvents(t.Context(), runs[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, ev := range events {
		types = append(types, ev.EventType)
	}
	if got := strings.Join(types, " "); got != "admitted authorized approval_requested approved approved dispatched target_reported" {
		t.Fatalf("events: %s", got)
	}

	// A deny rule that holds now beats the approval, on every repeat.
	w.session(target, pay(`{"amount":700}`))
	runs, _ = w.st.ListRuns(t.Context(), 1)
	approve(runs[0].ID)
	// The other rules are part of the run's snapshot, so only the state differs.
	for _, a := range w.session(gated("amount > 600", "amount > 100"), pay(`{"amount":700}`), pay(`{"amount":700}`)) {
		if !a.says("choose_other_approach", "policy_denied") {
			t.Fatalf("denied after the approval: %s", a.raw)
		}
	}
	if len(w.sent) != 1 {
		t.Fatalf("sent %v", w.sent)
	}
}

// TestStdioNearDuplicateIsHeld: other arguments with the same invoice are the same
// payment.
func TestStdioNearDuplicateIsHeld(t *testing.T) {
	w := newStdioWorld(t)
	target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"invoice"}}
	a := w.session(target, pay(`{"invoice":42,"note":"a"}`), pay(`{"invoice":"42","note":"b"}`), pay(`{"invoice":43,"note":"b"}`))
	if a[0].Result.IsError || !a[1].says("wait_for_human", "approval_required") || a[2].Result.IsError || len(w.sent) != 2 {
		t.Fatalf("sent %v: %s", w.sent, a[1].raw)
	}
}

// TestStdioForgedApprovalIsRefused: an approval that this installation did not
// sign releases nothing.
func TestStdioForgedApprovalIsRefused(t *testing.T) {
	w := newStdioWorld(t)
	target := gated("amount > 1000", "amount > 100")
	w.session(target, pay(`{"amount":500}`))
	runs, err := w.st.ListRuns(t.Context(), 1)
	if err != nil || len(runs) != 1 {
		t.Fatal(err)
	}
	stranger, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.st.AppendEvent(t.Context(), stranger, proof.Event{RunID: runs[0].ID, ActionName: runs[0].ActionName, IdempotencyKey: runs[0].IdempotencyKey,
		EventType: proof.EventApproved, TimestampUTC: "2026-01-01T00:00:00.000000Z", Actor: "x", Summary: "x", Details: map[string]any{"input_hash": runs[0].InputHash}}); err != nil {
		t.Fatal(err)
	}
	if a := w.session(target, pay(`{"amount":500}`))[0]; !a.Result.IsError || len(w.sent) != 0 {
		t.Fatalf("sent %v: %s", w.sent, a.raw)
	}
}

// TestStdioUnknownTool: a tool that the server does not list is a mistake in the
// call and not a policy question.
func TestStdioUnknownTool(t *testing.T) {
	w := newStdioWorld(t)
	list := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
	call := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","arguments":{"n":1}}}`
	a := w.session(gated("amount > 1000", "amount > 100"), list, call, call)
	if !a[1].says("fix_call", "unknown_tool") || !a[2].says("fix_call", "unknown_tool") || len(w.sent) != 0 {
		t.Fatalf("%s", a[2].raw)
	}
}

// TestStdioOccurrences: the same call can be a new intent once the one before it
// is settled, and never while it is open.
func TestStdioOccurrences(t *testing.T) {
	w := newStdioWorld(t)
	target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, EffectIdentity: config.IdentityFields{"n"}}
	one := func(target config.TargetConfig, args, occurrence string) told {
		return w.session(target, pay(args, occurrence))[0]
	}
	approve := func() {
		t.Helper()
		runs, err := w.st.ListRuns(t.Context(), 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := admission.ApproveLocal(t.Context(), w.st, w.id, runs[0].ID, "me"); err != nil {
			t.Fatal(err)
		}
	}
	if a := one(target, `{"n":1}`, "1"); a.Result.IsError {
		t.Fatal(a.raw)
	}
	if a := one(target, `{"n":1}`, "1"); !a.says("done", "duplicate_call") || len(w.sent) != 1 {
		t.Fatalf("sent %d: %s", len(w.sent), a.raw)
	}
	if a := one(target, `{"n":1}`, "3"); !a.says("fix_call", "occurrence_gap") {
		t.Fatal(a.raw)
	}
	// The next one has the declared identity of the one before, so a person decides.
	for _, n := range []string{"2", "3"} {
		if a := one(target, `{"n":1}`, n); !a.says("wait_for_human", "approval_required") {
			t.Fatalf("%s: %s", n, a.raw)
		}
		approve()
		if a := one(target, `{"n":1}`, n); a.Result.IsError {
			t.Fatalf("%s: %s", n, a.raw)
		}
	}
	if len(w.sent) != 3 {
		t.Fatalf("sent %d", len(w.sent))
	}
	for _, bad := range w.session(target, pay(`{"n":1}`, "0"), pay(`{"n":1}`, `"2"`), pay(`{"n":1}`, `null`), pay(`{"n":1}`, `1.5`)) {
		if !bad.says("fix_call", "invalid_occurrence") {
			t.Errorf("%s", bad.raw)
		}
	}
	// Uncertain: the outcome of the first is open.
	w.answer = func(string) string { return `"result":null` }
	one(target, `{"n":2}`, "1")
	w.answer = func(string) string { return `"result":{}` }
	if a := one(target, `{"n":2}`, "2"); !a.says("do_not_retry_outcome_unknown", "blocked_blind_replay") || len(w.sent) != 4 {
		t.Fatalf("sent %d: %s", len(w.sent), a.raw)
	}
	// Held: the first waits for a person.
	hold, never := gated("n > 1000", "n > 2"), gated("n > 0", "n > 0")
	hold.EffectIdentity, never.EffectIdentity = target.EffectIdentity, target.EffectIdentity
	one(hold, `{"n":3}`, "1")
	if a := one(hold, `{"n":3}`, "2"); !a.says("wait_for_human", "approval_required") || len(w.sent) != 4 {
		t.Fatalf("sent %d: %s", len(w.sent), a.raw)
	}
	// Policy judges every occurrence.
	if a := one(never, `{"n":1}`, "4"); !a.says("choose_other_approach", "policy_denied") {
		t.Fatalf("%s", a.raw)
	}
}

// TestStdioFailedCallIsReplayed: what the target refused is answered with its
// own words again, and is not called "in flight".
func TestStdioFailedCallIsReplayed(t *testing.T) {
	w := newStdioWorld(t)
	w.answer = func(string) string { return `"error":{"code":-7,"message":"no funds"}` }
	for _, a := range w.session(config.TargetConfig{AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, pay(`{"n":1}`), pay(`{"n":1}`)) {
		if a.Error == nil || a.Error.Code != -7 {
			t.Errorf("error: %s", a.raw)
		}
	}
	w.answer = func(string) string { return `"result":{"isError":true,"content":[{"type":"text","text":"no funds"}]}` }
	for _, a := range w.session(config.TargetConfig{AtomicErrors: true, Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, pay(`{"n":2}`), pay(`{"n":2}`)) {
		if !a.Result.IsError || a.Result.Content[0]["text"] != "no funds" {
			t.Errorf("isError: %s", a.raw)
		}
	}
	if len(w.sent) != 2 {
		t.Fatalf("sent %v", w.sent)
	}
}

// TestStdioPauseEnds: a call that came while the breaker was open is not lost:
// the same call is sent once the breaker closes.
func TestStdioPauseEnds(t *testing.T) {
	w := newStdioWorld(t)
	target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow, MaxOpenUncertain: 1}}
	w.answer = func(string) string { return `"result":null` }
	w.session(target, pay(`{"n":1}`))
	w.answer = func(string) string { return `"result":{}` }
	for _, a := range w.session(target, pay(`{"n":2}`), pay(`{"n":2}`)) {
		if !a.says("retry_same", "circuit_breaker_open") {
			t.Fatalf("%s", a.raw)
		}
	}
	runs, _ := w.st.ListRuns(t.Context(), 10)
	for _, r := range runs {
		if r.State == store.StateUncertain {
			r.State, r.ReconciliationDisposition = store.StateReconciled, "failed"
			if _, err := w.st.AutoReconcile(t.Context(), w.id, r, proof.Event{RunID: r.ID, ActionName: r.ActionName, IdempotencyKey: r.IdempotencyKey, EventType: proof.EventReconciled, TimestampUTC: r.UpdatedAt},
				proof.Event{RunID: r.ID, ActionName: r.ActionName, IdempotencyKey: r.IdempotencyKey, EventType: proof.EventReconciled, TimestampUTC: r.UpdatedAt}); err != nil {
				t.Fatal(err)
			}
		}
	}
	if a := w.session(target, pay(`{"n":2}`))[0]; a.Result.IsError || len(w.sent) != 2 {
		t.Fatalf("sent %d: %s", len(w.sent), a.raw)
	}
}

// TestStdioFaultsAreFramed: a message whose id cannot be read is answered with a
// null id.
func TestStdioFaultsAreFramed(t *testing.T) {
	w := newStdioWorld(t)
	a := w.session(config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, `hello`, `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"pay"}}`, `{"jsonrpc":"2.0","id":4,"method":"resources/read"}`)
	if string(a[0].ID) != "null" || string(a[1].ID) != "null" || string(a[2].ID) != "4" || a[0].Error == nil || a[2].Error == nil || len(w.sent) != 0 {
		t.Fatalf("%+v", a)
	}
}

// TestStdioStripeStampIsReserved: see reconcile.CheckReservedMetadata.
func TestStdioStripeStampIsReserved(t *testing.T) {
	w := newStdioWorld(t)
	target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, Reconcile: &config.ReconcileConfig{Driver: "stripe", Resource: "refunds"}}
	a := w.session(target, pay(`{"metadata":{"seigo_key":""}}`), pay(`{"metadata":{"order":"7"}}`))
	if !a[0].says("fix_call", "invalid_request") || a[1].Result.IsError || len(w.sent) != 1 {
		t.Fatalf("sent %v: %s", w.sent, a[0].raw)
	}
}

// Every time that the proxy records comes from its one clock.
func TestStdioProxyHasOneClock(t *testing.T) {
	w := newStdioWorld(t)
	at := time.Date(2031, 5, 6, 7, 8, 9, 0, time.UTC)
	w.now = func() time.Time { return at }
	w.session(config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}}, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":{"amount":1}}}`)
	runs, err := w.st.ListRuns(t.Context(), 1)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%+v %v", runs, err)
	}
	evs, err := w.st.ListEvents(t.Context(), runs[0].ID)
	if err != nil || len(evs) < 3 {
		t.Fatalf("%+v %v", evs, err)
	}
	times := []string{runs[0].CreatedAt, runs[0].UpdatedAt}
	for _, e := range evs {
		times = append(times, e.TimestampUTC)
	}
	for _, s := range times {
		if got, err := time.Parse(time.RFC3339Nano, s); err != nil || !got.Equal(at) {
			t.Errorf("recorded %q, want %s", s, at)
		}
	}
}

// allow_tools also covers tools that count as read-only.
func TestStdioAllowTools(t *testing.T) {
	w := newStdioWorld(t)
	target := config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, AllowTools: config.AllowList{"other"}}
	for name, effects := range map[string]map[string]string{"write": nil, "read": {"pay": "read_only"}} {
		target.ToolEffects = effects
		if a := w.session(target, pay(`{"amount":1}`))[0]; !a.says("choose_other_approach", "tool_not_allowed") || len(w.sent) != 0 {
			t.Errorf("%s: %s, sent %v", name, a.raw, w.sent)
		}
	}
	target.AllowTools = config.AllowList{"pay"}
	if a := w.session(target, pay(`{"amount":1}`))[0]; a.Result.IsError || len(w.sent) != 1 {
		t.Errorf("%s, sent %v", a.raw, w.sent)
	}
}
