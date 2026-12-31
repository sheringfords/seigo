package proxy_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

func allowed(t config.TargetConfig) config.TargetConfig {
	t.Policy = &config.PolicyConfig{Default: config.DefaultAllow}
	return t
}

func payWith(args, meta string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"pay","arguments":` + args + `,"_meta":` + meta + `}}`
}

func (w *stdioWorld) states() (out []string) {
	w.t.Helper()
	runs, err := w.st.ListRuns(w.t.Context(), 10)
	if err != nil {
		w.t.Fatal(err)
	}
	for _, r := range runs {
		out = append(out, r.State)
	}
	return out
}

// A client on stdio has no headers, so the key is in the call.
func TestStdioIntent(t *testing.T) {
	w := newStdioWorld(t)
	w.bare = true
	none := allowed(config.TargetConfig{})
	if a := w.session(none, pay(`{"n":1}`))[0]; !a.says("fix_call", "intent_key_required") || len(w.sent) != 0 || len(w.states()) != 0 {
		t.Fatalf("no key, sent %d: %s", len(w.sent), a.raw)
	}
	keyed := payWith(`{"n":1}`, `{"io.seigo/intent-key":"k1","progressToken":7}`)
	first := w.session(none, keyed)[0]
	if first.Result.IsError || len(w.sent) != 1 || w.meta[0] != `{"progressToken":7}` {
		t.Fatalf("a key, sent %d with %s: %s", len(w.sent), w.meta, first.raw)
	}
	again := w.session(none, keyed)[0]
	if again.Result.IsError || len(w.sent) != 1 || again.Result.Meta["io.seigo/duplicate_of"] == "" || first.Result.Meta["io.seigo/duplicate_of"] != "" {
		t.Errorf("the same key, sent %d: %s", len(w.sent), again.raw)
	}
	for what, c := range map[string][2]string{
		"for another call":   {payWith(`{"n":2}`, `{"io.seigo/intent-key":"k1"}`), "idempotency_conflict"},
		"that is no text":    {payWith(`{"n":2}`, `{"io.seigo/intent-key":7}`), "invalid_request"},
		"with an occurrence": {payWith(`{"n":2}`, `{"io.seigo/intent-key":"k2","io.seigo/occurrence":2}`), "invalid_occurrence"},
	} {
		if a := w.session(none, c[0])[0]; !a.says("fix_call", c[1]) || len(w.sent) != 1 {
			t.Errorf("a key %s, sent %d: %s", what, len(w.sent), a.raw)
		}
	}
}

func TestStdioRepeatWithoutAKey(t *testing.T) {
	w := newStdioWorld(t)
	w.bare = true
	now := time.Now()
	w.now = func() time.Time { return now }
	declared := allowed(config.TargetConfig{EffectIdentity: config.IdentityFields{"n"}, EffectIdentityWindow: "1h"})
	if a := w.session(declared, pay(`{"n":1}`))[0]; a.Result.IsError || len(w.sent) != 1 {
		t.Fatalf("sent %d: %s", len(w.sent), a.raw)
	}
	a := w.session(declared, pay(`{"n":1}`))[0]
	if !a.says("done", "duplicate_call") || a.Result.Data.Seigo.DuplicateOf == "" || !strings.Contains(a.raw, "done") || len(w.sent) != 1 {
		t.Errorf("sent %d: %s", len(w.sent), a.raw)
	}
	now = now.Add(61 * time.Minute)
	if a := w.session(declared, pay(`{"n":1}`))[0]; a.Result.IsError || len(w.sent) != 2 {
		t.Errorf("after the window, sent %d: %s", len(w.sent), a.raw)
	}
}

// An error of the server says that the call failed, not that it changed nothing.
func TestStdioTargetErrors(t *testing.T) {
	for what, answer := range map[string]string{
		"isError":        `"result":{"isError":true,"content":[{"type":"text","text":"no funds"}]}`,
		"JSON-RPC error": `"error":{"code":-7,"message":"no funds"}`,
	} {
		for decl, c := range map[string]struct {
			target config.TargetConfig
			state  string
		}{
			"nothing declared":  {config.TargetConfig{}, store.StateUncertain},
			"atomic":            {config.TargetConfig{AtomicErrors: true}, store.StateFailed},
			"atomic tool":       {config.TargetConfig{ToolAtomicErrors: map[string]bool{"pay": true}}, store.StateFailed},
			"all but this tool": {config.TargetConfig{AtomicErrors: true, ToolAtomicErrors: map[string]bool{"pay": false}}, store.StateUncertain},
		} {
			w := newStdioWorld(t)
			w.answer = func(string) string { return answer }
			a := w.session(allowed(c.target), pay(`{"n":1}`))[0]
			if got := w.states(); len(got) != 1 || got[0] != c.state {
				t.Errorf("%s, %s: %v, want %s", what, decl, got, c.state)
			}
			if unknown := a.says("do_not_retry_outcome_unknown", "uncertain_outcome"); unknown != (c.state == store.StateUncertain) {
				t.Errorf("%s, %s: %s", what, decl, a.raw)
			}
			w.session(allowed(c.target), pay(`{"n":1}`))
			if len(w.sent) != 1 {
				t.Errorf("%s, %s: sent %d times", what, decl, len(w.sent))
			}
		}
	}
}

// A server on stdio gets no Idempotency-Key header, so the call has the key, or it does
// not count as idempotent.
func TestStdioIdempotentCallCarriesItsKey(t *testing.T) {
	w := newStdioWorld(t)
	tool := map[string]string{"pay": "idempotent"}
	keyed := allowed(config.TargetConfig{ToolEffects: tool, DedupeRetention: "24h", MCPIdempotency: &config.MCPIdempotency{Key: "arguments.request_id", Supported: true}})
	w.answer = func(string) string { return `"result":null` } // cannot be read
	w.session(keyed, pay(`{"n":1}`))
	w.answer = func(string) string { return `"result":{}` }
	if a := w.session(keyed, pay(`{"n":1}`))[0]; a.Result.IsError || len(w.sent) != 2 {
		t.Fatalf("sent %d: %s", len(w.sent), a.raw)
	}
	runs, err := w.st.ListRuns(t.Context(), 10)
	if err != nil || len(runs) != 1 {
		t.Fatalf("%d runs, %v", len(runs), err)
	}
	for _, sent := range w.sent {
		var args map[string]any
		if json.Unmarshal([]byte(sent), &args) != nil || args["request_id"] != runs[0].IdempotencyKey || runs[0].IdempotencyKey == "" {
			t.Errorf("sent %s, want the key %q", sent, runs[0].IdempotencyKey)
		}
	}

	// Without a key in the call the label counts for nothing: a lost call is not sent
	// again. The configuration refuses such a target.
	w = newStdioWorld(t)
	w.answer = func(string) string { return `"result":null` }
	for range 2 {
		w.session(allowed(config.TargetConfig{ToolEffects: tool, DedupeRetention: "24h"}), pay(`{"n":1}`))
	}
	if len(w.sent) != 1 {
		t.Errorf("a call without its key was sent %d times", len(w.sent))
	}
	// An action can have the label too, and says nothing about the server.
	w = newStdioWorld(t)
	w.acts = map[string]config.Action{"pay": {Command: "true", Effect: "idempotent", DedupeRetention: "24h"}}
	if a := w.session(allowed(config.TargetConfig{}), pay(`{"n":1}`))[0]; !a.says("choose_other_approach", "idempotency_key_not_carried") || len(w.sent) != 0 {
		t.Errorf("sent %d: %s", len(w.sent), a.raw)
	}
}

type pausing struct {
	store.Backend
	before func()
}

func (p *pausing) CreateRunWithEventIfNotExists(ctx context.Context, id *proof.Identity, r store.RunRecord, ev proof.Event) (store.RunRecord, bool, error) {
	if f := p.before; f != nil {
		p.before = nil
		f()
	}
	return p.Backend.CreateRunWithEventIfNotExists(ctx, id, r, ev)
}

// A call whose scope ends before its run is stored is refused, and leaves no run.
func TestStdioDelayedOccurrence(t *testing.T) {
	w := newStdioWorld(t)
	be := &pausing{Backend: w.st}
	w.bare, w.be = true, be
	now := time.Now()
	w.now = func() time.Time { return now }
	declared := allowed(config.TargetConfig{EffectIdentity: config.IdentityFields{"n"}, EffectIdentityWindow: "1h"})
	w.session(declared, pay(`{"n":1}`))
	now = now.Add(2 * time.Hour)
	be.before = func() { w.session(declared, pay(`{"n":1}`)) }
	a := w.session(declared, payWith(`{"n":1}`, `{"io.seigo/occurrence":2}`))[0]
	if !a.says("retry_same", "operation_conflict") || len(w.sent) != 2 || len(w.states()) != 2 {
		t.Errorf("sent %d, runs %v: %s", len(w.sent), w.states(), a.raw)
	}
}

// The key of a pruned run is still used on stdio, too.
func TestStdioCallUnderAPrunedKey(t *testing.T) {
	w := newStdioWorld(t)
	w.bare = true
	none := allowed(config.TargetConfig{})
	keyed := payWith(`{"n":1}`, `{"io.seigo/intent-key":"k1"}`)
	if a := w.session(none, keyed)[0]; a.Result.IsError || len(w.sent) != 1 {
		t.Fatal(a.raw)
	}
	runs, err := w.st.ListRuns(t.Context(), 10)
	if err != nil || len(runs) != 1 {
		t.Fatal(runs, err)
	}
	if err := store.PruneTestRuns(t.Context(), w.st, w.id, time.Now().Add(40*24*time.Hour), runs[0].ID); err != nil {
		t.Fatal(err)
	}
	a := w.session(none, keyed)[0]
	if !a.Result.IsError || a.Result.Data.Seigo.Code != "run_pruned" || !strings.Contains(a.raw, runs[0].ID) || len(w.sent) != 1 {
		t.Errorf("sent %d: %s", len(w.sent), a.raw)
	}
}
