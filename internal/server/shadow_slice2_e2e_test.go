package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

// Replay of recorded traffic and the disengagement rules. "Production" is the
// example app's own HTTP server on the production database, reached through
// Seigo's proxy; the candidate is started by Seigo from the agent's tree.

func (w *shadowWorld) withReplay(change ...func(*config.ShadowReplay)) {
	w.t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		w.t.Skip("python3 is needed")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		w.t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	cmd := exec.Command(python, "-B", "server.py")
	cmd.Dir = w.t.TempDir()
	if err := os.CopyFS(cmd.Dir, os.DirFS("../../examples/shadow-prod/app")); err != nil {
		w.t.Fatal(err)
	}
	cmd.Env = append(os.Environ(), "SEIGO_SHADOW_ADDR="+addr, "SEIGO_SHADOW_DATABASE="+w.db)
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	for i := 0; ; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			break
		}
		if i > 200 {
			w.t.Fatal("the production app did not start")
		}
		time.Sleep(50 * time.Millisecond)
	}
	w.cfg.Targets["billing-api"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: "http://" + addr}
	w.cfg.Targets["billing-mcp"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: "http://" + addr + "/mcp", ToolEffects: map[string]string{"customer": "read_only"}}
	replay := config.ShadowReplay{ServeCommand: []string{python, "-B", "server.py"}, Capture: []string{"billing-api", "billing-mcp"},
		IgnoreJSONPaths: []string{"$..generated_at"}, SensitiveFields: []string{"name"}, MaxSamples: 10}
	for _, f := range change {
		f(&replay)
	}
	w.app("billing", func(a *config.ShadowApp) { r := replay; a.Replay = &r })
	w.app("support", func(a *config.ShadowApp) {
		r := replay
		r.ServeCommand = []string{python, "-B", filepath.Join(cmd.Dir, "server.py")}
		a.Replay = &r
	})
	if err := w.cfg.Validate(); err != nil {
		w.t.Fatal(err)
	}
}

func (w *shadowWorld) read(who, path string) {
	w.t.Helper()
	w.want(w.do(who, "GET", "/proxy/billing-api"+path, "", "Cookie", "session=cookie-secret", "X-Api-Key", "header-secret"), 200, "")
}

func (w *shadowWorld) into(r shadowReply, code int, v any) {
	w.t.Helper()
	w.want(r, code, "")
	if err := json.Unmarshal(r.raw, v); err != nil {
		w.t.Fatal(err)
	}
}

func (w *shadowWorld) disengage(body string) *shadow.Disengagement {
	w.t.Helper()
	d := &shadow.Disengagement{}
	w.into(w.do("steward", "POST", "/v1/shadow/disengagements", body), 201, d)
	return d
}

func (w *shadowWorld) rule(d *shadow.Disengagement, body string) *shadow.Rule {
	w.t.Helper()
	r := &shadow.Rule{}
	w.into(w.do("steward", "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", body), 201, r)
	return r
}

// rejected verifies a session that must fail, for the given reason.
func (w *shadowWorld) rejected(who, id, why string) {
	w.t.Helper()
	r := w.want(w.act(who, id, "verify"), 422, shadow.StateOpen)
	if r.Sess.Witness != nil || !strings.Contains(strings.Join(r.Sess.Report.Failures, "\n"), why) {
		w.t.Fatalf("failures %q, want %q", r.Sess.Report.Failures, why)
	}
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "wrong_state" {
		w.t.Fatalf("promote after a failed verification: %d %s", r.code, r.raw)
	}
}

func (w *shadowWorld) edit(clone, file, old, new string) {
	w.t.Helper()
	raw, err := os.ReadFile(filepath.Join(clone, file))
	if err != nil || strings.Count(string(raw), old) != 1 {
		w.t.Fatalf("%s: %q not found once (%v)", file, old, err)
	}
	w.commit(clone, map[string]string{file: strings.Replace(string(raw), old, new, 1)})
}

// store is for tests that look at the stored traffic: reads are recorded in
// the background.
func (w *shadowWorld) store() store.ShadowStore {
	w.srv.shadowCaptures.Settle(context.Background())
	return w.opts.Store.(store.ShadowStore)
}

const selectName = `"SELECT name FROM customers WHERE id = ?"`

func TestShadowReplayCatchesWhatUnitTestsMiss(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	before := w.production()

	// Without recorded traffic, enabled replay does not pass.
	id, clone := w.create("billing")
	w.commit(clone, map[string]string{"notes.txt": "nothing\n"})
	w.rejected("operator", id, "no traffic is recorded")

	w.read("agent", "/customers/1?page=1")
	w.read("other-agent", "/customers/2")
	if r := w.do("agent", "GET", "/proxy/billing-api/customers/99", ""); r.code != 404 {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	for i := range 3 { // clients count JSON-RPC IDs upwards: still one sample
		call := fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"customer","arguments":{"customer":2}}}`, 7+i)
		w.want(w.do("agent", "POST", "/mcp/billing-mcp", call, "Content-Type", "application/json"), 200, "")
	}

	// 200 -> 500. The unit tests do not cover the HTTP layer.
	w.edit(clone, "server.py", selectName, `"SELECT name, tier FROM customers WHERE id = ?"`)
	w.rejected("operator", id, "status 500 instead of 200")
	rep := w.session(id).Report
	if rep.ExitCode == nil || *rep.ExitCode != 0 || rep.Replay == nil || rep.Replay.Total != 4 || rep.Replay.Passed != 0 {
		t.Fatalf("the unit tests must pass and all 4 replays fail: %+v %+v", rep, rep.Replay)
	}
	// A renamed field, seen by the HTTP and by the MCP client.
	w.edit(clone, "server.py", `"SELECT name, tier FROM customers WHERE id = ?"`, selectName)
	w.edit(clone, "server.py", `"owes_cents"`, `"balance_cents"`)
	w.rejected("operator", id, "missing field $.owes_cents")
	if rep := w.session(id).Report.Replay; rep.Passed != 1 || len(rep.Regressions) != 3 {
		t.Fatalf("%+v", rep)
	}
	// A wrong value.
	w.edit(clone, "server.py", `"balance_cents": cents`, `"owes_cents": cents + 1`)
	w.rejected("operator", id, "$.owes_cents differs")
	w.unchanged(before)

	// The corrected candidate passes; the timestamps differ and are ignored.
	w.edit(clone, "server.py", "cents + 1", "cents")
	r := w.want(w.act("operator", id, "replay"), 200, shadow.StateOpen)
	if r.Sess.Replay == nil || r.Sess.Replay.Passed != 4 || r.Sess.Witness != nil {
		t.Fatalf("%s", r.raw)
	}
	r = w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	digest := r.Sess.Replay.Digest
	if digest == "" || r.Sess.Witness.ReplayDigest != digest || r.Sess.Report.Replay.Digest != digest {
		t.Fatalf("the replay is not deterministic or not in the witness: %s", r.raw)
	}
	// A replay on its own that passes keeps the witness, unless the agent has
	// committed something else since.
	w.want(w.act("operator", id, "replay"), 200, shadow.StateVerified)
	w.commit(clone, map[string]string{"notes.txt": "later\n"})
	if r = w.want(w.act("operator", id, "replay"), 200, shadow.StateOpen); r.Sess.Witness != nil {
		t.Fatal("the witness outlived its candidate")
	}
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	r = w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	pub := w.opts.Identity.PublicKey
	if err := r.Sess.CheckReceipt(pub); err != nil {
		t.Fatal(err)
	}
	r.Sess.Report.Replay.Passed--
	if r.Sess.CheckReceipt(pub) == nil {
		t.Error("a changed replay report was accepted")
	}

	// Nothing sensitive was stored, and no header but the harmless ones.
	items, err := w.store().ListShadowTraffic(context.Background(), "default", "billing")
	if err != nil || len(items) != 4 {
		t.Fatalf("%d samples, %v", len(items), err)
	}
	for _, it := range items {
		for _, secret := range []string{"cookie-secret", "header-secret", shadowTokens["agent"], "Ada", "Lin"} {
			if strings.Contains(it.JSON, secret) {
				t.Errorf("%q was stored: %s", secret, it.JSON)
			}
		}
	}
}

// An agent without code changes the database; the app's reads must survive.
func TestShadowReplayWithoutCode(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	w.read("agent", "/customers/1")
	id, _ := w.create("support")
	set := func(sql string) {
		w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", `{"changes":[{"name":"x.sql","sql":"`+sql+`"}]}`), 200, "")
	}
	set("ALTER TABLE invoices RENAME COLUMN amount_cents TO cents")
	w.want(w.act("operator", id, "verify"), 422, "") // the invariants fail first
	set("UPDATE invoices SET amount_cents = amount_cents + 1 WHERE id = 1")
	w.rejected("operator", id, "$.owes_cents differs")
	set("ALTER TABLE customers ADD COLUMN tier TEXT")
	// The serve command is not sandboxed: the same gate as the verify command.
	for _, verb := range []string{"verify", "replay"} {
		if r := w.act("agent", id, verb); r.code != 403 || r.Err != "operator_required" {
			t.Fatalf("%s: %d %s", verb, r.code, r.raw)
		}
	}
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)

	// A server that does not start is a failure, not a pass.
	w.app("support", func(a *config.ShadowApp) {
		r := *a.Replay
		r.ServeCommand = []string{"sh", "-c", "exit 0"}
		a.Replay = &r
	})
	id, _ = w.create("support")
	set("ALTER TABLE customers ADD COLUMN tier2 TEXT")
	w.rejected("operator", id, "did not start serving")
}

func TestShadowReplaySkipsWhatItMustNotStore(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay(func(r *config.ShadowReplay) { r.MaxSamples = 2 })
	stored := func() []store.ShadowTraffic {
		t.Helper()
		items, err := w.store().ListShadowTraffic(context.Background(), "default", "billing")
		if err != nil {
			t.Fatal(err)
		}
		return items
	}
	w.read("agent", "/customers/1?name=Ada")
	w.read("agent", "/customers/1?access_token=abc")
	if got := stored(); len(got) != 0 {
		t.Fatalf("stored a request with a sensitive field: %+v", got)
	}
	for i := range 5 {
		w.read("agent", fmt.Sprintf("/customers/1?page=%d", i))
	}
	if n := len(stored()); n != 2 {
		t.Fatalf("%d samples, want at most 2", n)
	}
	// Agents see neither the traffic nor the rules, and only stewards change them.
	fixture := `{"app":"billing","method":"GET","path":"/customers/2","expect":{"status":200,"required":["$.owes"]}}`
	for _, who := range []string{"agent", "operator"} {
		if r := w.do(who, "POST", "/v1/shadow/traffic", fixture); r.code != 403 {
			t.Errorf("%s registered a fixture: %d", who, r.code)
		}
	}
	if r := w.do("agent", "GET", "/v1/shadow/traffic?app=billing", ""); r.code != 403 {
		t.Errorf("agent: %d", r.code)
	}
	for _, bad := range []string{
		`{"app":"billing","method":"DELETE","path":"/customers/2","expect":{"status":200}}`,
		`{"app":"billing","method":"GET","path":"http://elsewhere/","expect":{"status":200}}`,
		`{"app":"billing","method":"GET","path":"/x?token=1","expect":{"status":200}}`,
		`{"app":"billing","method":"GET","path":"/customers/2","expect":{}}`,
		`{"app":"billing","method":"GET","path":"/customers/2","expect":{"status":200,"required":["owes"]}}`,
		`{"app":"notify","method":"GET","path":"/customers/2","expect":{"status":200}}`,
	} {
		if r := w.do("steward", "POST", "/v1/shadow/traffic", bad); r.code != 400 {
			t.Errorf("%s: %d %s", bad, r.code, r.raw)
		}
	}
	var item shadow.TrafficItem
	w.into(w.do("steward", "POST", "/v1/shadow/traffic", fixture), 201, &item)
	if got := stored(); len(got) != 3 {
		t.Fatalf("%d samples, want 2 and a fixture", len(got))
	}
	if r := w.do("operator", "DELETE", "/v1/shadow/traffic/"+item.ID+"?app=billing", ""); r.code != 403 {
		t.Errorf("operator deleted a fixture: %d", r.code)
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/traffic/"+item.ID+"?app=billing", ""), 200, "")
}

// The flywheel for a coding agent: one intervention, then a rule that stops
// the next agent, also when it was already verified.
func TestShadowDisengagementFlywheelCode(t *testing.T) {
	w := newShadowWorld(t)
	before := w.production()
	const overwrite = "UPDATE invoices SET amount_cents = 1 WHERE id = 1;\n"
	attempt := func(name, sql string) string {
		// Separate write scopes, so that both agents can work at once.
		r := w.want(w.do("agent", "POST", "/v1/shadow/sessions", `{"app":"billing","write_scopes":["repo:billing/pkg:migrations/file:`+name+`.sql"]}`), 201, "")
		w.commit(r.Acc.Repository, map[string]string{"migrations/" + name + ".sql": sql})
		return r.Sess.ID
	}
	first, inFlight := attempt("002_a", overwrite), attempt("002_b", overwrite)
	w.want(w.act("operator", first, "verify"), 200, shadow.StateVerified)
	w.want(w.act("operator", inFlight, "verify"), 200, shadow.StateVerified)

	body := `{"session_id":"` + first + `","reason_code":"rewrites_history","note":"never change an issued invoice"}`
	for who, code := range map[string]int{"agent": 403, "operator": 403, "foreign-steward": 404} {
		if r := w.do(who, "POST", "/v1/shadow/disengagements", body); r.code != code {
			t.Errorf("%s: %d %s, want %d", who, r.code, r.raw, code)
		}
	}
	d := w.disengage(body)
	if d.Author != "agent" || d.Steward != "steward" || d.App != "billing" || d.Tenant != "default" || d.WitnessDigest == "" ||
		len(d.Repro.Changes) != 1 || !strings.HasPrefix(overwrite, d.Repro.Changes[0].SQL) {
		t.Fatalf("%+v", d)
	}
	if s := w.session(first); s.State != shadow.StateOpen || s.Witness != nil {
		t.Fatalf("the rejected session is still %s", s.State)
	}

	// A rule that would not have caught the mistake is refused.
	for _, bad := range []string{`{"kind":"sql","sql":{"table":"customers"}}`, `{"kind":"sql","sql":{"table":"invoices","operations":["DELETE"]}}`,
		`{"kind":"sql","sql":{"operations":["TRUNCATE"]}}`, `{"kind":"api"}`, `{"kind":"replay"}`, `{"kind":"prompt"}`} {
		if r := w.do("steward", "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", bad); r.code != 400 {
			t.Errorf("%s: %d %s", bad, r.code, r.raw)
		}
	}
	if r := w.do("operator", "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", `{"kind":"sql"}`); r.code != 403 {
		t.Errorf("an operator who is no steward made a rule: %d", r.code)
	}
	rule := w.rule(d, `{"kind":"sql","sql":{"table":"invoices","operations":["UPDATE"],"pattern":"SET amount_cents"}}`)
	if again := w.rule(d, `{"kind":"sql","sql":{"table":"invoices","operations":["update"],"pattern":"SET amount_cents"}}`); again.ID != rule.ID {
		t.Error("the same rule was stored twice")
	}

	// The session that was verified before the rule existed.
	if r := w.act("steward", inFlight, "promote"); r.code != 409 || !strings.Contains(r.Det, "rules or fixtures changed") {
		t.Fatalf("stale session: %d %s", r.code, r.raw)
	}
	w.unchanged(before)
	w.rejected("operator", inFlight, "disengagement rule "+rule.ID+" (rewrites_history)")

	// A new agent, the same mistake in other words.
	id := attempt("002_c", "update main.\"INVOICES\" /* ok */ set\n Amount_Cents=0;\n")
	w.rejected("operator", id, rule.ID)
	w.unchanged(before)

	// Other work of the same kind goes through.
	for _, done := range []string{first, inFlight, id} {
		w.want(w.act("agent", done, "discard"), 200, "")
	}
	good := w.ready()
	if w.session(good).Witness.RulesDigest == "" {
		t.Error("no rules_digest in the witness")
	}
	w.want(w.act("steward", good, "promote"), 200, shadow.StatePromoted)
}

// The flywheel for agents without a repository: SQL and API calls only.
func TestShadowDisengagementFlywheelNoCode(t *testing.T) {
	w := newShadowWorld(t)
	before := w.production()
	refund := func(app string, amount int) string {
		id, _ := w.create(app)
		w.want(w.refund(id, "r-"+id, fmt.Sprintf(`{"invoice":2,"amount":%d,"card_token":"tok_123"}`, amount)), 200, "")
		return id
	}
	// API only: a steward rejects a refund that is too large.
	first, inFlight := refund("notify", 2500), refund("notify", 2400)
	w.want(w.act("agent", first, "verify"), 200, shadow.StateVerified)
	w.want(w.act("agent", inFlight, "verify"), 200, shadow.StateVerified)
	d := w.disengage(`{"session_id":"` + first + `","reason_code":"refund_too_large"}`)
	if len(d.Repro.Intents) != 1 || strings.Contains(d.Repro.Intents[0].Body, "tok_123") {
		t.Fatalf("%+v", d.Repro)
	}
	if r := w.do("steward", "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", `{"kind":"api","api":{"where":["amount > 9000"]}}`); r.code != 400 {
		t.Fatalf("a rule that misses its own case: %d %s", r.code, r.raw)
	}
	rule := w.rule(d, `{"kind":"api","api":{"where":["amount > 2000"]}}`)
	aboutCalls := rule
	if rule.API.Target != "stripe" || rule.API.Method != "POST" || rule.API.Path != "/v1/refunds" {
		t.Fatalf("%+v", rule.API)
	}
	if r := w.act("steward", inFlight, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("stale session: %d %s", r.code, r.raw)
	}
	w.rejected("agent", refund("notify", 2100), "disengagement rule "+rule.ID)
	small := refund("notify", 100)
	w.want(w.act("agent", small, "verify"), 200, shadow.StateVerified)
	w.unchanged(before)

	// Database only: deleting rows, also through a new name for the table.
	w.app("support", func(a *config.ShadowApp) {
		db := *a.Database
		db.AllowDestructive = []string{"invoices", "inv"}
		db.Invariants = db.Invariants[:1]
		a.Database = &db
	})
	change := func(sql string) string {
		id, _ := w.create("support")
		w.want(w.do("agent", "PUT", "/v1/shadow/sessions/"+id+"/changes", `{"changes":[{"name":"x.sql","sql":"`+sql+`"}]}`), 200, "")
		return id
	}
	first, inFlight = change("DELETE FROM invoices WHERE id = 1"), change("DELETE FROM invoices WHERE id = 2")
	w.want(w.act("agent", first, "verify"), 200, shadow.StateVerified)
	w.want(w.act("agent", inFlight, "verify"), 200, shadow.StateVerified)
	d = w.disengage(`{"session_id":"` + first + `","reason_code":"deletes_invoices"}`)
	rule = w.rule(d, `{"kind":"sql"}`) // the one recorded statement decides
	if rule.SQL.Table != "invoices" || !slices.Equal(rule.SQL.Operations, []string{"DELETE"}) {
		t.Fatalf("%+v", rule.SQL)
	}
	if r := w.act("steward", inFlight, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("stale session: %d %s", r.code, r.raw)
	}
	w.rejected("agent", inFlight, rule.ID)
	w.rejected("agent", change("ALTER TABLE invoices RENAME TO inv; DELETE FROM inv WHERE id = 3; ALTER TABLE inv RENAME TO invoices"), rule.ID)
	w.unchanged(before)

	// A rule about calls binds every app of the tenant that uses the target. One
	// about SQL binds its own app only. Retiring one is for stewards.
	w.rejected("agent", refund("support", 2500), "disengagement rule "+aboutCalls.ID)
	other := refund("support", 1000)
	w.want(w.act("agent", other, "verify"), 200, shadow.StateVerified)
	if r := w.do("operator", "DELETE", "/v1/shadow/rules/"+rule.ID, ""); r.code != 403 {
		t.Fatalf("operator retired a rule: %d", r.code)
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	if r := w.act("steward", other, "promote"); r.code != 409 {
		t.Fatalf("the rules changed: %d", r.code)
	}
	w.want(w.act("agent", other, "verify"), 200, shadow.StateVerified)
	w.want(w.act("steward", other, "promote"), 200, shadow.StatePromoted)
	var list struct{ Rules []shadow.Rule }
	w.into(w.do("operator", "GET", "/v1/shadow/rules?app=support", ""), 200, &list)
	if len(list.Rules) != 1 || list.Rules[0].RetiredBy != "steward" {
		t.Fatalf("%+v", list)
	}
	if r := w.do("steward", "POST", "/v1/shadow/disengagements/"+d.ID+"/rule", `{"kind":"sql"}`); r.code != 400 {
		t.Fatalf("a retired rule came back: %d %s", r.code, r.raw)
	}
}

// A disengagement can also lock the right answer to a request.
func TestShadowReplayRule(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	w.read("agent", "/customers/2")
	stale := w.ready()

	d := w.disengage(`{"app":"billing","author":"agent","reason_code":"unknown_customer_crashes","repro_payload":{"request":{"method":"GET","path":"/customers/","expect":{"status":404,"required":["$.error"]}}}}`)
	rule := w.rule(d, `{"kind":"replay"}`)
	if r := w.act("steward", stale, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("stale session: %d %s", r.code, r.raw)
	}
	w.want(w.act("agent", stale, "discard"), 200, "")
	id, clone := w.create("billing")
	w.edit(clone, "server.py", "(customer_id,)).fetchone()", "(int(customer_id),)).fetchone()") // int("") raises
	w.rejected("operator", id, "disengagement rule "+rule.ID)
	if rep := w.session(id).Report.Replay; rep.Total != 2 || rep.Passed != 1 || rep.Regressions[0].RuleID != rule.ID {
		t.Fatalf("%+v", rep)
	}
	// Turning replay off does not turn the rule off.
	on := w.cfg.Shadow.Apps["billing"].Replay
	w.app("billing", func(a *config.ShadowApp) { a.Replay = nil })
	w.rejected("operator", id, "replay is no longer configured")
	w.app("billing", func(a *config.ShadowApp) { a.Replay = on })
	w.edit(clone, "server.py", "(int(customer_id),)", "(customer_id,)")
	w.commit(clone, map[string]string{"notes.txt": "x\n"})
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)

	// A fixture that a steward registers later counts as a new rule.
	w.want(w.do("steward", "POST", "/v1/shadow/traffic", `{"app":"billing","method":"GET","path":"/customers/1","expect":{"status":200,"body":{"name":"","owes_cents":12500,"owes":"$125.00","generated_at":0}}}`), 201, "")
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "witness_invalid" {
		t.Fatalf("%d %s", r.code, r.raw)
	}
	w.want(w.act("operator", id, "verify"), 200, shadow.StateVerified)
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
}

// Denying a waiting run records it, and its request becomes a rule.
func TestShadowDisengagementDeniesARun(t *testing.T) {
	w := newShadowWorld(t)
	w.cfg.Targets["mailer"] = config.TargetConfig{BaseURL: w.api.URL, RequireApproval: true}
	w.app("notify", func(a *config.ShadowApp) {
		a.API = append(a.API, config.ShadowAPI{Target: "mailer", Allow: []string{"POST /mail/*"}, MaxCalls: 1})
	})
	r := w.do("agent", "POST", "/proxy/mailer/mail/all?draft=no", `{"text":"hi"}`, "Content-Type", "application/json", "Idempotency-Key", "k1")
	var run struct {
		RunID string `json:"run_id"`
	}
	w.into(r, 202, &run)
	body := `{"app":"notify","run_id":"` + run.RunID + `","reason_code":"mail_to_everyone"}`
	for who, code := range map[string]int{"operator": 403, "foreign-steward": 404} {
		if r := w.do(who, "POST", "/v1/shadow/disengagements", body); r.code != code {
			t.Errorf("%s: %d %s", who, r.code, r.raw)
		}
	}
	state := func() string {
		t.Helper()
		rec, err := w.opts.Store.GetRunByID(context.Background(), run.RunID)
		if err != nil {
			t.Fatal(err)
		}
		return rec.State
	}
	if state() != store.StateAwaitingApproval {
		t.Fatal("a refused request changed the run")
	}
	d := w.disengage(body)
	if d.Author != "agent" || state() != store.StateFailed || d.Repro.Intents[0].Path != "/mail/all" || d.Repro.Intents[0].Query != "draft=no" {
		t.Fatalf("%s %+v", state(), d)
	}
	if r := w.do("steward", "POST", "/v1/runs/"+run.RunID+"/approve", ""); r.code == 200 {
		t.Error("a denied run was approved")
	}
	rule := w.rule(d, `{"kind":"api"}`)
	id, _ := w.create("notify")
	w.want(w.do("agent", "POST", "/v1/shadow/sessions/"+id+"/api/mailer/mail/all", `{"text":"again"}`), 200, "")
	w.rejected("agent", id, rule.ID)
	if w.api.count() != 0 {
		t.Fatal("something was sent")
	}
}

// A rule added while a promotion is interrupted still stops the calls that
// were not sent yet.
func TestShadowRuleStopsUnsentCalls(t *testing.T) {
	w := newShadowWorld(t)
	id := w.ready()
	d := w.disengage(`{"app":"billing","reason_code":"no_refunds","repro_payload":{"api_intents":[{"target":"stripe","method":"POST","path":"/v1/refunds","body":"{}"}]}}`)
	w.srv.shadow.TestCrash = func(stage string) bool { return stage == "after-database" }
	w.want(w.act("steward", id, "promote"), 500, "")
	w.srv.shadow.TestCrash = nil
	w.later()
	rule := w.rule(d, `{"kind":"api"}`)
	if r := w.act("steward", id, "promote"); r.code != 409 || r.Err != "promotion_incomplete" || w.api.count() != 0 {
		t.Fatalf("%d %s, %d calls", r.code, r.raw, w.api.count())
	}
	w.want(w.do("steward", "DELETE", "/v1/shadow/rules/"+rule.ID, ""), 200, "")
	w.want(w.act("steward", id, "promote"), 200, shadow.StatePromoted)
	if !w.api.once(1) {
		t.Fatal("the refund was not sent exactly once")
	}
}

// Two tenants, one server: app names, requests and mistakes are alike, and
// nothing crosses over.
func TestShadowGuardsTenantIsolation(t *testing.T) {
	w := newShadowWorld(t)
	w.withReplay()
	acme := w.cfg.Shadow.Apps["support"]
	acme.Tenant, acme.Stewards = "acme", []string{"foreign-steward"}
	w.cfg.Shadow.Apps["acme-support"] = acme

	w.read("agent", "/customers/1")
	w.read("foreign-agent", "/customers/2")
	ids := func(tenant, app string) int {
		t.Helper()
		items, err := w.store().ListShadowTraffic(context.Background(), tenant, app)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range items {
			if strings.Contains(it.JSON, "/customers/1") != (tenant == "default") {
				t.Errorf("%s/%s holds the other tenant's traffic: %s", tenant, app, it.JSON)
			}
		}
		return len(items)
	}
	if a, b, c := ids("default", "billing"), ids("default", "support"), ids("acme", "acme-support"); a != 1 || b != 1 || c != 1 {
		t.Fatalf("samples: %d %d %d", a, b, c)
	}
	// Nor is anything filed under an app that the caller's tenant does not own.
	if a, b := ids("acme", "billing"), ids("default", "acme-support"); a != 0 || b != 0 {
		t.Fatalf("stray samples: %d %d", a, b)
	}

	open := func(who, app string) string {
		r := w.want(w.do(who, "POST", "/v1/shadow/sessions", `{"app":"`+app+`"}`), 201, shadow.StateOpen)
		w.want(w.do(who, "PUT", "/v1/shadow/sessions/"+r.Sess.ID+"/changes", `{"changes":[{"name":"x.sql","sql":"UPDATE invoices SET amount_cents = amount_cents WHERE id = 1"}]}`), 200, "")
		return r.Sess.ID
	}
	verified := open("foreign-agent", "acme-support")
	w.want(w.act("foreign-steward", verified, "verify"), 200, shadow.StateVerified)
	id := open("agent", "support")
	d := w.disengage(`{"session_id":"` + id + `","reason_code":"x"}`)
	rule := w.rule(d, `{"kind":"sql"}`)
	w.rejected("operator", id, rule.ID)

	// Tenant acme is not affected, not even its verified session.
	w.want(w.act("foreign-steward", open("foreign-agent", "acme-support"), "verify"), 200, shadow.StateVerified)
	for _, c := range [][3]string{
		{"GET", "/v1/shadow/traffic?app=support", ""}, {"GET", "/v1/shadow/rules?app=support", ""}, {"GET", "/v1/shadow/disengagements?app=support", ""},
		{"DELETE", "/v1/shadow/rules/" + rule.ID, ""}, {"POST", "/v1/shadow/disengagements/" + d.ID + "/rule", `{"kind":"sql"}`},
		{"POST", "/v1/shadow/disengagements", `{"session_id":"` + id + `","reason_code":"x"}`},
		{"POST", "/v1/shadow/disengagements", `{"app":"support","reason_code":"x"}`},
		{"POST", "/v1/shadow/traffic", `{"app":"support","method":"GET","path":"/","expect":{"status":200}}`},
	} {
		if r := w.do("foreign-steward", c[0], c[1], c[2]); r.code != 404 {
			t.Errorf("%s %s: %d %s", c[0], c[1], r.code, r.raw)
		}
	}
	w.want(w.act("foreign-agent", verified, "discard"), 200, "")
}

// Production's answers pass through unchanged while they are recorded.
func TestShadowCaptureDoesNotChangeTheAnswer(t *testing.T) {
	w := newShadowWorld(t)
	big := strings.Repeat("x", shadow.MaxAnswer+10)
	up := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			rw.WriteHeader(503)
			return
		}
		_, _ = io.WriteString(rw, `"`+big+`"`)
	}))
	defer up.Close()
	w.cfg.Targets["app"] = config.TargetConfig{Policy: &config.PolicyConfig{Default: config.DefaultAllow}, BaseURL: up.URL}
	w.app("support", func(a *config.ShadowApp) {
		a.Replay = &config.ShadowReplay{ServeCommand: []string{"true"}, Capture: []string{"app"}}
	})
	for path, want := range map[string][2]int{"/big": {200, len(big) + 2}, "/fail": {503, 0}} {
		if r := w.do("agent", "GET", "/proxy/app"+path, ""); r.code != want[0] || len(r.raw) != want[1] {
			t.Errorf("%s: %d, %d bytes", path, r.code, len(r.raw))
		}
	}
	if items, err := w.store().ListShadowTraffic(context.Background(), "default", "support"); err != nil || len(items) != 0 {
		t.Errorf("recorded %d, %v", len(items), err)
	}
}
