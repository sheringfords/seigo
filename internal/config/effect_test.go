package config

import (
	"strings"
	"testing"
	"time"
)

func TestRulesForMatchesRFC002Table(t *testing.T) {
	cases := map[EffectClass]EffectRules{
		EffectReadOnly:      {Passthrough: true, ForbidReconcile: true, RetryWithoutProbe: true, AllowAbsentRetry: true},
		EffectIdempotent:    {RetryWithoutProbe: true, AllowAbsentRetry: true},
		EffectCompensatable: {RequireReconcile: true, RequireCompensation: true, AllowAbsentRetry: true},
		EffectPivot:         {ForceApproval: true, ForceFencing: true, RequireReconcile: true},
		EffectUnspecified:   {AllowAbsentRetry: true},
	}
	for class, want := range cases {
		if got := RulesFor(class); got != want {
			t.Errorf("RulesFor(%q) = %+v, want %+v", class, got, want)
		}
	}
	// Safety ordering: only pivot forbids automatic retry; only pivot forces approval+fencing.
	for _, c := range AllEffectClasses() {
		r := RulesFor(c)
		if (c == EffectPivot) == r.AllowAbsentRetry {
			t.Errorf("%s: AllowAbsentRetry=%v", c, r.AllowAbsentRetry)
		}
		if (c == EffectPivot) != (r.ForceApproval && r.ForceFencing) {
			t.Errorf("%s: ForceApproval/ForceFencing mismatch", c)
		}
		if r.RetryWithoutProbe && r.RequireReconcile {
			t.Errorf("%s: probe-free retry must never apply to a class that requires reconciliation", c)
		}
	}
}

func TestParseEffectFailsClosed(t *testing.T) {
	for _, s := range []string{"", "read_only", "IDEMPOTENT", " compensatable ", "pivot"} {
		if _, err := ParseEffect(s); err != nil {
			t.Errorf("ParseEffect(%q): %v", s, err)
		}
	}
	if c, err := ParseEffect("irreversible-ish"); err == nil || c != EffectPivot {
		t.Fatalf("unknown effect must error and fail closed to pivot, got %q %v", c, err)
	}
	// Programmatic configs that skipped Validate still fail closed to the strictest class.
	if c := (Action{Effect: "bogus"}).EffectClass(); c != EffectPivot {
		t.Fatalf("unvalidated bogus effect resolved to %q, want pivot", c)
	}
	tgt := TargetConfig{Effect: "idempotent", ToolEffects: map[string]string{"search": "read_only", "wire": "pivot"}}
	if tgt.EffectFor("other") != EffectUnspecified { // nothing carries the key to it
		t.Fatalf("a tool without a key counts as %s", tgt.EffectFor("other"))
	}
	tgt.MCPIdempotency = &MCPIdempotency{Key: "arguments.key", Supported: true}
	if tgt.EffectFor("search") != EffectReadOnly || tgt.EffectFor("wire") != EffectPivot || tgt.EffectFor("other") != EffectIdempotent || tgt.EffectFor("") != EffectIdempotent {
		t.Fatalf("EffectFor resolution wrong: %+v", tgt)
	}
}

func TestEffectValidation(t *testing.T) {
	rc := &ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: "http://127.0.0.1/x"}
	cases := []struct {
		name    string
		cfg     Config
		wantErr string
	}{
		{"valid-all-classes", Config{Version: 1, Actions: map[string]Action{
			"read.status":  {Command: "true", Effect: "read_only", Reconcile: rc},
			"refund.issue": {Command: "true", Effect: "idempotent", DedupeRetention: "24h"},
			"user.create":  {Command: "true", Effect: "compensatable", VerifyCmd: "true", CompensateAction: "user.delete"},
			"user.delete":  {Command: "true", Effect: "idempotent", DedupeRetention: "24h"},
			"wire.send":    {Command: "true", Effect: "pivot", Reconcile: rc},
		}}, ""},
		{"unknown-effect", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "maybe"}}}, "unknown effect class"},
		{"compensatable-needs-compensation", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "compensatable", VerifyCmd: "true"}}}, "requires compensate_action"},
		{"compensatable-needs-check", Config{Version: 1, Actions: map[string]Action{
			"a.b": {Command: "true", Effect: "compensatable", CompensateAction: "a.c"}, "a.c": {Command: "true"}}}, "requires a reconcile driver or verify_cmd"},
		{"pivot-needs-check", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "pivot"}}}, "requires a reconcile driver or verify_cmd"},
		{"read-only-action-needs-probe", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "read_only"}}}, "requires a reconcile driver"},
		{"read-only-action-no-compensation", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "read_only", Reconcile: rc, CompensateAction: "a.c"}, "a.c": {Command: "true"}}}, "no external effect"},
		{"pivot-cannot-compensate", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "pivot", Reconcile: rc, CompensateAction: "a.c"}, "a.c": {Command: "true"}}}, "irreversible"},
		{"idempotent-needs-retention", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "idempotent"}}}, "requires dedupe_retention"},
		{"retention-only-for-idempotent", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", DedupeRetention: "1h"}}}, "only applies to effect idempotent"},
		{"retention-must-parse", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", Effect: "idempotent", DedupeRetention: "soon"}}}, "positive duration"},
		{"target-read-only-needs-routes", Config{Version: 1, Targets: map[string]TargetConfig{"search1": {BaseURL: "http://127.0.0.1", Effect: "read_only"}}}, "read_only_routes allowlist"},
		{"target-routes-need-read-only", Config{Version: 1, Targets: map[string]TargetConfig{"search1": {BaseURL: "http://127.0.0.1", ReadOnlyRoutes: []string{"POST /search"}}}}, "requires effect read_only"},
		{"target-route-bad-method", Config{Version: 1, Targets: map[string]TargetConfig{"search1": {BaseURL: "http://127.0.0.1", Effect: "read_only", ReadOnlyRoutes: []string{"TRACE /search"}}}}, "method must be"},
		{"target-route-wildcard", Config{Version: 1, Targets: map[string]TargetConfig{"search1": {BaseURL: "http://127.0.0.1", Effect: "read_only", ReadOnlyRoutes: []string{"POST /search/*"}}}}, "clean absolute path"},
		{"target-route-dotdot", Config{Version: 1, Targets: map[string]TargetConfig{"search1": {BaseURL: "http://127.0.0.1", Effect: "read_only", ReadOnlyRoutes: []string{"POST /a/../b"}}}}, "clean absolute path"},
		{"target-tool-idempotent-needs-retention", Config{Version: 1, Targets: map[string]TargetConfig{"mcp2": {BaseURL: "http://127.0.0.1", ToolEffects: map[string]string{"refund": "idempotent"}}}}, "requires dedupe_retention"},
		{"target-tool-retention-needs-tool", Config{Version: 1, Targets: map[string]TargetConfig{"mcp2": {BaseURL: "http://127.0.0.1", ToolDedupeRetention: map[string]string{"x": "1h"}}}}, "no tool_effects entry"},
		{"compensate-must-exist", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", CompensateAction: "nope"}}}, "not a configured action"},
		{"compensate-not-self", Config{Version: 1, Actions: map[string]Action{"a.b": {Command: "true", CompensateAction: "a.b"}}}, "cannot reference itself"},
		{"target-pivot-needs-reconcile", Config{Version: 1, Targets: map[string]TargetConfig{"pay": {BaseURL: "http://127.0.0.1", Effect: "pivot"}}}, "requires a reconcile driver"},
		{"target-tool-pivot-needs-reconcile", Config{Version: 1, Targets: map[string]TargetConfig{"mcp1": {BaseURL: "http://127.0.0.1", ToolEffects: map[string]string{"wire": "pivot"}}}}, "requires a reconcile driver"},
		{"target-tool-unknown", Config{Version: 1, Targets: map[string]TargetConfig{"mcp1": {BaseURL: "http://127.0.0.1", ToolEffects: map[string]string{"x": "nah"}}}}, "unknown effect class"},
		{"target-valid", Config{Version: 1, Targets: map[string]TargetConfig{"mcp1": {BaseURL: "http://127.0.0.1", MCPIdempotency: &MCPIdempotency{Key: "arguments.key", Supported: true}, Effect: "idempotent", DedupeRetention: "24h", ToolEffects: map[string]string{"list": "read_only", "wire": "pivot"}, Reconcile: rc}}}, ""},
		{"target-tool-retention-from-target", Config{Version: 1, Targets: map[string]TargetConfig{"mcp2": {BaseURL: "http://127.0.0.1", MCPIdempotency: &MCPIdempotency{Key: "arguments.key", Supported: true}, DedupeRetention: "24h", ToolEffects: map[string]string{"refund": "idempotent"}}}}, ""},
		{"target-read-only-valid", Config{Version: 1, Targets: map[string]TargetConfig{"search1": {BaseURL: "http://127.0.0.1", Effect: "read_only", ReadOnlyRoutes: []string{"POST /search", "post /v1/query/"}}}}, ""},
	}
	for _, tc := range cases {
		err := tc.cfg.Validate()
		if tc.wantErr == "" && err != nil {
			t.Errorf("%s: unexpected error %v", tc.name, err)
		}
		if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
			t.Errorf("%s: want error containing %q, got %v", tc.name, tc.wantErr, err)
		}
	}
}

// RFC-002 §3.2 (Round 5 B1-H5): read_only is a strict method+path allowlist on
// REST targets and is never inherited by MCP tools.
func TestReadOnlyIsAStrictAllowlist(t *testing.T) {
	tgt := TargetConfig{Effect: "read_only", ReadOnlyRoutes: []string{"POST /search", "PUT /v1/query/"}}
	cases := []struct {
		method, path string
		want         EffectClass
	}{
		{"POST", "/search", EffectReadOnly},
		{"post", "/search/advanced", EffectReadOnly},
		{"POST", "/searches", EffectUnspecified}, // segment-aware
		{"PUT", "/search", EffectUnspecified},    // method-bound
		{"PUT", "/v1/query/x", EffectReadOnly},
		{"DELETE", "/search", EffectUnspecified},
		{"POST", "/charges", EffectUnspecified},
	}
	for _, c := range cases {
		if got := tgt.EffectForRequest(c.method, c.path); got != c.want {
			t.Errorf("EffectForRequest(%s %s) = %q, want %q", c.method, c.path, got, c.want)
		}
	}
	if got := tgt.EffectFor("delete_everything"); got != EffectUnspecified {
		t.Fatalf("MCP tool inherited target-level read_only: %q", got)
	}
	if tgt.DeclaresEffect("delete_everything") {
		t.Fatal("target-level read_only must not count as a declared tool effect")
	}
	tgt.ToolEffects = map[string]string{"search": "read_only"}
	if got := tgt.EffectFor("search"); got != EffectReadOnly {
		t.Fatalf("explicit tool_effects read_only lost: %q", got)
	}
	if r := ActionRules(EffectReadOnly); r.Passthrough || r.RetryWithoutProbe || !r.RequireReconcile {
		t.Fatalf("read_only CLI actions must stay probe-gated: %+v", r)
	}
}

// RFC-002 §4.3 (Round 5 B1-H6): probe-free idempotent retries are bounded by
// half the declared dedupe retention.
func TestProbeFreeRetryWindow(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	at := func(ago time.Duration) string { return now.Add(-ago).Format(time.RFC3339Nano) }
	idem := RulesFor(EffectIdempotent)
	if !ProbeFreeRetryAllowed(EffectIdempotent, idem, 24*time.Hour, at(11*time.Hour), now) {
		t.Fatal("retry inside the window must be allowed")
	}
	if ProbeFreeRetryAllowed(EffectIdempotent, idem, 24*time.Hour, at(13*time.Hour), now) {
		t.Fatal("retry past retention/2 must be refused")
	}
	if ProbeFreeRetryAllowed(EffectIdempotent, idem, 24*time.Hour, at(-time.Second), now) {
		t.Fatal("a clock that went back must not make the key young again")
	}
	if ProbeFreeRetryAllowed(EffectIdempotent, idem, 0, at(time.Second), now) {
		t.Fatal("undeclared retention must fail closed")
	}
	if ProbeFreeRetryAllowed(EffectIdempotent, idem, time.Hour, "not-a-time", now) {
		t.Fatal("unparsable created_at must fail closed")
	}
	if ProbeFreeRetryAllowed(EffectCompensatable, RulesFor(EffectCompensatable), time.Hour, at(0), now) {
		t.Fatal("compensatable must never retry without a probe")
	}
	if !ProbeFreeRetryAllowed(EffectReadOnly, RulesFor(EffectReadOnly), 0, at(48*time.Hour), now) {
		t.Fatal("read_only targets need no window")
	}
}

// B5 (LOW): idempotent dedupe_retention uses CreatedAt, not UpdatedAt, so a
// long dispatch timeout cannot stretch the dedupe window.
func TestAbsentRetryQuiescenceIdempotentUsesCreatedAt(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 30, 0, time.UTC)
	createdAt := now.Add(-20 * time.Second).Format(time.RFC3339Nano) // older than 10s retention
	updatedAt := now.Add(-1 * time.Second).Format(time.RFC3339Nano)  // fresher than 10s retention

	ok, reason := AbsentRetryQuiescenceCheck(EffectIdempotent, createdAt, updatedAt, now, 30*time.Second, DefaultQuiescenceGrace, 10*time.Second)
	if ok {
		t.Fatalf("expected false when CreatedAt (20s ago) exceeds dedupe_retention (10s) even if UpdatedAt is 1s ago")
	}
	if reason == "" {
		t.Fatal("expected non-empty refusal reason")
	}

	// When CreatedAt is within dedupe_retention, allowed immediately.
	freshCreated := now.Add(-2 * time.Second).Format(time.RFC3339Nano)
	ok2, _ := AbsentRetryQuiescenceCheck(EffectIdempotent, freshCreated, updatedAt, now, 30*time.Second, DefaultQuiescenceGrace, 10*time.Second)
	if !ok2 {
		t.Fatal("expected true when CreatedAt is within dedupe_retention")
	}
}

// The clock of the machine jumped back after the run was changed. The run looks young,
// and its key may be forgotten.
func TestClockThatWentBackAllowsNoRetry(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	created, updated := now.Add(-time.Hour).Format(time.RFC3339Nano), now.Add(20*time.Hour).Format(time.RFC3339Nano)
	ok, why := AbsentRetryQuiescenceCheck(EffectIdempotent, created, updated, now, time.Second, DefaultQuiescenceGrace, 24*time.Hour)
	if ok || !strings.Contains(why, "clock") {
		t.Errorf("%v %q", ok, why)
	}
	for at, back := range map[string]bool{updated: true, created: false, now.Format(time.RFC3339Nano): false, "": false, "no time": false} {
		if ClockWentBack(at, now) != back {
			t.Errorf("%q: %v", at, !back)
		}
	}
}

// A CONFIRMED_ABSENT probe leads to a retry only where the target dedupes or an
// operator accepts that only time rules out a late first request.
func TestAbsentRetryNeedsOptIn(t *testing.T) {
	for c, want := range map[EffectClass][2]bool{ // without and with the opt-in
		EffectReadOnly: {true, true}, EffectIdempotent: {true, true},
		EffectUnspecified: {false, true}, EffectCompensatable: {false, true},
		EffectPivot: {false, false},
	} {
		for i, optIn := range []bool{false, true} {
			if ok, why := AbsentRetryAllowed(c, optIn); ok != want[i] || (why == "") != ok {
				t.Errorf("%q, opt-in %v: %v %q", c, optIn, ok, why)
			}
		}
	}
	probe := &ReconcileConfig{Driver: "http", JSONField: "status", JSONEquals: "committed", AbsentStatus: []int{404}, URL: "http://127.0.0.1/x"}
	for name, cfg := range map[string]Config{
		"action": {Version: 1, Actions: map[string]Action{"act": {Command: "true", VerifyCmd: "true", Effect: "pivot", AllowTimedAbsentRetry: true}}},
		"target": {Version: 1, Targets: map[string]TargetConfig{"tgt": {BaseURL: "http://127.0.0.1", Effect: "pivot", Reconcile: probe, AllowTimedAbsentRetry: true}}},
	} {
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "allow_timed_absent_retry") {
			t.Errorf("%s: a pivot with the opt-in: %v", name, err)
		}
	}
	mixed := Config{Version: 1, Targets: map[string]TargetConfig{"tgt": {BaseURL: "http://127.0.0.1", Effect: "pivot", Reconcile: probe,
		ToolEffects: map[string]string{"note": "compensatable"}, AllowTimedAbsentRetry: true}}}
	if err := mixed.Validate(); err != nil {
		t.Errorf("a pivot target with another tool: %v", err)
	}
	for _, line := range []string{"", "    allow_timed_absent_retry: true\n"} {
		cfg, err := loadText(t, "version: 2\nproject: p\nagents: { a: { targets: [crm] } }\noperators: { o: {} }\ntargets:\n  crm:\n    designate: { http: { url: \"https://crm.example.com\" } }\n    allow: [\"POST /x\"]\n    probe: { http: { url: \"https://crm.example.com/x\", json_field: status, json_equals: done } }\n"+line)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Targets["crm"].AllowTimedAbsentRetry; got != (line != "") {
			t.Errorf("version 2 with %q: %v", line, got)
		}
	}
}

// A probe that could never confirm a write is refused when the file is read, not when
// somebody needs it.
func TestHTTPProbeNeedsAnAssertion(t *testing.T) {
	for name, c := range map[string]struct {
		rc   ReconcileConfig
		want string
	}{
		"complete":            {ReconcileConfig{JSONField: "status", JSONEquals: "done", AbsentStatus: []int{404}}, ""},
		"never absent":        {ReconcileConfig{JSONField: "status", JSONEquals: "done"}, ""},
		"status only":         {ReconcileConfig{CommittedStatus: []int{200}, AbsentStatus: []int{404}}, "json_field and reconcile.json_equals"},
		"no value":            {ReconcileConfig{JSONField: "status"}, "json_field and reconcile.json_equals"},
		"no field":            {ReconcileConfig{JSONEquals: "done"}, "json_field and reconcile.json_equals"},
		"200 is both":         {ReconcileConfig{JSONField: "status", JSONEquals: "done", AbsentStatus: []int{404, 200}}, "HTTP 200 cannot be"},
		"a named one is both": {ReconcileConfig{JSONField: "status", JSONEquals: "done", CommittedStatus: []int{201}, AbsentStatus: []int{201}}, "HTTP 201 cannot be"},
	} {
		c.rc.Driver, c.rc.URL = "http", "http://127.0.0.1/x"
		if err := c.rc.Validate(); (err == nil) != (c.want == "") || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
