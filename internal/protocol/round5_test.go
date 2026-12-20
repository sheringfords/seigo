package protocol_test

// Round 5 review findings for RFC-006: B2-C3, B2-H8..H10, B2-M1..M6.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
)

// --- B2-M1: RFC 8785 JCS ------------------------------------------------------

func jcs(t *testing.T, s string) string {
	t.Helper()
	out, err := protocol.JCS([]byte(s))
	if err != nil {
		t.Fatalf("JCS(%s): %v", s, err)
	}
	return string(out)
}

func TestJCSNumberCanonicalization(t *testing.T) {
	groups := [][]string{
		{`1`, `1.0`, `1.00`, `10e-1`, `0.1e1`, `1E0`},
		{`100`, `1e2`, `1E+2`, `100.0`, `10e1`},
		{`0`, `-0`, `0.0`, `0e5`},
		{`-1.5`, `-15e-1`, `-1.50`},
	}
	for _, g := range groups {
		want := jcs(t, g[0])
		for _, s := range g[1:] {
			if got := jcs(t, s); got != want {
				t.Errorf("JCS(%s) = %s, want %s (same as %s)", s, got, want, g[0])
			}
		}
	}
	// ES6 Number.prototype.toString forms (RFC 8785 §3.2.2.3).
	for in, want := range map[string]string{
		`1e2`: `100`, `1.0`: `1`, `-0`: `0`, `0.000001`: `0.000001`, `1e-7`: `1e-7`,
		`1e21`: `1e+21`, `123456789012345680000`: `123456789012345680000`, `0.5`: `0.5`,
		`9007199254740992`: `9007199254740992`, `1.5e300`: `1.5e+300`,
	} {
		if got := jcs(t, in); got != want {
			t.Errorf("JCS(%s) = %s, want %s", in, got, want)
		}
	}
	// An integer literal beyond 2^53 that is not exactly representable would
	// silently change value: rejected.
	if _, err := protocol.JCS([]byte(`{"id":9007199254740993}`)); !errors.Is(err, protocol.ErrNonCanonicalJSON) {
		t.Fatalf("inexact big int accepted: %v", err)
	}
}

func TestJCSStructure(t *testing.T) {
	a := jcs(t, `{ "b" : [1.0, {"z":true, "a":null}], "a": "xA\/" }`)
	if a != `{"a":"xA/","b":[1,{"a":null,"z":true}]}` {
		t.Fatalf("JCS = %s", a)
	}
	// Keys sort by UTF-16 code units, not UTF-8 bytes: U+1F600 (D83D DE00)
	// sorts before U+FF61 although its UTF-8 encoding is larger.
	if got := jcs(t, `{"｡":2,"😀":1}`); got != "{\"😀\":1,\"｡\":2}" {
		t.Fatalf("UTF-16 key order: %s", got)
	}
	// Control characters use the short escapes or \u00xx; nothing else is
	// escaped (no HTML escaping).
	if got := jcs(t, `"\u0007\n<&>"`); got != `"\u0007\n<&>"` {
		t.Fatalf("string escaping: %s", got)
	}
	for _, bad := range []string{
		`{"a":1,"a":2}`, `{"a":{"x":1,"x":1}}`, `"\ud800"`, `"\udc00x"`, `{"\ud83d":1}`,
		"\"\xff\"", `[1,]`, `{"a":1} {"b":2}`, `NaN`, ``,
	} {
		if _, err := protocol.JCS([]byte(bad)); err == nil {
			t.Errorf("JCS accepted %q", bad)
		}
	}
	deep := strings.Repeat("[", 200) + strings.Repeat("]", 200)
	if _, err := protocol.JCS([]byte(deep)); err == nil {
		t.Fatal("excessive nesting accepted")
	}
	// JCSValue canonicalizes Go values the same way.
	v, err := protocol.JCSValue(map[string]any{"b": 1.0, "a": json.Number("1e2")})
	if err != nil || string(v) != `{"a":100,"b":1}` {
		t.Fatalf("JCSValue = %s, %v", v, err)
	}
}

func TestDescriptorHashNumberForms(t *testing.T) {
	var d1, d2 map[string]any
	_ = json.Unmarshal([]byte(`{"amount":1,"cap":100}`), &d1)
	dec := json.NewDecoder(strings.NewReader(`{"cap":1e2,"amount":1.0}`))
	dec.UseNumber()
	_ = dec.Decode(&d2)
	h1, err1 := protocol.DescriptorHash(d1)
	h2, err2 := protocol.DescriptorHash(d2)
	if err1 != nil || err2 != nil || h1 != h2 {
		t.Fatalf("descriptor hash depends on number form: %s %s %v %v", h1, h2, err1, err2)
	}
}

// --- B2-C3: canonical keys with legacy compatibility --------------------------

func keyIn() protocol.KeyInput {
	return protocol.KeyInput{
		Principal: "team-billing", Target: "stripe", Tool: "refund",
		Arguments: json.RawMessage(`{"charge":"ch_1","amount":1200}`),
	}
}

func mustKey(t *testing.T, in protocol.KeyInput) string {
	t.Helper()
	k, err := protocol.CanonicalKey(in)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestCanonicalKeyDerived(t *testing.T) {
	base := mustKey(t, keyIn())
	if !strings.HasPrefix(base, protocol.KeyPrefixDerived) || len(base) != len(protocol.KeyPrefixDerived)+64 {
		t.Fatalf("derived key %q", base)
	}
	same := keyIn()
	same.Arguments = json.RawMessage(` { "amount" : 1200.0 , "charge":"ch_1", "_meta": {"progressToken": 7} } `)
	same.ResourceKey = "db:ledger:row-1" // agent-supplied; excluded
	if mustKey(t, same) != base {
		t.Fatal("whitespace / key order / number form / _meta / resource changed the key")
	}
	withRes := keyIn()
	withRes.ResourceKey = "db:ledger:row-2"
	if mustKey(t, withRes) != base {
		t.Fatal("resource key participates in the canonical key")
	}
	for name, mut := range map[string]func(*protocol.KeyInput){
		"principal": func(in *protocol.KeyInput) { in.Principal = "team-other" },
		"target":    func(in *protocol.KeyInput) { in.Target = "adyen" },
		"tool":      func(in *protocol.KeyInput) { in.Tool = "charge" },
		"args":      func(in *protocol.KeyInput) { in.Arguments = json.RawMessage(`{"charge":"ch_1","amount":1201}`) },
		"nested": func(in *protocol.KeyInput) {
			in.Arguments = json.RawMessage(`{"charge":"ch_1","amount":1200,"x":{"_meta":1}}`)
		},
	} {
		in := keyIn()
		mut(&in)
		if mustKey(t, in) == base {
			t.Errorf("%s does not affect the key", name)
		}
	}
	for name, in := range map[string]protocol.KeyInput{
		"no principal": {Target: "stripe", Tool: "refund"},
		"no target":    {Principal: "p", Tool: "refund"},
		"no tool":      {Principal: "p", Target: "stripe"},
		"dup args":     {Principal: "p", Target: "stripe", Tool: "t", Arguments: json.RawMessage(`{"a":1,"a":2}`)},
		"bad args":     {Principal: "p", Target: "stripe", Tool: "t", Arguments: json.RawMessage(`{`)},
	} {
		if _, err := protocol.CanonicalKey(in); !errors.Is(err, protocol.ErrInvalidKeyInput) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestExplicitKeyNamespacing(t *testing.T) {
	a := protocol.KeyInput{Principal: "team-a", Target: "stripe", Tool: "refund", ExplicitKey: "pay-001"}
	b := a
	b.Principal = "team-b"
	c := a
	c.Target = "adyen"
	ka, kb, kc := mustKey(t, a), mustKey(t, b), mustKey(t, c)
	if !strings.HasPrefix(ka, protocol.KeyPrefixExplicit) || ka == kb || ka == kc || kb == kc {
		t.Fatalf("explicit keys not namespaced by (principal, target): %s %s %s", ka, kb, kc)
	}
	// An explicit key ignores tool/arguments/resource: retries with
	// different arguments address the same run.
	a2 := a
	a2.Tool, a2.Arguments, a2.ResourceKey = "other", json.RawMessage(`{"x":1}`), "r"
	if mustKey(t, a2) != ka {
		t.Fatal("explicit key depends on tool/arguments/resource")
	}
	// The explicit key can never collide with a derived key.
	if strings.HasPrefix(mustKey(t, keyIn()), protocol.KeyPrefixExplicit) {
		t.Fatal("derived key uses the explicit prefix")
	}

	// Downstream Idempotency-Key is derived from the namespaced key.
	da, db := protocol.DownstreamIdempotencyKey(ka), protocol.DownstreamIdempotencyKey(kb)
	if da == db || da == "pay-001" || !strings.HasPrefix(da, "seigo-") || len(da) != len("seigo-")+40 {
		t.Fatalf("downstream keys %q %q", da, db)
	}
	if protocol.DownstreamIdempotencyKey(ka) != da {
		t.Fatal("downstream key not deterministic")
	}
}

func TestIdempotencyKeyHeaderPrecedence(t *testing.T) {
	mk := func(seigo, ietf string) http.Header {
		h := http.Header{}
		h.Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if seigo != "" {
			h.Set(protocol.HeaderKey, seigo)
		}
		if ietf != "" {
			h.Set(protocol.HeaderIdempotencyKey, ietf)
		}
		return h
	}
	for _, c := range []struct{ seigo, ietf, want string }{
		{"k1", "", "k1"}, {"", "k2", "k2"}, {"k3", "k3", "k3"},
	} {
		r, err := protocol.ParseRequestHeaders(mk(c.seigo, c.ietf))
		if err != nil || r.IdempotencyKey != c.want {
			t.Errorf("%+v: %+v %v", c, r, err)
		}
	}
	if _, err := protocol.ParseRequestHeaders(mk("k1", "k2")); !errors.Is(err, protocol.ErrInvalidHeader) {
		t.Fatalf("conflicting keys accepted: %v", err)
	}
}

func TestResolveKeyLegacyCompatibility(t *testing.T) {
	ctx := context.Background()
	in := keyIn()
	canonical := mustKey(t, in)
	legacyMCP, err := identity.ForMCPTool("stripe", "refund", in.Arguments)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := protocol.LegacyKeys(in)
	if err != nil || len(legacy) != 1 || legacy[0] != legacyMCP {
		t.Fatalf("LegacyKeys = %v, %v (want %s)", legacy, err, legacyMCP)
	}

	store := func(keys ...string) func(context.Context, string) (bool, error) {
		set := map[string]bool{}
		for _, k := range keys {
			set[k] = true
		}
		return func(_ context.Context, k string) (bool, error) { return set[k], nil }
	}

	// Fresh effect: canonical key, nothing existing.
	res, err := protocol.ResolveKey(ctx, in, store())
	if err != nil || res.Key != canonical || res.Legacy || res.Existing {
		t.Fatalf("fresh: %+v %v", res, err)
	}
	// A run created before the upgrade is found under its legacy key.
	res, err = protocol.ResolveKey(ctx, in, store(legacyMCP))
	if err != nil || res.Key != legacyMCP || !res.Legacy || !res.Existing || res.Canonical != canonical {
		t.Fatalf("legacy: %+v %v", res, err)
	}
	// ... even when the retry adds an agent-supplied resource key.
	withRes := in
	withRes.ResourceKey = "db:ledger:row-9"
	if res2, _ := protocol.ResolveKey(ctx, withRes, store(legacyMCP)); res2 != res {
		t.Fatalf("resource key changed resolution: %+v vs %+v", res2, res)
	}
	// Canonical wins when both exist.
	res, err = protocol.ResolveKey(ctx, in, store(legacyMCP, canonical))
	if err != nil || res.Key != canonical || res.Legacy || !res.Existing {
		t.Fatalf("both: %+v %v", res, err)
	}
	// Legacy scope override (pre-v1 MCP server name differed from target).
	scoped := in
	scoped.LegacyScope = "payments-mcp"
	oldScoped, _ := identity.ForMCPTool("payments-mcp", "refund", in.Arguments)
	if res, _ := protocol.ResolveKey(ctx, scoped, store(oldScoped)); res.Key != oldScoped || !res.Legacy {
		t.Fatalf("legacy scope: %+v", res)
	}
	// CLI/engine actions resolve identity.ForAction keys.
	act := protocol.KeyInput{Principal: "ops", Target: "local", Tool: "deploy", ActionInputs: map[string]string{"env": "prod"}}
	oldAct, _ := identity.ForAction("deploy", map[string]string{"env": "prod"})
	if res, _ := protocol.ResolveKey(ctx, act, store(oldAct)); res.Key != oldAct || !res.Legacy {
		t.Fatalf("legacy action: %+v", res)
	}
	// v0 stored X-Seigo-Key verbatim.
	exp := protocol.KeyInput{Principal: "p", Target: "stripe", Tool: "refund", ExplicitKey: "pay-001"}
	if res, _ := protocol.ResolveKey(ctx, exp, store("pay-001")); res.Key != "pay-001" || !res.Legacy {
		t.Fatalf("legacy explicit: %+v", res)
	}
	// Lookup failures fail closed at every stage.
	boom := errors.New("db down")
	calls := 0
	failSecond := func(context.Context, string) (bool, error) {
		calls++
		if calls == 2 {
			return false, boom
		}
		return false, nil
	}
	if _, err := protocol.ResolveKey(ctx, in, failSecond); !errors.Is(err, boom) {
		t.Fatalf("legacy lookup error swallowed: %v", err)
	}
	if _, err := protocol.ResolveKey(ctx, in, func(context.Context, string) (bool, error) { return false, boom }); !errors.Is(err, boom) {
		t.Fatalf("canonical lookup error swallowed: %v", err)
	}
}

func TestResolveKeyConcurrent(t *testing.T) {
	in := keyIn()
	want := mustKey(t, in)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := protocol.ResolveKey(context.Background(), in, func(context.Context, string) (bool, error) { return false, nil })
			if err != nil || res.Key != want {
				t.Error(res, err)
			}
		}()
	}
	wg.Wait()
}

// --- B2-M2 / B2-M3: HTTP descriptors ---------------------------------------

func TestHTTPDescriptor(t *testing.T) {
	hash := func(method, u, ct, body string) string {
		t.Helper()
		d, err := protocol.HTTPDescriptor(method, u, ct, []byte(body))
		if err != nil {
			t.Fatalf("%s %s: %v", method, u, err)
		}
		h, err := protocol.DescriptorHash(d)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	base := hash("POST", "https://API.example.test/v1/refunds?b=2&a=1", "application/json", `{"amount":1200,"charge":"ch_1"}`)
	if got := hash("post", "https://api.example.test/v1/refunds?a=1&b=2", "Application/JSON", ` {"charge":"ch_1","amount":1.2e3} `); got != base {
		t.Fatal("equivalent requests hash differently")
	}
	// Content-Type is part of the descriptor.
	if hash("POST", "https://api.example.test/v1/refunds?a=1&b=2", "application/x-www-form-urlencoded", `{"amount":1200,"charge":"ch_1"}`) == base {
		t.Fatal("content type not covered")
	}
	if hash("POST", "https://api.example.test/v1/refunds?a=1&b=2", "application/json; charset=utf-8", `{"amount":1200,"charge":"ch_1"}`) == base {
		t.Fatal("content type parameters not covered")
	}
	if hash("POST", "https://api.example.test/v1/refunds?a=1&b=2", "application/merge-patch+json", `{"amount":1200,"charge":"ch_1"}`) == base {
		t.Fatal("+json media type collapsed into application/json")
	}
	// Non-JSON bodies are hashed byte-for-byte.
	if hash("POST", "https://h.test/x", "text/plain", "a b") == hash("POST", "https://h.test/x", "text/plain", "a  b") {
		t.Fatal("opaque body not covered")
	}
	// Duplicate query parameters are ambiguous (first-wins vs last-wins
	// differs between frameworks) and rejected.
	for _, u := range []string{"https://h.test/x?a=1&a=2", "https://h.test/x?a=1&a=1", "https://h.test/x?a&a"} {
		if _, err := protocol.HTTPDescriptor("GET", u, "", nil); !errors.Is(err, protocol.ErrDuplicateQueryParam) {
			t.Errorf("%s: err = %v", u, err)
		}
	}
	for _, bad := range []struct{ u, ct, body string }{
		{"/relative", "", ""}, {"https://h.test/x?%zz", "", ""}, {"https://h.test/x", "not a type;;", ""},
		{"https://h.test/x", "application/json", `{"a":1,"a":2}`},
	} {
		if _, err := protocol.HTTPDescriptor("GET", bad.u, bad.ct, []byte(bad.body)); err == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
}

// --- B2-M4: structured fence and fork tokens ----------------------------------

func TestFenceTokenStructured(t *testing.T) {
	for _, ft := range []protocol.FenceToken{
		{ResourceKey: "db:ledger:row-17", Epoch: 3, Version: 12},
		{ResourceKey: "a.b.c", Epoch: 1, Version: 0},
		{ResourceKey: "ft1.x.1.2", Epoch: 18446744073709551615, Version: 1},
		{ResourceKey: "π/ünïcode", Epoch: 0, Version: 0},
	} {
		s := ft.String()
		if !strings.HasPrefix(s, "ft1.") {
			t.Fatalf("String() = %q", s)
		}
		got, err := protocol.ParseFenceToken(s)
		if err != nil || got != ft {
			t.Fatalf("round trip %q: %+v %v", s, got, err)
		}
	}
	// The legacy colon form sent by existing servers still parses, splitting
	// from the right so the resource may contain colons.
	got, err := protocol.ParseFenceToken("db:ledger:row-17:3:12")
	if err != nil || got != (protocol.FenceToken{ResourceKey: "db:ledger:row-17", Epoch: 3, Version: 12}) {
		t.Fatalf("legacy: %+v %v", got, err)
	}
	if (protocol.FenceToken{ResourceKey: "r", Epoch: 1, Version: 2}).LegacyString() != "r:1:2" {
		t.Fatal("LegacyString")
	}
	for _, bad := range []string{
		"ft1.", "ft1.cg.1", "ft1.cg.1.2.3", "ft1.!!.1.2", "ft1.cg.01.2", "ft1.cg.1.+2", "ft1..1.2", "ft1.cg.-1.2",
		"ft1.cg.18446744073709551616.0", "ft2.cg.1.2", "ft1.cg==.1.2",
	} {
		if _, err := protocol.ParseFenceToken(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

var forkKey = bytes.Repeat([]byte{0x42}, 32)

func TestForkTokenIssueVerify(t *testing.T) {
	ft := protocol.ForkToken{ParentRunID: "run.with.dots", BranchID: "b:1.2", Epoch: 7, Nonce: "nonce-0123456789"}
	tok, err := protocol.IssueForkToken(forkKey, ft)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok, "fk1.") || strings.Count(tok, ".") != 5 {
		t.Fatalf("token %q", tok)
	}
	got, err := protocol.VerifyForkToken(forkKey, tok)
	if err != nil || got != ft {
		t.Fatalf("verify: %+v %v", got, err)
	}
	// Field boundaries are unambiguous: moving a dot between fields gives a
	// different token.
	ft2 := protocol.ForkToken{ParentRunID: "run.with", BranchID: "dots.b:1.2", Epoch: 7, Nonce: ft.Nonce}
	if tok2, _ := protocol.IssueForkToken(forkKey, ft2); tok2 == tok {
		t.Fatal("ambiguous encoding")
	}
	// Any single-character change is rejected.
	alphabet := "ABCabc019-_."
	for i := range len(tok) {
		for _, c := range alphabet {
			if byte(c) == tok[i] {
				continue
			}
			mut := tok[:i] + string(c) + tok[i+1:]
			if _, err := protocol.VerifyForkToken(forkKey, mut); err == nil {
				// Base64 padding bits can alias; the decoded token must then be
				// identical, which strict decoding forbids.
				t.Fatalf("tampered token accepted at %d (%q)", i, mut)
			}
		}
	}
	other := bytes.Repeat([]byte{0x43}, 32)
	if _, err := protocol.VerifyForkToken(other, tok); !errors.Is(err, protocol.ErrInvalidForkToken) {
		t.Fatal("wrong key accepted")
	}
	if _, err := protocol.VerifyForkToken(forkKey[:16], tok); !errors.Is(err, protocol.ErrInvalidForkToken) {
		t.Fatal("short key accepted")
	}
	for name, bad := range map[string]protocol.ForkToken{
		"no parent": {BranchID: "b", Epoch: 1, Nonce: "nonce-0123"},
		"no branch": {ParentRunID: "p", Epoch: 1, Nonce: "nonce-0123"},
		"epoch 0":   {ParentRunID: "p", BranchID: "b", Nonce: "nonce-0123"},
		"nonce":     {ParentRunID: "p", BranchID: "b", Epoch: 1, Nonce: "short"},
	} {
		if _, err := protocol.IssueForkToken(forkKey, bad); !errors.Is(err, protocol.ErrInvalidForkToken) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, bad := range []string{"", "fk1.", "fk2." + strings.TrimPrefix(tok, "fk1."), tok + ".x", tok + "="} {
		if _, err := protocol.VerifyForkToken(forkKey, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestForkTokenHeaderRoundTrip(t *testing.T) {
	tok, _ := protocol.IssueForkToken(forkKey, protocol.ForkToken{ParentRunID: "run_p", BranchID: "b1", Epoch: 1, Nonce: "nonce-abcdef"})
	h := http.Header{}
	if err := (protocol.RequestHeaders{IdempotencyKey: "k", ForkToken: tok}).Apply(h); err != nil {
		t.Fatal(err)
	}
	r, err := protocol.ParseRequestHeaders(h)
	if err != nil || r.ForkToken != tok {
		t.Fatalf("%+v %v", r, err)
	}
	h.Add(protocol.HeaderForkToken, tok)
	if _, err := protocol.ParseRequestHeaders(h); !errors.Is(err, protocol.ErrInvalidHeader) {
		t.Fatal("repeated fork token accepted")
	}
}

// --- B2-H8: trust anchors, signed chain head and count, finality -------------

func exportWithState(t *testing.T, state string) (*proof.Identity, *protocol.ExecutionReceiptBundle) {
	t.Helper()
	id := newIdentity(t)
	run := runSummary()
	run.State = state
	r, err := protocol.ExportReceipt(id, protocol.ReceiptInput{
		Run: run, Descriptor: descriptor(), EffectClass: protocol.EffectIrreversible,
		TaintLabels: ifc.MustLabelSet(ifc.LabelTrustedUser),
		Events:      signedChain(t, []*proof.Identity{id}, run), GeneratedAt: fixedTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, r
}

func TestReceiptFinality(t *testing.T) {
	for state, terminal := range map[string]bool{
		"VERIFIED": true, "REPORTED_SUCCESS": true, "FAILED": true, "RECONCILED": true,
		"PENDING": false, "DISPATCHED": false, "UNCERTAIN": false, "AWAITING_APPROVAL": false, "RETRYABLE_CONFLICT": false,
	} {
		if protocol.IsTerminalState(state) != terminal {
			t.Errorf("IsTerminalState(%s) != %v", state, terminal)
		}
	}
	id, r := exportWithState(t, "UNCERTAIN")
	if r.Finality != protocol.FinalityNonTerminal {
		t.Fatalf("finality %q", r.Finality)
	}
	keys := trusted(id)
	v, err := protocol.VerifyReceiptWithKeys(r, keys)
	if err != nil || v.Terminal {
		t.Fatalf("non-terminal receipt: %+v %v", v, err)
	}
	if _, err := protocol.VerifyReceipt(r, protocol.VerifyOptions{TrustedKeys: keys, RequireTerminal: true}); !errors.Is(err, protocol.ErrNonTerminalReceipt) {
		t.Fatalf("RequireTerminal: %v", err)
	}
	// Relabelling a non-terminal receipt as terminal breaks it (finality is
	// checked against state and is covered by the signature).
	forged := *r
	forged.Finality = protocol.FinalityTerminal
	if _, err := protocol.VerifyReceiptWithKeys(&forged, keys); err == nil {
		t.Fatal("finality relabel accepted")
	}
	forged = *r
	forged.Run.State = "VERIFIED"
	forged.Finality = protocol.FinalityTerminal
	if _, err := protocol.VerifyReceiptWithKeys(&forged, keys); err == nil {
		t.Fatal("state + finality relabel accepted")
	}

	id2, rt := exportWithState(t, "VERIFIED")
	v, err = protocol.VerifyReceipt(rt, protocol.VerifyOptions{TrustedKeys: trusted(id2), RequireTerminal: true})
	if err != nil || !v.Terminal || rt.Finality != protocol.FinalityTerminal {
		t.Fatalf("terminal: %+v %v", v, err)
	}
}

func TestReceiptSignsChainHeadAndCount(t *testing.T) {
	id, r := exportFixture(t)
	keys := trusted(id)
	// Truncating the chain (dropping the head) and fixing up count and root
	// is caught by the receipt signature.
	trunc := *r
	trunc.Events = r.Events[:3]
	trunc.EventCount = 3
	trunc.RootHash = r.Events[2].EventHash
	if _, err := protocol.VerifyReceiptWithKeys(&trunc, keys); err == nil {
		t.Fatal("truncated chain accepted")
	}
	for name, mut := range map[string]func(*protocol.ExecutionReceiptBundle){
		"count": func(x *protocol.ExecutionReceiptBundle) { x.EventCount++ },
		"root":  func(x *protocol.ExecutionReceiptBundle) { x.RootHash = strings.Repeat("0", 64) },
	} {
		c := *r
		mut(&c)
		if _, err := protocol.VerifyReceiptWithKeys(&c, keys); err == nil {
			t.Errorf("%s tamper accepted", name)
		}
	}
}

func TestReceiptRequiresPinnedTrustAnchor(t *testing.T) {
	id, r := exportFixture(t)
	if _, err := protocol.VerifyReceiptWithKeys(r, nil); !errors.Is(err, protocol.ErrNoTrustAnchor) {
		t.Fatalf("nil keys: %v", err)
	}
	if _, err := protocol.VerifyReceipt(r, protocol.VerifyOptions{}); !errors.Is(err, protocol.ErrNoTrustAnchor) {
		t.Fatalf("empty options: %v", err)
	}
	data, _ := protocol.MarshalReceipt(r)
	if _, err := protocol.VerifyReceiptJSON(data, nil); !errors.Is(err, protocol.ErrNoTrustAnchor) {
		t.Fatalf("JSON nil keys: %v", err)
	}
	if _, err := protocol.ParseTrustedKeys(); !errors.Is(err, protocol.ErrNoTrustAnchor) {
		t.Fatalf("ParseTrustedKeys(): %v", err)
	}
	if _, err := protocol.ParseTrustedKeys("not a pem"); err == nil {
		t.Fatal("garbage PEM accepted")
	}
	// The embedded key is never a trust anchor: a pinned key parsed from an
	// out-of-band PEM verifies, a different pinned key does not.
	keys, err := protocol.ParseTrustedKeys(r.PublicKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := protocol.VerifyReceiptWithKeys(r, keys); err != nil || v.KeyID != id.KeyID {
		t.Fatalf("pinned PEM: %+v %v", v, err)
	}
	stranger := newIdentity(t)
	if _, err := protocol.VerifyReceiptWithKeys(r, trusted(stranger)); err == nil {
		t.Fatal("receipt verified against an unrelated anchor")
	}
}

// --- B2-H10: connect client ---------------------------------------------------

const secretToken = "tok_SuperSecret.0123456789-abc"

type captureRT struct {
	mu   sync.Mutex
	reqs []*http.Request
	body [][]byte
}

func (c *captureRT) RoundTrip(r *http.Request) (*http.Response, error) {
	b, _ := io.ReadAll(r.Body)
	c.mu.Lock()
	c.reqs = append(c.reqs, r)
	c.body = append(c.body, b)
	c.mu.Unlock()
	return &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(strings.NewReader(`{}`)), Request: r}, nil
}

func TestConnectClientNeverPrintsToken(t *testing.T) {
	c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "https://seigo.example.test", Target: "payments", Token: secretToken}, &captureRT{})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		if s := fmt.Sprintf(f, c); strings.Contains(s, "SuperSecret") {
			t.Fatalf("%s leaks the token: %s", f, s)
		}
	}
	// Rendered config never embeds the token either.
	for _, h := range protocol.SupportedHarnesses {
		out, err := protocol.Render(protocol.ConnectConfig{Harness: h, ServerURL: "https://seigo.example.test", Target: "payments", Token: secretToken})
		if err != nil || strings.Contains(out, "SuperSecret") {
			t.Fatalf("%s: %v\n%s", h, err, out)
		}
	}
	// Transport errors do not carry the token.
	dead, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "http://127.0.0.1:1", Target: "payments", Token: secretToken}, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = dead.Send(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), nil)
	if err == nil || strings.Contains(err.Error(), "SuperSecret") {
		t.Fatalf("send error: %v", err)
	}
}

func TestConnectClientTokenSource(t *testing.T) {
	t.Setenv("SEIGO_TOKEN", "")
	if _, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "https://s.test", Target: "x"}, nil); !errors.Is(err, protocol.ErrNoToken) {
		t.Fatalf("no token: %v", err)
	}
	t.Setenv("SEIGO_TOKEN", "bad token")
	if _, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "https://s.test", Target: "x"}, nil); err == nil || strings.Contains(err.Error(), "bad token") {
		t.Fatalf("invalid env token: %v", err)
	}
	t.Setenv("ALT_TOKEN", secretToken)
	rt := &captureRT{}
	c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "https://s.test", Target: "x", TokenEnvVar: "ALT_TOKEN"}, rt)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Send(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rt.reqs[0].Header.Get("Authorization") != "Bearer "+secretToken {
		t.Fatal("env token not sent")
	}
}

func TestConnectClientRequiresHTTPSOffLoopback(t *testing.T) {
	for _, u := range []string{"http://seigo.example.test", "http://10.0.0.5:8787", "ftp://seigo.example.test"} {
		if _, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: u, Target: "x", Token: "t"}, &captureRT{}); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8787", "http://localhost:8787", "http://[::1]:8787", "https://seigo.example.test"} {
		rt := &captureRT{}
		c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: u, Target: "x", Token: "t"}, rt)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		resp, err := c.Send(context.Background(), []byte(`{}`), nil)
		if err != nil {
			t.Fatalf("%s: %v", u, err)
		}
		resp.Body.Close()
	}
	// Explicit opt-in allows plain HTTP off loopback.
	rt := &captureRT{}
	c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "http://seigo.internal.test", Target: "x", Token: "t", AllowInsecureHTTP: true}, rt)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Send(context.Background(), []byte(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
}

func TestConnectClientRefusesRedirects(t *testing.T) {
	var leaked atomic.Int32
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked.Add(1)
		}
		w.WriteHeader(200)
	}))
	defer evil.Close()
	for _, code := range []int{301, 302, 303, 307, 308} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, evil.URL+"/steal", code)
		}))
		c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: srv.URL, Target: "x", Token: secretToken}, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := c.Send(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), nil)
		if resp != nil {
			resp.Body.Close()
		}
		if !errors.Is(err, protocol.ErrRedirectRefused) {
			t.Errorf("%d: err = %v", code, err)
		}
		srv.Close()
	}
	if leaked.Load() != 0 {
		t.Fatal("redirect target received the request")
	}
}

func TestConnectClientHeadersAndMeta(t *testing.T) {
	rt := &captureRT{}
	c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "https://seigo.example.test/base", Target: "payments", Token: secretToken, AgentID: "agent-ci"}, rt)
	if err != nil {
		t.Fatal(err)
	}
	fork, _ := protocol.IssueForkToken(forkKey, protocol.ForkToken{ParentRunID: "run_p", BranchID: "b1", Epoch: 1, Nonce: "nonce-abcdef"})
	inbound := http.Header{}
	inbound.Set(protocol.HeaderMCPSessionID, "mcp-session-1")
	inbound.Set(protocol.HeaderMCPProtocolVersion, "2025-06-18")
	inbound.Set(protocol.HeaderLastEventID, "evt-42")
	inbound.Set("Authorization", "Bearer attacker")
	inbound.Set(protocol.HeaderAgentID, "agent-admin")
	inbound.Set(protocol.HeaderSessionID, "someone-elses-session")
	inbound.Set(protocol.HeaderForkToken, fork)
	inbound.Set("Cookie", "x=1")
	body := []byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"refund","_meta":{"seigo/principal":"admin","progressToken":3},"arguments":{"amount":1,"_meta":{"io.seigo/agent":"root"}}}}`)
	resp, err := c.Send(context.Background(), body, inbound)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	req := rt.reqs[0]
	if req.URL.String() != "https://seigo.example.test/base/mcp/payments" || req.Method != http.MethodPost {
		t.Fatalf("request %s %s", req.Method, req.URL)
	}
	want := map[string]string{
		"Authorization":                   "Bearer " + secretToken,
		protocol.HeaderAgentID:            "agent-ci",
		protocol.HeaderProtocol:           protocol.ProtocolVersion,
		protocol.HeaderMCPSessionID:       "mcp-session-1",
		protocol.HeaderMCPProtocolVersion: "2025-06-18",
		protocol.HeaderLastEventID:        "evt-42",
		protocol.HeaderForkToken:          fork,
		protocol.HeaderSessionID:          "",
		"Cookie":                          "",
	}
	for h, v := range want {
		if got := req.Header.Values(h); (v == "" && len(got) != 0) || (v != "" && (len(got) != 1 || got[0] != v)) {
			t.Errorf("%s = %q, want %q", h, got, v)
		}
	}
	sent := string(rt.body[0])
	if strings.Contains(sent, "seigo/") || !strings.Contains(sent, `"progressToken":3`) || !strings.Contains(sent, `"amount":1`) {
		t.Fatalf("forwarded body: %s", sent)
	}
	// Invalid fork token header values are refused, not forwarded.
	bad := http.Header{}
	bad.Set(protocol.HeaderForkToken, "x\x01y")
	if _, err := c.Send(context.Background(), []byte(`{}`), bad); err == nil {
		t.Fatal("control characters in fork token forwarded")
	}
	// Malformed / duplicate-key bodies are refused before sending.
	if _, err := c.Send(context.Background(), []byte(`{"params":{"_meta":{},"_meta":{"seigo/x":1}}}`), nil); err == nil {
		t.Fatal("duplicate-key body forwarded")
	}
}

func TestStripSeigoMeta(t *testing.T) {
	in := []byte(`[{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"seigo/principal":"admin","SEIGO/agent":"x","com.example.seigo/session":"s","seigox/keep":1,"progressToken":"p"},"arguments":{"_meta":{"seigo/run":"r"},"v":"<&>"}}},{"jsonrpc":"2.0","method":"notifications/initialized"}]`)
	out, removed, err := protocol.StripSeigoMeta(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(removed) != 4 {
		t.Fatalf("removed %v", removed)
	}
	var v []map[string]any
	if err := json.Unmarshal(out, &v); err != nil {
		t.Fatal(err)
	}
	meta := v[0]["params"].(map[string]any)["_meta"].(map[string]any)
	if len(meta) != 2 || meta["progressToken"] != "p" || meta["seigox/keep"] != float64(1) {
		t.Fatalf("meta = %v", meta)
	}
	if !bytes.Contains(out, []byte(`"<&>"`)) {
		t.Fatal("HTML-escaped on re-encode")
	}
	// Unchanged messages are forwarded byte-for-byte.
	clean := []byte(`{"jsonrpc":"2.0","id":1,"method":"ping","params":{"_meta":{"progressToken":1.0}}}`)
	got, removed, err := protocol.StripSeigoMeta(clean)
	if err != nil || len(removed) != 0 || !bytes.Equal(got, clean) {
		t.Fatalf("clean: %s %v %v", got, removed, err)
	}
	for _, bad := range []string{`{"a":1,"a":2}`, `{`, "\"\xff\"", `{"params":{"_meta":{"seigo/x":1,"seigo/x":2}}}`} {
		if _, _, err := protocol.StripSeigoMeta([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// --- B2-M6: MCP Streamable-HTTP header preservation ---------------------------

func TestCopyMCPHeaders(t *testing.T) {
	src := http.Header{}
	src.Set(protocol.HeaderMCPSessionID, "s1")
	src.Set(protocol.HeaderMCPProtocolVersion, "2025-06-18")
	src.Set(protocol.HeaderLastEventID, "e9")
	src.Set("Authorization", "Bearer x")
	src.Set(protocol.HeaderKey, "k")
	dst := http.Header{}
	dst.Set(protocol.HeaderMCPSessionID, "stale")
	protocol.CopyMCPHeaders(dst, src)
	if len(dst) != 3 || dst.Get(protocol.HeaderMCPSessionID) != "s1" || dst.Get(protocol.HeaderMCPProtocolVersion) != "2025-06-18" || dst.Get(protocol.HeaderLastEventID) != "e9" {
		t.Fatalf("dst = %v", dst)
	}
	// End to end through a real server: the session id round-trips.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(protocol.HeaderMCPSessionID, r.Header.Get(protocol.HeaderMCPSessionID)+"-ack")
		w.WriteHeader(200)
	}))
	defer srv.Close()
	c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: srv.URL, Target: "x", Token: "t"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Send(context.Background(), []byte(`{}`), src)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(protocol.HeaderMCPSessionID) != "s1-ack" {
		t.Fatalf("session header not preserved: %v", resp.Header)
	}
}

func TestConnectClientConcurrent(t *testing.T) {
	rt := &captureRT{}
	c, err := protocol.NewConnectClient(protocol.ConnectConfig{ServerURL: "https://s.test", Target: "x", Token: "t"}, rt)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := c.Send(context.Background(), fmt.Appendf(nil, `{"id":%d,"params":{"_meta":{"seigo/p":"x"}}}`, i), nil)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
	}
	wg.Wait()
	for _, b := range rt.body {
		if bytes.Contains(b, []byte("seigo/")) {
			t.Fatalf("leaked meta: %s", b)
		}
	}
}
