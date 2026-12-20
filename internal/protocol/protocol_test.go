package protocol_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
)

// --- Wire headers -----------------------------------------------------------

func u64(v uint64) *uint64 { return &v }

func fullRequest() protocol.RequestHeaders {
	return protocol.RequestHeaders{
		IdempotencyKey:  "pay-2026-001",
		AgentID:         "agent-billing",
		ParentRunID:     "run_parent",
		TxID:            "tx_payroll_7",
		SessionID:       "sess-42",
		Epoch:           3,
		BranchID:        "branch-b",
		ApprovalID:      "appr-9",
		Lease:           "lease:ledger:abc",
		ResourceKey:     "db:ledger:row-17",
		ExpectedVersion: u64(0),
		LockTTL:         1500 * time.Millisecond,
		TaintLabels:     ifc.MustLabelSet(ifc.LabelUntrustedWeb, ifc.LabelSecret),
		FenceToken:      &protocol.FenceToken{ResourceKey: "db:ledger:row-17", Epoch: 3, Version: 12},
	}
}

func TestHeaderConstants(t *testing.T) {
	names := []string{
		protocol.HeaderProtocol, protocol.HeaderKey, protocol.HeaderIdempotencyKey, protocol.HeaderRunID, protocol.HeaderState,
		protocol.HeaderAgentID, protocol.HeaderParentRunID, protocol.HeaderTxID, protocol.HeaderSessionID, protocol.HeaderEpoch,
		protocol.HeaderBranchID, protocol.HeaderApprovalID, protocol.HeaderLease, protocol.HeaderResourceKey,
		protocol.HeaderExpectedVersion, protocol.HeaderLockTTLMs, protocol.HeaderFenceToken, protocol.HeaderFenceWarning,
		protocol.HeaderTaintLabels, protocol.HeaderDeduplicated, protocol.HeaderReconciled,
	}
	seen := map[string]bool{}
	for _, n := range names {
		c := http.CanonicalHeaderKey(n)
		if seen[c] {
			t.Fatalf("duplicate header %q", n)
		}
		seen[c] = true
	}
	if protocol.ProtocolVersion != "seigo.wire.v1" || protocol.HeaderKey != "X-Seigo-Key" || protocol.HeaderLockTTLMs != "X-Seigo-Lock-TTL-Ms" {
		t.Fatal("wire constants changed: this breaks deployed harnesses")
	}
}

func TestRequestHeadersRoundTripOverHTTP(t *testing.T) {
	want := fullRequest()
	var (
		mu   sync.Mutex
		got  protocol.RequestHeaders
		perr error
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got, perr = protocol.ParseRequestHeaders(r.Header)
		mu.Unlock()
		resp := protocol.ResponseHeaders{RunID: "run_1", State: "VERIFIED", Deduplicated: true, TaintLabels: got.TaintLabels, FenceWarning: "lock expired"}
		if err := resp.Apply(w.Header()); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	req, _ := http.NewRequest(http.MethodPost, srv.URL+"/mcp/payments", nil)
	if err := want.Apply(req.Header); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get(protocol.HeaderIdempotencyKey) != want.IdempotencyKey || req.Header.Get(protocol.HeaderLockTTLMs) != "1500" ||
		req.Header.Get(protocol.HeaderFenceToken) != "ft1.ZGI6bGVkZ2VyOnJvdy0xNw.3.12" || req.Header.Get(protocol.HeaderTaintLabels) != "secret,untrusted_web" {
		t.Fatalf("rendered headers: %v", req.Header)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	mu.Lock()
	defer mu.Unlock()
	if perr != nil {
		t.Fatal(perr)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", got, want)
	}
	rh, err := protocol.ParseResponseHeaders(resp.Header)
	if err != nil {
		t.Fatal(err)
	}
	if rh.RunID != "run_1" || rh.State != "VERIFIED" || !rh.Deduplicated || rh.Reconciled || rh.FenceWarning != "lock expired" || !rh.TaintLabels.Equal(want.TaintLabels) {
		t.Fatalf("response headers = %+v", rh)
	}
}

func TestRequestHeadersAliasAndMinimal(t *testing.T) {
	h := http.Header{}
	h.Set(protocol.HeaderIdempotencyKey, "k-1")
	r, err := protocol.ParseRequestHeaders(h)
	if err != nil || r.IdempotencyKey != "k-1" || r.ExpectedVersion != nil || !r.TaintLabels.IsEmpty() {
		t.Fatalf("alias-only parse = %+v, %v", r, err)
	}
	empty, err := protocol.ParseRequestHeaders(http.Header{})
	if err != nil || !reflect.DeepEqual(empty, protocol.RequestHeaders{}) {
		t.Fatalf("empty parse = %+v, %v", empty, err)
	}
}

func TestRequestHeadersRejections(t *testing.T) {
	cases := map[string]func(h http.Header){
		"repeated key":          func(h http.Header) { h.Add(protocol.HeaderKey, "a"); h.Add(protocol.HeaderKey, "b") },
		"conflicting alias":     func(h http.Header) { h.Set(protocol.HeaderKey, "a"); h.Set(protocol.HeaderIdempotencyKey, "b") },
		"control byte":          func(h http.Header) { h["X-Seigo-Agent-Id"] = []string{"agent\x00evil"} },
		"crlf":                  func(h http.Header) { h["X-Seigo-Tx-Id"] = []string{"tx\r\nX-Injected: 1"} },
		"too long":              func(h http.Header) { h.Set(protocol.HeaderLease, strings.Repeat("a", protocol.MaxHeaderValueLen+1)) },
		"session without epoch": func(h http.Header) { h.Set(protocol.HeaderSessionID, "s") },
		"epoch zero":            func(h http.Header) { h.Set(protocol.HeaderSessionID, "s"); h.Set(protocol.HeaderEpoch, "0") },
		"epoch without session": func(h http.Header) { h.Set(protocol.HeaderEpoch, "4") },
		"epoch not numeric":     func(h http.Header) { h.Set(protocol.HeaderSessionID, "s"); h.Set(protocol.HeaderEpoch, "-1") },
		"expected version":      func(h http.Header) { h.Set(protocol.HeaderExpectedVersion, "v2") },
		"ttl zero":              func(h http.Header) { h.Set(protocol.HeaderLockTTLMs, "0") },
		"ttl huge":              func(h http.Header) { h.Set(protocol.HeaderLockTTLMs, "999999999999") },
		"bad taint":             func(h http.Header) { h.Set(protocol.HeaderTaintLabels, "secret,NOT VALID") },
		"bad fence":             func(h http.Header) { h.Set(protocol.HeaderFenceToken, "res:x:1") },
		"foreign protocol":      func(h http.Header) { h.Set(protocol.HeaderProtocol, "seigo.wire.v2") },
	}
	for name, mut := range cases {
		h := http.Header{}
		mut(h)
		_, err := protocol.ParseRequestHeaders(h)
		if !errors.Is(err, protocol.ErrInvalidHeader) && !errors.Is(err, protocol.ErrUnsupportedProtocol) {
			t.Errorf("%s: accepted (err=%v)", name, err)
		}
	}
	bad := []protocol.RequestHeaders{
		{AgentID: "a\nb"},
		{SessionID: "s"},
		{Epoch: 1},
		{LockTTL: 1500 * time.Microsecond},
		{FenceToken: &protocol.FenceToken{}},
		{IdempotencyKey: " padded "},
	}
	for i, r := range bad {
		if err := r.Apply(http.Header{}); !errors.Is(err, protocol.ErrInvalidHeader) {
			t.Errorf("Apply case %d accepted: %v", i, err)
		}
	}
	h := http.Header{}
	h.Set(protocol.HeaderDeduplicated, "yes")
	if _, err := protocol.ParseResponseHeaders(h); !errors.Is(err, protocol.ErrInvalidHeader) {
		t.Fatalf("bad bool accepted: %v", err)
	}
	if err := (protocol.ResponseHeaders{State: "OK\r\n"}).Apply(http.Header{}); !errors.Is(err, protocol.ErrInvalidHeader) {
		t.Fatalf("response CRLF accepted: %v", err)
	}
}

func TestFenceTokenParse(t *testing.T) {
	ft, err := protocol.ParseFenceToken("pg:public.accounts:42:7:19")
	if err != nil || ft.ResourceKey != "pg:public.accounts:42" || ft.Epoch != 7 || ft.Version != 19 {
		t.Fatalf("parse = %+v, %v", ft, err)
	}
	if again, _ := protocol.ParseFenceToken(ft.String()); again != ft {
		t.Fatal("fence token round trip")
	}
	for _, bad := range []string{"", "a", "a:1", ":1:2", "a:1:x", "a:-1:2"} {
		if _, err := protocol.ParseFenceToken(bad); err == nil {
			t.Errorf("ParseFenceToken(%q) accepted", bad)
		}
	}
}

// --- Execution receipts -----------------------------------------------------

func newIdentity(t *testing.T) *proof.Identity {
	t.Helper()
	id, _, err := proof.LoadOrCreateIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func runSummary() proof.RunSummary {
	code := 0
	return proof.RunSummary{
		RunID: "run_7f3a", ActionName: "stripe.refund", IdempotencyKey: "refund-7f3a", State: "VERIFIED",
		InputHash: strings.Repeat("ab", 32), RedactedInputs: map[string]string{"amount": "1200", "api_key": "[REDACTED]"},
		ExitCode: &code, CreatedAt: "2026-12-01T10:00:00.000000Z", UpdatedAt: "2026-12-01T10:00:02.000000Z",
	}
}

func signedChain(t *testing.T, signers []*proof.Identity, run proof.RunSummary) []proof.Event {
	t.Helper()
	types := []string{proof.EventAuthorized, proof.EventDispatched, proof.EventTargetReported, proof.EventIndependentlyVerified}
	var out []proof.Event
	prev := ""
	for i, et := range types {
		ev := proof.Event{
			Seq: i + 1, RunID: run.RunID, ActionName: run.ActionName, IdempotencyKey: run.IdempotencyKey,
			EventType: et, TimestampUTC: fmt.Sprintf("2026-12-01T10:00:0%d.000000Z", i), Actor: "seigo",
			Summary:           fmt.Sprintf("%s <ok> & done", et),
			Details:           map[string]any{"attempt": i + 1, "ratio": 0.25, "nested": map[string]any{"b": true, "a": []any{"x", 2}}},
			PreviousEventHash: prev,
		}
		signed, err := signers[i%len(signers)].SignEvent(ev)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, signed)
		prev = signed.EventHash
	}
	return out
}

func descriptor() map[string]any {
	return map[string]any{"tool": "refund", "target": "stripe", "method": "POST", "path": "/v1/refunds", "args": []any{"charge", "amount"}}
}

var fixedTime = time.Date(2026, 12, 1, 10, 0, 3, 0, time.UTC)

func exportFixture(t *testing.T) (*proof.Identity, *protocol.ExecutionReceiptBundle) {
	t.Helper()
	id := newIdentity(t)
	run := runSummary()
	r, err := protocol.ExportReceipt(id, protocol.ReceiptInput{
		Run:         run,
		Context:     protocol.ReceiptContext{AgentID: "agent-billing", SessionID: "sess-42", Epoch: 3, TxID: "tx_9"},
		Descriptor:  descriptor(),
		EffectClass: protocol.EffectIrreversible,
		TaintLabels: ifc.MustLabelSet(ifc.LabelTrustedUser),
		Events:      signedChain(t, []*proof.Identity{id}, run),
		GeneratedAt: fixedTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	return id, r
}

func trusted(ids ...*proof.Identity) map[string]ed25519.PublicKey {
	m := map[string]ed25519.PublicKey{}
	for _, id := range ids {
		m[id.KeyID] = id.PublicKey
	}
	return m
}

func TestReceiptExportAndVerify(t *testing.T) {
	id, r := exportFixture(t)
	v, err := protocol.VerifyReceiptWithKeys(r, trusted(id))
	if err != nil {
		t.Fatal(err)
	}
	wantDH, _ := protocol.DescriptorHash(descriptor())
	if !v.Valid || v.EventsVerified != 4 || v.RunID != "run_7f3a" || v.KeyID != id.KeyID || v.DescriptorHash != wantDH ||
		v.EffectClass != protocol.EffectIrreversible || v.RootHash != r.Events[3].EventHash || v.ReceiptHash != r.ReceiptHash {
		t.Fatalf("verification = %+v", v)
	}
	data, err := protocol.MarshalReceipt(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`<ok> & done`)) {
		t.Fatal("receipt wire form must not HTML-escape")
	}
	if _, err := protocol.VerifyReceiptJSON(data, trusted(id)); err != nil {
		t.Fatalf("compact JSON: %v", err)
	}
	var pretty bytes.Buffer
	_ = json.Indent(&pretty, data, "", "  ")
	if _, err := protocol.VerifyReceiptJSON(pretty.Bytes(), trusted(id)); err != nil {
		t.Fatalf("pretty JSON: %v", err)
	}
	// Ed25519 is deterministic: same inputs, same bytes.
	again, err := protocol.ExportReceipt(id, protocol.ReceiptInput{
		Run: r.Run, Context: r.Context, Descriptor: descriptor(), EffectClass: r.EffectClass,
		TaintLabels: r.TaintLabels, Events: r.Events, GeneratedAt: fixedTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := protocol.MarshalReceipt(again); !bytes.Equal(b, data) {
		t.Fatal("export is not deterministic")
	}
}

// Flip every single byte of the wire form: no flipped receipt may verify.
func TestReceiptOneByteTamperRejected(t *testing.T) {
	id, r := exportFixture(t)
	data, _ := protocol.MarshalReceipt(r)
	keys := trusted(id)
	// Without -race every byte position is flipped with two different bit
	// masks. The race detector slows JSON decoding ~30x, so under -race the
	// sweep covers every 8th byte plus every byte of the trailing
	// receipt_hash/signature region (where base64 padding bits live).
	masks := []byte{0x01, 0x20}
	positions := make([]int, 0, len(data))
	for i := range data {
		if !raceEnabled || i%8 == 0 || i >= len(data)-200 {
			positions = append(positions, i)
		}
	}
	if raceEnabled {
		masks = masks[:1]
	}
	workers := runtime.GOMAXPROCS(0)
	var wg sync.WaitGroup
	var accepted atomic.Int64
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for p := w; p < len(positions); p += workers {
				i := positions[p]
				for _, mask := range masks {
					mut := bytes.Clone(data)
					mut[i] ^= mask
					if _, err := protocol.VerifyReceiptJSON(mut, keys); err == nil {
						accepted.Add(1)
						t.Errorf("tampered byte %d (%q -> %q) verified; context %q", i, data[i], mut[i], data[max(0, i-30):min(len(data), i+30)])
					}
				}
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 0 {
		t.FailNow()
	}
	t.Logf("%d of %d byte positions x %d masks rejected (race=%v)", len(positions), len(data), len(masks), raceEnabled)
	// Semantic tampering on the struct (bypassing the parser).
	mutate := map[string]func(x *protocol.ExecutionReceiptBundle){
		"state":        func(x *protocol.ExecutionReceiptBundle) { x.Run.State = "FAILED" },
		"taint":        func(x *protocol.ExecutionReceiptBundle) { x.TaintLabels = ifc.LabelSet{} },
		"effect class": func(x *protocol.ExecutionReceiptBundle) { x.EffectClass = protocol.EffectReadOnly },
		"drop event":   func(x *protocol.ExecutionReceiptBundle) { x.Events = x.Events[:3]; x.EventCount = 3 },
		"count":        func(x *protocol.ExecutionReceiptBundle) { x.EventCount = 5 },
		"event detail": func(x *protocol.ExecutionReceiptBundle) { x.Events[1].Details = map[string]any{"attempt": 9} },
		"context":      func(x *protocol.ExecutionReceiptBundle) { x.Context.AgentID = "agent-evil" },
		"schema":       func(x *protocol.ExecutionReceiptBundle) { x.SchemaVersion = "seigo.receipt.v0" },
		"protocol":     func(x *protocol.ExecutionReceiptBundle) { x.Protocol = "seigo.wire.v0" },
		"time":         func(x *protocol.ExecutionReceiptBundle) { x.GeneratedAt = "yesterday" },
	}
	for name, m := range mutate {
		cp, _ := protocol.ParseReceipt(data)
		m(cp)
		if _, err := protocol.VerifyReceiptWithKeys(cp, keys); !errors.Is(err, protocol.ErrReceiptVerification) {
			t.Errorf("%s tamper verified: %v", name, err)
		}
	}
}

func TestReceiptParserStrictness(t *testing.T) {
	id, r := exportFixture(t)
	data, _ := protocol.MarshalReceipt(r)
	cases := map[string][]byte{
		"unknown field": bytes.Replace(data, []byte(`{"schema_version"`), []byte(`{"extra":1,"schema_version"`), 1),
		"key case":      bytes.Replace(data, []byte(`"root_hash"`), []byte(`"Root_hash"`), 1),
		"escape":        bytes.Replace(data, []byte(`<ok>`), []byte(`\u003cok>`), 1),
		"label order":   bytes.Replace(data, []byte(`"taint_labels":["trusted_user"]`), []byte(`"taint_labels":["trusted_user","trusted_user"]`), 1),
		"trailing":      append(bytes.Clone(data), []byte(`{}`)...),
	}
	for name, mut := range cases {
		if bytes.Equal(mut, data) {
			t.Fatalf("%s: fixture replacement did not apply", name)
		}
		if _, err := protocol.ParseReceipt(mut); !errors.Is(err, protocol.ErrInvalidReceipt) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
	// A re-spelled number parses (numbers are kept verbatim) but no longer
	// matches the signed event digest, so verification rejects it.
	respelled := bytes.Replace(data, []byte(`"attempt":1`), []byte(`"attempt":1.0`), 1)
	if bytes.Equal(respelled, data) {
		t.Fatal("number fixture replacement did not apply")
	}
	if _, err := protocol.VerifyReceiptJSON(respelled, trusted(id)); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatalf("re-spelled number verified: %v", err)
	}
}

func TestReceiptUntrustedKeysRejected(t *testing.T) {
	id, r := exportFixture(t)
	other := newIdentity(t)
	if _, err := protocol.VerifyReceiptWithKeys(r, trusted(other)); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatalf("receipt verified under an unrelated key: %v", err)
	}
	if _, err := protocol.VerifyReceiptWithKeys(r, nil); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatal("empty trust map accepted")
	}
	// A trust map entry whose key id lies about its key is rejected.
	if _, err := protocol.VerifyReceiptWithKeys(r, map[string]ed25519.PublicKey{id.KeyID: other.PublicKey}); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatal("mislabeled trust map accepted")
	}

	// Attacker forges a receipt with their own key and embeds their own
	// public key, but claims the victim's key id: signature check fails
	// because verification uses only the trusted key.
	forged, err := protocol.ExportReceipt(other, protocol.ReceiptInput{
		Run: r.Run, Descriptor: descriptor(), EffectClass: r.EffectClass, Events: signedChain(t, []*proof.Identity{other}, r.Run), GeneratedAt: fixedTime,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := protocol.VerifyReceiptWithKeys(forged, trusted(id)); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatal("attacker-signed receipt verified")
	}
	forged.KeyID = id.KeyID
	if _, err := protocol.VerifyReceiptWithKeys(forged, trusted(id)); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatal("attacker receipt claiming the victim key id verified")
	}
	// Valid receipt whose informational embedded key was swapped.
	cp := *r
	cp.PublicKeyPEM = other.PublicPEM
	if _, err := protocol.VerifyReceiptWithKeys(&cp, trusted(id)); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatal("embedded-key mismatch accepted")
	}
	// Receipt signed by a trusted key but wrapping events signed by an
	// untrusted key: rejected unless that key is trusted too.
	mixed, err := protocol.ExportReceipt(id, protocol.ReceiptInput{
		Run: r.Run, Descriptor: descriptor(), Events: signedChain(t, []*proof.Identity{id, other}, r.Run),
		EventKeys: trusted(other), GeneratedAt: fixedTime, OmitPublicKey: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if mixed.PublicKeyPEM != "" || mixed.EffectClass != protocol.EffectUnknown {
		t.Fatalf("OmitPublicKey / default effect class: %+v", mixed)
	}
	if _, err := protocol.VerifyReceiptWithKeys(mixed, trusted(id)); !errors.Is(err, protocol.ErrReceiptVerification) {
		t.Fatal("event signed by untrusted rotated key accepted")
	}
	if _, err := protocol.VerifyReceiptWithKeys(mixed, trusted(id, other)); err != nil {
		t.Fatalf("rotated key chain with both keys trusted: %v", err)
	}
}

func TestExportReceiptRefusesBadInput(t *testing.T) {
	id := newIdentity(t)
	run := runSummary()
	good := signedChain(t, []*proof.Identity{id}, run)
	broken := append([]proof.Event(nil), good...)
	broken[2].Summary = "edited after signing"
	otherRun := run
	otherRun.RunID = "run_other"

	cases := map[string]protocol.ReceiptInput{
		"no events":       {Run: run, Descriptor: descriptor()},
		"broken chain":    {Run: run, Descriptor: descriptor(), Events: broken},
		"foreign run":     {Run: otherRun, Descriptor: descriptor(), Events: good},
		"no descriptor":   {Run: run, Events: good},
		"bad hash":        {Run: run, DescriptorHash: "xyz", Events: good},
		"hash mismatch":   {Run: run, Descriptor: descriptor(), DescriptorHash: strings.Repeat("0", 64), Events: good},
		"effect class":    {Run: run, Descriptor: descriptor(), Events: good, EffectClass: "sometimes"},
		"no run id":       {Descriptor: descriptor(), Events: good},
		"untrusted event": {Run: run, Descriptor: descriptor(), Events: signedChain(t, []*proof.Identity{newIdentity(t)}, run)},
	}
	for name, in := range cases {
		if _, err := protocol.ExportReceipt(id, in); !errors.Is(err, protocol.ErrInvalidReceipt) {
			t.Errorf("%s: exported (err=%v)", name, err)
		}
	}
	if _, err := protocol.ExportReceipt(nil, protocol.ReceiptInput{Run: run, Descriptor: descriptor(), Events: good}); !errors.Is(err, protocol.ErrInvalidReceipt) {
		t.Fatal("nil identity accepted")
	}
	dh, _ := protocol.DescriptorHash(descriptor())
	if _, err := protocol.ExportReceipt(id, protocol.ReceiptInput{Run: run, DescriptorHash: dh, Events: good}); err != nil {
		t.Fatalf("precomputed descriptor hash: %v", err)
	}
	// Descriptor hashing is key-order independent.
	reordered := map[string]any{"args": []any{"charge", "amount"}, "path": "/v1/refunds", "method": "POST", "target": "stripe", "tool": "refund"}
	if h2, _ := protocol.DescriptorHash(reordered); h2 != dh {
		t.Fatal("descriptor hash depends on key order")
	}
}

func TestReceiptConcurrentVerify(t *testing.T) {
	id, r := exportFixture(t)
	data, _ := protocol.MarshalReceipt(r)
	keys := trusted(id)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := protocol.VerifyReceiptJSON(data, keys); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}

// --- Harness connection shims ----------------------------------------------

func TestRenderHarnessConfigLiteralToken(t *testing.T) {
	// B2-H10: a literal token is validated but never embedded in rendered
	// output; every harness references the token environment variable.
	const url, target, tok = "https://seigo.example.test/base/", "payments", "tok_abc.DEF-123~+/="
	const endpoint = "https://seigo.example.test/base/mcp/payments"

	claude, err := protocol.RenderHarnessConfig("claude", url, target, tok)
	if err != nil {
		t.Fatal(err)
	}
	want := "claude mcp add --transport http seigo-payments '" + endpoint + "' --header \"Authorization: Bearer ${SEIGO_TOKEN}\" --header 'X-Seigo-Protocol: seigo.wire.v1'\n"
	if claude != want {
		t.Fatalf("claude:\n got %q\nwant %q", claude, want)
	}

	codex, err := protocol.RenderHarnessConfig("CODEX", url, target, tok)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(codex, `bearer_token_env_var = "SEIGO_TOKEN"`) || !strings.Contains(codex, `url = "`+endpoint+`"`) {
		t.Fatalf("codex:\n%s", codex)
	}

	for _, h := range []string{"cursor", "mcp-http"} {
		out, err := protocol.RenderHarnessConfig(h, url, target, tok)
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			MCPServers map[string]struct {
				Type    string            `json:"type"`
				URL     string            `json:"url"`
				Headers map[string]string `json:"headers"`
			} `json:"mcpServers"`
		}
		if err := json.Unmarshal([]byte(out), &doc); err != nil {
			t.Fatalf("%s: %v\n%s", h, err, out)
		}
		s := doc.MCPServers["seigo-payments"]
		if s.URL != endpoint || !strings.Contains(s.Headers["Authorization"], "SEIGO_TOKEN}") || s.Headers[protocol.HeaderProtocol] != protocol.ProtocolVersion {
			t.Fatalf("%s: %+v", h, s)
		}
		if (h == "mcp-http") != (s.Type == "http") {
			t.Fatalf("%s: type %q", h, s.Type)
		}
	}

	gen, err := protocol.RenderHarnessConfig("generic", url, target, tok)
	if err != nil {
		t.Fatal(err)
	}
	var g map[string]any
	if err := json.Unmarshal([]byte(gen), &g); err != nil {
		t.Fatal(err)
	}
	if g["protocol"] != protocol.ProtocolVersion || g["endpoint"] != endpoint || g["transport"] != "streamable-http" || g["token_env_var"] != "SEIGO_TOKEN" {
		t.Fatalf("generic: %v", g)
	}
	for _, h := range protocol.SupportedHarnesses {
		a, err := protocol.RenderHarnessConfig(h, url, target, tok)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := protocol.RenderHarnessConfig(h, url, target, tok)
		if a != b || a == "" {
			t.Fatalf("%s: non-deterministic output", h)
		}
		if strings.Contains(a, "tok_abc") || strings.Contains(a, "DEF-123") {
			t.Fatalf("%s: rendered output leaks the bearer token:\n%s", h, a)
		}
	}
	// The literal token is still validated.
	if _, err := protocol.RenderHarnessConfig("claude", url, target, "bad token\n"); err == nil {
		t.Fatal("invalid literal token accepted")
	}
}

func TestRenderHarnessConfigEnvReference(t *testing.T) {
	cfg := protocol.ConnectConfig{ServerURL: "http://127.0.0.1:8787", Target: "github", AgentID: "agent-ci", ServerName: "gh-guarded"}
	expect := map[string][]string{
		"claude":   {`"Authorization: Bearer ${SEIGO_TOKEN}"`, `'X-Seigo-Agent-Id: agent-ci'`, " gh-guarded 'http://127.0.0.1:8787/mcp/github'"},
		"codex":    {"[mcp_servers.gh-guarded]", `bearer_token_env_var = "SEIGO_TOKEN"`, `"X-Seigo-Agent-Id" = "agent-ci"`},
		"cursor":   {`"Authorization": "Bearer ${env:SEIGO_TOKEN}"`},
		"mcp-http": {`"Authorization": "Bearer ${SEIGO_TOKEN}"`, `"type": "http"`},
		"generic":  {`"token_env_var": "SEIGO_TOKEN"`, `"X-Seigo-Fence-Token"`},
	}
	for h, subs := range expect {
		cfg.Harness = h
		out, err := protocol.Render(cfg)
		if err != nil {
			t.Fatalf("%s: %v", h, err)
		}
		for _, s := range subs {
			if !strings.Contains(out, s) {
				t.Errorf("%s output missing %q:\n%s", h, s, out)
			}
		}
		if h == "codex" && strings.Contains(out, "Authorization") {
			t.Errorf("codex env mode must use bearer_token_env_var, not a header:\n%s", out)
		}
	}
	cfg.Harness, cfg.TokenEnvVar = "claude", "MY_TOKEN"
	if out, _ := protocol.Render(cfg); !strings.Contains(out, "${MY_TOKEN}") {
		t.Fatalf("custom env var ignored: %s", out)
	}
}

func TestRenderHarnessConfigRejections(t *testing.T) {
	bad := map[string]protocol.ConnectConfig{
		"unknown harness":   {Harness: "vim", ServerURL: "https://h", Target: "t"},
		"plain http remote": {Harness: "claude", ServerURL: "http://seigo.example.test", Target: "t"},
		"bad scheme":        {Harness: "claude", ServerURL: "ftp://h", Target: "t"},
		"relative url":      {Harness: "claude", ServerURL: "/mcp", Target: "t"},
		"creds in url":      {Harness: "claude", ServerURL: "https://u:p@h", Target: "t"},
		"query":             {Harness: "claude", ServerURL: "https://h/?token=x", Target: "t"},
		"quote in path":     {Harness: "claude", ServerURL: "https://h/a'b", Target: "t"},
		"bad target":        {Harness: "claude", ServerURL: "https://h", Target: "../etc"},
		"empty target":      {Harness: "claude", ServerURL: "https://h", Target: ""},
		"token with space":  {Harness: "claude", ServerURL: "https://h", Target: "t", Token: "a b"},
		"token with quote":  {Harness: "claude", ServerURL: "https://h", Target: "t", Token: "a'$(rm)"},
		"bad env var":       {Harness: "claude", ServerURL: "https://h", Target: "t", TokenEnvVar: "lower-case"},
		"bad server name":   {Harness: "codex", ServerURL: "https://h", Target: "t", ServerName: "a]b"},
		"bad agent id":      {Harness: "claude", ServerURL: "https://h", Target: "t", AgentID: "a'b"},
	}
	for name, c := range bad {
		if _, err := protocol.Render(c); !errors.Is(err, protocol.ErrInvalidConnect) {
			t.Errorf("%s: accepted (err=%v)", name, err)
		}
	}
	okCases := []protocol.ConnectConfig{
		{Harness: "claude", ServerURL: "http://localhost:8787", Target: "t"},
		{Harness: "claude", ServerURL: "http://[::1]:8787", Target: "t"},
		{Harness: "claude", ServerURL: "http://10.0.0.5:8787", Target: "t", AllowInsecureHTTP: true},
	}
	for _, c := range okCases {
		if _, err := protocol.Render(c); err != nil {
			t.Errorf("%+v rejected: %v", c, err)
		}
	}
	ep, err := protocol.ConnectConfig{ServerURL: "https://h:9443/", Target: "db"}.Endpoint()
	if err != nil || ep != "https://h:9443/mcp/db" {
		t.Fatalf("endpoint = %q, %v", ep, err)
	}
}
