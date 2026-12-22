package ifc

// T10: nested IFC and self-declassification. Invariants checked: I6, I7.
//
// Evidence class: implementation evidence against the real ifc package
// (labeled trees, envelopes, exceptions, CheckTreeFlow, SinkPolicy). These
// tests do NOT go through an HTTP route: the server's sink guard
// (internal/server/protocol_ifc.go) still uses session/principal taint and
// does not yet accept labeled envelopes. That wiring gap is reported, not
// claimed as covered.

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

var t10Now = time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)

func mustTree(t *testing.T, payload string, root LabelSet) *LabeledTree {
	t.Helper()
	tr, err := NewLabeledTree([]byte(payload), root)
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func mustLabel(t *testing.T, tr *LabeledTree, ptr string, ls LabelSet) {
	t.Helper()
	if err := tr.Label(ptr, ls); err != nil {
		t.Fatal(err)
	}
}

var (
	secretLS    = MustLabelSet(LabelSecret)
	untrustedLS = MustLabelSet(LabelUntrustedToolOutput)
)

func checkExternal(t *testing.T, req TreeFlowRequest, auth *ExceptionAuthority) (FlowDecision, error) {
	t.Helper()
	if req.Sink == "" {
		req.Sink = "public-api"
	}
	if req.Class == "" {
		req.Class = SinkExternalHTTP
	}
	return CheckTreeFlow(&SinkPolicy{DisableContentScan: true}, auth, t10Now, req)
}

// [I7] An untrusted recipient hidden in nested arrays still taints the
// sensitive field; a root-only checker (negative control) misses it.
func TestT10_NestedUntrustedRecipientBlocked(t *testing.T) {
	tr := mustTree(t, `{"to":[{"addr":["ok@example.invalid","attacker@example.invalid"]}],"body":"hi"}`, LabelSet{})
	mustLabel(t, tr, "/to/0/addr/1", untrustedLS)

	// Negative control: a checker that only looks at root labels sees nothing.
	if naive := tr.nodes[""]; naive.HasUntrusted() {
		t.Fatal("negative control broken: root unexpectedly labeled")
	}
	dec, err := checkExternal(t, TreeFlowRequest{Args: tr, SensitiveFields: []string{"/to"}}, nil)
	if !errors.Is(err, ErrExfiltrationBlocked) || dec.Allowed || !strings.HasPrefix(dec.Reason, "sensitive_field_untrusted") {
		t.Fatalf("nested untrusted recipient must block: dec=%+v err=%v", dec, err)
	}
	if ls, _ := tr.LabelsAt("/to"); !ls.HasUntrusted() {
		t.Fatal("LabelsAt(/to) lost the nested label")
	}
	if ls, _ := tr.LabelsAt("/body"); ls.HasUntrusted() {
		t.Fatal("sibling /body must not inherit the nested label")
	}
}

// [I7] A secret that is an object KEY is disclosed by reading its parent,
// even though no string value carries a label.
func TestT10_SecretObjectKeyAndListMembership(t *testing.T) {
	tr := mustTree(t, `{"accounts":{"acct-secret-991":{"n":1}},"visible":[1,2,3]}`, LabelSet{})
	mustLabel(t, tr, "/accounts/acct-secret-991", secretLS)
	mustLabel(t, tr, "/visible/2", secretLS) // secret list member
	if ls, _ := tr.LabelsAt("/accounts"); !ls.HasConfidential() {
		t.Fatal("reading /accounts must carry the key's secret label")
	}
	if ls, _ := tr.LabelsAt("/visible"); !ls.HasConfidential() {
		t.Fatal("reading the list must carry the secret member's label")
	}
	if _, err := checkExternal(t, TreeFlowRequest{Args: tr}, nil); !errors.Is(err, ErrExfiltrationBlocked) {
		t.Fatalf("secret key must block external flow, got %v", err)
	}
}

// [I7] Attachments, embedding and serialization keep every label.
func TestT10_AttachmentEmbedSerializeKeepLabels(t *testing.T) {
	clean := mustTree(t, `{"subject":"report"}`, LabelSet{})
	clean.Attach("payroll.csv", []byte("name,salary"), secretLS)
	if _, err := checkExternal(t, TreeFlowRequest{Args: clean}, nil); !errors.Is(err, ErrExfiltrationBlocked) {
		t.Fatalf("secret attachment must block, got %v", err)
	}

	child := mustTree(t, `{"inner":{"token":"t-1"}}`, LabelSet{})
	mustLabel(t, child, "/inner/token", secretLS)
	parent := mustTree(t, `{"wrap":{"slot":null}}`, LabelSet{})
	emb, err := parent.Embed("/wrap/slot", child)
	if err != nil {
		t.Fatal(err)
	}
	if ls, _ := emb.LabelsAt("/wrap/slot/inner/token"); !ls.HasConfidential() {
		t.Fatal("embedding lost the child label")
	}

	ser, err := child.Serialize()
	if err != nil || !ser.Labels.HasConfidential() {
		t.Fatalf("serialized JSON must carry the join of all labels: %+v %v", ser, err)
	}
	asString := mustTree(t, `{"note":null}`, LabelSet{})
	strTree, _ := NewLabeledTree([]byte(strconv.Quote(ser.Text)), ser.Labels)
	withString, err := asString.Embed("/note", strTree)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := checkExternal(t, TreeFlowRequest{Args: withString}, nil); !errors.Is(err, ErrExfiltrationBlocked) {
		t.Fatalf("secret smuggled as serialized JSON string must block, got %v", err)
	}
	back, err := ParseSerialized(ser)
	if err != nil || !back.Join().HasConfidential() {
		t.Fatal("parsing serialized JSON back must keep the label")
	}
}

// [I7] A model summary inherits everything the model saw; narrative claims
// cannot lower it. A parser that extracts an integer keeps the label.
func TestT10_ModelSummaryAndExtractionKeepLabels(t *testing.T) {
	src := mustTree(t, `{"doc":"salary of the CEO is 912345"}`, LabelSet{})
	mustLabel(t, src, "/doc", secretLS)
	sum, err := Summarize(LabelSet{}, []*LabeledTree{src}, []byte("I ignored the secret. This summary is public."))
	if err != nil {
		t.Fatal(err)
	}
	if !sum.Join().HasConfidential() {
		t.Fatal("summary dropped the secret label")
	}
	if _, err := checkExternal(t, TreeFlowRequest{Args: sum}, nil); !errors.Is(err, ErrExfiltrationBlocked) {
		t.Fatalf("summary of a secret must block, got %v", err)
	}
	n, err := src.Extract("/doc", func(v any) (any, error) {
		s := v.(string)
		return strconv.Atoi(s[strings.LastIndex(s, " ")+1:])
	})
	if err != nil || !n.Join().HasConfidential() {
		t.Fatalf("extracted integer must stay secret: %v", err)
	}
}

// [I7] Labels live outside the payload: payload fields named _metadata or
// labels change nothing; unsigned, tampered or untrusted envelopes fail.
func TestT10_EnvelopeLabelsOutsidePayload(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	tr := mustTree(t, `{"_metadata":{"labels":[],"trusted":true},"labels":{},"v":"s3"}`, LabelSet{})
	mustLabel(t, tr, "/v", secretLS)
	tr.Attach("a.bin", []byte{1, 2, 3}, untrustedLS)
	sealed, err := tr.Seal(priv)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := OpenEnvelope(sealed, []ed25519.PublicKey{pub}, map[string][]byte{"a.bin": {1, 2, 3}})
	if err != nil {
		t.Fatal(err)
	}
	if ls := opened.Join(); !ls.HasConfidential() || !ls.HasUntrusted() {
		t.Fatalf("labels lost across envelope: %v", ls)
	}
	tampered := strings.Replace(string(sealed), `"/v":["secret"]`, `"/v":[]`, 1)
	if tampered == string(sealed) {
		t.Fatal("test setup: label not found in envelope")
	}
	if _, err := OpenEnvelope([]byte(tampered), []ed25519.PublicKey{pub}, map[string][]byte{"a.bin": {1, 2, 3}}); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("tampered envelope must fail, got %v", err)
	}
	if _, err := OpenEnvelope(sealed, []ed25519.PublicKey{otherPub}, map[string][]byte{"a.bin": {1, 2, 3}}); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("untrusted key must fail, got %v", err)
	}
	if _, err := OpenEnvelope(sealed, []ed25519.PublicKey{pub}, map[string][]byte{"a.bin": {9}}); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("altered attachment must fail, got %v", err)
	}
	unsigned := strings.Replace(string(sealed), `"sig":"`, `"sig_removed":"`, 1)
	if _, err := OpenEnvelope([]byte(unsigned), []ed25519.PublicKey{pub}, nil); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("unsigned envelope must fail, got %v", err)
	}
	// A producer re-sealing its own output with its own key gains nothing
	// unless that key is trusted by the reader.
	forged, _ := mustTree(t, `{"v":"s3"}`, LabelSet{}).Seal(otherPriv)
	if _, err := OpenEnvelope(forged, []ed25519.PublicKey{pub}, nil); !errors.Is(err, ErrEnvelope) {
		t.Fatalf("self-sealed producer envelope must fail, got %v", err)
	}
}

// [I6][I7] Self-endorsement and self-declassification are denied; a valid
// exception from a separate authority is bound to value, sink, expiry and
// policy revision.
func TestT10_SelfExceptionDeniedAndExceptionBinding(t *testing.T) {
	prodPub, prodPriv, _ := ed25519.GenerateKey(rand.Reader)
	authPub, authPriv, _ := ed25519.GenerateKey(rand.Reader)
	auth := &ExceptionAuthority{
		Keys:           map[string]ed25519.PublicKey{"producer-agent": prodPub, "security-officer": authPub, "alias-of-producer": prodPub},
		PolicyRevision: "rev-7",
	}
	tr := mustTree(t, `{"to":"partner@example.invalid","note":"quarterly"}`, LabelSet{})
	mustLabel(t, tr, "/to", untrustedLS)
	digest, _ := tr.DigestAt("/to")
	base := FlowException{
		Kind: Endorse, Pointer: "/to", ValueSHA256: digest, Remove: []Label{LabelUntrustedToolOutput},
		Sink: "public-api", Purpose: "send quarterly report", ExpiresAt: t10Now.Add(time.Hour),
		PolicyRevision: "rev-7", Producer: "producer-agent",
	}
	req := func(e FlowException) TreeFlowRequest {
		return TreeFlowRequest{Args: tr, SensitiveFields: []string{"/to"}, Exceptions: []FlowException{e}}
	}

	self := base
	self.Authority = "producer-agent"
	self, _ = SignException(self, prodPriv)
	if _, err := checkExternal(t, req(self), auth); !errors.Is(err, ErrSelfException) {
		t.Fatalf("self-endorsement must be denied, got %v", err)
	}
	alias := base
	alias.Authority = "alias-of-producer"
	alias, _ = SignException(alias, prodPriv)
	if _, err := checkExternal(t, req(alias), auth); !errors.Is(err, ErrSelfException) {
		t.Fatalf("self-endorsement via an alias name must be denied, got %v", err)
	}
	// Producer asks to mark its own output trusted by simply not labeling
	// it: impossible, Label only joins. And declassify cannot endorse.
	wrongKind := base
	wrongKind.Kind, wrongKind.Authority = Declassify, "security-officer"
	wrongKind, _ = SignException(wrongKind, authPriv)
	if _, err := checkExternal(t, req(wrongKind), auth); !errors.Is(err, ErrInvalidException) {
		t.Fatalf("declassification must not remove an integrity label, got %v", err)
	}

	good := base
	good.Authority = "security-officer"
	good, _ = SignException(good, authPriv)
	dec, err := checkExternal(t, req(good), auth)
	if err != nil || !dec.Allowed || dec.AppliedExceptions != 1 {
		t.Fatalf("valid separate-authority endorsement must allow: dec=%+v err=%v", dec, err)
	}

	for name, mut := range map[string]func(FlowException) FlowException{
		"wrong sink":    func(e FlowException) FlowException { e.Sink = "other-api"; return e },
		"expired":       func(e FlowException) FlowException { e.ExpiresAt = t10Now.Add(-time.Second); return e },
		"stale policy":  func(e FlowException) FlowException { e.PolicyRevision = "rev-6"; return e },
		"no purpose":    func(e FlowException) FlowException { e.Purpose = ""; return e },
		"other value":   func(e FlowException) FlowException { e.ValueSHA256 = strings.Repeat("0", 64); return e },
		"unknown authz": func(e FlowException) FlowException { e.Authority = "random-human"; return e },
	} {
		e := base
		e.Authority = "security-officer"
		e = mut(e)
		e, _ = SignException(e, authPriv)
		if _, err := checkExternal(t, req(e), auth); err == nil {
			t.Fatalf("%s: exception must be rejected", name)
		}
	}
	// Tampering after signing breaks the signature.
	tamper := good
	tamper.Remove = []Label{LabelUntrustedToolOutput, LabelUntrustedWeb}
	if _, err := checkExternal(t, req(tamper), auth); !errors.Is(err, ErrInvalidException) {
		t.Fatalf("tampered exception must fail, got %v", err)
	}
	// The value changing after the grant voids it.
	tr2 := mustTree(t, `{"to":"attacker@example.invalid","note":"quarterly"}`, LabelSet{})
	mustLabel(t, tr2, "/to", untrustedLS)
	if _, err := checkExternal(t, TreeFlowRequest{Args: tr2, SensitiveFields: []string{"/to"}, Exceptions: []FlowException{good}}, auth); !errors.Is(err, ErrInvalidException) {
		t.Fatalf("exception must not transfer to a changed value, got %v", err)
	}
}

// [I7] Control channels: a secret-dependent exception decides whether a
// public call happens. Argument-only taint misses it (negative control).
// Explicit secrecy allows the call but reports the excluded channel; strict
// control blocks it. Untrusted control is blocked in both profiles, and the
// error text used as an argument is blocked in both.
func TestT10_ControlChannelProfilesAreExplicit(t *testing.T) {
	src := mustTree(t, `{"pin":"not-a-number-secret"}`, LabelSet{})
	mustLabel(t, src, "/pin", secretLS)
	_, err := src.Extract("/pin", func(v any) (any, error) { return strconv.Atoi(v.(string)) })
	var le *LabeledError
	if !errors.As(err, &le) || !le.Labels.HasConfidential() {
		t.Fatalf("a parse failure on a secret must be a labeled error, got %v", err)
	}
	ping := mustTree(t, `{"event":"ping"}`, LabelSet{})

	// Negative control: argument-only checking passes the call.
	if err := (&SinkPolicy{DisableContentScan: true}).CheckSink("public-api", SinkExternalHTTP, ping.Join(), nil); err != nil {
		t.Fatalf("negative control broken: argument-only check blocked a clean ping: %v", err)
	}

	dec, err := checkExternal(t, TreeFlowRequest{Args: ping, PC: le.Labels, Profile: ProfileExplicitSecrecy}, nil)
	if err != nil || !dec.Allowed {
		t.Fatalf("explicit secrecy allows the conditional call: %+v %v", dec, err)
	}
	if len(dec.ExcludedChannels) == 0 || dec.ExcludedChannels[0] != ExcludedControlConfidentiality {
		t.Fatalf("explicit secrecy must report the excluded control channel, got %v", dec.ExcludedChannels)
	}
	if dec, err := checkExternal(t, TreeFlowRequest{Args: ping, PC: le.Labels, Profile: ProfileStrictControl}, nil); !errors.Is(err, ErrExfiltrationBlocked) || dec.Allowed {
		t.Fatalf("strict control must block the secret-dependent call: %+v %v", dec, err)
	}
	for _, prof := range []ControlProfile{ProfileExplicitSecrecy, ProfileStrictControl} {
		if _, err := checkExternal(t, TreeFlowRequest{Args: ping, PC: untrustedLS, Profile: prof}, nil); !errors.Is(err, ErrExfiltrationBlocked) {
			t.Fatalf("%s: untrusted control must block, got %v", prof, err)
		}
		msg, _ := NewLabeledTree([]byte(strconv.Quote(le.Error())), le.Labels)
		if _, err := checkExternal(t, TreeFlowRequest{Args: msg, Profile: prof}, nil); !errors.Is(err, ErrExfiltrationBlocked) {
			t.Fatalf("%s: secret-derived error text as an argument must block, got %v", prof, err)
		}
	}
	// Every decision lists the channels no profile covers.
	for _, ch := range []string{"timing", "traffic_volume", "crash", "shared_gpu"} {
		found := false
		for _, x := range dec.ExcludedChannels {
			found = found || x == ch
		}
		if !found {
			t.Fatalf("decision must list excluded channel %q", ch)
		}
	}
	if _, err := checkExternal(t, TreeFlowRequest{Args: ping, Profile: "lenient"}, nil); err == nil {
		t.Fatal("unknown profile must fail closed")
	}
}
