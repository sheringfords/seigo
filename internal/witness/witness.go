// Package witness issues and verifies portable Execution Witnesses
// (seigo.execution-witness.v1): one signed JSON file that says what Seigo saw
// of one effect, how it ended, and what it does not claim. docs/witness-v1.md
// is the specification; tools/execution-witness-verify.mjs is a second
// verifier that shares no code with this one.
package witness

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

const (
	Schema = "seigo.execution-witness.v1"

	witnessDomain = "seigo.execution-witness.v1\x00"
	eventDomain   = "seigo.event.v1\x00"

	// The in-toto form: a Statement in a DSSE envelope.
	statementType = "https://in-toto.io/Statement/v1"
	PredicateType = "https://seigo.dev/attestation/execution-witness/v1"
	PayloadType   = "application/vnd.in-toto+json"

	timeFormat = "2006-01-02T15:04:05.000Z"
)

// How an execution ended.
const (
	Confirmed           = "confirmed"
	Failed              = "failed"
	Uncertain           = "uncertain"
	ReconciledCommitted = "reconciled_committed"
	ReconciledAbsent    = "reconciled_absent"
)

var (
	digestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	hexRe    = regexp.MustCompile(`^[0-9a-f]{64}$`)
	timeRe   = regexp.MustCompile(`^[1-9][0-9]{3}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)

	bodyFields = []string{"schema", "issued_at", "issuer", "subject", "authorization", "execution", "evidence", "claim_boundary"}
	allFields  = append(slices.Clone(bodyFields), "witness_id", "signature")
)

// KeyID names an Ed25519 public key by its own digest.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func hash(domain string, v any) ([]byte, error) {
	canon, err := canonical(v)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(domain), canon...))
	return sum[:], nil
}

// Digest is "sha256:" and the SHA-256 of domain and v's canonical form.
func Digest(domain string, v any) (string, error) {
	sum, err := hash(domain, v)
	return "sha256:" + hex.EncodeToString(sum), err
}

func without(m map[string]any, keys ...string) map[string]any {
	m = maps.Clone(m)
	for _, k := range keys {
		delete(m, k)
	}
	return m
}

// Event is one step of an execution. Detail must not hold raw arguments.
type Event struct {
	Type, At string
	Detail   map[string]any
}

// Draft is a witness before it is signed.
type Draft struct {
	IssuedAt                       time.Time
	Subject, Authorization         map[string]any
	Finality, Assurance            string
	Events                         []Event
	Evidence                       []any
	Observed, Verified, NotClaimed []string
}

// Issue signs d and returns the witness file. What Verify would refuse is not
// signed. Version 1 is Ed25519 only: another key is refused.
func Issue(key crypto.Signer, d Draft) ([]byte, error) {
	pub := proof.Ed25519Public(key)
	if pub == nil {
		return nil, fail("bad_field", "no signing key")
	}
	events, leaves, prev := []any{}, [][]byte{}, ""
	for i, e := range d.Events {
		if e.Detail == nil {
			e.Detail = map[string]any{}
		}
		ev := map[string]any{"seq": i, "type": e.Type, "at": e.At, "prev": prev, "detail": e.Detail}
		sum, err := hash(eventDomain, ev)
		if err != nil {
			return nil, err
		}
		prev = hex.EncodeToString(sum)
		ev["hash"] = prev
		events, leaves = append(events, ev), append(leaves, sum)
	}
	root, err := proof.BuildMerkleRoot(leaves)
	if err != nil {
		return nil, fail("event_seq", "no events")
	}
	execution := map[string]any{"finality": d.Finality, "events": events, "root": hex.EncodeToString(root)}
	if d.Assurance != "" {
		execution["assurance"] = d.Assurance
	}
	w := map[string]any{
		"schema": Schema, "issued_at": d.IssuedAt.UTC().Format(timeFormat),
		"issuer":  map[string]any{"key_id": KeyID(pub), "alg": "ed25519", "public_key": base64.StdEncoding.EncodeToString(pub)},
		"subject": d.Subject, "authorization": d.Authorization, "execution": execution,
		"evidence":       append([]any{}, d.Evidence...),
		"claim_boundary": map[string]any{"observed": d.Observed, "verified": d.Verified, "not_claimed": d.NotClaimed},
	}
	if err := sign(key, w); err != nil {
		return nil, err
	}
	out, err := encode(w)
	if err != nil {
		return nil, err
	}
	if _, err := Verify(out, map[string]ed25519.PublicKey{KeyID(pub): pub}); err != nil {
		return nil, err
	}
	for _, e := range d.Evidence {
		if entry, ok := e.(map[string]any); ok && entry["kind"] == ModProofSchema {
			if _, _, err := VerifyModProof(out, nil); err != nil {
				return nil, err
			}
			break
		}
	}
	return out, nil
}

// sign sets witness_id and signature.
func sign(key crypto.Signer, w map[string]any) error {
	id, err := hash(witnessDomain, without(w, "witness_id", "signature"))
	if err != nil {
		return err
	}
	sig, err := proof.SignEd25519(key, id)
	if err != nil {
		return err
	}
	w["witness_id"] = hex.EncodeToString(id)
	w["signature"] = map[string]any{"alg": "ed25519", "key_id": KeyID(proof.Ed25519Public(key)), "value": base64.StdEncoding.EncodeToString(sig)}
	return nil
}

func encode(v any) ([]byte, error) {
	raw, err := canonical(v)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := json.Indent(&b, raw, "", "  "); err != nil {
		return nil, err
	}
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// pae is the DSSE pre-authentication encoding, which is what is signed.
func pae(payload []byte) []byte {
	return slices.Concat([]byte("DSSEv1 "+itoa(len(PayloadType))+" "+PayloadType+" "+itoa(len(payload))+" "), payload)
}

// InToto wraps a standalone witness, unchanged, in an in-toto Statement and a
// DSSE envelope with the same key.
func InToto(key crypto.Signer, witness []byte) ([]byte, error) {
	pub := proof.Ed25519Public(key)
	if pub == nil {
		return nil, fail("bad_field", "no signing key")
	}
	pins := map[string]ed25519.PublicKey{KeyID(pub): pub}
	r, err := Verify(witness, pins)
	if err != nil {
		return nil, err
	}
	if !r.Trusted || r.Format != "standalone" {
		return nil, fail("envelope", "only an own, standalone witness can be wrapped")
	}
	w, err := parse(witness)
	if err != nil {
		return nil, err
	}
	payload, err := canonical(map[string]any{
		"_type": statementType, "predicateType": PredicateType, "predicate": w,
		"subject": []any{map[string]any{"name": "seigo:run:" + r.RunID, "digest": map[string]any{"sha256": r.WitnessID}}},
	})
	if err != nil {
		return nil, err
	}
	sig, err := proof.SignEd25519(key, pae(payload))
	if err != nil {
		return nil, err
	}
	out, err := encode(map[string]any{
		"payloadType": PayloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []any{map[string]any{"keyid": KeyID(pub), "sig": base64.StdEncoding.EncodeToString(sig)}},
	})
	if err != nil {
		return nil, err
	}
	_, err = Verify(out, pins)
	return out, err
}

// Result is what a witness says once its integrity is established. Only
// Trusted says that a key which the caller pinned signed it.
type Result struct {
	OK        bool   `json:"ok"`
	Trusted   bool   `json:"trusted"`
	Format    string `json:"format"`
	Schema    string `json:"schema"`
	WitnessID string `json:"witness_id"`
	KeyID     string `json:"key_id"`
	RunID     string `json:"run_id"`
	Finality  string `json:"finality"`
	Reason    string `json:"reason,omitempty"`
}

// Verify checks a witness file of either format. The key inside is used for
// integrity only: without a pin for it the result is not trusted. pins maps
// key IDs to keys; an ID that is not that of its key is an error.
func Verify(data []byte, pins map[string]ed25519.PublicKey) (*Result, error) {
	for id, pub := range pins {
		if len(pub) != ed25519.PublicKeySize || KeyID(pub) != id {
			return nil, fail("bad_pin", "%s is not the ID of its key", id)
		}
	}
	v, err := parse(data)
	if err != nil {
		return nil, err
	}
	top, ok := v.(map[string]any)
	if !ok {
		return nil, fail("bad_field", "the file is not a JSON object")
	}
	var r *Result
	if _, dsse := top["payloadType"]; dsse {
		r, err = checkEnvelope(top)
	} else {
		r, _, err = check(top)
	}
	if err != nil {
		return nil, err
	}
	if _, r.Trusted = pins[r.KeyID]; !r.Trusted {
		r.Reason = "integrity verified; no pinned key for this key_id"
	}
	return r, nil
}

func checkEnvelope(env map[string]any) (*Result, error) {
	o := object{m: env, name: "envelope"}
	payload64, kind := o.str("payload"), o.str("payloadType")
	signatures := o.list("signatures")
	if o.only("payload", "payloadType", "signatures"); o.err != nil {
		return nil, o.err
	}
	if kind != PayloadType || len(signatures) != 1 {
		return nil, fail("envelope", "want payloadType %s and one signature", PayloadType)
	}
	s := asObject("envelope.signatures[0]", signatures[0])
	keyID, sig := s.str("keyid"), s.base64("sig", ed25519.SignatureSize)
	if s.only("keyid", "sig"); s.err != nil {
		return nil, s.err
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(payload64)
	if err != nil || strings.ContainsAny(payload64, "\r\n") {
		return nil, fail("bad_field", "envelope.payload is not base64")
	}
	v, err := parse(payload)
	if err != nil {
		return nil, err
	}
	st := asObject("statement", v)
	typ, predicateType, subjects, predicate := st.str("_type"), st.str("predicateType"), st.list("subject"), st.object("predicate")
	if st.only("_type", "predicateType", "subject", "predicate"); st.err != nil {
		return nil, st.err
	}
	if typ != statementType || predicateType != PredicateType || len(subjects) != 1 {
		return nil, fail("envelope", "not a statement of one execution witness")
	}
	r, pub, err := check(predicate.m)
	if err != nil {
		return nil, err
	}
	subject := asObject("statement.subject[0]", subjects[0])
	subject.str("name")
	digest := subject.object("digest")
	if got := digest.str("sha256"); subject.err != nil || digest.err != nil || got != r.WitnessID || keyID != r.KeyID {
		return nil, fail("envelope", "the envelope is about another witness or key")
	}
	if !ed25519.Verify(pub, pae(payload), sig) {
		return nil, fail("envelope", "the signature of the envelope does not verify")
	}
	r.Format = "in-toto"
	return r, nil
}

// check verifies a witness: shape, event chain, Merkle root, ID and signature,
// then whether its outcome fits its events. It trusts nobody.
func check(w map[string]any) (*Result, ed25519.PublicKey, error) {
	o := object{m: w, name: "witness"}
	if schema := o.str("schema"); o.err != nil {
		return nil, nil, o.err
	} else if schema != Schema {
		return nil, nil, fail("unsupported_schema", "%.80q", schema)
	}
	if o.only(allFields...); o.err != nil {
		return nil, nil, o.err
	}
	issuer, signature := o.object("issuer"), o.object("signature")
	keyID, pub := issuer.digest("key_id"), issuer.base64("public_key", ed25519.PublicKeySize)
	signedBy, sig := signature.digest("key_id"), signature.base64("value", ed25519.SignatureSize)
	algs := []string{issuer.str("alg"), signature.str("alg")}
	// Nothing signs the signature object, so it may say nothing else.
	signature.only("alg", "key_id", "value")
	for _, err := range []error{o.err, issuer.err, signature.err} {
		if err != nil {
			return nil, nil, err
		}
	}
	if algs[0] != "ed25519" || algs[1] != "ed25519" {
		return nil, nil, fail("unsupported_alg", "only ed25519")
	}
	if KeyID(pub) != keyID || signedBy != keyID {
		return nil, nil, fail("key_id_mismatch", "the key IDs are not those of the public key")
	}

	id := o.str("witness_id")
	o.time("issued_at")
	subject := o.object("subject")
	runID := subject.str("run_id")
	subject.oneOf("kind", "effect", "run", "promotion", "session")
	subject.oneOf("effect_class", "read_only", "idempotent", "non_idempotent", "pivot")
	for _, k := range []string{"action", "tool", "target", "idempotency_key"} {
		subject.str(k)
	}
	subject.digest("args_digest")
	subject.digest("intent_digest")
	for _, k := range []string{"session_id", "tenant"} {
		if _, ok := subject.m[k]; ok {
			subject.str(k)
		}
	}
	auth := o.object("authorization")
	auth.oneOf("decision", "allow", "deny", "approval_required")
	auth.digest("policy_digest")
	auth.texts("taint")
	claims := o.object("claim_boundary")
	claims.texts("observed")
	claims.texts("verified")
	notClaimed := claims.texts("not_claimed")
	errs := []error{o.err, subject.err, auth.err, claims.err}
	for _, e := range o.list("evidence") {
		ev := asObject("evidence", e)
		ev.str("kind")
		ev.str("verdict")
		ev.digest("artifact_digest")
		ev.time("at")
		errs = append(errs, ev.err)
	}
	ex := o.object("execution")
	finality := ex.oneOf("finality", Confirmed, Failed, Uncertain, ReconciledCommitted, ReconciledAbsent)
	assurance := ""
	if _, ok := ex.m["assurance"]; ok {
		assurance = ex.oneOf("assurance", "reported", "probed", "independently_verified")
	}
	root, events := ex.str("root"), ex.list("events")
	for _, err := range append(errs, o.err, ex.err) {
		if err != nil {
			return nil, nil, err
		}
	}

	types, err := checkEvents(events, root)
	if err != nil {
		return nil, nil, err
	}
	want, err := hash(witnessDomain, without(w, "witness_id", "signature"))
	if err != nil {
		return nil, nil, err
	}
	if hex.EncodeToString(want) != id {
		return nil, nil, fail("witness_id_mismatch", "the witness was changed after it was signed")
	}
	if !ed25519.Verify(pub, want, sig) {
		return nil, nil, fail("bad_signature", "the signature does not verify")
	}
	if len(notClaimed) == 0 {
		return nil, nil, fail("claim_boundary", "not_claimed is empty")
	}
	if err := checkOutcome(finality, assurance, types); err != nil {
		return nil, nil, err
	}
	return &Result{OK: true, Format: "standalone", Schema: Schema, WitnessID: id, KeyID: keyID, RunID: runID, Finality: finality}, pub, nil
}

// checkEvents verifies the chain and the root and returns the event types.
func checkEvents(events []any, root string) ([]string, error) {
	if len(events) == 0 {
		return nil, fail("event_seq", "no events")
	}
	var types []string
	var leaves [][]byte
	prev := ""
	for i, e := range events {
		o := asObject("event", e)
		typ, link, h := o.str("type"), o.maybeEmpty("prev"), o.str("hash")
		o.time("at")
		o.object("detail")
		if o.err != nil {
			return nil, o.err
		}
		if seq, ok := o.m["seq"].(int64); !ok || seq != int64(i) {
			return nil, fail("event_seq", "event %d has another seq", i)
		}
		if link != prev {
			return nil, fail("event_prev", "event %d does not follow the one before it", i)
		}
		sum, err := hash(eventDomain, without(o.m, "hash"))
		if err != nil {
			return nil, err
		}
		if prev = hex.EncodeToString(sum); prev != h {
			return nil, fail("event_hash", "event %d was changed", i)
		}
		types, leaves = append(types, typ), append(leaves, sum)
	}
	got, err := proof.BuildMerkleRoot(leaves)
	if err != nil || hex.EncodeToString(got) != root {
		return nil, fail("merkle_root", "the root is not that of the events")
	}
	return types, nil
}

// checkOutcome holds the claimed outcome against the events. A signer cannot
// say more than its own log does.
func checkOutcome(finality, assurance string, types []string) error {
	last := func(names ...string) int {
		at := -1
		for i, t := range types {
			if slices.Contains(names, t) {
				at = i
			}
		}
		return at
	}
	const reported, verified, committed, absent = "target_reported", "independently_verified", "probe_confirmed_committed", "probe_confirmed_absent"
	reconciled := last("reconciled")
	bad := func(why string) error { return fail("finality", "%s: %s", finality, why) }
	switch finality {
	case Confirmed:
		if support := last(reported, verified, committed); support < 0 || support < last("failed", "uncertain", "verification_failed", absent) {
			return bad("no later event supports it")
		}
	case Failed:
		if last(reported, verified, committed) > last("failed") {
			return bad("the last word of the target is success")
		}
	case ReconciledCommitted, ReconciledAbsent:
		if reconciled < 0 || reconciled < last("dispatched", "uncertain") {
			return bad("nothing was reconciled")
		}
	}
	if finality != Uncertain && last(committed) >= 0 && last(absent) >= 0 && reconciled < max(last(committed), last(absent)) {
		return bad("the probes contradict each other")
	}
	for level, names := range map[string][]string{"reported": {reported}, "probed": {committed, absent}, "independently_verified": {verified}} {
		if assurance == level && last(names...) < 0 {
			return fail("assurance", "%s: no such event", level)
		}
	}
	return nil
}
