package ifc

// Tree flow admission, declassification and endorsement (T10, invariant I7).
//
// Declassification (removing a confidentiality label) and endorsement
// (removing an integrity label) are separate privileged actions. Neither can
// be granted by the principal that produced the value: an exception must be
// signed by a registered authority key that belongs to a different
// principal, and it binds the exact value digest, pointer, labels, sink,
// purpose, expiry and policy revision.
//
// Control channels. Argument taint alone does not cover a secret that decides
// WHETHER a call happens. Callers pass that dependency as the program-counter
// label (PC). Integrity of control is always enforced: an untrusted PC cannot
// reach an external or consequential sink. Confidentiality of control depends
// on the profile:
//
//   - ProfileExplicitSecrecy (default; the FIDES Proposition 1 guarantee)
//     does NOT block a secret-dependent decision to call a public sink. The
//     decision reports this as an excluded channel instead of passing silently.
//   - ProfileStrictControl joins the PC confidentiality labels into the data
//     labels, so a secret-dependent public call is blocked.
//
// Neither profile covers timing, traffic volume, crashes, shared-GPU or other
// covert channels; FlowDecision.ExcludedChannels always lists them.

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/proof"
)

var (
	// ErrSelfException is returned when a value's producer (or its key)
	// signs an exception for its own value.
	ErrSelfException = errors.New("ifc: self-declassification or self-endorsement denied")
	// ErrInvalidException covers unsigned, untrusted, expired, mismatched or
	// wrongly scoped exceptions.
	ErrInvalidException = errors.New("ifc: invalid flow exception")
)

// ExceptionKind separates the two privileged label-removal actions.
type ExceptionKind string

const (
	Declassify ExceptionKind = "declassify" // removes confidentiality labels only
	Endorse    ExceptionKind = "endorse"    // removes integrity labels only
)

// ControlProfile selects how control (program-counter) confidentiality is
// handled. See the package comment above.
type ControlProfile string

const (
	ProfileExplicitSecrecy ControlProfile = "explicit_secrecy"
	ProfileStrictControl   ControlProfile = "strict_control"
)

// Channels this package never covers, in any profile.
var alwaysExcluded = []string{"timing", "traffic_volume", "crash", "shared_gpu", "other_covert"}

// ExcludedControlConfidentiality names the channel explicit secrecy excludes.
const ExcludedControlConfidentiality = "control_flow_confidentiality"

// FlowException is a signed, single-value grant to remove labels.
type FlowException struct {
	Kind           ExceptionKind `json:"kind"`
	Pointer        string        `json:"pointer"`
	ValueSHA256    string        `json:"value_sha256"`
	Remove         []Label       `json:"remove"`
	Sink           string        `json:"sink"`
	Purpose        string        `json:"purpose"`
	ExpiresAt      time.Time     `json:"expires_at"`
	PolicyRevision string        `json:"policy_revision"`
	Producer       string        `json:"producer"`
	Authority      string        `json:"authority"`
	KeyID          string        `json:"kid"`
	Signature      string        `json:"sig,omitempty"`
}

func (e FlowException) digest() ([]byte, error) {
	e.Signature = ""
	e.ExpiresAt = e.ExpiresAt.UTC()
	b, err := json.Marshal(e)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("seigo.ifc.exception.v1\x00"), b...))
	return sum[:], nil
}

// SignException signs e with the authority's key. It does not check
// separation of duty; ExceptionAuthority.Verify does, at use.
func SignException(e FlowException, key crypto.Signer) (FlowException, error) {
	pub := proof.Ed25519Public(key)
	if pub == nil {
		return FlowException{}, fmt.Errorf("%w: signing key required", ErrInvalidException)
	}
	e.KeyID = keyID(pub)
	d, err := e.digest()
	if err != nil {
		return FlowException{}, err
	}
	sig, err := proof.SignEd25519(key, d)
	if err != nil {
		return FlowException{}, err
	}
	e.Signature = base64.StdEncoding.EncodeToString(sig)
	return e, nil
}

// ExceptionAuthority is the registry of principals allowed to grant
// exceptions, with their public keys and the current policy revision.
type ExceptionAuthority struct {
	// Keys maps an authority principal to its public key.
	Keys           map[string]ed25519.PublicKey
	PolicyRevision string
}

// Verify checks one exception against the value in t, the sink and now.
func (a *ExceptionAuthority) Verify(e FlowException, t *LabeledTree, sink string, now time.Time) error {
	if a == nil {
		return fmt.Errorf("%w: no exception authority configured", ErrInvalidException)
	}
	producer, authority := strings.TrimSpace(e.Producer), strings.TrimSpace(e.Authority)
	if producer == "" || authority == "" {
		return fmt.Errorf("%w: producer and authority are required", ErrInvalidException)
	}
	pub, ok := a.Keys[authority]
	if !ok || len(pub) != ed25519.PublicKeySize || keyID(pub) != e.KeyID {
		return fmt.Errorf("%w: authority %q is not registered", ErrInvalidException, authority)
	}
	// Separation of duty: the producer cannot grant its own exception, under
	// its own name or by holding an authority key it also uses as producer.
	if authority == producer {
		return ErrSelfException
	}
	if pk, ok := a.Keys[producer]; ok && keyID(pk) == e.KeyID {
		return ErrSelfException
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(e.Signature)
	if err != nil {
		return fmt.Errorf("%w: bad signature encoding", ErrInvalidException)
	}
	d, err := e.digest()
	if err != nil || !ed25519.Verify(pub, d, sig) {
		return fmt.Errorf("%w: signature does not verify", ErrInvalidException)
	}
	switch {
	case e.Kind != Declassify && e.Kind != Endorse:
		return fmt.Errorf("%w: unknown kind %q", ErrInvalidException, e.Kind)
	case len(e.Remove) == 0:
		return fmt.Errorf("%w: no labels to remove", ErrInvalidException)
	case strings.TrimSpace(e.Sink) == "" || e.Sink != sink:
		return fmt.Errorf("%w: exception is for sink %q, not %q", ErrInvalidException, e.Sink, sink)
	case strings.TrimSpace(e.Purpose) == "":
		return fmt.Errorf("%w: purpose is required", ErrInvalidException)
	case e.ExpiresAt.IsZero() || !now.Before(e.ExpiresAt):
		return fmt.Errorf("%w: expired", ErrInvalidException)
	case a.PolicyRevision == "" || e.PolicyRevision != a.PolicyRevision:
		return fmt.Errorf("%w: policy revision %q is not current", ErrInvalidException, e.PolicyRevision)
	}
	for _, l := range e.Remove {
		if e.Kind == Declassify && !l.IsConfidential() {
			return fmt.Errorf("%w: declassification cannot remove non-confidentiality label %q", ErrInvalidException, l)
		}
		if e.Kind == Endorse && !l.IsUntrusted() {
			return fmt.Errorf("%w: endorsement cannot remove non-integrity label %q", ErrInvalidException, l)
		}
	}
	got, err := t.DigestAt(e.Pointer)
	if err != nil || got != e.ValueSHA256 {
		return fmt.Errorf("%w: value at %q changed since the exception was granted", ErrInvalidException, e.Pointer)
	}
	return nil
}

// TreeFlowRequest is one attempted flow of a labeled argument tree to a sink.
type TreeFlowRequest struct {
	Sink  string
	Class SinkClass
	Args  *LabeledTree
	// SensitiveFields are pointers whose integrity decides where or to whom
	// the effect goes (recipient, URL, account). Each must be trusted.
	SensitiveFields []string
	// PC is the program-counter label: the join of every value that
	// influenced the decision to make this call, including caught
	// LabeledErrors and the plan itself.
	PC         LabelSet
	Exceptions []FlowException
	Profile    ControlProfile
}

// FlowDecision explains an allowed or blocked flow.
type FlowDecision struct {
	Allowed           bool
	DataLabels        LabelSet
	ControlLabels     LabelSet
	Reason            string
	ExcludedChannels  []string
	AppliedExceptions int
}

// leafLabels returns the per-leaf labels of t with exception removals applied
// to the leaves under each verified exception's pointer.
func leafLabels(t *LabeledTree, removals map[string][]Label) LabelSet {
	type node struct {
		toks []string
		ls   LabelSet
	}
	var labeled, removing []node
	for p, ls := range t.nodes {
		pt, _ := ParsePointer(p)
		labeled = append(labeled, node{pt, ls})
	}
	for p, rm := range removals {
		pt, _ := ParsePointer(p)
		ls, _ := NewLabelSet(rm...)
		removing = append(removing, node{pt, ls})
	}
	var out LabelSet
	var walk func(v any, path []string)
	walk = func(v any, path []string) {
		leaf := true
		switch c := v.(type) {
		case map[string]any:
			for k, x := range c {
				leaf = false
				walk(x, append(path[:len(path):len(path)], k))
			}
		case []any:
			for i, x := range c {
				leaf = false
				walk(x, append(path[:len(path):len(path)], fmt.Sprint(i)))
			}
		}
		if !leaf {
			return
		}
		var ls LabelSet
		for _, n := range labeled {
			if isPrefix(n.toks, path) {
				ls = ls.Join(n.ls)
			}
		}
		for _, r := range removing {
			if isPrefix(r.toks, path) {
				ls = without(ls, r.ls)
			}
		}
		out = out.Join(ls)
	}
	walk(t.doc, nil)
	return out
}

func without(ls, remove LabelSet) LabelSet {
	keep := make([]Label, 0, ls.Len())
	for _, l := range ls.Labels() {
		if !remove.Contains(l) {
			keep = append(keep, l)
		}
	}
	out, _ := NewLabelSet(keep...)
	return out
}

// CheckTreeFlow admits or blocks req under policy. It fails closed: a nil
// tree, an unknown profile or an invalid exception blocks the flow.
func CheckTreeFlow(policy *SinkPolicy, auth *ExceptionAuthority, now time.Time, req TreeFlowRequest) (FlowDecision, error) {
	dec := FlowDecision{ExcludedChannels: slices.Clone(alwaysExcluded)}
	sink, class, err := normalizeSink(req.Sink, req.Class)
	if err != nil {
		return dec, err
	}
	if req.Args == nil {
		return dec, fmt.Errorf("%w: arguments are required", ErrMalformedArguments)
	}
	profile := req.Profile
	if profile == "" {
		profile = ProfileExplicitSecrecy
	}
	if profile != ProfileExplicitSecrecy && profile != ProfileStrictControl {
		return dec, fmt.Errorf("%w: unknown control profile %q", ErrInvalidSink, profile)
	}

	removals := map[string][]Label{}
	for _, e := range req.Exceptions {
		if err := auth.Verify(e, req.Args, sink, now); err != nil {
			dec.Reason = "invalid_exception"
			return dec, err
		}
		toks, _ := ParsePointer(e.Pointer)
		key := pointerString(toks)
		removals[key] = append(removals[key], e.Remove...)
		dec.AppliedExceptions++
	}

	data := leafLabels(req.Args, removals)
	for _, a := range req.Args.attachments {
		data = data.Join(a.Labels) // attachments are never excepted
	}
	dec.ControlLabels = req.PC
	dec.DataLabels = data

	// Integrity of where the effect goes.
	for _, p := range req.SensitiveFields {
		toks, err := ParsePointer(p)
		if err != nil {
			return dec, err
		}
		if !resolve(req.Args.doc, toks) {
			return dec, fmt.Errorf("%w: sensitive field %q does not resolve", ErrMalformedArguments, p)
		}
		fieldLabels := LabelSet{}
		for np, ls := range req.Args.nodes {
			nt, _ := ParsePointer(np)
			if isPrefix(nt, toks) || isPrefix(toks, nt) {
				fieldLabels = fieldLabels.Join(ls)
			}
		}
		for rp, rm := range removals {
			rt, _ := ParsePointer(rp)
			if isPrefix(rt, toks) {
				rs, _ := NewLabelSet(rm...)
				fieldLabels = without(fieldLabels, rs)
			}
		}
		if fieldLabels.HasUntrusted() {
			dec.Reason = "sensitive_field_untrusted:" + p
			return dec, &ExfiltrationError{Sink: sink, Class: class, DataLabels: fieldLabels, Offending: canonical(untrustedOf(fieldLabels))}
		}
	}

	// Integrity of the decision to call: always enforced for external sinks.
	if policy.IsExternal(class) && req.PC.HasUntrusted() {
		dec.Reason = "control_integrity"
		return dec, &ExfiltrationError{Sink: sink, Class: class, DataLabels: req.PC, Offending: canonical(untrustedOf(req.PC))}
	}

	checked := data
	if profile == ProfileStrictControl {
		checked = checked.Join(confidentialOf(req.PC))
	} else if req.PC.HasConfidential() {
		dec.ExcludedChannels = append([]string{ExcludedControlConfidentiality}, dec.ExcludedChannels...)
	}
	payload, err := canonicalJSON(req.Args.doc)
	if err != nil {
		return dec, err
	}
	if err := policy.CheckSink(sink, class, checked, payload); err != nil {
		dec.Reason = "data_labels"
		return dec, err
	}
	dec.Allowed = true
	return dec, nil
}

func untrustedOf(ls LabelSet) []Label {
	var out []Label
	for _, l := range ls.Labels() {
		if l.IsUntrusted() {
			out = append(out, l)
		}
	}
	return out
}

func confidentialOf(ls LabelSet) LabelSet {
	var out []Label
	for _, l := range ls.Labels() {
		if l.IsConfidential() {
			out = append(out, l)
		}
	}
	s, _ := NewLabelSet(out...)
	return s
}

// ExceptionDigest is a convenience for authorities: the digest to bind for
// the value at pointer.
func ExceptionDigest(t *LabeledTree, pointer string) (string, error) { return t.DigestAt(pointer) }
