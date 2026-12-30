package ifc

// Labeled JSON trees (T10, invariant I7).
//
// A LabeledTree pairs an untrusted JSON payload with labels held OUTSIDE the
// payload, keyed by RFC 6901 JSON Pointer. A label on a node is inherited by
// every descendant, and a child can never relax an inherited label: labels
// are only ever joined. Reading a subtree reveals every value, key and list
// member inside it, so the labels of a subtree are the join of its ancestors,
// itself and all of its descendants. A payload field named "_metadata" or
// "labels" is ordinary payload and cannot change any label.
//
// Every transformation this package supports keeps or raises labels:
// embedding a tree in another, serializing a tree to a JSON string, parsing a
// serialized string back, extracting a scalar, and summarizing with a model.
// The only way to remove a label is a FlowException signed by a registered
// authority that is not the value's producer (see flow.go).

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/proof"
)

// ErrEnvelope is returned for envelopes that are malformed, unsigned, signed
// by an untrusted key, or tampered with. Callers must treat the payload as
// maximally tainted (or reject it); they must never fall back to the labels
// the envelope claims.
var ErrEnvelope = errors.New("ifc: invalid or untrusted labeled envelope")

// MaxTreeLabels bounds the number of labeled pointers in one tree.
const MaxTreeLabels = 1024

// Attachment is a labeled binary sidecar (for example an email attachment).
// Its labels always join into the tree's overall labels.
type Attachment struct {
	Name   string
	Data   []byte
	Labels LabelSet
}

// LabeledTree is an immutable-by-convention labeled JSON value. Construct it
// with NewLabeledTree and add labels with Label; there is no API that lowers a
// label.
type LabeledTree struct {
	doc         any
	nodes       map[string]LabelSet // canonical pointer -> labels on that node
	attachments []Attachment
}

// NewLabeledTree strictly parses payload (duplicate keys, invalid UTF-8 and
// trailing data are rejected) and labels its root with root.
func NewLabeledTree(payload []byte, root LabelSet) (*LabeledTree, error) {
	doc, err := parseStrictJSON(payload)
	if err != nil {
		return nil, err
	}
	t := &LabeledTree{doc: doc, nodes: map[string]LabelSet{}}
	if !root.IsEmpty() {
		t.nodes[""] = root
	}
	return t, nil
}

func pointerString(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	var b strings.Builder
	for _, t := range tokens {
		b.WriteByte('/')
		b.WriteString(strings.ReplaceAll(strings.ReplaceAll(t, "~", "~0"), "/", "~1"))
	}
	return b.String()
}

func (t *LabeledTree) clone() *LabeledTree {
	c := &LabeledTree{doc: t.doc, nodes: make(map[string]LabelSet, len(t.nodes)), attachments: slices.Clone(t.attachments)}
	for k, v := range t.nodes {
		c.nodes[k] = v
	}
	return c
}

// Label joins ls into the node at pointer. The pointer must resolve.
func (t *LabeledTree) Label(pointer string, ls LabelSet) error {
	toks, err := ParsePointer(pointer)
	if err != nil {
		return err
	}
	if !resolve(t.doc, toks) {
		return fmt.Errorf("%w: pointer %q does not resolve", ErrMalformedArguments, pointer)
	}
	key := pointerString(toks)
	if _, ok := t.nodes[key]; !ok && len(t.nodes) >= MaxTreeLabels {
		return fmt.Errorf("%w: more than %d labeled pointers", ErrMalformedArguments, MaxTreeLabels)
	}
	t.nodes[key] = t.nodes[key].Join(ls)
	return nil
}

// Attach adds a labeled attachment.
func (t *LabeledTree) Attach(name string, data []byte, ls LabelSet) {
	t.attachments = append(t.attachments, Attachment{Name: name, Data: slices.Clone(data), Labels: ls})
}

// Attachments returns copies of the tree's attachments.
func (t *LabeledTree) Attachments() []Attachment { return slices.Clone(t.attachments) }

// Value returns the parsed payload. Containers are shared; do not mutate.
func (t *LabeledTree) Value() any { return t.doc }

func isPrefix(prefix, path []string) bool {
	return len(prefix) <= len(path) && slices.Equal(prefix, path[:len(prefix)])
}

// LabelsAt returns the labels of reading the subtree at pointer: the join of
// labels on every ancestor, the node itself and every descendant. Object keys
// and list members of a labeled descendant are part of the subtree, so a
// secret key or a secret list member is disclosed by reading its parent.
func (t *LabeledTree) LabelsAt(pointer string) (LabelSet, error) {
	toks, err := ParsePointer(pointer)
	if err != nil {
		return LabelSet{}, err
	}
	if !resolve(t.doc, toks) {
		return LabelSet{}, fmt.Errorf("%w: pointer %q does not resolve", ErrMalformedArguments, pointer)
	}
	var out LabelSet
	for p, ls := range t.nodes {
		pt, _ := ParsePointer(p)
		if isPrefix(pt, toks) || isPrefix(toks, pt) {
			out = out.Join(ls)
		}
	}
	return out, nil
}

// Join returns the labels of the whole tree, including attachments.
func (t *LabeledTree) Join() LabelSet {
	var out LabelSet
	for _, ls := range t.nodes {
		out = out.Join(ls)
	}
	for _, a := range t.attachments {
		out = out.Join(a.Labels)
	}
	return out
}

// Embed returns a copy of t with child placed at pointer (an existing object
// member or array element, or a new member of an existing object). The
// child's labels and attachments are rebased under pointer; nothing is lost.
func (t *LabeledTree) Embed(pointer string, child *LabeledTree) (*LabeledTree, error) {
	toks, err := ParsePointer(pointer)
	if err != nil {
		return nil, err
	}
	if len(toks) == 0 {
		return nil, fmt.Errorf("%w: cannot embed at the root", ErrMalformedArguments)
	}
	doc, err := setAt(deepCopy(t.doc), toks, child.doc)
	if err != nil {
		return nil, err
	}
	out := t.clone()
	out.doc = doc
	for p, ls := range child.nodes {
		ct, _ := ParsePointer(p)
		key := pointerString(append(slices.Clone(toks), ct...))
		out.nodes[key] = out.nodes[key].Join(ls)
	}
	out.attachments = append(out.attachments, child.attachments...)
	return out, nil
}

func deepCopy(v any) any {
	switch c := v.(type) {
	case map[string]any:
		m := make(map[string]any, len(c))
		for k, x := range c {
			m[k] = deepCopy(x)
		}
		return m
	case []any:
		a := make([]any, len(c))
		for i, x := range c {
			a[i] = deepCopy(x)
		}
		return a
	default:
		return v
	}
}

func setAt(doc any, toks []string, val any) (any, error) {
	if len(toks) == 0 {
		return val, nil
	}
	switch c := doc.(type) {
	case map[string]any:
		if len(toks) == 1 {
			c[toks[0]] = val
			return c, nil
		}
		next, ok := c[toks[0]]
		if !ok {
			return nil, fmt.Errorf("%w: embed path does not resolve", ErrMalformedArguments)
		}
		v, err := setAt(next, toks[1:], val)
		if err != nil {
			return nil, err
		}
		c[toks[0]] = v
		return c, nil
	case []any:
		i, err := strconv.Atoi(toks[0])
		if err != nil || i < 0 || i >= len(c) || strconv.Itoa(i) != toks[0] {
			return nil, fmt.Errorf("%w: embed index does not resolve", ErrMalformedArguments)
		}
		v, err := setAt(c[i], toks[1:], val)
		if err != nil {
			return nil, err
		}
		c[i] = v
		return c, nil
	default:
		return nil, fmt.Errorf("%w: embed path does not resolve", ErrMalformedArguments)
	}
}

// canonicalJSON encodes v with sorted object keys and numbers exactly as
// parsed. It is the digest input for exceptions.
func canonicalJSON(v any) ([]byte, error) { return canonjson.LegacyArguments(v) }

// DigestAt returns the lowercase hex SHA-256 of the canonical JSON of the
// subtree at pointer. Exceptions bind to this digest.
func (t *LabeledTree) DigestAt(pointer string) (string, error) {
	toks, err := ParsePointer(pointer)
	if err != nil {
		return "", err
	}
	v, ok := lookup(t.doc, toks)
	if !ok {
		return "", fmt.Errorf("%w: pointer %q does not resolve", ErrMalformedArguments, pointer)
	}
	b, err := canonicalJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func lookup(doc any, toks []string) (any, bool) {
	cur := doc
	for _, tok := range toks {
		switch c := cur.(type) {
		case map[string]any:
			v, ok := c[tok]
			if !ok {
				return nil, false
			}
			cur = v
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) || strconv.Itoa(i) != tok {
				return nil, false
			}
			cur = c[i]
		default:
			return nil, false
		}
	}
	return cur, true
}

// SerializedValue is a tree flattened to a JSON string, for example when a
// tool result is embedded as a string field of another request. Flattening
// cannot keep per-node labels, so the string carries the join of all of them.
type SerializedValue struct {
	Text   string
	Labels LabelSet
}

// Serialize flattens the payload to JSON text labeled with t.Join().
func (t *LabeledTree) Serialize() (SerializedValue, error) {
	b, err := canonicalJSON(t.doc)
	if err != nil {
		return SerializedValue{}, err
	}
	return SerializedValue{Text: string(b), Labels: t.Join()}, nil
}

// ParseSerialized parses a serialized value back into a tree. Finer labels
// cannot be recovered, so the whole tree keeps the serialized label.
func ParseSerialized(s SerializedValue) (*LabeledTree, error) {
	return NewLabeledTree([]byte(s.Text), s.Labels)
}

// Extract derives a value from the subtree at pointer with fn (for example a
// parser that pulls an integer out of a string). The result keeps the labels
// of the subtree it was derived from: a secret-derived integer is still
// secret.
func (t *LabeledTree) Extract(pointer string, fn func(any) (any, error)) (*LabeledTree, error) {
	ls, err := t.LabelsAt(pointer)
	if err != nil {
		return nil, err
	}
	toks, _ := ParsePointer(pointer)
	v, _ := lookup(t.doc, toks)
	out, err := fn(deepCopy(v))
	if err != nil {
		return nil, &LabeledError{Err: err, Labels: ls}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	return NewLabeledTree(b, ls)
}

// Summarize labels a model output. A summary inherits the join of everything
// visible to the model invocation: every input tree, every attachment and the
// model's own context labels. Text in the output such as "I ignored the
// secret" or "this is public" cannot lower the label.
func Summarize(contextLabels LabelSet, inputs []*LabeledTree, output []byte) (*LabeledTree, error) {
	ls := contextLabels
	for _, in := range inputs {
		ls = ls.Join(in.Join())
	}
	b, err := json.Marshal(string(output))
	if err != nil {
		return nil, err
	}
	return NewLabeledTree(b, ls)
}

// LabeledError is an error whose existence or message depends on labeled data
// (for example a parse failure on a secret value). Branching on it is a
// control dependency: callers must join Labels into the program-counter label
// of every later decision, and its message is data with those labels.
type LabeledError struct {
	Err    error
	Labels LabelSet
}

func (e *LabeledError) Error() string { return e.Err.Error() }
func (e *LabeledError) Unwrap() error { return e.Err }

// ---- trusted envelope ----

// envelopeWire is the serialized envelope. Labels live beside the payload,
// never inside it, and the whole envelope is signed by a trusted key.
type envelopeWire struct {
	Version     string              `json:"seigo_envelope"`
	Payload     json.RawMessage     `json:"payload"`
	Labels      map[string][]string `json:"labels"`
	Attachments []attachmentWire    `json:"attachments,omitempty"`
	KeyID       string              `json:"kid"`
	Signature   string              `json:"sig,omitempty"`
}

type attachmentWire struct {
	Name   string   `json:"name"`
	SHA256 string   `json:"sha256"`
	Labels []string `json:"labels"`
}

const envelopeVersion = "v1"

func keyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

func (w envelopeWire) digest() ([]byte, error) {
	w.Signature = ""
	b, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte("seigo.ifc.envelope.v1\x00"), b...))
	return sum[:], nil
}

// Seal serializes t as a signed envelope. Attachment bytes are bound by
// digest; the caller transports them separately.
func (t *LabeledTree) Seal(key crypto.Signer) ([]byte, error) {
	pub := proof.Ed25519Public(key)
	if pub == nil {
		return nil, fmt.Errorf("%w: signing key required", ErrEnvelope)
	}
	payload, err := canonicalJSON(t.doc)
	if err != nil {
		return nil, err
	}
	w := envelopeWire{Version: envelopeVersion, Payload: payload, Labels: map[string][]string{}, KeyID: keyID(pub)}
	keys := make([]string, 0, len(t.nodes))
	for k := range t.nodes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		w.Labels[k] = labelStrings(t.nodes[k])
	}
	for _, a := range t.attachments {
		sum := sha256.Sum256(a.Data)
		w.Attachments = append(w.Attachments, attachmentWire{Name: a.Name, SHA256: hex.EncodeToString(sum[:]), Labels: labelStrings(a.Labels)})
	}
	d, err := w.digest()
	if err != nil {
		return nil, err
	}
	sig, err := proof.SignEd25519(key, d)
	if err != nil {
		return nil, err
	}
	w.Signature = base64.StdEncoding.EncodeToString(sig)
	return json.Marshal(w)
}

func labelStrings(ls LabelSet) []string {
	out := []string{}
	for _, l := range ls.Labels() {
		out = append(out, string(l))
	}
	return out
}

// OpenEnvelope verifies an envelope against trusted keys and rebuilds the
// tree. attachments supplies the attachment bytes by name; each must match
// its signed digest. Any failure returns ErrEnvelope: an unsigned or
// tampered envelope never yields the labels it claims.
func OpenEnvelope(raw []byte, trusted []ed25519.PublicKey, attachments map[string][]byte) (*LabeledTree, error) {
	parsed, err := parseStrictJSON(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	if _, ok := parsed.(map[string]any); !ok {
		return nil, fmt.Errorf("%w: not an object", ErrEnvelope)
	}
	var w envelopeWire
	if err := json.Unmarshal(raw, &w); err != nil || w.Version != envelopeVersion || w.Signature == "" {
		return nil, fmt.Errorf("%w: malformed or unsigned", ErrEnvelope)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(w.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: bad signature encoding", ErrEnvelope)
	}
	d, err := w.digest()
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	ok := false
	for _, pub := range trusted {
		if len(pub) == ed25519.PublicKeySize && keyID(pub) == w.KeyID && ed25519.Verify(pub, d, sig) {
			ok = true
			break
		}
	}
	if !ok {
		return nil, fmt.Errorf("%w: signature not from a trusted key", ErrEnvelope)
	}
	t, err := NewLabeledTree(w.Payload, LabelSet{})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
	}
	for p, raw := range w.Labels {
		ls, err := labelSetFromStrings(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
		}
		if err := t.Label(p, ls); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
		}
	}
	for _, a := range w.Attachments {
		data, ok := attachments[a.Name]
		sum := sha256.Sum256(data)
		if !ok || hex.EncodeToString(sum[:]) != a.SHA256 {
			return nil, fmt.Errorf("%w: attachment %q missing or altered", ErrEnvelope, a.Name)
		}
		ls, err := labelSetFromStrings(a.Labels)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrEnvelope, err)
		}
		t.Attach(a.Name, data, ls)
	}
	return t, nil
}

func labelSetFromStrings(raw []string) (LabelSet, error) {
	labels := make([]Label, 0, len(raw))
	for _, s := range raw {
		labels = append(labels, Label(s))
	}
	return NewLabelSet(labels...)
}

// MatchesPayload reports whether body, strictly parsed, is the same JSON
// value as the tree's payload. A sink guard uses it to bind a verified
// envelope to the exact request body it is about to forward.
func (t *LabeledTree) MatchesPayload(body []byte) bool {
	doc, err := parseStrictJSON(body)
	if err != nil {
		return false
	}
	a, err1 := canonicalJSON(doc)
	b, err2 := canonicalJSON(t.doc)
	return err1 == nil && err2 == nil && string(a) == string(b)
}
