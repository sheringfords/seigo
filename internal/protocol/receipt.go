package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
)

// ReceiptSchemaVersion identifies the ExecutionReceiptBundle format.
const ReceiptSchemaVersion = "seigo.receipt.v1"

// receiptDomain separates receipt signatures from every other Ed25519
// signature made with the same Seigo identity (for example event signatures).
const receiptDomain = "seigo.receipt.v1\x00"

// TimeFormat is the UTC timestamp layout used in receipts.
const TimeFormat = "2006-01-02T15:04:05.000000Z"

// EffectClass describes how reversible / repeatable an effect is.
type EffectClass string

const (
	EffectReadOnly      EffectClass = "read_only"     // no external state change
	EffectIdempotent    EffectClass = "idempotent"    // safe to repeat with the same key
	EffectCompensatable EffectClass = "compensatable" // can be undone by a saga compensation
	EffectIrreversible  EffectClass = "irreversible"  // cannot be undone (payments, emails, pushes)
	EffectUnknown       EffectClass = "unknown"       // not classified; treat as irreversible
)

// Valid reports whether c is a defined effect class.
func (c EffectClass) Valid() bool {
	switch c {
	case EffectReadOnly, EffectIdempotent, EffectCompensatable, EffectIrreversible, EffectUnknown:
		return true
	}
	return false
}

// Receipt finality markers.
const (
	FinalityTerminal    = "terminal"
	FinalityNonTerminal = "non_terminal"
)

// IsTerminalState reports whether a run state is final. Anything else —
// including UNCERTAIN, DISPATCHED, AWAITING_APPROVAL and unknown states — is
// non-terminal: a receipt for it records progress, not an outcome.
func IsTerminalState(state string) bool {
	switch state {
	case "VERIFIED", "REPORTED_SUCCESS", "FAILED", "RECONCILED":
		return true
	}
	return false
}

func finalityOf(state string) string {
	if IsTerminalState(state) {
		return FinalityTerminal
	}
	return FinalityNonTerminal
}

var (
	// ErrNoTrustAnchor is returned when verification is attempted without a
	// pinned trust anchor.
	ErrNoTrustAnchor = errors.New("protocol: no pinned trust anchor (trusted key) supplied")
	// ErrNonTerminalReceipt is returned when a terminal receipt is required.
	ErrNonTerminalReceipt = errors.New("protocol: receipt is for a non-terminal run")
	// ErrInvalidReceipt is returned for malformed receipts or export inputs.
	ErrInvalidReceipt = errors.New("protocol: invalid execution receipt")
	// ErrReceiptVerification is returned when a receipt fails verification.
	ErrReceiptVerification = errors.New("protocol: execution receipt verification failed")
)

// ReceiptContext carries the wire-protocol coordinates of the effect.
type ReceiptContext struct {
	AgentID     string `json:"agent_id,omitempty"`
	SessionID   string `json:"session_id,omitempty"`
	Epoch       uint64 `json:"epoch,omitempty"`
	TxID        string `json:"tx_id,omitempty"`
	ParentRunID string `json:"parent_run_id,omitempty"`
	BranchID    string `json:"branch_id,omitempty"`
}

// ExecutionReceiptBundle is a portable, self-contained, Ed25519-signed record
// of one effect: the run summary, the canonical descriptor hash of what was
// executed, its effect class and IFC taint, and the full signed event chain.
//
// The embedded PublicKeyPEM is informational only: verification always uses
// caller-supplied trusted keys (VerifyReceiptWithKeys) and rejects a receipt
// whose embedded key disagrees with the trusted key for KeyID.
type ExecutionReceiptBundle struct {
	SchemaVersion  string           `json:"schema_version"`
	Protocol       string           `json:"protocol"`
	GeneratedAt    string           `json:"generated_at"`
	Run            proof.RunSummary `json:"run"`
	Finality       string           `json:"finality"`
	Context        ReceiptContext   `json:"context"`
	DescriptorHash string           `json:"descriptor_hash"`
	EffectClass    EffectClass      `json:"effect_class"`
	TaintLabels    ifc.LabelSet     `json:"taint_labels"`
	EventCount     int              `json:"event_count"`
	Events         []proof.Event    `json:"events"`
	RootHash       string           `json:"root_hash"`
	KeyID          string           `json:"key_id"`
	PublicKeyPEM   string           `json:"public_key_pem,omitempty"`
	ReceiptHash    string           `json:"receipt_hash"`
	Signature      string           `json:"signature"`
}

// ReceiptInput is what ExportReceipt needs to build a receipt.
type ReceiptInput struct {
	Run     proof.RunSummary
	Context ReceiptContext
	// Descriptor is the canonical effect descriptor (tool, target, method,
	// argument schema, ...). Its canonical-JSON SHA-256 becomes
	// DescriptorHash. Alternatively supply DescriptorHash directly; if both
	// are given they must agree.
	Descriptor     any
	DescriptorHash string
	EffectClass    EffectClass
	TaintLabels    ifc.LabelSet
	Events         []proof.Event
	// EventKeys are extra trusted keys for events signed before a key
	// rotation; the exporting identity's key is always trusted.
	EventKeys map[string]ed25519.PublicKey
	// GeneratedAt defaults to the current time.
	GeneratedAt time.Time
	// OmitPublicKey leaves PublicKeyPEM empty.
	OmitPublicKey bool
}

// DescriptorHash returns the hex SHA-256 of the RFC 8785 (JCS) form of desc,
// so equivalent descriptors (key order, 1 vs 1.0, escapes) hash identically.
func DescriptorHash(desc any) (string, error) {
	canon, err := JCSValue(desc)
	if err != nil {
		return "", fmt.Errorf("%w: descriptor: %v", ErrInvalidReceipt, err)
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// strictSig decodes a canonical (strict, padded) base64 Ed25519 signature.
// Non-strict decoding would accept several spellings of the same bytes, so a
// flipped trailing bit could go unnoticed.
func strictSig(s string) ([]byte, error) {
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil || len(b) != ed25519.SignatureSize {
		return nil, errors.New("signature is not canonical base64 of 64 bytes")
	}
	return b, nil
}

// receiptDigest is SHA-256(domain || canonical JSON of the receipt without
// receipt_hash and signature).
func receiptDigest(r *ExecutionReceiptBundle) ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "receipt_hash")
	delete(m, "signature")
	canon, err := proof.CanonicalJSON(m)
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	h.Write([]byte(receiptDomain))
	h.Write(canon)
	return h.Sum(nil), nil
}

func checkEvents(run proof.RunSummary, events []proof.Event, keys map[string]ed25519.PublicKey) (string, error) {
	if len(events) == 0 {
		return "", errors.New("receipt contains zero events")
	}
	for _, ev := range events {
		if ev.SchemaVersion != proof.EventSchemaVersion {
			return "", fmt.Errorf("event #%d: unsupported event schema_version %q", ev.Seq, ev.SchemaVersion)
		}
		if ev.RunID != run.RunID || ev.ActionName != run.ActionName || ev.IdempotencyKey != run.IdempotencyKey {
			return "", fmt.Errorf("event #%d: run_id/action_name/idempotency_key do not match the receipt run", ev.Seq)
		}
		if _, err := strictSig(ev.Signature); err != nil {
			return "", fmt.Errorf("event #%d: %v", ev.Seq, err)
		}
		if !isHex64(ev.EventHash) {
			return "", fmt.Errorf("event #%d: event_hash is not lowercase hex SHA-256", ev.Seq)
		}
	}
	root := events[len(events)-1].EventHash
	if _, err := proof.VerifyBundleWithKeys(proof.Bundle{
		SchemaVersion: proof.SchemaVersion,
		Run:           run,
		RootHash:      root,
		Events:        events,
	}, keys); err != nil {
		return "", err
	}
	return root, nil
}

// ExportReceipt builds and signs an ExecutionReceiptBundle with id. The event
// chain is verified first, so a broken or foreign chain is never signed.
func ExportReceipt(id *proof.Identity, in ReceiptInput) (*ExecutionReceiptBundle, error) {
	if id == nil || len(id.PrivateKey) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("%w: signing identity is required", ErrInvalidReceipt)
	}
	if strings.TrimSpace(in.Run.RunID) == "" {
		return nil, fmt.Errorf("%w: run.run_id is required", ErrInvalidReceipt)
	}
	class := in.EffectClass
	if class == "" {
		class = EffectUnknown
	}
	if !class.Valid() {
		return nil, fmt.Errorf("%w: unknown effect class %q", ErrInvalidReceipt, in.EffectClass)
	}
	dh := in.DescriptorHash
	if in.Descriptor != nil {
		computed, err := DescriptorHash(in.Descriptor)
		if err != nil {
			return nil, err
		}
		if dh != "" && dh != computed {
			return nil, fmt.Errorf("%w: descriptor_hash does not match descriptor", ErrInvalidReceipt)
		}
		dh = computed
	}
	if !isHex64(dh) {
		return nil, fmt.Errorf("%w: descriptor or 64-hex descriptor_hash is required", ErrInvalidReceipt)
	}
	keys := maps.Clone(in.EventKeys)
	if keys == nil {
		keys = make(map[string]ed25519.PublicKey)
	}
	keys[id.KeyID] = id.PublicKey
	events := slices.Clone(in.Events)
	root, err := checkEvents(in.Run, events, keys)
	if err != nil {
		return nil, fmt.Errorf("%w: refusing to sign unverifiable event chain: %v", ErrInvalidReceipt, err)
	}
	gen := in.GeneratedAt
	if gen.IsZero() {
		gen = time.Now()
	}
	r := &ExecutionReceiptBundle{
		SchemaVersion:  ReceiptSchemaVersion,
		Protocol:       ProtocolVersion,
		GeneratedAt:    gen.UTC().Format(TimeFormat),
		Run:            in.Run,
		Finality:       finalityOf(in.Run.State),
		Context:        in.Context,
		DescriptorHash: dh,
		EffectClass:    class,
		TaintLabels:    in.TaintLabels,
		EventCount:     len(events),
		Events:         events,
		RootHash:       root,
		KeyID:          id.KeyID,
	}
	if !in.OmitPublicKey {
		r.PublicKeyPEM = id.PublicPEM
	}
	digest, err := receiptDigest(r)
	if err != nil {
		return nil, fmt.Errorf("%w: digest: %v", ErrInvalidReceipt, err)
	}
	r.ReceiptHash = hex.EncodeToString(digest)
	r.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(id.PrivateKey, digest))
	// Round-trip through the strict parser so an exported receipt is always
	// one ParseReceipt accepts.
	data, err := MarshalReceipt(r)
	if err != nil {
		return nil, err
	}
	return ParseReceipt(data)
}

// MarshalReceipt encodes r in the canonical compact wire form (no HTML
// escaping, no trailing newline).
func MarshalReceipt(r *ExecutionReceiptBundle) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("%w: encode: %v", ErrInvalidReceipt, err)
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// ParseReceipt strictly decodes a receipt: unknown fields, trailing data and
// any non-canonical spelling (key case, string escapes, label order or
// duplicates) are rejected. Numbers are kept verbatim, so a re-spelled number
// survives parsing but no longer matches its signed digest and fails
// VerifyReceiptWithKeys. Insignificant whitespace (pretty-printing) is
// allowed.
func ParseReceipt(data []byte) (*ExecutionReceiptBundle, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var r ExecutionReceiptBundle
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("%w: decode: %v", ErrInvalidReceipt, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("%w: trailing data after receipt", ErrInvalidReceipt)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, data); err != nil {
		return nil, fmt.Errorf("%w: decode: %v", ErrInvalidReceipt, err)
	}
	canon, err := MarshalReceipt(&r)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(canon, compact.Bytes()) {
		return nil, fmt.Errorf("%w: receipt is not in canonical form", ErrInvalidReceipt)
	}
	return &r, nil
}

// ParseTrustedKeys builds a trust-anchor map from PEM-encoded Ed25519 public
// keys (for example the values of repeated --trusted-key flags).
func ParseTrustedKeys(pems ...string) (map[string]ed25519.PublicKey, error) {
	if len(pems) == 0 {
		return nil, ErrNoTrustAnchor
	}
	out := make(map[string]ed25519.PublicKey, len(pems))
	for i, p := range pems {
		pub, err := proof.ParsePublicKeyPEM(p)
		if err != nil {
			return nil, fmt.Errorf("trusted key %d: %w", i, err)
		}
		out[proof.KeyIDFor(pub)] = pub
	}
	return out, nil
}

// VerifyOptions configures VerifyReceipt.
type VerifyOptions struct {
	// TrustedKeys are the pinned trust anchors (required; the receipt's
	// embedded key is never trusted).
	TrustedKeys map[string]ed25519.PublicKey
	// RequireTerminal rejects receipts for non-terminal runs.
	RequireTerminal bool
}

// ReceiptVerification summarizes a successful verification.
type ReceiptVerification struct {
	Valid          bool
	Terminal       bool
	RunID          string
	ActionName     string
	State          string
	KeyID          string
	RootHash       string
	ReceiptHash    string
	DescriptorHash string
	EffectClass    EffectClass
	TaintLabels    ifc.LabelSet
	EventsVerified int
}

func verr(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrReceiptVerification}, args...)...)
}

// VerifyReceiptWithKeys verifies r strictly and fail-closed against
// caller-supplied trusted Ed25519 keys (key_id -> public key). It never
// trusts the receipt's embedded public key. Checks: schema and protocol
// versions, effect class, descriptor hash shape, generated_at, trust-map
// integrity, embedded-key consistency, receipt hash and signature, event
// count, per-event run binding, canonical signatures, hash chain, every event
// signature against trusted keys, and root hash.
func VerifyReceiptWithKeys(r *ExecutionReceiptBundle, trustedKeys map[string]ed25519.PublicKey) (*ReceiptVerification, error) {
	return VerifyReceipt(r, VerifyOptions{TrustedKeys: trustedKeys})
}

// VerifyReceipt is VerifyReceiptWithKeys with options. The signed digest
// covers the chain head (root_hash), event_count and finality, so none can
// be altered without invalidating the signature.
func VerifyReceipt(r *ExecutionReceiptBundle, opts VerifyOptions) (*ReceiptVerification, error) {
	trustedKeys := opts.TrustedKeys
	if r == nil {
		return nil, verr("nil receipt")
	}
	if len(trustedKeys) == 0 {
		return nil, fmt.Errorf("%w: %w", ErrReceiptVerification, ErrNoTrustAnchor)
	}
	for kid, pub := range trustedKeys {
		if len(pub) != ed25519.PublicKeySize || proof.KeyIDFor(pub) != kid {
			return nil, verr("trusted key map entry %q does not match its public key", kid)
		}
	}
	if r.SchemaVersion != ReceiptSchemaVersion {
		return nil, verr("unsupported schema_version %q", r.SchemaVersion)
	}
	if r.Protocol != ProtocolVersion {
		return nil, verr("unsupported protocol %q", r.Protocol)
	}
	if !r.EffectClass.Valid() {
		return nil, verr("unknown effect class %q", r.EffectClass)
	}
	if !isHex64(r.DescriptorHash) || !isHex64(r.ReceiptHash) || !isHex64(r.RootHash) {
		return nil, verr("descriptor_hash, receipt_hash and root_hash must be lowercase hex SHA-256")
	}
	if _, err := time.Parse(TimeFormat, r.GeneratedAt); err != nil {
		return nil, verr("generated_at %q is not %s", r.GeneratedAt, TimeFormat)
	}
	if strings.TrimSpace(r.Run.RunID) == "" {
		return nil, verr("run.run_id is empty")
	}
	if r.Finality != finalityOf(r.Run.State) {
		return nil, verr("finality %q does not match run state %q", r.Finality, r.Run.State)
	}
	pub, ok := trustedKeys[r.KeyID]
	if !ok {
		return nil, verr("receipt signed by untrusted key_id %q", r.KeyID)
	}
	if r.PublicKeyPEM != "" {
		embedded, err := proof.ParsePublicKeyPEM(r.PublicKeyPEM)
		if err != nil || !bytes.Equal(embedded, pub) {
			return nil, verr("embedded public_key_pem does not match the trusted key for %q", r.KeyID)
		}
	}
	sig, err := strictSig(r.Signature)
	if err != nil {
		return nil, verr("receipt %v", err)
	}
	digest, err := receiptDigest(r)
	if err != nil {
		return nil, verr("digest: %v", err)
	}
	if hex.EncodeToString(digest) != r.ReceiptHash {
		return nil, verr("receipt_hash mismatch (receipt was modified after signing)")
	}
	if !ed25519.Verify(pub, digest, sig) {
		return nil, verr("Ed25519 receipt signature invalid")
	}
	if r.EventCount != len(r.Events) {
		return nil, verr("event_count %d does not match %d events", r.EventCount, len(r.Events))
	}
	root, err := checkEvents(r.Run, r.Events, trustedKeys)
	if err != nil {
		return nil, verr("event chain: %v", err)
	}
	if root != r.RootHash {
		return nil, verr("root_hash mismatch")
	}
	terminal := r.Finality == FinalityTerminal
	if opts.RequireTerminal && !terminal {
		return nil, fmt.Errorf("%w: %w (state %s)", ErrReceiptVerification, ErrNonTerminalReceipt, r.Run.State)
	}
	return &ReceiptVerification{
		Valid:          true,
		Terminal:       terminal,
		RunID:          r.Run.RunID,
		ActionName:     r.Run.ActionName,
		State:          r.Run.State,
		KeyID:          r.KeyID,
		RootHash:       r.RootHash,
		ReceiptHash:    r.ReceiptHash,
		DescriptorHash: r.DescriptorHash,
		EffectClass:    r.EffectClass,
		TaintLabels:    r.TaintLabels,
		EventsVerified: len(r.Events),
	}, nil
}

// VerifyReceiptJSON is ParseReceipt followed by VerifyReceiptWithKeys.
func VerifyReceiptJSON(data []byte, trustedKeys map[string]ed25519.PublicKey) (*ReceiptVerification, error) {
	r, err := ParseReceipt(data)
	if err != nil {
		return nil, err
	}
	return VerifyReceiptWithKeys(r, trustedKeys)
}
