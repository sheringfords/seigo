package proof

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"

	"github.com/sheringfords/seigo/internal/atomicfile"
)

const (
	SchemaVersion = "seigo.proof.v1"
	// EventSchemaVersion is the schema of every new event. Its digest starts
	// with a domain (eventDomain).
	EventSchemaVersion = "2"
	// EventSchemaVersionV1 is the schema of events signed before v1.0. Their
	// digest has no domain. They still verify; no new ones are signed.
	EventSchemaVersionV1 = "1"
	PrivateKeyFilename   = "signing.key"
	PublicKeyFilename    = "signing.pub"
)

// Event types recorded in a Run's hash-linked, Ed25519-signed log.
const (
	// EventAdmitted is the first signed event of every admitted run. It is
	// committed in the same transaction as the run row (evidence before
	// effect) and binds the descriptor hash, tenant and principal.
	EventAdmitted                = "admitted"
	EventAuthorized              = "authorized"
	EventApprovalRequested       = "approval_requested"
	EventApproved                = "approved"
	EventDispatched              = "dispatched"
	EventTargetReported          = "target_reported"
	EventIndependentlyVerified   = "independently_verified"
	EventVerificationFailed      = "verification_failed"
	EventFailed                  = "failed"
	EventUncertain               = "uncertain"
	EventProbeConfirmedCommitted = "probe_confirmed_committed"
	EventProbeConfirmedAbsent    = "probe_confirmed_absent"
	EventProbeInconclusive       = "probe_inconclusive"
	EventReconciled              = "reconciled"
	// EventEffectRetryAuthorized records an RFC-002 effect-class retry of an
	// UNCERTAIN run (read_only / idempotent) authorized WITHOUT a probe.
	EventEffectRetryAuthorized = "effect_retry_authorized"
	// EventOutcomeClaimed records what a caller says that it saw at the target of an
	// UNCERTAIN run. Nobody else looked, so it is no probe.
	EventOutcomeClaimed = "outcome_claimed"
)

// eventDomain keeps an event signature from being taken for the signature of
// another Seigo artifact. Leases and revocation lists have their own (package lease).
const eventDomain = "seigo.event.v1\x00"

// Identity is a signing key: PrivateKey, or Signer if NewIdentity made it.
//
// AuthorityIncarnation is not set by seigo, so events and witnesses do not name
// one. Leases and approval tokens do: they get it from the store (package
// authority), which is what ends their validity. A new key does so too, for
// witnesses as well: all are verified against the key of the server that runs
// now.
type Identity struct {
	PrivateKey           ed25519.PrivateKey
	PublicKey            ed25519.PublicKey
	KeyID                string
	PublicPEM            string
	AuthorityIncarnation uint64
	// Signer, if it is set, signs in place of PrivateKey, which is then empty.
	Signer   Signer
	verifier Verifier
}

// Event is a single hash-linked, signed record in a Run's proof log.
type Event struct {
	SchemaVersion        string         `json:"schema_version"`
	Seq                  int            `json:"seq"`
	RunID                string         `json:"run_id"`
	ActionName           string         `json:"action_name"`
	IdempotencyKey       string         `json:"idempotency_key"`
	EventType            string         `json:"event_type"`
	TimestampUTC         string         `json:"timestamp_utc"`
	Actor                string         `json:"actor,omitempty"`
	Summary              string         `json:"summary"`
	Details              map[string]any `json:"details,omitempty"`
	KeyID                string         `json:"key_id"`
	AuthorityIncarnation uint64         `json:"authority_incarnation,omitempty"`
	PreviousEventHash    string         `json:"previous_event_hash"`
	EventHash            string         `json:"event_hash"`
	Signature            string         `json:"signature"`
}

// ClaimBoundary explicitly separates what Seigo observed, verified, and cannot prove.
type ClaimBoundary struct {
	Authorized            string `json:"authorized"`
	Dispatched            string `json:"dispatched"`
	TargetReported        string `json:"target_reported"`
	IndependentlyVerified string `json:"independently_verified"`
	Uncertain             string `json:"uncertain"`
	Reconciled            string `json:"reconciled"`
	ExternalWorldNotice   string `json:"external_world_notice"`
}

// RunSummary captures the immutable Run metadata inside a Proof bundle.
type RunSummary struct {
	RunID                     string            `json:"run_id"`
	ActionName                string            `json:"action_name"`
	IdempotencyKey            string            `json:"idempotency_key"`
	State                     string            `json:"state"`
	InputHash                 string            `json:"input_hash"`
	RedactedInputs            map[string]string `json:"redacted_inputs,omitempty"`
	ExitCode                  *int              `json:"exit_code,omitempty"`
	ReconciliationDisposition string            `json:"reconciliation_disposition,omitempty"`
	ReconciliationReason      string            `json:"reconciliation_reason,omitempty"`
	ReconciliationActor       string            `json:"reconciliation_actor,omitempty"`
	ReconciledAt              string            `json:"reconciled_at,omitempty"`
	CreatedAt                 string            `json:"created_at"`
	UpdatedAt                 string            `json:"updated_at"`
}

// Bundle is the self-contained, offline-verifiable Proof artifact for a Run.
type Bundle struct {
	SchemaVersion        string        `json:"schema_version"`
	GeneratedAt          string        `json:"generated_at"`
	Run                  RunSummary    `json:"run"`
	KeyID                string        `json:"key_id"`
	AuthorityIncarnation uint64        `json:"authority_incarnation,omitempty"`
	PublicKeyPEM         string        `json:"public_key_pem"`
	RootHash             string        `json:"root_hash"`
	Claims               ClaimBoundary `json:"claims"`
	Events               []Event       `json:"events"`
}

// ErrPublicKeyMismatch: the public key file is not that of the signing key.
var ErrPublicKeyMismatch = errors.New("the public key file does not belong to the signing key")

// KeyIDFor derives the canonical key ID: "ed25519:<first-16-hex-of-sha256(raw-pubkey)>".
func KeyIDFor(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519:" + hex.EncodeToString(sum[:])[:16]
}

// LoadOrCreateIdentity loads `.seigo/signing.key` or creates a new Ed25519
// keypair. It refuses to go on beside a signing.pub of another key
// (ErrPublicKeyMismatch), and does not open an encrypted key (OpenIdentity).
func LoadOrCreateIdentity(stateDir string) (*Identity, bool, error) {
	return OpenIdentity(stateDir, nil, nil)
}

func loadOrCreate(stateDir string, passphrase []byte) (*Identity, bool, error) {
	if err := atomicfile.MkdirAll(stateDir, 0o700); err != nil {
		return nil, false, fmt.Errorf("create state dir %s: %w", stateDir, err)
	}
	privPath := filepath.Join(stateDir, PrivateKeyFilename)
	pubPath := filepath.Join(stateDir, PublicKeyFilename)

	if id, err := loadIdentity(privPath, pubPath, passphrase); err == nil || !errors.Is(err, os.ErrNotExist) {
		return id, false, err
	}
	// A public key without its private key is not ours to replace: whoever
	// verifies with it would stop trusting what this server signs.
	if _, err := os.Stat(pubPath); err == nil {
		// Another process that starts now writes the private key first.
		id, err := loadIdentity(privPath, pubPath, passphrase)
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%w: %s exists and %s does not; restore the private key, or move the public key away to start with a new one", ErrPublicKeyMismatch, pubPath, privPath)
		}
		return id, false, err
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("read %s: %w", pubPath, err)
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, false, fmt.Errorf("generate ed25519 key: %w", err)
	}
	data, err := marshalKey(priv, passphrase)
	if err != nil {
		return nil, false, err
	}

	err = atomicfile.Create(privPath, data, 0o600)
	if err != nil && !errors.Is(err, os.ErrExist) {
		return nil, false, fmt.Errorf("create %s: %w", privPath, err)
	}
	// If another process was faster, its key file is complete and counts.
	id, loadErr := loadIdentity(privPath, pubPath, passphrase)
	return id, err == nil && loadErr == nil, loadErr
}

// loadIdentity reads the signing key and checks the public key beside it. The
// error is os.ErrNotExist only if there is no signing key.
func loadIdentity(privPath, pubPath string, passphrase []byte) (*Identity, error) {
	data, err := os.ReadFile(privPath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", privPath, err)
	}
	id, err := parseKey(data, passphrase)
	if err != nil {
		return nil, fmt.Errorf("load %s: %w", privPath, err)
	}
	if err := ensurePublicKey(pubPath, id); err != nil {
		return nil, err
	}
	return id, nil
}

// ensurePublicKey writes the public key of id to path if nothing is there. A
// file that holds another key is an error and stays as it is: others verify with
// it, so either it or the signing key is the wrong one.
func ensurePublicKey(path string, id *Identity) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		if err = atomicfile.Create(path, []byte(id.PublicPEM), 0o644); err == nil {
			return nil
		}
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
			return nil // the key is mounted read-only; the file is only a copy for others
		}
		if !errors.Is(err, os.ErrExist) {
			return fmt.Errorf("create %s: %w", path, err)
		}
		data, err = os.ReadFile(path) // written by a process that started at the same time
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	pub, err := ParsePublicKeyPEM(string(data))
	if err != nil {
		return fmt.Errorf("%w: %s cannot be read (%w); move it away to write it again", ErrPublicKeyMismatch, path, err)
	}
	if !pub.Equal(id.PublicKey) {
		return fmt.Errorf("%w: %s holds %s, and the signing key is %s; restore the key that belongs to it, or move it away", ErrPublicKeyMismatch, path, KeyIDFor(pub), id.KeyID)
	}
	return nil
}

func parsePrivateKeyPEM(data []byte) (*Identity, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("invalid PEM block")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("key is not Ed25519")
	}
	pub := priv.Public().(ed25519.PublicKey)
	pubPEM, err := publicPEM(AlgEd25519, pub)
	if err != nil {
		return nil, err
	}
	return &Identity{
		PrivateKey: priv,
		PublicKey:  pub,
		KeyID:      KeyIDFor(pub),
		PublicPEM:  pubPEM,
	}, nil
}

// rawKeyPEM is the PEM type of a public key that is not Ed25519. Its Algorithm
// header names the algorithm, and the content is the raw key.
const rawKeyPEM = "SEIGO PUBLIC KEY"

// publicPEM writes a public key as text: PKIX for Ed25519.
func publicPEM(algorithm string, public []byte) (string, error) {
	block := &pem.Block{Type: rawKeyPEM, Headers: map[string]string{"Algorithm": algorithm}, Bytes: public}
	if algorithm == AlgEd25519 {
		der, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(public))
		if err != nil {
			return "", err
		}
		block = &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	}
	return string(pem.EncodeToMemory(block)), nil
}

// ParseVerifierPEM reads a public key of any algorithm that this build knows.
func ParseVerifierPEM(pemStr string) (Verifier, error) {
	if block, _ := pem.Decode([]byte(pemStr)); block != nil && block.Type == rawKeyPEM {
		return NewVerifier(block.Headers["Algorithm"], block.Bytes)
	}
	pub, err := ParsePublicKeyPEM(pemStr)
	if err != nil {
		return nil, err
	}
	return newEd25519Verifier(pub)
}

// ParsePublicKeyPEM decodes an Ed25519 PKIX public key PEM.
func ParsePublicKeyPEM(pemStr string) (ed25519.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, errors.New("invalid public key PEM")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse PKIX public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key is not Ed25519")
	}
	return pub, nil
}

// CanonicalJSON serializes any JSON-compatible value into compact UTF-8 JSON
// with lexicographically sorted keys and no HTML escaping.
func CanonicalJSON(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := writeCanonical(&buf, generic); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonical(buf *bytes.Buffer, v any) error {
	switch val := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if val {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		buf.WriteString(val.String())
	case string:
		b, err := marshalStringNoEscape(val)
		if err != nil {
			return err
		}
		buf.Write(b)
	case []any:
		buf.WriteByte('[')
		for i, item := range val {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonical(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(val))
		for k := range val {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := marshalStringNoEscape(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonical(buf, val[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical JSON type %T", v)
	}
	return nil
}

func marshalStringNoEscape(s string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// HashInputs computes a deterministic SHA-256 hex digest of an input map.
func HashInputs(inputs map[string]string) (string, error) {
	if inputs == nil {
		inputs = map[string]string{}
	}
	canon, err := CanonicalJSON(inputs)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}

// isSecretKey reports whether a field name looks like a credential or secret.
// IsSecretKey reports whether a field name looks like it holds a secret.
func IsSecretKey(k string) bool { return isSecretKey(k) }

func isSecretKey(k string) bool {
	lower := strings.ToLower(k)
	return strings.Contains(lower, "secret") ||
		strings.Contains(lower, "token") ||
		strings.Contains(lower, "password") ||
		strings.Contains(lower, "passwd") ||
		strings.Contains(lower, "api_key") ||
		strings.Contains(lower, "apikey") ||
		strings.Contains(lower, "private_key") ||
		strings.Contains(lower, "dsn") ||
		strings.Contains(lower, "auth") ||
		strings.Contains(lower, "cookie") ||
		strings.Contains(lower, "credential") ||
		strings.Contains(lower, "bearer")
}

var (
	urlTokenRe    = regexp.MustCompile(`https?://[^\s"'<>)]+`)
	queryParamRe  = regexp.MustCompile(`(?i)([?&](?:[^=&\s]*(?:secret|token|password|passwd|api_key|apikey|private_key|auth|credential|key|sig|signature)[^=&\s]*)=)([^&\s"'<>)]*)`)
	bearerTokenRe = regexp.MustCompile(`(?i)(Bearer\s+)([A-Za-z0-9._\-~+/]+=*)`)
)

// RedactTextSecrets redacts secret-bearing query parameters in URLs (including
// relative paths with query strings) and Bearer tokens in free-form strings.
func RedactTextSecrets(s string) string {
	if s == "" {
		return s
	}
	out := urlTokenRe.ReplaceAllStringFunc(s, func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil {
			return queryParamRe.ReplaceAllString(raw, "${1}[REDACTED]")
		}
		changed := false
		if u.User != nil {
			u.User = url.UserPassword("[REDACTED]", "[REDACTED]")
			changed = true
		}
		if u.RawQuery != "" {
			q := u.Query()
			for k := range q {
				if isSecretKey(k) || strings.EqualFold(k, "key") || strings.EqualFold(k, "sig") || strings.EqualFold(k, "signature") {
					q.Set(k, "[REDACTED]")
					changed = true
				}
			}
			if changed {
				u.RawQuery = q.Encode()
			}
		}
		if changed {
			return u.String()
		}
		return raw
	})
	out = queryParamRe.ReplaceAllString(out, "${1}[REDACTED]")
	out = bearerTokenRe.ReplaceAllString(out, "${1}[REDACTED]")
	return out
}

// RedactAny recursively redacts secret-like keys across nested maps, slices,
// JSON-encoded string values, and URL query strings.
func RedactAny(v any) any {
	switch val := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(val))
		for k, item := range val {
			if isSecretKey(k) {
				out[k] = "[REDACTED]"
			} else {
				out[k] = RedactAny(item)
			}
		}
		return out
	case map[string]string:
		return RedactInputs(val)
	case []any:
		out := make([]any, len(val))
		for i, item := range val {
			out[i] = RedactAny(item)
		}
		return out
	case string:
		trimmed := strings.TrimSpace(val)
		if (strings.HasPrefix(trimmed, "{") && strings.HasSuffix(trimmed, "}")) ||
			(strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]")) {
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			var parsed any
			if err := dec.Decode(&parsed); err == nil {
				redacted := RedactAny(parsed)
				if b, err := json.Marshal(redacted); err == nil {
					return string(b)
				}
			}
		}
		return RedactTextSecrets(val)
	default:
		return v
	}
}

// RedactInputs returns a copy of inputs with secret-like keys (and nested JSON
// bodies/arguments) recursively masked.
func RedactInputs(inputs map[string]string) map[string]string {
	if len(inputs) == 0 {
		return nil
	}
	out := make(map[string]string, len(inputs))
	for k, v := range inputs {
		if isSecretKey(k) {
			out[k] = "[REDACTED]"
		} else if k == "_http_body" && strings.Contains(strings.ToLower(inputs["_content_type"]), "x-www-form-urlencoded") && !strings.HasPrefix(strings.TrimSpace(v), "{") {
			out[k] = redactForm(v)
		} else if s, ok := RedactAny(v).(string); ok {
			out[k] = s
		} else {
			out[k] = v
		}
	}
	return out
}

// redactForm masks the secret-like fields of a form body.
func redactForm(body string) string {
	values, err := url.ParseQuery(body)
	if err != nil {
		return "[REDACTED]"
	}
	for k, vs := range values {
		for i, v := range vs {
			if isSecretKey(k) {
				vs[i] = "[REDACTED]"
			} else {
				vs[i] = RedactTextSecrets(v)
			}
		}
	}
	return values.Encode()
}

// unsignedEventPayload returns the map of all event fields except event_hash and signature.
func unsignedEventPayload(ev Event) (map[string]any, error) {
	raw, err := json.Marshal(ev)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		return nil, err
	}
	delete(m, "event_hash")
	delete(m, "signature")
	return m, nil
}

// EventDigest computes the raw 32-byte SHA-256 digest of the canonical unsigned
// event, with eventDomain in front unless the event is of schema "1". The
// schema version is itself part of the digest, so a signature under one schema
// never fits the other.
func EventDigest(ev Event) ([]byte, error) {
	var domain string
	switch ev.SchemaVersion {
	case EventSchemaVersion:
		domain = eventDomain
	case EventSchemaVersionV1:
	default:
		return nil, fmt.Errorf("unsupported event schema_version %q", ev.SchemaVersion)
	}
	payload, err := unsignedEventPayload(ev)
	if err != nil {
		return nil, err
	}
	canon, err := CanonicalJSON(payload)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(append([]byte(domain), canon...))
	return sum[:], nil
}

// SignEvent populates SchemaVersion, KeyID, optional AuthorityIncarnation,
// EventHash, and the Signature over the raw SHA-256 digest.
func (id *Identity) SignEvent(ev Event) (Event, error) {
	if id == nil {
		return Event{}, ErrNoSigner
	}
	ev.SchemaVersion = EventSchemaVersion
	ev.KeyID = id.KeyID
	if id.AuthorityIncarnation > 0 && ev.AuthorityIncarnation == 0 {
		ev.AuthorityIncarnation = id.AuthorityIncarnation
	}
	digest, err := EventDigest(ev)
	if err != nil {
		return Event{}, fmt.Errorf("compute event digest: %w", err)
	}
	ev.EventHash = hex.EncodeToString(digest)
	sig, err := id.Sign(digest)
	if err != nil {
		return Event{}, err
	}
	ev.Signature = base64.StdEncoding.EncodeToString(sig)
	return ev, nil
}

// VerifyResult summarizes offline verification of a Proof Bundle.
type VerifyResult struct {
	Valid          bool
	EventsVerified int
	KeyID          string
	RootHash       string
	RunID          string
	ActionName     string
}

// VerifyBundle verifies a Proof Bundle offline against the one public key that
// it carries. That shows the bundle was not changed since its key signed it,
// and nothing about whose key that is: use VerifyBundleWithKeys for that.
func VerifyBundle(b Bundle) (*VerifyResult, error) {
	v, err := ParseVerifierPEM(b.PublicKeyPEM)
	if err != nil {
		return nil, fmt.Errorf("invalid public_key_pem: %w", err)
	}
	return Trust(v).VerifyBundle(b, nil)
}

// VerifyBundleWithKeys is Keyring.VerifyBundle for Ed25519 public keys by their
// key IDs.
func VerifyBundleWithKeys(b Bundle, trustedKeys map[string]ed25519.PublicKey) (*VerifyResult, error) {
	var pubs []ed25519.PublicKey
	for id, pub := range trustedKeys {
		if len(pub) != ed25519.PublicKeySize || KeyIDFor(pub) != id {
			return nil, fmt.Errorf("trusted key %q does not match its public key", id)
		}
		pubs = append(pubs, pub)
	}
	return TrustEd25519(pubs...).VerifyBundle(b, nil)
}

// VerifyBundle verifies a Proof Bundle against the caller's trusted keys and never
// trusts the key in the bundle. It fails closed: every event must be of a known
// schema, belong to the run, the action and the idempotency key of the bundle,
// follow the event before it, and be signed by a trusted key. The bundle's own key
// ID must be trusted too, and fit the public key next to it if there is one. More
// than one trusted key serves a run that was open while the signing key changed; the
// keys of one history may only follow each other in their order.
//
// An event of a compromised key counts only if anchored shows that it is older.
// anchored may be nil.
func (r *Keyring) VerifyBundle(b Bundle, anchored *Anchored) (*VerifyResult, error) {
	if b.SchemaVersion != SchemaVersion {
		return nil, fmt.Errorf("unsupported proof schema_version %q (expected %q)", b.SchemaVersion, SchemaVersion)
	}
	if len(b.Events) == 0 {
		return nil, errors.New("proof bundle contains zero events")
	}
	if r.Len() == 0 {
		return nil, errors.New("trustedKeys must be non-empty")
	}
	if _, err := r.key(b.KeyID); err != nil {
		return nil, fmt.Errorf("bundle: %w", err)
	}
	if b.PublicKeyPEM != "" {
		v, err := ParseVerifierPEM(b.PublicKeyPEM)
		if err != nil {
			return nil, fmt.Errorf("invalid public_key_pem: %w", err)
		}
		if id := v.KeyID(); b.KeyID != id {
			return nil, fmt.Errorf("key_id mismatch: bundle claims %q, public key derives %q", b.KeyID, id)
		}
	}
	if strings.TrimSpace(b.Run.RunID) == "" {
		return nil, errors.New("bundle has no run_id")
	}

	prevHash, prevSchema, version := "", "", 0
	for i, ev := range b.Events {
		if ev.Seq != i+1 {
			return nil, fmt.Errorf("event %d: sequence mismatch (got %d, expected %d)", i, ev.Seq, i+1)
		}
		// EventDigest refuses an unknown schema. A run that was open during an
		// upgrade has old events and then new ones, never the reverse.
		if prevSchema == EventSchemaVersion && ev.SchemaVersion != EventSchemaVersion {
			return nil, fmt.Errorf("event #%d: event schema_version %q after %q", ev.Seq, ev.SchemaVersion, prevSchema)
		}
		if ev.RunID != b.Run.RunID {
			return nil, fmt.Errorf("event #%d: run_id %q does not match bundle run_id %q", ev.Seq, ev.RunID, b.Run.RunID)
		}
		if ev.ActionName != b.Run.ActionName {
			return nil, fmt.Errorf("event #%d: action_name %q does not match bundle action_name %q", ev.Seq, ev.ActionName, b.Run.ActionName)
		}
		if ev.IdempotencyKey != b.Run.IdempotencyKey {
			return nil, fmt.Errorf("event #%d: idempotency_key mismatch", ev.Seq)
		}
		key, err := r.key(ev.KeyID)
		if err != nil {
			return nil, fmt.Errorf("event #%d: %w", ev.Seq, err)
		}
		if key.version < version {
			return nil, fmt.Errorf("event #%d: signed by key version %d after version %d", ev.Seq, key.version, version)
		}
		if ev.PreviousEventHash != prevHash {
			return nil, fmt.Errorf("event #%d: hash chain broken (got previous_event_hash %q, expected %q)", ev.Seq, ev.PreviousEventHash, prevHash)
		}

		digest, err := EventDigest(ev)
		if err != nil {
			return nil, fmt.Errorf("event #%d: compute digest: %w", ev.Seq, err)
		}
		expectedHash := hex.EncodeToString(digest)
		if ev.EventHash != expectedHash {
			return nil, fmt.Errorf("event #%d (%s): event_hash mismatch (tampered payload: recorded %s, computed %s)", ev.Seq, ev.EventType, ev.EventHash, expectedHash)
		}
		if !canonical64(ev.Signature) {
			return nil, fmt.Errorf("event #%d: signature is not canonical base64", ev.Seq)
		}
		if err := verify64(key.v, digest, ev.Signature); err != nil {
			return nil, fmt.Errorf("event #%d (%s): %s signature verification failed", ev.Seq, ev.EventType, key.v.Algorithm())
		}
		if err := key.admit(ev, anchored); err != nil {
			return nil, fmt.Errorf("event #%d (%s): %w", ev.Seq, ev.EventType, err)
		}
		prevHash, prevSchema, version = ev.EventHash, ev.SchemaVersion, key.version
	}

	if b.RootHash != prevHash {
		return nil, fmt.Errorf("root_hash mismatch: bundle claims %q, chain tail is %q", b.RootHash, prevHash)
	}

	return &VerifyResult{
		Valid:          true,
		EventsVerified: len(b.Events),
		KeyID:          b.KeyID,
		RootHash:       b.RootHash,
		RunID:          b.Run.RunID,
		ActionName:     b.Run.ActionName,
	}, nil
}

// FormatJSON returns pretty-printed JSON of a Proof Bundle.
func FormatJSON(b Bundle) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(b); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// FormatTerminal renders a crisp human-readable proof summary for the terminal.
func FormatTerminal(b Bundle) string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "SEIGO PROOF — %s\n", b.Run.RunID)
	fmt.Fprintf(&sb, "============================================================\n")
	fmt.Fprintf(&sb, "Action:          %s\n", b.Run.ActionName)
	fmt.Fprintf(&sb, "Idempotency Key: %s\n", b.Run.IdempotencyKey)
	fmt.Fprintf(&sb, "Final State:     %s\n", b.Run.State)
	fmt.Fprintf(&sb, "Signing Key:     %s\n", b.KeyID)
	fmt.Fprintf(&sb, "Root Hash:       %s\n", b.RootHash)
	fmt.Fprintf(&sb, "\nHonest Claim Boundary:\n")
	fmt.Fprintf(&sb, "  Authorized:             %s\n", b.Claims.Authorized)
	fmt.Fprintf(&sb, "  Dispatched:             %s\n", b.Claims.Dispatched)
	fmt.Fprintf(&sb, "  Target Reported:        %s\n", b.Claims.TargetReported)
	fmt.Fprintf(&sb, "  Independently Verified: %s\n", b.Claims.IndependentlyVerified)
	fmt.Fprintf(&sb, "  Uncertain:              %s\n", b.Claims.Uncertain)
	fmt.Fprintf(&sb, "  Reconciled:             %s\n", b.Claims.Reconciled)
	fmt.Fprintf(&sb, "\nSigned Event Chain (%d events):\n", len(b.Events))
	for _, ev := range b.Events {
		shortHash := ev.EventHash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		fmt.Fprintf(&sb, "  #%d  %-22s  %s  [%s] %s\n", ev.Seq, ev.EventType, ev.TimestampUTC, shortHash, ev.Summary)
	}
	fmt.Fprintf(&sb, "\nNotice: %s\n", b.Claims.ExternalWorldNotice)
	return sb.String()
}

// FormatMarkdown renders a ready-to-paste GitHub PR Proof Card.
func FormatMarkdown(b Bundle) string {
	badge := statusBadge(b.Run.State)
	var sb strings.Builder
	fmt.Fprintf(&sb, "### %s Seigo Proof Card — `%s`\n\n", badge, b.Run.ActionName)
	fmt.Fprintf(&sb, "| Field | Value |\n")
	fmt.Fprintf(&sb, "| :--- | :--- |\n")
	fmt.Fprintf(&sb, "| **Run ID** | `%s` |\n", b.Run.RunID)
	fmt.Fprintf(&sb, "| **Action** | `%s` |\n", b.Run.ActionName)
	fmt.Fprintf(&sb, "| **Idempotency Key** | `%s` |\n", b.Run.IdempotencyKey)
	fmt.Fprintf(&sb, "| **State** | **%s** |\n", b.Run.State)
	fmt.Fprintf(&sb, "| **Signing Key** | `%s` |\n", b.KeyID)
	fmt.Fprintf(&sb, "| **Chain Root Hash** | `%s` |\n", b.RootHash)
	if b.Run.ReconciliationDisposition != "" {
		fmt.Fprintf(&sb, "| **Reconciliation** | `%s` by `%s` — %s |\n", b.Run.ReconciliationDisposition, b.Run.ReconciliationActor, b.Run.ReconciliationReason)
	}

	fmt.Fprintf(&sb, "\n#### Claim Boundary\n")
	fmt.Fprintf(&sb, "- **Authorized:** %s\n", b.Claims.Authorized)
	fmt.Fprintf(&sb, "- **Dispatched:** %s\n", b.Claims.Dispatched)
	fmt.Fprintf(&sb, "- **Target Reported:** %s\n", b.Claims.TargetReported)
	fmt.Fprintf(&sb, "- **Independently Verified:** %s\n", b.Claims.IndependentlyVerified)
	fmt.Fprintf(&sb, "- **Uncertain:** %s\n", b.Claims.Uncertain)
	fmt.Fprintf(&sb, "- **Reconciled:** %s\n", b.Claims.Reconciled)

	fmt.Fprintf(&sb, "\n#### Signed Event Log (%d events, Ed25519 + SHA-256 chain)\n\n", len(b.Events))
	fmt.Fprintf(&sb, "| # | Event | Timestamp (UTC) | Hash | Summary |\n")
	fmt.Fprintf(&sb, "| ---: | :--- | :--- | :--- | :--- |\n")
	for _, ev := range b.Events {
		shortHash := ev.EventHash
		if len(shortHash) > 12 {
			shortHash = shortHash[:12]
		}
		summary := strings.ReplaceAll(ev.Summary, "|", "\\|")
		fmt.Fprintf(&sb, "| %d | `%s` | `%s` | `%s` | %s |\n", ev.Seq, ev.EventType, ev.TimestampUTC, shortHash, summary)
	}

	fmt.Fprintf(&sb, "\n> **Integrity Notice:** %s\n", b.Claims.ExternalWorldNotice)
	fmt.Fprintf(&sb, "> Verify offline: `seigo proof %s --format json > proof.json && seigo verify proof.json`\n", b.Run.RunID)
	return sb.String()
}

func statusBadge(state string) string {
	switch state {
	case "VERIFIED":
		return "[VERIFIED]"
	case "RECONCILED":
		return "[RECONCILED]"
	case "UNCERTAIN":
		return "[UNCERTAIN]"
	case "AWAITING_APPROVAL":
		return "[AWAITING APPROVAL]"
	case "FAILED":
		return "[FAILED]"
	default:
		return "[" + state + "]"
	}
}
