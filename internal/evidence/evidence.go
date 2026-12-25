// Package evidence is the signed statement of an external test engine (a
// fuzzer, a property-test runner, a static analyzer, an agent that tests)
// about one exact candidate.
//
// Seigo does not run the engine and does not judge its method. It checks who
// signed, which candidate the statement is about, and what it says. The engine
// holds its own key, which the author of the candidate must not have.
package evidence

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/canonjson"
)

const (
	Schema = "seigo.test-evidence.v1"
	Pass   = "pass"
	Fail   = "fail"
	// clockSkew is how far ahead of the server an engine's clock may be.
	clockSkew = 2 * time.Minute
)

// Kinds are the sorts of engine that a bundle can name.
var Kinds = []string{"test", "property", "fuzz", "static", "agent"}

// Bundle is one engine's result. Every field is signed.
type Bundle struct {
	Schema string `json:"schema"`
	// Name is the requirement that the bundle answers, from the app's
	// configuration.
	Name      string `json:"name"`
	App       string `json:"app"`
	SessionID string `json:"session_id"`
	// Subject is the digest of the session's witness. It covers the code tree,
	// the database changes, the API calls and the rules they were verified by.
	Subject string `json:"subject"`
	Kind    string `json:"kind"`
	Engine  string `json:"engine"`
	Version string `json:"engine_version,omitempty"`
	Verdict string `json:"verdict"`
	// Cases counts what ran: tests, generated inputs, or rules of an analyzer.
	Cases    int64 `json:"cases"`
	Failures int64 `json:"failures"`
	// ReportSHA256 names the engine's own report, which stays with the engine.
	ReportSHA256 string `json:"report_sha256"`
	StartedAt    string `json:"started_at"`
	FinishedAt   string `json:"finished_at"`
	Signature    string `json:"signature"`
}

// Digest covers everything but the signature.
func (b Bundle) Digest() (string, error) {
	b.Signature = ""
	raw, err := canonjson.JCSValue(b)
	if err != nil {
		return "", fmt.Errorf("evidence: %w", err)
	}
	h := sha256.Sum256(append([]byte(Schema+"\x00"), raw...))
	return hex.EncodeToString(h[:]), nil
}

// Sign checks the bundle and signs it.
func (b *Bundle) Sign(key ed25519.PrivateKey) error {
	b.Schema = Schema
	if err := b.check(); err != nil {
		return err
	}
	d, err := b.Digest()
	if err != nil {
		return err
	}
	b.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, []byte(d)))
	return nil
}

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	name  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
)

// ValidName reports whether s can name a requirement.
func ValidName(s string) bool { return name.MatchString(s) }

// check refuses a bundle that contradicts itself.
func (b Bundle) check() error {
	bad := func(s string) error { return errors.New("evidence: " + s) }
	start, err1 := time.Parse(time.RFC3339, b.StartedAt)
	end, err2 := time.Parse(time.RFC3339, b.FinishedAt)
	switch {
	case b.Schema != Schema:
		return bad("unknown schema")
	case !ValidName(b.Name) || b.App == "" || b.SessionID == "" || !hex64.MatchString(b.Subject):
		return bad("name, app, session_id and subject are required")
	case !slices.Contains(Kinds, b.Kind):
		return bad("kind must be one of " + strings.Join(Kinds, ", "))
	case b.Engine == "" || len(b.Engine) > 200 || len(b.Version) > 200:
		return bad("engine is required, and at most 200 bytes")
	case !hex64.MatchString(b.ReportSHA256):
		return bad("report_sha256 must be 64 lower-case hex digits")
	case err1 != nil || err2 != nil || end.Before(start):
		return bad("started_at and finished_at must be RFC 3339 times in order")
	case b.Cases < 0 || b.Failures < 0:
		return bad("counts must not be negative")
	case b.Verdict != Pass && b.Verdict != Fail:
		return bad("verdict must be pass or fail")
	case b.Verdict == Pass && (b.Failures > 0 || b.Cases == 0):
		return bad("a run with failures, or without any case, did not pass")
	}
	return nil
}

// Requirement is what the operator demands of one bundle.
type Requirement struct {
	Name     string
	Key      ed25519.PublicKey
	MinCases int64
	MaxAge   time.Duration // 0: no limit
}

// Subject identifies the candidate.
type Subject struct{ App, SessionID, WitnessDigest string }

// Verify checks a bundle's origin and that it is about the candidate. It says
// nothing about the verdict.
func (r Requirement) Verify(b Bundle, s Subject, now time.Time) error {
	if err := b.check(); err != nil {
		return err
	}
	d, err := b.Digest()
	if err != nil {
		return err
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(b.Signature)
	if err != nil || len(r.Key) != ed25519.PublicKeySize || !ed25519.Verify(r.Key, []byte(d), sig) {
		return errors.New("evidence: the signature is not by the engine that the configuration names")
	}
	if b.Name != r.Name || b.App != s.App || b.SessionID != s.SessionID || b.Subject != s.WitnessDigest {
		return errors.New("evidence: the bundle is about another candidate")
	}
	if end, _ := time.Parse(time.RFC3339, b.FinishedAt); end.After(now.Add(clockSkew)) {
		return errors.New("evidence: finished_at is in the future")
	}
	return nil
}

// Satisfied reports why a verified bundle does not meet the requirement.
func (r Requirement) Satisfied(b Bundle, now time.Time) error {
	if b.Verdict != Pass {
		return fmt.Errorf("evidence %q: %s found %d failures", r.Name, b.Engine, b.Failures)
	}
	if b.Cases < r.MinCases {
		return fmt.Errorf("evidence %q: %d cases ran, %d are required", r.Name, b.Cases, r.MinCases)
	}
	if end, err := time.Parse(time.RFC3339, b.FinishedAt); r.MaxAge > 0 && (err != nil || now.Sub(end) > r.MaxAge) {
		return fmt.Errorf("evidence %q is older than %s", r.Name, r.MaxAge)
	}
	return nil
}
