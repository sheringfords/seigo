package ifc

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// ErrDeclassification is returned for declassification requests that violate
// separation of duty or are not fully bound.
var ErrDeclassification = errors.New("ifc: invalid declassification")

// MinSecretLen is the shortest secret value RegisterSecret accepts; shorter
// values would produce false positives in covert-channel scans.
const MinSecretLen = 8

const maxSecretFingerprints = 4096

type secretsRecord struct {
	Fingerprints []string `json:"fingerprints"`
}

func fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// RegisterSecret records the SHA-256 fingerprint (never the value) of a
// secret the principal has handled, so sink checks can recognize the exact
// value smuggled through payloads or covert channels such as an agent-chosen
// idempotency key, URL path or query, tool name or resource key.
func (t *Tracker) RegisterSecret(ctx context.Context, principal, value string) error {
	if strings.TrimSpace(principal) == "" {
		return fmt.Errorf("%w: authenticated principal is required", ErrInvalidScope)
	}
	if len(value) < MinSecretLen {
		return fmt.Errorf("%w: secret values shorter than %d bytes cannot be fingerprinted reliably", ErrInvalidScope, MinSecretLen)
	}
	fp := fingerprint(value)
	return t.kv.UpdateKV(ctx, KVNamespace, secretsKey(principal), func(cur []byte, exists bool) ([]byte, error) {
		var rec secretsRecord
		if exists && len(cur) > 0 {
			if err := json.Unmarshal(cur, &rec); err != nil {
				return nil, fmt.Errorf("ifc: corrupt secret fingerprint record: %w", err)
			}
		}
		if i, found := slices.BinarySearch(rec.Fingerprints, fp); !found {
			if len(rec.Fingerprints) >= maxSecretFingerprints {
				return nil, fmt.Errorf("ifc: more than %d registered secrets for principal", maxSecretFingerprints)
			}
			rec.Fingerprints = slices.Insert(rec.Fingerprints, i, fp)
		}
		return json.Marshal(rec)
	})
}

func (t *Tracker) secretFingerprints(ctx context.Context, principal string) ([]string, error) {
	cur, exists, err := t.kv.GetKV(ctx, KVNamespace, secretsKey(principal))
	if err != nil || !exists {
		return nil, err
	}
	var rec secretsRecord
	if err := json.Unmarshal(cur, &rec); err != nil {
		return nil, fmt.Errorf("ifc: corrupt secret fingerprint record: %w", err)
	}
	return rec.Fingerprints, nil
}

// Token alphabets for secret-fingerprint scanning, from narrow to wide.
var tokenAlphabets = []string{"", "_-.~+=", "_-.~+=/"}

func isTokenByte(c byte, extra string) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	}
	return strings.IndexByte(extra, c) >= 0
}

// candidates returns s, its URL-unescaped forms, and every token of each
// under alphanumeric, URL-safe and base64 (with '/') tokenizations.
func candidates(s string) []string {
	forms := []string{s}
	if u, err := url.QueryUnescape(s); err == nil && u != s {
		forms = append(forms, u)
	}
	if u, err := url.PathUnescape(s); err == nil && u != s {
		forms = append(forms, u)
	}
	out := slices.Clone(forms)
	for _, f := range forms {
		for _, extra := range tokenAlphabets {
			start := -1
			for i := 0; i <= len(f); i++ {
				if i < len(f) && isTokenByte(f[i], extra) {
					if start < 0 {
						start = i
					}
					continue
				}
				if start >= 0 && i-start >= MinSecretLen {
					out = append(out, f[start:i])
				}
				start = -1
			}
		}
	}
	return out
}

func containsFingerprint(s string, fps []string) bool {
	if len(fps) == 0 || len(s) < MinSecretLen {
		return false
	}
	for _, c := range candidates(s) {
		if _, found := slices.BinarySearch(fps, fingerprint(c)); found {
			return true
		}
	}
	return false
}

// Declassification is a narrowly bound, separately approved exemption that
// lets one exact value carrying Label flow out of one run. It does not lower
// any recorded taint.
type Declassification struct {
	Principal   string `json:"principal"`
	RunID       string `json:"run_id"`
	Label       Label  `json:"label"`
	ValueSHA256 string `json:"value_sha256"`
	RequestedBy string `json:"requested_by"`
	ApprovedBy  string `json:"approved_by"`
	Reason      string `json:"reason"`
	GrantedAt   string `json:"granted_at"`
}

func declassKey(principal, runID string, l Label, valueHash string) string {
	return principalKey(principal) + "/declass/" + esc(runID) + "/" + esc(string(l)) + "/" + valueHash
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil && strings.ToLower(s) == s
}

// Declassify records d after enforcing separation of duty: the approver must
// differ from both the requester and the tainted principal, and the grant is
// bound to (principal, run_id, label, value_sha256).
func (t *Tracker) Declassify(ctx context.Context, d Declassification) error {
	d.Principal, d.RunID = strings.TrimSpace(d.Principal), strings.TrimSpace(d.RunID)
	d.RequestedBy, d.ApprovedBy = strings.TrimSpace(d.RequestedBy), strings.TrimSpace(d.ApprovedBy)
	switch {
	case d.Principal == "" || d.RunID == "":
		return fmt.Errorf("%w: principal and run_id are required", ErrDeclassification)
	case d.Label.Validate() != nil:
		return fmt.Errorf("%w: invalid label %q", ErrDeclassification, d.Label)
	case !isHexSHA256(d.ValueSHA256):
		return fmt.Errorf("%w: value_sha256 must be lowercase hex SHA-256 of the exact value", ErrDeclassification)
	case d.RequestedBy == "" || d.ApprovedBy == "":
		return fmt.Errorf("%w: requested_by and approved_by are required", ErrDeclassification)
	case d.ApprovedBy == d.RequestedBy:
		return fmt.Errorf("%w: separation of duty: approver must differ from requester", ErrDeclassification)
	case d.ApprovedBy == d.Principal:
		return fmt.Errorf("%w: separation of duty: the tainted principal cannot approve its own declassification", ErrDeclassification)
	case strings.TrimSpace(d.Reason) == "":
		return fmt.Errorf("%w: reason is required", ErrDeclassification)
	}
	if d.GrantedAt == "" {
		d.GrantedAt = time.Now().UTC().Format("2006-01-02T15:04:05.000000Z")
	}
	return t.kv.UpdateKV(ctx, KVNamespace, declassKey(d.Principal, d.RunID, d.Label, d.ValueSHA256), func([]byte, bool) ([]byte, error) {
		return json.Marshal(d)
	})
}

func (t *Tracker) declassified(ctx context.Context, principal, runID string, l Label, valueHash string) (bool, error) {
	if strings.TrimSpace(principal) == "" || strings.TrimSpace(runID) == "" || !isHexSHA256(valueHash) {
		return false, nil
	}
	_, exists, err := t.kv.GetKV(ctx, KVNamespace, declassKey(principal, runID, l, valueHash))
	return exists, err
}
