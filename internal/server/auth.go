package server

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	RoleAgent    = "agent"
	RoleOperator = "operator"

	DefaultMaxBodyBytes int64 = 4 * 1024 * 1024
)

// AuthConfig configures Bearer-token authentication with agent/operator role separation.
type AuthConfig struct {
	AgentTokens    map[string]string // token -> principal label
	OperatorTokens map[string]string // token -> principal label
}

func (a AuthConfig) Enabled() bool {
	return len(a.AgentTokens) > 0 || len(a.OperatorTokens) > 0
}

type authPrincipal struct {
	Role      string
	Principal string
	Enforced  bool
}

func (s *Server) authenticate(r *http.Request) (authPrincipal, bool) {
	if !s.auth.Enabled() {
		return authPrincipal{Role: RoleOperator, Principal: "local-unauthenticated", Enforced: false}, true
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") {
		return authPrincipal{}, false
	}
	tok := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	if tok == "" {
		return authPrincipal{}, false
	}
	for candidate, name := range s.auth.OperatorTokens {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(candidate)) == 1 {
			if name == "" {
				name = "operator"
			}
			return authPrincipal{Role: RoleOperator, Principal: name, Enforced: true}, true
		}
	}
	for candidate, name := range s.auth.AgentTokens {
		if subtle.ConstantTimeCompare([]byte(tok), []byte(candidate)) == 1 {
			if name == "" {
				name = "agent"
			}
			return authPrincipal{Role: RoleAgent, Principal: name, Enforced: true}, true
		}
	}
	return authPrincipal{}, false
}

func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, requiredRole string) (authPrincipal, bool) {
	p, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="seigo"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized: valid Bearer token required"})
		return authPrincipal{}, false
	}
	if requiredRole == RoleOperator && p.Role != RoleOperator {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: operator role required"})
		return authPrincipal{}, false
	}
	return p, true
}

// readBodyStrict reads up to maxBytes using http.MaxBytesReader, returning
// errBodyTooLarge (413) instead of silently truncating oversized payloads.
var errBodyTooLarge = errors.New("request body exceeds maximum allowed size")

func readBodyStrict(w http.ResponseWriter, r *http.Request, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	b, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return nil, errBodyTooLarge
		}
		return nil, err
	}
	return b, nil
}

// resolveSafeUpstreamURL safely joins target.BaseURL with remainderPath and canonical
// query string while preventing host/scheme smuggling and base-path traversal.
func resolveSafeUpstreamURL(baseRaw, remainderPath, rawQuery string) (fullURL string, cleanPath string, canonicalQuery string, err error) {
	base, err := url.Parse(strings.TrimSpace(baseRaw))
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "" {
		return "", "", "", fmt.Errorf("invalid target base_url %q", baseRaw)
	}
	if strings.Contains(remainderPath, "://") || strings.HasPrefix(remainderPath, "//") {
		return "", "", "", errors.New("path smuggling rejected")
	}
	// Clean the relative path and ensure no leading ".." escapes the base path.
	cleaned := path.Clean("/" + remainderPath)
	if cleaned == "/" && remainderPath == "" {
		cleaned = ""
	}
	u := *base
	basePath := strings.TrimRight(base.Path, "/")
	if cleaned != "" {
		u.Path = basePath + cleaned
	} else {
		u.Path = base.Path
	}
	if rawQuery != "" {
		q, qErr := url.ParseQuery(rawQuery)
		if qErr != nil {
			return "", "", "", fmt.Errorf("invalid query string: %w", qErr)
		}
		canonicalQuery = q.Encode()
		u.RawQuery = canonicalQuery
	}
	if u.Scheme != base.Scheme || u.Host != base.Host {
		return "", "", "", errors.New("resolved URL escaped target host or scheme")
	}
	return u.String(), cleaned, canonicalQuery, nil
}

func targetTimeout(t config.TargetConfig) time.Duration {
	if s := strings.TrimSpace(t.Timeout); s != "" {
		if d, err := time.ParseDuration(s); err == nil && d > 0 {
			return d
		}
	}
	return 30 * time.Second
}

// redactRunRecord returns a copy of r with inputs, URLs, commands, and outputs
// recursively redacted for safe exposure on Control Plane REST APIs and SSE streams.
func redactRunRecord(r store.RunRecord) store.RunRecord {
	cp := r
	cp.ActionName = proof.RedactTextSecrets(r.ActionName)
	cp.CommandRendered = proof.RedactTextSecrets(r.CommandRendered)
	cp.ErrorSummary = proof.RedactTextSecrets(r.ErrorSummary)
	cp.ReconciliationReason = proof.RedactTextSecrets(r.ReconciliationReason)
	cp.Inputs = proof.RedactInputs(r.Inputs)
	if s, ok := proof.RedactAny(r.TargetOutput).(string); ok {
		cp.TargetOutput = s
	}
	if s, ok := proof.RedactAny(r.VerifyOutput).(string); ok {
		cp.VerifyOutput = s
	}
	return cp
}

func redactEvents(events []proof.Event) []proof.Event {
	out := make([]proof.Event, len(events))
	for i, ev := range events {
		cp := ev
		cp.ActionName = proof.RedactTextSecrets(ev.ActionName)
		cp.Summary = proof.RedactTextSecrets(ev.Summary)
		if len(ev.Details) > 0 {
			if m, ok := proof.RedactAny(ev.Details).(map[string]any); ok {
				cp.Details = m
			}
		}
		out[i] = cp
	}
	return out
}

// redactProbeResult recursively redacts query-string secrets and credential fields
// from an authoritative reconciliation probe's reason and evidence map (H-6).
func redactProbeResult(p reconcile.ProbeResult) reconcile.ProbeResult {
	cp := p
	cp.Reason = proof.RedactTextSecrets(p.Reason)
	if len(p.Evidence) > 0 {
		if m, ok := proof.RedactAny(p.Evidence).(map[string]any); ok {
			cp.Evidence = m
		}
	}
	return cp
}

func isLoopbackAddr(addr string) bool {
	host := addr
	if idx := strings.LastIndex(addr, ":"); idx >= 0 {
		host = addr[:idx]
	}
	host = strings.Trim(host, "[]")
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}
