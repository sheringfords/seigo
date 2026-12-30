package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/broker"
	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/ifc"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/store"
)

const (
	RoleAgent    = "agent"
	RoleOperator = "operator"

	DefaultMaxBodyBytes int64 = 4 * 1024 * 1024
)

// AuthConfig configures bearer and mTLS authentication with agent/operator roles.
type AuthConfig struct {
	MTLS           bool              // require a verified certificate when no bearer token is supplied
	MTLSOperators  map[string]bool   // namespaced workload IDs explicitly granted operator role
	AgentTokens    map[string]string // token -> principal label
	OperatorTokens map[string]string // token -> principal label
	// PrincipalTenants binds an authenticated principal (token label or
	// namespaced mTLS/DPoP workload ID) to its tenant. The tenant is never
	// taken from the request: an X-Seigo-Tenant-Id header that disagrees with
	// the bound tenant is refused. When it is empty everyone is in the tenant
	// "default". Otherwise a principal that is not listed is refused.
	PrincipalTenants map[string]string
	// GlobalOperators lists operator principals allowed to see and act on
	// runs of every tenant. Every other operator is scoped to its bound
	// tenant.
	GlobalOperators map[string]bool
	// MetricsToken reads GET /metrics and nothing else. It is no principal.
	MetricsToken string
}

func (a AuthConfig) Enabled() bool {
	return a.MTLS || len(a.MTLSOperators) > 0 || len(a.AgentTokens) > 0 || len(a.OperatorTokens) > 0
}

type authPrincipal struct {
	Role      string
	Principal string
	Enforced  bool
	// Child is the child scope whose own credential was used, if any. The
	// principal is then the scope's.
	Child string
}

func (s *Server) authenticate(r *http.Request) (authPrincipal, bool) {
	if cached, ok := r.Context().Value(authContextKey{}).(authenticatedRequest); ok {
		return cached.principal, cached.ok
	}
	return s.authenticateIdentity(r)
}

// reservedPrincipal is the quarantine wildcard. A principal of that name could
// not be told apart from "every principal", so it never authenticates.
const reservedPrincipal = "*"

// UnboundPrincipals returns the configured principals that every request will
// be refused for, because PrincipalTenants lists others and not them.
func (a AuthConfig) UnboundPrincipals() []string {
	if len(a.PrincipalTenants) == 0 {
		return nil
	}
	names := map[string]bool{}
	for _, tokens := range []map[string]string{a.AgentTokens, a.OperatorTokens} {
		for _, name := range tokens {
			names[name] = true
		}
	}
	for _, listed := range []map[string]bool{a.MTLSOperators, a.GlobalOperators} {
		for name := range listed {
			names[name] = true
		}
	}
	var out []string
	for name := range names {
		if strings.TrimSpace(a.PrincipalTenants[name]) == "" {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// Validate rejects a configuration that names the reserved principal, or that
// binds a principal to a tenant without a name.
func (a AuthConfig) Validate() error {
	reserved := a.GlobalOperators[reservedPrincipal] || a.MTLSOperators[reservedPrincipal]
	for _, tokens := range []map[string]string{a.AgentTokens, a.OperatorTokens} {
		for _, name := range tokens {
			reserved = reserved || strings.TrimSpace(name) == reservedPrincipal
		}
	}
	if _, ok := a.PrincipalTenants[reservedPrincipal]; ok || reserved {
		return fmt.Errorf("the principal name %q is reserved", reservedPrincipal)
	}
	for name, tenant := range a.PrincipalTenants {
		if strings.TrimSpace(name) == "" || strings.TrimSpace(tenant) == "" {
			return fmt.Errorf("principal_tenants: %q is bound to %q; both need a name", name, tenant)
		}
	}
	return nil
}

func (s *Server) authenticateIdentity(r *http.Request) (authPrincipal, bool) {
	p, ok := s.identify(r)
	if strings.TrimSpace(p.Principal) == reservedPrincipal {
		return authPrincipal{}, false
	}
	return p, ok
}

func (s *Server) identify(r *http.Request) (authPrincipal, bool) {
	if !s.insecure && !s.authEnabled() && !s.requireDPoP {
		return authPrincipal{}, false // nobody was configured, so nobody is let in
	}
	var mesh *MeshIdentity
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		id, err := MTLSIdentity(r, MTLSOptions{AllowCNOnly: s.allowCNOnly})
		if err != nil {
			return authPrincipal{}, false
		}
		mesh = &id
	}
	if tok := bearerToken(r); strings.HasPrefix(tok, ifc.ChildTokenPrefix) {
		return s.identifyChild(r.Context(), tok, mesh)
	}
	if strings.TrimSpace(r.Header.Get("Authorization")) == "" && mesh != nil {
		role := RoleAgent
		if s.auth.MTLSOperators[mesh.WorkloadID] {
			role = RoleOperator
		}
		return authPrincipal{Role: role, Principal: mesh.WorkloadID, Enforced: true}, true
	}

	if s.insecure && mesh == nil {
		return authPrincipal{Role: RoleOperator, Principal: "local-unauthenticated", Enforced: false}, true
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if !strings.HasPrefix(hdr, "Bearer ") {
		return s.identifyExternal(r)
	}
	tok := strings.TrimSpace(strings.TrimPrefix(hdr, "Bearer "))
	if tok == "" {
		return authPrincipal{}, false
	}
	if issued, ok := s.issuedDeviceToken(r.Context(), tok); ok {
		role := RoleAgent
		if s.callbackOperator(issued.Binding.WorkloadID) {
			role = RoleOperator
		}
		return authPrincipal{Role: role, Principal: issued.Binding.WorkloadID, Enforced: true}, true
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
	return s.identifyExternal(r)
}

func (s *Server) requireRole(w http.ResponseWriter, r *http.Request, requiredRole string) (authPrincipal, bool) {
	p, ok := s.authenticate(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="seigo"`)
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "unauthorized: valid authentication required"})
		return authPrincipal{}, false
	}
	if requiredRole == RoleOperator && p.Role != RoleOperator {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "forbidden: operator role required"})
		return authPrincipal{}, false
	}
	return p, true
}

// readBodyStrict reads up to maxBytes using http.MaxBytesReader, returning
// errBodyTooLarge (413) instead of silently truncating oversized payloads, and
// errOverloaded (503) if there is no room for the body.
var errBodyTooLarge = errors.New("request body exceeds maximum allowed size")

func readBodyStrict(w http.ResponseWriter, r *http.Request, maxBytes int64) (body []byte, _ error) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	if t := ticketOf(r.Context()); t != nil && maxBytes > smallBody {
		if r.ContentLength > maxBytes {
			return nil, errBodyTooLarge
		}
		// Counted before the first byte is read. Without a length it can be the
		// largest.
		n := r.ContentLength
		if n < 0 {
			n = maxBytes
		}
		if !t.bytes.Grow(n) {
			return nil, errOverloaded
		}
		defer func() { t.bytes.Shrink(n - int64(len(body))) }()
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
	if a := agentReplyOf(w); a != nil {
		a.body, a.read = b, true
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
	if strings.Contains(remainderPath, "{{") || strings.Contains(remainderPath, "}}") {
		return "", "", "", errors.New("caller path may not contain template delimiters")
	}
	// T11: reject encodings a target could resolve differently (backslash,
	// double encoding, "..;", lookalike separators) before any admission.
	if err := broker.AmbiguousPath(remainderPath); err != nil {
		return "", "", "", fmt.Errorf("ambiguous path rejected: %w", err)
	}
	// Clean the relative path and ensure no leading ".." escapes the base path.
	cleaned := path.Clean("/" + remainderPath)
	if cleaned == "/" && remainderPath == "" {
		cleaned = ""
	}
	// B3 (HIGH): preserve operator-configured {{secret.<name>}} placeholders ONLY
	// within base.Path using a per-call random nonce marker, and unmask ONLY the
	// base segment BEFORE appending caller path and query — so caller-supplied
	// strings (e.g. ?echo=__SEIGO_SEC_0__) can NEVER expand into a secret.
	var nonceBuf [12]byte
	_, _ = rand.Read(nonceBuf[:])
	noncePrefix := "__SEIGO_SEC_" + hex.EncodeToString(nonceBuf[:]) + "_"
	var placeholders []string
	maskedBasePath := secretPlaceholderRe.ReplaceAllStringFunc(base.Path, func(m string) string {
		idx := len(placeholders)
		placeholders = append(placeholders, m)
		return fmt.Sprintf("%s%d__", noncePrefix, idx)
	})

	uBase := &url.URL{Scheme: base.Scheme, Host: base.Host, Path: strings.TrimRight(maskedBasePath, "/")}
	if cleaned == "" {
		uBase.Path = maskedBasePath
	}
	if uBase.Scheme != base.Scheme || uBase.Host != base.Host {
		return "", "", "", errors.New("resolved URL escaped target host or scheme")
	}
	basePart := uBase.String()
	for i, ph := range placeholders {
		basePart = strings.ReplaceAll(basePart, fmt.Sprintf("%s%d__", noncePrefix, i), ph)
	}

	var callerPathPart string
	if cleaned != "" {
		uCaller := &url.URL{Path: cleaned}
		callerPathPart = uCaller.EscapedPath()
	}
	if rawQuery != "" {
		q, qErr := url.ParseQuery(rawQuery)
		if qErr != nil {
			return "", "", "", fmt.Errorf("invalid query string: %w", qErr)
		}
		canonicalQuery = q.Encode()
	}
	resolvedStr := basePart + callerPathPart
	if canonicalQuery != "" {
		resolvedStr += "?" + canonicalQuery
	}
	return resolvedStr, cleaned, canonicalQuery, nil
}

var secretPlaceholderRe = regexp.MustCompile(`\{\{secret\.[A-Za-z0-9_.-]+\}\}`)

func targetTimeout(t config.TargetConfig) time.Duration { return t.TimeoutDuration() }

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
		cp.TargetOutput, cp.TargetOutputEncoding = store.EncodeOutput(s)
	}
	if s, ok := proof.RedactAny(r.VerifyOutput).(string); ok {
		cp.VerifyOutput = s
	}
	if len(r.SearchAttributes) > 0 {
		cp.SearchAttributes = maps.Clone(r.SearchAttributes)
		for name, a := range cp.SearchAttributes {
			a.Text = proof.RedactTextSecrets(a.Text)
			cp.SearchAttributes[name] = a
		}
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

// proxyRunTarget identifies a run created by the REST or HTTP MCP proxy. A run
// is a proxy run only when its routing metadata, its action name and the
// configured target all agree; a run that carries _seigo_target but fails any
// check is reported as tampered (Round 5 B1-C1) and is never dispatched or
// probed as a proxy run.
func (s *Server) proxyRunTarget(run store.RunRecord) (targetName string, isProxy, tampered bool) {
	targetName = run.Inputs["_seigo_target"]
	if targetName == "" {
		return "", false, false
	}
	if s.cfg == nil {
		return "", false, true
	}
	if _, isAction := s.cfg.Actions[run.ActionName]; isAction {
		return "", false, true
	}
	if _, ok := s.cfg.Targets[targetName]; !ok {
		return "", false, true
	}
	if workerRun(run) != s.cfg.Targets[targetName].Worker {
		return "", false, true
	}
	prefix := "http:" + targetName + ":"
	if run.Inputs["_seigo_is_mcp"] == "true" {
		prefix = "mcp-http:" + targetName + ":"
	}
	if workerRun(run) {
		prefix = "effect:" + targetName + ":"
	}
	if !strings.HasPrefix(run.ActionName, prefix) {
		return "", false, true
	}
	return targetName, true, false
}

// upstreamForRun rebuilds a proxy run's outbound URL from the target's
// configured base_url and the stored, re-validated relative path. MCP runs
// always go to base_url. Runs persisted before v0.6 (no _http_path) fall back
// to the stored URL, which dispatch still pins to the target origin.
func (s *Server) upstreamForRun(target config.TargetConfig, run store.RunRecord, fallback string) string {
	if run.Inputs["_seigo_is_mcp"] == "true" {
		return target.BaseURL
	}
	if p, ok := run.Inputs["_http_path"]; ok {
		// The query is taken from the stored URL (never stored separately, so
		// output redaction of _http_url keeps covering query-string secrets);
		// scheme, host and path always come from base_url + _http_path.
		query := ""
		if su, err := url.Parse(run.Inputs["_http_url"]); err == nil {
			query = su.RawQuery
		}
		u, _, _, err := resolveSafeUpstreamURL(target.BaseURL, strings.TrimPrefix(p, "/"), query)
		if err != nil {
			return "invalid://" + err.Error()
		}
		return u
	}
	if u := run.Inputs["_http_url"]; u != "" {
		return u
	}
	return fallback
}

// pinToTargetOrigin verifies that rawURL has exactly the target's scheme and
// host, carries no userinfo or fragment, and stays under the target's base
// path (segment-aware). MCP dispatches must equal base_url exactly.
func pinToTargetOrigin(target config.TargetConfig, rawURL string, isMCP bool) error {
	base, err := url.Parse(strings.TrimSpace(target.BaseURL))
	if err != nil || base.Host == "" {
		return fmt.Errorf("invalid target base_url")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("unparsable upstream URL")
	}
	if u.Scheme != base.Scheme || u.Host != base.Host || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("upstream %s://%s is not the target origin %s://%s", u.Scheme, u.Host, base.Scheme, base.Host)
	}
	if isMCP {
		if u.Path != base.Path || u.RawQuery != base.RawQuery {
			return fmt.Errorf("MCP dispatch must target base_url exactly")
		}
		return nil
	}
	bp := strings.TrimRight(base.Path, "/")
	if bp != "" && u.Path != bp && !strings.HasPrefix(u.Path, bp+"/") {
		return fmt.Errorf("upstream path escapes the target base path")
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return fmt.Errorf("upstream path contains dot segments")
		}
	}
	if strings.Contains(strings.ToLower(u.EscapedPath()), "%2f") {
		return fmt.Errorf("upstream path contains an encoded slash")
	}
	return nil
}

// deriveWorkloadID derives the caller's RFC-003 workload identity from the
// transport or auth layer (never trusted from an unauthenticated non-loopback
// header, Round 5 B1-H7):
//  1. mTLS peer certificate URI SAN starting with "spiffe://"
//  2. authenticated bearer principal as "principal:<name>"
//  3. X-Seigo-Workload-Id ONLY when auth is disabled AND r.RemoteAddr is loopback
func deriveWorkloadID(r *http.Request, principal authPrincipal, authEnabled bool, options ...MTLSOptions) string {
	if r != nil {
		if id, err := MTLSIdentity(r, options...); err == nil {
			return id.WorkloadID
		}
	}
	if authEnabled && principal.Enforced && strings.TrimSpace(principal.Principal) != "" {
		return "principal:" + strings.TrimSpace(principal.Principal)
	}
	if !authEnabled && r != nil && isLoopbackRemoteAddr(r.RemoteAddr) {
		if hdr := strings.TrimSpace(r.Header.Get("X-Seigo-Workload-Id")); hdr != "" {
			return hdr
		}
	}
	if strings.TrimSpace(principal.Principal) != "" {
		return "principal:" + strings.TrimSpace(principal.Principal)
	}
	return ""
}

func isLoopbackRemoteAddr(remoteAddr string) bool {
	if strings.TrimSpace(remoteAddr) == "" {
		return false
	}
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
