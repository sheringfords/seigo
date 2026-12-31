package broker

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sheringfords/seigo/internal/config"
)

var (
	ErrClearanceDenied = errors.New("broker clearance denied")
	ErrOriginMismatch  = errors.New("broker clearance origin/path mismatch")
	ErrSecretResolve   = errors.New("broker secret resolution failed")
)

const (
	maxSecretFileBytes  = 64 * 1024
	defaultVaultTTL     = 5 * time.Minute
	defaultVaultTimeout = 5 * time.Second
)

// Secret wraps a resolved credential so accidental logging or JSON encoding
// never leaks raw material.
type Secret struct {
	name string
	raw  string
}

func (s Secret) Name() string { return s.name }

func (s Secret) String() string {
	return fmt.Sprintf("[REDACTED:secret_ref:%s]", s.name)
}

func (s Secret) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// Clearance proves every RFC-001/002/003 gate passed and binds injection to the
// exact target origin and normalized base path prefix (RFC-003 §3.3, Round 5 B1-C1).
type Clearance struct {
	RunID              string
	Owner              string
	Generation         int64
	PolicyPassed       bool
	GuardsPassed       bool
	Approved           bool
	ReadOnly           bool
	Probe              bool
	ExpectedOrigin     string // scheme://host (lowercase scheme & host)
	ExpectedPathPrefix string // normalized base path prefix (e.g. "" or "/v1")
}

// Validate checks that Clearance is complete for its mode.
func (c Clearance) Validate() error {
	if strings.TrimSpace(c.ExpectedOrigin) == "" {
		return fmt.Errorf("%w: expected_origin is required", ErrClearanceDenied)
	}
	if c.ReadOnly || c.Probe {
		return nil
	}
	if strings.TrimSpace(c.RunID) == "" || strings.TrimSpace(c.Owner) == "" || c.Generation <= 0 {
		return fmt.Errorf("%w: mutating dispatch requires active CAS claim (run_id, owner, generation > 0)", ErrClearanceDenied)
	}
	if !c.PolicyPassed {
		return fmt.Errorf("%w: policy gate not passed", ErrClearanceDenied)
	}
	if !c.GuardsPassed {
		return fmt.Errorf("%w: guard gate not passed", ErrClearanceDenied)
	}
	if !c.Approved {
		return fmt.Errorf("%w: approval gate not satisfied", ErrClearanceDenied)
	}
	return nil
}

// CheckURL verifies that rawURL matches Clearance.ExpectedOrigin and segment-aware
// Clearance.ExpectedPathPrefix.
func (c Clearance) CheckURL(u *url.URL) error {
	if u == nil {
		return fmt.Errorf("%w: nil request URL", ErrOriginMismatch)
	}
	expU, err := url.Parse(strings.TrimSpace(c.ExpectedOrigin))
	if err != nil || expU.Scheme == "" || expU.Host == "" {
		return fmt.Errorf("%w: invalid expected_origin %q", ErrOriginMismatch, c.ExpectedOrigin)
	}
	if u.User != nil || u.Opaque != "" {
		return fmt.Errorf("%w: userinfo or opaque URL rejected", ErrOriginMismatch)
	}
	if err := AmbiguousPath(u.Path); err != nil {
		return fmt.Errorf("%w: %v", ErrOriginMismatch, err)
	}
	if !strings.EqualFold(u.Scheme, expU.Scheme) || !strings.EqualFold(u.Host, expU.Host) {
		return fmt.Errorf("%w: request origin %s://%s does not match clearance %s://%s",
			ErrOriginMismatch, u.Scheme, u.Host, expU.Scheme, expU.Host)
	}
	if strings.EqualFold(u.Scheme, "http") && !config.LoopbackHost(u.Hostname()) {
		return fmt.Errorf("%w: refusing to send brokered credentials over plaintext http:// to non-loopback host %q", ErrOriginMismatch, u.Hostname())
	}
	prefix := strings.TrimRight(c.ExpectedPathPrefix, "/")
	if prefix != "" && prefix != "/" {
		reqPath := u.Path
		if reqPath == "" {
			reqPath = "/"
		}
		cleanReq := path.Clean(reqPath)
		if cleanReq != prefix && !strings.HasPrefix(cleanReq, prefix+"/") {
			return fmt.Errorf("%w: request path %q outside clearance prefix %q", ErrOriginMismatch, cleanReq, prefix)
		}
	}
	return nil
}

// ClearanceOriginFromBaseURL extracts normalized ExpectedOrigin and ExpectedPathPrefix
// from a target's configured BaseURL. If BaseURL contains a {{secret.<name>}}
// placeholder in its path, ExpectedPathPrefix stops before the placeholder segment
// so both templated and expanded URLs pass origin/path pinning.
func ClearanceOriginFromBaseURL(baseURL string) (origin, pathPrefix string, err error) {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", "", fmt.Errorf("invalid base_url %q", baseURL)
	}
	origin = strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
	rawP := u.Path
	if idx := strings.Index(rawP, "{{secret."); idx >= 0 {
		rawP = rawP[:idx]
	}
	p := strings.TrimRight(rawP, "/")
	if p != "" && p != "/" {
		pathPrefix = path.Clean(p)
	}
	return origin, pathPrefix, nil
}

// Injected tracks secrets injected into a single outbound request so upstream
// responses, logs, and error messages can be scrubbed of every representation.
type Injected struct {
	secrets []Secret
}

// Merge appends secrets from other into i (returning a non-nil *Injected).
func (i *Injected) Merge(other *Injected) *Injected {
	if i == nil {
		return other
	}
	if other == nil {
		return i
	}
	i.secrets = append(i.secrets, other.secrets...)
	return i
}

// Scrub replaces every injected secret value (raw, standard base64, URL-safe
// base64, query-escaped, and path-escaped) in data with its redaction marker.
func (i *Injected) Scrub(data []byte) []byte {
	if i == nil || len(i.secrets) == 0 || len(data) == 0 {
		return data
	}
	out := data
	for _, s := range i.secrets {
		if s.raw == "" {
			continue
		}
		marker := []byte(s.String())
		for _, variant := range secretVariants(s.raw) {
			if len(variant) > 0 && bytes.Contains(out, variant) {
				out = bytes.ReplaceAll(out, variant, marker)
			}
		}
	}
	return out
}

// ScrubString scrubs every injected secret from s.
func (i *Injected) ScrubString(s string) string {
	if i == nil || len(i.secrets) == 0 || s == "" {
		return s
	}
	return string(i.Scrub([]byte(s)))
}

func secretVariants(raw string) [][]byte {
	seen := make(map[string]bool, 6)
	var out [][]byte
	add := func(v string) {
		if v == "" || seen[v] {
			return
		}
		seen[v] = true
		out = append(out, []byte(v))
	}
	add(raw)
	add(base64.StdEncoding.EncodeToString([]byte(raw)))
	add(base64.RawStdEncoding.EncodeToString([]byte(raw)))
	add(base64.URLEncoding.EncodeToString([]byte(raw)))
	add(base64.RawURLEncoding.EncodeToString([]byte(raw)))
	add(url.QueryEscape(raw))
	add(url.PathEscape(raw))
	return out
}

// RefStatus is the safe operator-visible health status of a single SecretRef.
type RefStatus struct {
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Resolved bool   `json:"resolved"`
}

type vaultCacheEntry struct {
	val string
	exp time.Time
}

// Broker resolves SecretRefs inside seigo serve and injects them into outbound
// requests only when presented with a valid Clearance.
type Broker struct {
	httpClient *http.Client
	vaultAddr  func() string
	vaultToken func() string
	// vaultLoopbackHTTP allows http:// to a loopback IP address.
	vaultLoopbackHTTP func() bool
	vaultTTL          time.Duration
	now               func() time.Time

	mu    sync.Mutex
	cache map[string]vaultCacheEntry
}

// New returns a hardened Broker with redirects disabled on its Vault client.
func New() *Broker {
	return &Broker{
		httpClient: &http.Client{
			Timeout: defaultVaultTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		vaultAddr:         func() string { return strings.TrimSpace(os.Getenv("VAULT_ADDR")) },
		vaultToken:        func() string { return strings.TrimSpace(os.Getenv("VAULT_TOKEN")) },
		vaultLoopbackHTTP: func() bool { return os.Getenv(VaultLoopbackHTTPEnv) == "1" },
		vaultTTL:          defaultVaultTTL,
		now:               func() time.Time { return time.Now().UTC() },
		cache:             make(map[string]vaultCacheEntry),
	}
}

// Resolve resolves a single SecretRef into a Secret.
func (b *Broker) Resolve(ctx context.Context, ref config.SecretRef) (Secret, error) {
	name := strings.TrimSpace(ref.Name)
	prov := strings.ToLower(strings.TrimSpace(ref.Provider))
	switch prov {
	case "env":
		v := os.Getenv(strings.TrimSpace(ref.Ref))
		if v == "" {
			return Secret{}, fmt.Errorf("%w: env secret_ref %q (%s) is empty or unset", ErrSecretResolve, name, ref.Ref)
		}
		return Secret{name: name, raw: v}, nil
	case "file":
		v, err := resolveFileSecret(strings.TrimSpace(ref.Ref))
		if err != nil {
			return Secret{}, fmt.Errorf("%w: file secret_ref %q: %v", ErrSecretResolve, name, err)
		}
		return Secret{name: name, raw: v}, nil
	case "vault":
		v, err := b.resolveVaultSecret(ctx, strings.TrimSpace(ref.Ref))
		if err != nil {
			return Secret{}, fmt.Errorf("%w: vault secret_ref %q: %v", ErrSecretResolve, name, err)
		}
		return Secret{name: name, raw: v}, nil
	default:
		return Secret{}, fmt.Errorf("%w: unsupported provider %q for secret_ref %q", ErrSecretResolve, ref.Provider, name)
	}
}

func resolveFileSecret(p string) (string, error) {
	if p == "" {
		return "", errors.New("file path is empty")
	}
	linfo, err := os.Lstat(p)
	if err != nil {
		return "", err
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("symlinks are rejected for file secret_refs")
	}
	if !linfo.Mode().IsRegular() {
		return "", errors.New("secret file must be a regular file")
	}
	if linfo.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("secret file permissions %04o are group/world accessible (require 0600 or stricter)", linfo.Mode().Perm())
	}
	if linfo.Size() > maxSecretFileBytes {
		return "", fmt.Errorf("secret file size %d exceeds %d byte limit", linfo.Size(), maxSecretFileBytes)
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return "", err
	}
	val := strings.TrimRight(string(data), "\r\n")
	if val == "" {
		return "", errors.New("secret file is empty")
	}
	return val, nil
}

// VaultLoopbackHTTPEnv set to 1 allows a VAULT_ADDR with http:// on a loopback
// IP address, for a Vault dev server and for tests. It allows no other host.
const VaultLoopbackHTTPEnv = "SEIGO_VAULT_LOOPBACK_HTTP"

// vaultBase checks VAULT_ADDR before the Vault token is sent there. No error
// repeats the address: it may hold a password.
func vaultBase(addr string, loopbackHTTP bool) (string, error) {
	u, err := url.Parse(addr)
	if err != nil || u.Hostname() == "" || u.Opaque != "" {
		return "", errors.New("VAULT_ADDR is not an https:// address")
	}
	if u.User != nil || strings.ContainsAny(addr, "?#") {
		return "", errors.New("VAULT_ADDR must not have a user, a query or a fragment")
	}
	if u.Scheme != "https" {
		if u.Scheme != "http" || !config.LoopbackHost(u.Hostname()) {
			return "", errors.New("VAULT_ADDR must be https://, or the Vault token would travel in clear text")
		}
		if !loopbackHTTP {
			return "", errors.New("VAULT_ADDR must be https://; for a Vault dev server on a loopback IP address set " + VaultLoopbackHTTPEnv + "=1")
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

func (b *Broker) resolveVaultSecret(ctx context.Context, ref string) (string, error) {
	parts := strings.SplitN(ref, "#", 2)
	if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
		return "", fmt.Errorf("vault ref %q must have format <path>#<field>", ref)
	}
	secretPath := strings.TrimLeft(strings.TrimSpace(parts[0]), "/")
	field := strings.TrimSpace(parts[1])

	now := b.now()
	b.mu.Lock()
	if ent, ok := b.cache[ref]; ok && now.Before(ent.exp) {
		b.mu.Unlock()
		return ent.val, nil
	}
	b.mu.Unlock()

	addr, token := b.vaultAddr(), b.vaultToken()
	if addr == "" || token == "" {
		return "", errors.New("VAULT_ADDR and VAULT_TOKEN must be set in seigo serve environment")
	}
	addr, err := vaultBase(addr, b.vaultLoopbackHTTP())
	if err != nil {
		return "", err
	}
	reqURL := addr + "/v1/" + secretPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("X-Vault-Token", token)
	resp, err := b.httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("vault returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxSecretFileBytes))
	if err != nil {
		return "", err
	}
	var payload struct {
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", fmt.Errorf("decode vault response: %w", err)
	}
	// KV v2: data.data.<field>; fallback KV v1: data.<field>.
	var rawVal any
	if nested, ok := payload.Data["data"].(map[string]any); ok {
		rawVal = nested[field]
	} else {
		rawVal = payload.Data[field]
	}
	val, ok := rawVal.(string)
	if !ok || val == "" {
		return "", fmt.Errorf("vault field %q missing or empty", field)
	}
	b.mu.Lock()
	b.cache[ref] = vaultCacheEntry{val: val, exp: now.Add(b.vaultTTL)}
	b.mu.Unlock()
	return val, nil
}

// ExpandURL expands {{secret.<url_var>}} placeholders in a templated target or
// probe URL only after verifying Clearance and origin/path binding (Round 5 B1-M5).
func (b *Broker) ExpandURL(ctx context.Context, rawURL string, refs []config.SecretRef, clearance Clearance) (string, *Injected, error) {
	if len(refs) == 0 || !strings.Contains(rawURL, "{{secret.") {
		return rawURL, &Injected{}, nil
	}
	if err := clearance.Validate(); err != nil {
		return "", nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", nil, fmt.Errorf("%w: parse url: %v", ErrOriginMismatch, err)
	}
	if err := clearance.CheckURL(u); err != nil {
		return "", nil, err
	}
	expanded := rawURL
	inj := &Injected{}
	for _, ref := range refs {
		uv := strings.TrimSpace(ref.URLVar)
		if uv == "" {
			continue
		}
		if clearance.ReadOnly && !ref.InjectOnRead {
			continue
		}
		placeholder := "{{secret." + uv + "}}"
		if !strings.Contains(expanded, placeholder) {
			continue
		}
		sec, rErr := b.Resolve(ctx, ref)
		if rErr != nil {
			return "", nil, rErr
		}
		expanded = strings.ReplaceAll(expanded, placeholder, sec.raw)
		inj.secrets = append(inj.secrets, sec)
	}
	if strings.Contains(expanded, "{{secret.") {
		return "", nil, fmt.Errorf("%w: unresolved secret placeholder in URL", ErrSecretResolve)
	}
	// Re-check origin after expansion so a secret value cannot hijack host/scheme.
	u2, err := url.Parse(expanded)
	if err != nil {
		return "", nil, fmt.Errorf("%w: invalid expanded url", ErrOriginMismatch)
	}
	if err := clearance.CheckURL(u2); err != nil {
		return "", nil, err
	}
	return expanded, inj, nil
}

// Inject writes resolved SecretRef headers into req ONLY after validating
// Clearance and pinning req.URL to Clearance.ExpectedOrigin + ExpectedPathPrefix.
func (b *Broker) Inject(ctx context.Context, req *http.Request, refs []config.SecretRef, clearance Clearance) (*Injected, error) {
	if req == nil {
		return nil, fmt.Errorf("%w: nil request", ErrClearanceDenied)
	}
	if len(refs) == 0 {
		return &Injected{}, nil
	}
	if err := clearance.Validate(); err != nil {
		return nil, err
	}
	if err := clearance.CheckURL(req.URL); err != nil {
		return nil, err
	}
	inj := &Injected{}
	for _, ref := range refs {
		hdr := strings.TrimSpace(ref.Header)
		if hdr == "" {
			continue
		}
		if clearance.ReadOnly && !ref.InjectOnRead {
			continue
		}
		sec, err := b.Resolve(ctx, ref)
		if err != nil {
			return nil, err
		}
		format := ref.Format
		if strings.TrimSpace(format) == "" {
			format = "{{secret}}"
		}
		val := strings.ReplaceAll(format, "{{secret}}", sec.raw)
		req.Header.Set(hdr, val)
		inj.secrets = append(inj.secrets, sec)
	}
	return inj, nil
}

// HealthSummary reports only configured secret_ref names, providers, and whether
// each resolves cleanly — never any secret value.
func (b *Broker) HealthSummary(ctx context.Context, targets map[string]config.TargetConfig) map[string][]RefStatus {
	out := make(map[string][]RefStatus)
	for name, tgt := range targets {
		if len(tgt.SecretRefs) == 0 {
			continue
		}
		statuses := make([]RefStatus, 0, len(tgt.SecretRefs))
		for _, ref := range tgt.SecretRefs {
			_, err := b.Resolve(ctx, ref)
			statuses = append(statuses, RefStatus{
				Name:     ref.Name,
				Provider: ref.Provider,
				Resolved: err == nil,
			})
		}
		out[name] = statuses
	}
	return out
}

// ambiguousRunes are characters that some servers or proxies normalize into
// a dot or a slash (fullwidth and other lookalikes). Go does not normalize
// them, so Seigo's own prefix check would disagree with such a target.
var ambiguousRunes = []rune{'\uFF0E', '\uFF0F', '\u2215', '\u2044', '\u29F8', '\uFE52', '\u2024', '\uFF3C'}

// AmbiguousPath rejects a decoded URL path that a target could interpret
// differently from Seigo's segment-aware prefix check (T11, invariant I6):
// backslashes, a percent sign left after decoding (double encoding),
// control characters, lookalike dots and slashes, and dot segments hidden
// behind ";" path parameters (for example "..;"). The list is a deliberate
// denylist of known normalizations, not a proof that every target parses
// paths the same way as Go.
func AmbiguousPath(p string) error {
	for _, r := range p {
		switch {
		case r == '\\':
			return errors.New("backslash in path")
		case r == '%':
			return errors.New("percent sign remains after decoding (double encoding)")
		case r < 0x20 || r == 0x7f:
			return errors.New("control character in path")
		case slices.Contains(ambiguousRunes, r):
			return fmt.Errorf("lookalike separator %U in path", r)
		}
	}
	for _, seg := range strings.Split(p, "/") {
		base, _, hasParam := strings.Cut(seg, ";")
		if hasParam && (base == "." || base == "..") {
			return errors.New("dot segment hidden behind a path parameter")
		}
	}
	return nil
}
