package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Supported harness names for RenderHarnessConfig.
const (
	HarnessClaude  = "claude"
	HarnessCodex   = "codex"
	HarnessCursor  = "cursor"
	HarnessMCPHTTP = "mcp-http"
	HarnessGeneric = "generic"
)

// SupportedHarnesses lists every harness RenderHarnessConfig can target.
var SupportedHarnesses = []string{HarnessClaude, HarnessCodex, HarnessCursor, HarnessMCPHTTP, HarnessGeneric}

// DefaultTokenEnvVar is the environment variable referenced when no literal
// token is supplied.
const DefaultTokenEnvVar = "SEIGO_TOKEN"

// ErrInvalidConnect is returned for unusable connection parameters.
var ErrInvalidConnect = errors.New("protocol: invalid connect config")

var (
	nameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$`)
	envRe     = regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,63}$`)
	tokenRe   = regexp.MustCompile(`^[A-Za-z0-9._~+/-]+=*$`) // RFC 6750 b64token
	agentIDRe = regexp.MustCompile(`^[A-Za-z0-9._:@/-]{1,128}$`)
)

// ConnectConfig describes how a remote agent harness reaches a Seigo
// server's Streamable-HTTP MCP proxy at <ServerURL>/mcp/<Target>.
type ConnectConfig struct {
	Harness   string
	ServerURL string
	Target    string
	// Token is a bearer token. It is validated and used by ConnectClient,
	// but Render never prints it: rendered configs always reference
	// TokenEnvVar, so no secret reaches stdout, shell history or disk.
	Token string
	// TokenEnvVar defaults to DefaultTokenEnvVar.
	TokenEnvVar string
	// ServerName is the MCP server name registered in the harness; it
	// defaults to "seigo-<target>".
	ServerName string
	// AgentID optionally pins X-Seigo-Agent-Id (ignored by servers that bind
	// identity from the bearer token).
	AgentID string
	// AllowInsecureHTTP permits http:// to non-loopback hosts. Without it,
	// plain HTTP is accepted only for localhost / loopback addresses.
	AllowInsecureHTTP bool
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c ConnectConfig) normalized() (ConnectConfig, error) {
	c.Harness = strings.ToLower(strings.TrimSpace(c.Harness))
	if !slices.Contains(SupportedHarnesses, c.Harness) {
		return c, fmt.Errorf("%w: unknown harness %q (expected one of %s)", ErrInvalidConnect, c.Harness, strings.Join(SupportedHarnesses, ", "))
	}
	c.Target = strings.TrimSpace(c.Target)
	if !nameRe.MatchString(c.Target) {
		return c, fmt.Errorf("%w: target %q must match %s", ErrInvalidConnect, c.Target, nameRe)
	}
	if c.ServerName == "" {
		c.ServerName = "seigo-" + c.Target
	}
	if !nameRe.MatchString(c.ServerName) {
		return c, fmt.Errorf("%w: server name %q must match %s", ErrInvalidConnect, c.ServerName, nameRe)
	}
	if c.TokenEnvVar == "" {
		c.TokenEnvVar = DefaultTokenEnvVar
	}
	if !envRe.MatchString(c.TokenEnvVar) {
		return c, fmt.Errorf("%w: token env var %q must match %s", ErrInvalidConnect, c.TokenEnvVar, envRe)
	}
	if c.Token != "" && (!tokenRe.MatchString(c.Token) || len(c.Token) > 4096) {
		return c, fmt.Errorf("%w: token contains characters outside the RFC 6750 b64token alphabet", ErrInvalidConnect)
	}
	if c.AgentID != "" && !agentIDRe.MatchString(c.AgentID) {
		return c, fmt.Errorf("%w: agent id %q must match %s", ErrInvalidConnect, c.AgentID, agentIDRe)
	}
	return c, nil
}

// Endpoint validates the server URL and returns the MCP endpoint URL.
func (c ConnectConfig) Endpoint() (string, error) {
	raw := strings.TrimSpace(c.ServerURL)
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("%w: server URL %q must be an absolute http(s) URL", ErrInvalidConnect, raw)
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !c.AllowInsecureHTTP && !isLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("%w: refusing to send a bearer token over plain http to %q (use https or AllowInsecureHTTP)", ErrInvalidConnect, u.Hostname())
		}
	default:
		return "", fmt.Errorf("%w: server URL scheme %q must be http or https", ErrInvalidConnect, u.Scheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: server URL must not embed credentials", ErrInvalidConnect)
	}
	if u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", fmt.Errorf("%w: server URL must not have a query or fragment", ErrInvalidConnect)
	}
	if strings.ContainsAny(u.Path, `"'\$`+"`") {
		return "", fmt.Errorf("%w: server URL path contains quoting characters", ErrInvalidConnect)
	}
	target := strings.TrimSpace(c.Target)
	if !nameRe.MatchString(target) {
		return "", fmt.Errorf("%w: target %q must match %s", ErrInvalidConnect, target, nameRe)
	}
	base := url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimRight(u.Path, "/") + "/mcp/" + target}
	return base.String(), nil
}

// header is one rendered HTTP header.
type header struct{ name, value string }

// headers returns the static headers with tokenRef (an environment-variable
// reference in the harness's syntax) in place of the token.
func (c ConnectConfig) headers(tokenRef string) []header {
	hs := []header{{"Authorization", "Bearer " + tokenRef}, {HeaderProtocol, ProtocolVersion}}
	if c.AgentID != "" {
		hs = append(hs, header{HeaderAgentID, c.AgentID})
	}
	return hs
}

func headerMap(hs []header) map[string]string {
	m := make(map[string]string, len(hs))
	for _, h := range hs {
		m[h.name] = h.value
	}
	return m
}

func jsonOut(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func tomlString(s string) string {
	b, _ := json.Marshal(s) // JSON string escapes are valid TOML basic-string escapes
	return string(b)
}

func shellSingle(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// Render produces the harness-specific configuration for c.
//
//   - claude:   a `claude mcp add --transport http ...` command line
//   - codex:    a ~/.codex/config.toml [mcp_servers.<name>] table
//   - cursor:   a .cursor/mcp.json document
//   - mcp-http: a generic .mcp.json Streamable-HTTP server entry
//   - generic:  a JSON descriptor of the Seigo Effect Wire Protocol endpoint
//
// Output is deterministic for a given config.
func Render(c ConnectConfig) (string, error) {
	c, err := c.normalized()
	if err != nil {
		return "", err
	}
	endpoint, err := c.Endpoint()
	if err != nil {
		return "", err
	}
	switch c.Harness {
	case HarnessClaude:
		parts := []string{"claude", "mcp", "add", "--transport", "http", c.ServerName, shellSingle(endpoint)}
		for _, h := range c.headers("${" + c.TokenEnvVar + "}") {
			line := h.name + ": " + h.value
			if h.name == "Authorization" {
				// Double quotes so the shell expands the env reference; every
				// byte is from a quote-free validated alphabet.
				parts = append(parts, "--header", `"`+line+`"`)
				continue
			}
			parts = append(parts, "--header", shellSingle(line))
		}
		return strings.Join(parts, " ") + "\n", nil

	case HarnessCodex:
		var sb strings.Builder
		fmt.Fprintf(&sb, "[mcp_servers.%s]\n", c.ServerName)
		fmt.Fprintf(&sb, "url = %s\n", tomlString(endpoint))
		fmt.Fprintf(&sb, "bearer_token_env_var = %s\n", tomlString(c.TokenEnvVar))
		var kv []string
		for _, h := range c.headers("") {
			if h.name == "Authorization" {
				continue
			}
			kv = append(kv, fmt.Sprintf("%s = %s", tomlString(h.name), tomlString(h.value)))
		}
		fmt.Fprintf(&sb, "http_headers = { %s }\n", strings.Join(kv, ", "))
		return sb.String(), nil

	case HarnessCursor:
		return jsonOut(map[string]any{"mcpServers": map[string]any{c.ServerName: map[string]any{
			"url":     endpoint,
			"headers": headerMap(c.headers("${env:" + c.TokenEnvVar + "}")),
		}}})

	case HarnessMCPHTTP:
		return jsonOut(map[string]any{"mcpServers": map[string]any{c.ServerName: map[string]any{
			"type":    "http",
			"url":     endpoint,
			"headers": headerMap(c.headers("${" + c.TokenEnvVar + "}")),
		}}})

	default: // HarnessGeneric
		return jsonOut(map[string]any{
			"protocol":      ProtocolVersion,
			"transport":     "streamable-http",
			"server_name":   c.ServerName,
			"endpoint":      endpoint,
			"token_env_var": c.TokenEnvVar,
			"headers":       headerMap(c.headers("${" + c.TokenEnvVar + "}")),
			"request_headers": []string{
				HeaderKey, HeaderIdempotencyKey, HeaderAgentID, HeaderParentRunID, HeaderTxID,
				HeaderSessionID, HeaderEpoch, HeaderBranchID, HeaderApprovalID, HeaderLease,
				HeaderResourceKey, HeaderExpectedVersion, HeaderLockTTLMs, HeaderTaintLabels, HeaderForkToken,
			},
			"response_headers":  []string{HeaderRunID, HeaderState, HeaderFenceWarning, HeaderSettlementWarning, HeaderDeduplicated, HeaderDuplicateOf, HeaderReconciled, HeaderTaintLabels},
			"upstream_headers":  []string{HeaderFenceToken, HeaderRunID, HeaderDispatchOwner, HeaderDispatchGeneration},
			"upstream_opt_in":   "fence_token_header sends the first, heartbeat_timeout the others; without them a target gets no X-Seigo-* header",
			"preserved_headers": MCPTransportHeaders,
			"key_precedence":    "X-Seigo-Key and Idempotency-Key are aliases; if both are sent they must be identical. Seigo namespaces the key by (principal, target) and sends a derived Idempotency-Key downstream.",
		})
	}
}

// RenderHarnessConfig renders a zero-config remote harness shim for harness
// (claude, codex, cursor, mcp-http or generic) pointing at
// <serverURL>/mcp/<target>. The output always references the SEIGO_TOKEN
// environment variable; a supplied token is validated but never printed.
func RenderHarnessConfig(harness, serverURL, target, token string) (string, error) {
	return Render(ConnectConfig{Harness: harness, ServerURL: serverURL, Target: target, Token: token})
}
