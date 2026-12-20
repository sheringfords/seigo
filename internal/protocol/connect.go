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
	// Token is a literal bearer token to embed. When empty, the rendered
	// config references TokenEnvVar instead so no secret is written to disk.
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

// headers returns the static headers; tokenRef is substituted for the token
// when no literal token is configured.
func (c ConnectConfig) headers(tokenRef string) []header {
	tok := c.Token
	if tok == "" {
		tok = tokenRef
	}
	hs := []header{{"Authorization", "Bearer " + tok}, {HeaderProtocol, ProtocolVersion}}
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
			if c.Token == "" && h.name == "Authorization" {
				// Double quotes so the shell expands the env reference;
				// every other byte is from a quote-free validated alphabet.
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
		if c.Token == "" {
			fmt.Fprintf(&sb, "bearer_token_env_var = %s\n", tomlString(c.TokenEnvVar))
		}
		var kv []string
		for _, h := range c.headers("") {
			if h.name == "Authorization" && c.Token == "" {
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
		desc := map[string]any{
			"protocol":    ProtocolVersion,
			"transport":   "streamable-http",
			"server_name": c.ServerName,
			"endpoint":    endpoint,
			"headers":     headerMap(c.headers("${" + c.TokenEnvVar + "}")),
			"request_headers": []string{
				HeaderKey, HeaderIdempotencyKey, HeaderAgentID, HeaderParentRunID, HeaderTxID,
				HeaderSessionID, HeaderEpoch, HeaderBranchID, HeaderApprovalID, HeaderLease,
				HeaderResourceKey, HeaderExpectedVersion, HeaderLockTTLMs, HeaderTaintLabels,
			},
			"response_headers": []string{HeaderRunID, HeaderState, HeaderFenceWarning, HeaderDeduplicated, HeaderReconciled, HeaderTaintLabels},
			"upstream_headers": []string{HeaderFenceToken},
		}
		if c.Token == "" {
			desc["token_env_var"] = c.TokenEnvVar
		}
		return jsonOut(desc)
	}
}

// RenderHarnessConfig renders a zero-config remote harness shim for harness
// (claude, codex, cursor, mcp-http or generic) pointing at
// <serverURL>/mcp/<target>. An empty token renders a reference to the
// SEIGO_TOKEN environment variable instead of a literal secret.
func RenderHarnessConfig(harness, serverURL, target, token string) (string, error) {
	return Render(ConnectConfig{Harness: harness, ServerURL: serverURL, Target: target, Token: token})
}
