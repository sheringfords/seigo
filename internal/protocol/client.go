package protocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/canonjson"
)

var (
	// ErrRedirectRefused is returned when the Seigo server (or anything in
	// between) answers with a redirect: following it could forward the
	// bearer token to another origin.
	ErrRedirectRefused = errors.New("protocol: refusing to follow redirect")
	// ErrInsecureTransport is returned for a request that would carry the
	// bearer token over plain HTTP to a non-loopback host.
	ErrInsecureTransport = errors.New("protocol: refusing plain-HTTP request off loopback")
	// ErrNoToken is returned when no bearer token is configured.
	ErrNoToken = errors.New("protocol: no bearer token configured")
)

// ConnectClient is the client side of `seigo connect`: it forwards a
// harness's MCP JSON-RPC messages to <server>/mcp/<target>.
//
// It never follows redirects, refuses plain HTTP off loopback on every
// request, strips agent-supplied `_meta` "seigo/..." identity keys (identity
// is derived server-side from the bearer token), preserves the MCP
// Streamable-HTTP headers, and never exposes the token in its String form,
// errors or rendered output. Fork tokens are passed through opaquely; the
// client never mints them.
type ConnectClient struct {
	cfg      ConnectConfig
	endpoint string
	token    string
	http     *http.Client
}

type guardedTransport struct {
	base          http.RoundTripper
	allowInsecure bool
}

func (g guardedTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" && !(g.allowInsecure && req.URL.Scheme == "http") {
		if req.URL.Scheme != "http" || !isLoopbackHost(req.URL.Hostname()) {
			return nil, fmt.Errorf("%w: %s://%s", ErrInsecureTransport, req.URL.Scheme, req.URL.Host)
		}
	}
	return g.base.RoundTrip(req)
}

// NewConnectClient builds a client. The token is cfg.Token or, if empty, the
// value of cfg.TokenEnvVar (default SEIGO_TOKEN). base may be nil.
func NewConnectClient(cfg ConnectConfig, base http.RoundTripper) (*ConnectClient, error) {
	if cfg.Harness == "" {
		cfg.Harness = HarnessGeneric
	}
	n, err := cfg.normalized()
	if err != nil {
		return nil, err
	}
	endpoint, err := n.Endpoint()
	if err != nil {
		return nil, err
	}
	tok := n.Token
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv(n.TokenEnvVar))
		if tok != "" && !tokenRe.MatchString(tok) {
			return nil, fmt.Errorf("%w: $%s contains characters outside the RFC 6750 b64token alphabet", ErrInvalidConnect, n.TokenEnvVar)
		}
	}
	if tok == "" {
		return nil, fmt.Errorf("%w (set $%s)", ErrNoToken, n.TokenEnvVar)
	}
	if base == nil {
		base = http.DefaultTransport
	}
	return &ConnectClient{
		cfg:      n,
		endpoint: endpoint,
		token:    tok,
		http: &http.Client{
			Transport:     guardedTransport{base: base, allowInsecure: n.AllowInsecureHTTP},
			CheckRedirect: func(*http.Request, []*http.Request) error { return ErrRedirectRefused },
		},
	}, nil
}

// Endpoint returns the MCP endpoint URL.
func (c *ConnectClient) Endpoint() string { return c.endpoint }

// String renders the client without its token.
func (c *ConnectClient) String() string {
	return fmt.Sprintf("ConnectClient{endpoint=%s, token=[REDACTED]}", c.endpoint)
}

// GoString keeps %#v from printing the token.
func (c *ConnectClient) GoString() string { return c.String() }

// Send forwards one MCP JSON-RPC message (or batch) to the server. Only the
// MCP transport headers are copied from inbound; Authorization, X-Seigo-*
// and every other inbound header are dropped.
func (c *ConnectClient) Send(ctx context.Context, body []byte, inbound http.Header) (*http.Response, error) {
	clean, _, err := StripSeigoMeta(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint, bytes.NewReader(clean))
	if err != nil {
		return nil, err
	}
	if inbound != nil {
		CopyMCPHeaders(req.Header, inbound)
		if fk := inbound.Get(HeaderForkToken); fk != "" {
			if err := checkValue(HeaderForkToken, fk); err != nil {
				return nil, err
			}
			req.Header.Set(HeaderForkToken, fk) // opaque, server-issued
		}
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set(HeaderProtocol, ProtocolVersion)
	if c.cfg.AgentID != "" {
		req.Header.Set(HeaderAgentID, c.cfg.AgentID)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			// url.Error carries only method, URL and cause (never headers);
			// unwrap to keep error text minimal and token-free.
			return nil, fmt.Errorf("protocol: %s %s: %w", ue.Op, c.endpoint, ue.Err)
		}
		return nil, err
	}
	return resp, nil
}

// isSeigoMetaKey matches "_meta" keys in a Seigo namespace: "seigo/..." or a
// reverse-DNS prefix ending in ".seigo/..." (case-insensitive).
func isSeigoMetaKey(k string) bool {
	prefix, _, ok := strings.Cut(strings.ToLower(k), "/")
	return ok && (prefix == "seigo" || strings.HasSuffix(prefix, ".seigo"))
}

func stripMetaObject(m map[string]any, path string, removed *[]string, keep ...string) {
	meta, ok := m["_meta"].(map[string]any)
	if !ok {
		return
	}
	for k := range meta {
		if isSeigoMetaKey(k) && !slices.Contains(keep, k) {
			delete(meta, k)
			*removed = append(*removed, path+"._meta."+k)
		}
	}
}

// StripSeigoMeta removes agent-supplied Seigo identity keys from MCP
// JSON-RPC `_meta` objects (params._meta and params.arguments._meta) in a
// message or batch. MetaOccurrence and MetaIntentKey in params._meta stay: they say
// which intent of the caller it is, and not who the caller is. Input is parsed strictly
// (duplicate keys rejected). If nothing is removed the original bytes are returned unchanged.
func StripSeigoMeta(body []byte) ([]byte, []string, error) {
	v, err := canonjson.ParseStrict(bytes.TrimSpace(body))
	if err != nil {
		return nil, nil, err
	}
	var removed []string
	visit := func(msg any, path string) {
		obj, ok := msg.(map[string]any)
		if !ok {
			return
		}
		params, ok := obj["params"].(map[string]any)
		if !ok {
			return
		}
		stripMetaObject(params, path+"params", &removed, MetaOccurrence, MetaIntentKey)
		if args, ok := params["arguments"].(map[string]any); ok {
			stripMetaObject(args, path+"params.arguments", &removed)
		}
	}
	switch x := v.(type) {
	case []any:
		for i, m := range x {
			visit(m, fmt.Sprintf("[%d].", i))
		}
	default:
		visit(x, "")
	}
	if len(removed) == 0 {
		return body, nil, nil
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), removed, nil
}
