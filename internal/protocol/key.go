package protocol

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/url"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/canonjson"
	"github.com/sheringfords/seigo/internal/identity"
)

// Canonical idempotency key prefixes.
const (
	// KeyPrefixDerived marks a v1 key derived from (principal, target, tool,
	// JCS(arguments)).
	KeyPrefixDerived = "sk1_"
	// KeyPrefixExplicit marks a v1 key derived from an agent-supplied
	// explicit key, namespaced by (principal, target).
	KeyPrefixExplicit = "sk1x_"
)

// UnauthenticatedPrincipal is the principal of derived keys when callers are
// not authenticated.
const UnauthenticatedPrincipal = "local-unauthenticated"

var (
	// ErrInvalidKeyInput is returned when a key cannot be derived.
	ErrInvalidKeyInput = errors.New("protocol: invalid idempotency key input")
	// ErrDuplicateQueryParam is returned for URLs that repeat a query
	// parameter (servers disagree on which occurrence wins).
	ErrDuplicateQueryParam = errors.New("protocol: duplicate query parameter")
)

// KeyInput is everything needed to derive the idempotency key of one effect.
//
// Principal must be the authenticated principal (never an agent-supplied
// header). ExplicitKey is the value of X-Seigo-Key / Idempotency-Key (the two
// must agree; ParseRequestHeaders enforces that). ResourceKey is accepted for
// convenience but deliberately excluded from every key: it is an optional,
// agent-supplied header, and a retry that omits it must not mint a new run.
type KeyInput struct {
	Principal   string
	Target      string
	Tool        string
	Arguments   json.RawMessage
	ExplicitKey string
	ResourceKey string // ignored by design
	// Occurrence numbers identical derived calls that are separate intents
	// (see MetaOccurrence). 0 and 1 are the first, whose key does not mention it.
	Occurrence int
	// LegacyScope is the pre-v1 MCP server scope used by
	// identity.ForMCPTool (defaults to Target).
	LegacyScope string
	// ActionInputs, when non-nil, marks a CLI/engine Action whose legacy key
	// is identity.ForAction(Tool, ActionInputs).
	ActionInputs map[string]string
}

func keyHash(v map[string]any) (string, error) {
	canon, err := JCSValue(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("seigo.key.v1\x00"), canon...))
	return hex.EncodeToString(sum[:]), nil
}

// stripMeta removes the top-level MCP "_meta" member from tool arguments:
// it is transport metadata chosen by the agent, not part of the effect.
func stripMeta(args json.RawMessage) (any, error) {
	trimmed := bytes.TrimSpace(args)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	v, err := canonjson.ParseStrict(trimmed)
	if err != nil {
		return nil, err
	}
	if m, ok := v.(map[string]any); ok {
		delete(m, "_meta")
	}
	return v, nil
}

// CanonicalKey derives the v1 idempotency key.
//
// With an explicit key: sk1x_ + SHA-256(JCS{principal, target, key}), so two
// principals (or targets) choosing the same key never collide and an agent
// cannot address another principal's run. Without one: sk1_ +
// SHA-256(JCS{principal, target, tool, arguments}), where JCS makes 1, 1.0
// and 1e0 (and key order, whitespace, escapes) equivalent.
func CanonicalKey(in KeyInput) (string, error) {
	p, t := strings.TrimSpace(in.Principal), strings.TrimSpace(in.Target)
	if p == "" || t == "" {
		return "", fmt.Errorf("%w: principal and target are required", ErrInvalidKeyInput)
	}
	if k := strings.TrimSpace(in.ExplicitKey); k != "" {
		h, err := keyHash(map[string]any{"v": 1, "kind": "explicit", "principal": p, "target": t, "key": k})
		if err != nil {
			return "", err
		}
		return KeyPrefixExplicit + h, nil
	}
	tool := strings.TrimSpace(in.Tool)
	if tool == "" {
		return "", fmt.Errorf("%w: tool is required for a derived key", ErrInvalidKeyInput)
	}
	args, err := stripMeta(in.Arguments)
	if err != nil {
		return "", fmt.Errorf("%w: arguments: %v", ErrInvalidKeyInput, err)
	}
	v := map[string]any{"v": 1, "kind": "derived", "principal": p, "target": t, "tool": tool, "arguments": args}
	if in.Occurrence > 1 {
		v["occ"] = in.Occurrence
	}
	h, err := keyHash(v)
	if err != nil {
		return "", err
	}
	return KeyPrefixDerived + h, nil
}

// LegacyKeys returns the pre-v1 keys the same effect would have been stored
// under, most specific first: the raw explicit key (v0 stored X-Seigo-Key
// verbatim), then identity.ForAction / identity.ForMCPTool.
func LegacyKeys(in KeyInput) ([]string, error) {
	if in.Occurrence > 1 {
		return nil, nil // those versions had none
	}
	var out []string
	if k := strings.TrimSpace(in.ExplicitKey); k != "" {
		out = append(out, k)
	}
	if in.ActionInputs != nil {
		k, err := identity.ForAction(in.Tool, in.ActionInputs)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	} else if strings.TrimSpace(in.Tool) != "" {
		scope := in.LegacyScope
		if strings.TrimSpace(scope) == "" {
			scope = in.Target
		}
		k, err := identity.ForMCPTool(scope, in.Tool, in.Arguments)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return slices.Compact(out), nil
}

// KeyResolution is the outcome of ResolveKey.
type KeyResolution struct {
	// Key is the key to use for the run (an existing legacy key if one was
	// found, otherwise the v1 canonical key).
	Key string
	// Canonical is the v1 canonical key.
	Canonical string
	// Legacy reports that Key is a pre-v1 key of an existing run.
	Legacy bool
	// Existing reports that a run already exists under Key.
	Existing bool
}

// ResolveKey finds the key an effect must use across a key-format upgrade.
// It looks up the v1 canonical key first, then each legacy key; the first
// that names an existing run wins, so an in-flight UNCERTAIN run created
// before the upgrade is found (and reconciled) instead of being blindly
// replayed under a new key. Lookup errors fail closed (no key is returned).
func ResolveKey(ctx context.Context, in KeyInput, exists func(ctx context.Context, key string) (bool, error)) (KeyResolution, error) {
	canonical, err := CanonicalKey(in)
	if err != nil {
		return KeyResolution{}, err
	}
	ok, err := exists(ctx, canonical)
	if err != nil {
		return KeyResolution{}, fmt.Errorf("protocol: key lookup failed (refusing to mint a new run): %w", err)
	}
	if ok {
		return KeyResolution{Key: canonical, Canonical: canonical, Existing: true}, nil
	}
	legacy, err := LegacyKeys(in)
	if err != nil {
		return KeyResolution{}, err
	}
	for _, k := range legacy {
		ok, err := exists(ctx, k)
		if err != nil {
			return KeyResolution{}, fmt.Errorf("protocol: legacy key lookup failed (refusing to mint a new run): %w", err)
		}
		if ok {
			return KeyResolution{Key: k, Canonical: canonical, Legacy: true, Existing: true}, nil
		}
	}
	return KeyResolution{Key: canonical, Canonical: canonical}, nil
}

// DownstreamIdempotencyKey derives the Idempotency-Key Seigo sends to the
// target from the namespaced canonical key, so the target never sees (and an
// agent cannot choose) the raw key, and two principals' identical explicit
// keys never collide downstream.
func DownstreamIdempotencyKey(canonical string) string {
	sum := sha256.Sum256([]byte("seigo.downstream.v1\x00" + canonical))
	return "seigo-" + hex.EncodeToString(sum[:20])
}

// HTTPDescriptor builds the canonical descriptor of an HTTP effect for
// DescriptorHash: upper-cased method, lower-cased scheme and host, path,
// query parameters sorted (duplicate names rejected), the normalized
// Content-Type (lower-cased media type, sorted parameters), and the body —
// its JCS form when the media type is JSON, else its SHA-256.
func HTTPDescriptor(method, rawURL, contentType string, body []byte) (map[string]any, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("%w: descriptor URL %q must be absolute", ErrInvalidKeyInput, rawURL)
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: query: %v", ErrInvalidKeyInput, err)
	}
	query := make(map[string]any, len(q))
	for k, vs := range q {
		if len(vs) != 1 {
			return nil, fmt.Errorf("%w: %q appears %d times", ErrDuplicateQueryParam, k, len(vs))
		}
		query[k] = vs[0]
	}
	ct := ""
	isJSON := false
	if strings.TrimSpace(contentType) != "" {
		mt, params, err := mime.ParseMediaType(contentType)
		if err != nil {
			return nil, fmt.Errorf("%w: content-type: %v", ErrInvalidKeyInput, err)
		}
		ct = mime.FormatMediaType(strings.ToLower(mt), params) // params are emitted sorted
		isJSON = mt == "application/json" || strings.HasSuffix(mt, "+json")
	}
	d := map[string]any{
		"method":       strings.ToUpper(strings.TrimSpace(method)),
		"scheme":       strings.ToLower(u.Scheme),
		"host":         strings.ToLower(u.Host),
		"path":         u.EscapedPath(),
		"query":        query,
		"content_type": ct,
	}
	if isJSON && len(bytes.TrimSpace(body)) > 0 {
		canon, err := JCS(body)
		if err != nil {
			return nil, err
		}
		d["body"] = json.RawMessage(canon)
	} else {
		sum := sha256.Sum256(body)
		d["body_sha256"] = hex.EncodeToString(sum[:])
	}
	return d, nil
}

// RESTKeyArguments is the arguments value of a derived key for a REST
// effect (RFC-006): {"body": <body>} when the body is profile JSON, else
// {"body_sha256": <hex SHA-256 of the raw body>} (an empty body included).
// Wrapping keeps a top-level "_meta" member of a REST body in the key, since
// only MCP arguments carry transport metadata there.
func RESTKeyArguments(body []byte) (json.RawMessage, error) {
	return RESTRequestKeyArguments(body, "", nil)
}

// RESTRequestKeyArguments is RESTKeyArguments for a request with more to it.
// form is the canonical (sorted) encoding of a form body, which takes the place
// of the body: {"form": <form>}. headers are the forwarded headers that decide
// whom the effect is for; without any, the arguments do not mention them.
func RESTRequestKeyArguments(body []byte, form string, headers map[string]string) (json.RawMessage, error) {
	args := map[string]any{}
	if len(headers) > 0 {
		args["headers"] = headers
	}
	if form != "" {
		args["form"] = form
		return JCSValue(args)
	}
	if trimmed := bytes.TrimSpace(body); len(trimmed) > 0 {
		if v, err := canonjson.ParseStrict(trimmed); err == nil {
			args["body"] = v
			return JCSValue(args)
		}
	}
	sum := sha256.Sum256(body)
	args["body_sha256"] = hex.EncodeToString(sum[:])
	return JCSValue(args)
}
