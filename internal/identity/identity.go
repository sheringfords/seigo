package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/sheringfords/seigo/internal/proof"
)

// Prefix identifies an automatically derived canonical operation fingerprint.
const Prefix = "op:"

// Fingerprint computes a deterministic SHA-256 operation identity from
// (server_scope, tool_name, canonical_sorted_json(arguments)).
//
// Two invocations with equivalent JSON arguments (regardless of key ordering,
// whitespace, or caller-chosen idempotency keys) produce the exact same key.
func Fingerprint(scope, tool string, args any) (string, error) {
	normArgs, err := normalizeArgs(args)
	if err != nil {
		return "", fmt.Errorf("normalize arguments: %w", err)
	}
	payload := map[string]any{
		"scope":     strings.TrimSpace(scope),
		"tool":      strings.TrimSpace(tool),
		"arguments": normArgs,
	}
	canon, err := proof.CanonicalJSON(payload)
	if err != nil {
		return "", fmt.Errorf("canonicalize operation identity: %w", err)
	}
	sum := sha256.Sum256(canon)
	return Prefix + hex.EncodeToString(sum[:]), nil
}

// CanonicalArgsJSON returns compact, lexicographically sorted UTF-8 JSON for args.
func CanonicalArgsJSON(args any) ([]byte, error) {
	normArgs, err := normalizeArgs(args)
	if err != nil {
		return nil, err
	}
	return proof.CanonicalJSON(normArgs)
}

// ForAction derives a canonical operation key for a CLI/engine Action when
// the caller omits an explicit --key.
func ForAction(actionName string, inputs map[string]string) (string, error) {
	if inputs == nil {
		inputs = map[string]string{}
	}
	return Fingerprint("action", actionName, inputs)
}

// InScope is the key of the same action in a later time scope. The key of the first scope
// is ForAction's.
func InScope(key string, scope int) string {
	if scope <= 1 {
		return key
	}
	return fmt.Sprintf("%s:%d", key, scope)
}

// ForMCPTool derives a canonical operation key for a proxied MCP tools/call.
func ForMCPTool(serverScope, toolName string, rawArgs json.RawMessage) (string, error) {
	scope := strings.TrimSpace(serverScope)
	if scope == "" {
		scope = "default"
	}
	return Fingerprint("mcp:"+scope, toolName, rawArgs)
}

func normalizeArgs(args any) (any, error) {
	switch v := args.(type) {
	case nil:
		return map[string]any{}, nil
	case json.RawMessage:
		return decodeRaw(v)
	case []byte:
		return decodeRaw(v)
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" || trimmed == "null" {
			return map[string]any{}, nil
		}
		if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
			return decodeRaw([]byte(trimmed))
		}
		return v, nil
	case map[string]string:
		if len(v) == 0 {
			return map[string]any{}, nil
		}
		out := make(map[string]any, len(v))
		for k, val := range v {
			out[k] = val
		}
		return out, nil
	default:
		raw, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		return decodeRaw(raw)
	}
}

func decodeRaw(raw []byte) (any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	if _, trailingErr := dec.Token(); !errors.Is(trailingErr, io.EOF) {
		return nil, errors.New("trailing data after JSON value")
	}
	if generic == nil {
		return map[string]any{}, nil
	}
	return generic, nil
}
