package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/sheringfords/seigo/internal/canonjson"
)

// MCPIdempotency says how a tool gets the key of a call. An MCP server does not look
// at HTTP headers, and one on stdio gets none, so the key has to be in the call itself.
type MCPIdempotency struct {
	// Key is the place of the key in a tools/call: arguments.<name> or _meta.<name>.
	Key string `yaml:"key,omitempty"`
	// Tools names another place for single tools.
	Tools map[string]string `yaml:"tools,omitempty"`
	// Supported is the word of the operator that the server applies a key only once.
	// seigo target verify-idempotency checks that.
	Supported bool `yaml:"supported"`
}

// KeyPlace is where in a tools/call the key goes.
type KeyPlace = canonjson.KeyPlace

var keyPlace = regexp.MustCompile(`^(arguments|_meta)\.([A-Za-z0-9_][A-Za-z0-9_./-]{0,127})$`)

// ParseKeyPlace reads arguments.<name> or _meta.<name>.
func ParseKeyPlace(s string) (KeyPlace, error) {
	m := keyPlace.FindStringSubmatch(s)
	if m == nil {
		return KeyPlace{}, fmt.Errorf("mcp_idempotency: %q is no place for a key: write arguments.<name> or _meta.<name>", s)
	}
	if strings.HasPrefix(m[2], "io.seigo/") {
		return KeyPlace{}, fmt.Errorf("mcp_idempotency: %q is a name of Seigo's own, which no server reads", s)
	}
	return KeyPlace{Member: m[1], Name: m[2]}, nil
}

// KeyPlaceFor returns where a call of tool carries its key. ok is false if the call
// carries none, or nobody said that the server looks at it.
func (t TargetConfig) KeyPlaceFor(tool string) (_ KeyPlace, ok bool) {
	m := t.MCPIdempotency
	if m == nil || !m.Supported {
		return KeyPlace{}, false
	}
	place := m.Key
	if own, found := m.Tools[tool]; found {
		place = own
	}
	p, err := ParseKeyPlace(place)
	return p, err == nil
}

// AtomicErrorsFor reports whether the operator declared that an error of the target
// means that it changed nothing. tool is empty for a REST request.
func (t TargetConfig) AtomicErrorsFor(tool string) bool {
	if own, ok := t.ToolAtomicErrors[tool]; ok && tool != "" {
		return own
	}
	return t.AtomicErrors
}

func (t TargetConfig) validateMCPIdempotency() error {
	if m := t.MCPIdempotency; m != nil {
		if t.Worker {
			return errors.New("a worker target has no mcp_idempotency: a worker gets the key with its claim")
		}
		if m.Key == "" && len(m.Tools) == 0 {
			return errors.New("mcp_idempotency needs key: arguments.<name> or _meta.<name>")
		}
		if !m.Supported {
			return errors.New("mcp_idempotency needs supported: true. Set it when the server applies a key only once, which seigo target verify-idempotency checks")
		}
		if m.Key != "" {
			if _, err := ParseKeyPlace(m.Key); err != nil {
				return err
			}
		}
		for _, tool := range sortedKeys(m.Tools) {
			if !t.AllowsTool(tool) || strings.TrimSpace(tool) == "" {
				return fmt.Errorf("mcp_idempotency.tools names the tool %q, which may not be called", tool)
			}
			if _, err := ParseKeyPlace(m.Tools[tool]); err != nil {
				return err
			}
		}
	}
	for _, tool := range sortedKeys(t.ToolAtomicErrors) {
		if strings.TrimSpace(tool) == "" || !t.AllowsTool(tool) {
			return fmt.Errorf("tool_atomic_errors names the tool %q, which may not be called", tool)
		}
	}
	if t.Worker && (t.AtomicErrors || len(t.ToolAtomicErrors) > 0) {
		return errors.New("a worker target has no atomic_errors: a worker says itself what became of its effect")
	}
	if t.Worker {
		return nil
	}
	// Every tool that counts as idempotent has to get its key.
	const how = "effect idempotent needs the key inside the tools/call, because an MCP server does not see an Idempotency-Key header: " +
		"set mcp_idempotency with key: arguments.<name> or _meta.<name> and supported: true, or use another effect"
	for _, tool := range sortedKeys(t.ToolEffects) {
		if _, ok := t.KeyPlaceFor(tool); normalizeEffect(t.ToolEffects[tool]) == EffectIdempotent && !ok {
			return fmt.Errorf("tool %q: %s", tool, how)
		}
	}
	if normalizeEffect(t.Effect) != EffectIdempotent || !t.ServesMCP() {
		return nil
	}
	if t.AllowTools == nil {
		if m := t.MCPIdempotency; m == nil || m.Key == "" {
			return errors.New(how + ". A target that is not an MCP server says allow_tools: []")
		}
		return nil
	}
	for _, tool := range slices.Sorted(slices.Values(t.AllowTools)) {
		if _, own := t.ToolEffects[tool]; own {
			continue
		}
		if _, ok := t.KeyPlaceFor(tool); !ok {
			return fmt.Errorf("tool %q: %s", tool, how)
		}
	}
	return nil
}
