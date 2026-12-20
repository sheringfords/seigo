package store

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// ErrReservedInput rejects caller-supplied inputs that use a key reserved for
// server-owned run metadata (Round 5 B1-C1).
var ErrReservedInput = errors.New("reserved input key")

// reservedInputPrefixes are namespaces only Seigo itself may write into a run's
// Inputs: proxy routing (_seigo_*, _http_*), guard provenance (_guard_*) and the
// stored request content type.
var reservedInputPrefixes = []string{"_seigo_", "_guard_", "_http_"}

// IsReservedInputKey reports whether k is server-owned run metadata.
func IsReservedInputKey(k string) bool {
	lk := strings.ToLower(strings.TrimSpace(k))
	if lk == "_content_type" {
		return true
	}
	for _, p := range reservedInputPrefixes {
		if strings.HasPrefix(lk, p) {
			return true
		}
	}
	return false
}

// ValidateCallerInputs fails closed when any caller-supplied (CLI, MCP, HTTP)
// input key is reserved. Server-owned metadata is only ever written by the
// proxy and guard code paths, never accepted from an agent.
func ValidateCallerInputs(inputs map[string]string) error {
	var bad []string
	for k := range inputs {
		if IsReservedInputKey(k) {
			bad = append(bad, k)
		}
	}
	if len(bad) == 0 {
		return nil
	}
	sort.Strings(bad)
	return fmt.Errorf("%w: %s (the _seigo_*, _guard_*, _http_* and _content_type namespaces are server-owned)", ErrReservedInput, strings.Join(bad, ", "))
}
