package server

import (
	"context"
	"errors"

	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// keyPrincipal is the principal a derived key is bound to: the
// authenticated principal, or protocol.UnauthenticatedPrincipal when auth is off.
func keyPrincipal(p authPrincipal) string {
	if p.Enforced && p.Principal != "" {
		return p.Principal
	}
	return protocol.UnauthenticatedPrincipal
}

// resolveDerivedKey picks the tenant-scoped idempotency key for a derived
// (no explicit key) admission across the v0.8 key upgrade.
//
// The v1 canonical key (protocol.CanonicalKey) is used for new runs. Runs
// admitted by earlier versions under the legacy key (identity.Fingerprint /
// identity.ForMCPTool) are still found: the canonical key is looked up
// first, then the legacy key, and the first that names an existing run
// wins, so a pre-upgrade UNCERTAIN run is reconciled rather than blindly
// replayed under a new key. A lookup error other than not-found fails
// closed.
func (s *Server) resolveDerivedKey(ctx context.Context, tenantID, canonical, legacy string) (string, error) {
	scopedCanon := scopedIdempotencyKey(tenantID, canonical)
	if _, err := s.store.GetRunByIdempotencyKey(ctx, scopedCanon); err == nil {
		return scopedCanon, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if legacy != "" && legacy != canonical {
		scopedLegacy := scopedIdempotencyKey(tenantID, legacy)
		if _, err := s.store.GetRunByIdempotencyKey(ctx, scopedLegacy); err == nil {
			return scopedLegacy, nil
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}
	return scopedCanon, nil
}

// restDerivedKeyInput is the RFC-006 derived key input of a REST effect.
func restDerivedKeyInput(p authPrincipal, targetName, method, opPath string, body []byte) (protocol.KeyInput, error) {
	args, err := protocol.RESTKeyArguments(body)
	if err != nil {
		return protocol.KeyInput{}, err
	}
	return protocol.KeyInput{Principal: keyPrincipal(p), Target: targetName, Tool: method + " " + opPath, Arguments: args}, nil
}

// mcpDerivedKeyInput is the RFC-006 derived key input of an HTTP-MCP tool call.
func mcpDerivedKeyInput(p authPrincipal, targetName, tool string, args []byte) protocol.KeyInput {
	return protocol.KeyInput{Principal: keyPrincipal(p), Target: "mcp:" + targetName, Tool: tool, Arguments: args}
}
