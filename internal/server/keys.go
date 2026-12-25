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
//
// The canonical key contains the principal; the legacy key does not. A legacy
// run of another principal is therefore not this caller's run: it is passed
// over, and not allowed to block the caller's own effect.
func (s *Server) resolveDerivedKey(ctx context.Context, tenantID string, p authPrincipal, canonical, legacy string) (string, error) {
	scopedCanon := scopedIdempotencyKey(tenantID, canonical)
	if _, err := s.store.GetRunByIdempotencyKey(ctx, scopedCanon); err == nil {
		return scopedCanon, nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return "", err
	}
	if legacy != "" && legacy != canonical {
		scopedLegacy := scopedIdempotencyKey(tenantID, legacy)
		if run, err := s.store.GetRunByIdempotencyKey(ctx, scopedLegacy); err == nil {
			// A run that was admitted without authentication may be this caller's:
			// find it, so that it is not sent a second time.
			if sub := run.Inputs["_seigo_submitter"]; !p.Enforced || sub == "" || sub == protocol.UnauthenticatedPrincipal || sub == p.Principal {
				return scopedLegacy, nil
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return "", err
		}
	}
	return scopedCanon, nil
}

// restDerivedKeyInput is the RFC-006 derived key input of a REST effect. form
// is the canonical form body, if the body is one.
func restDerivedKeyInput(p authPrincipal, targetName, method, opPath string, body []byte, form, stripeAccount string) (protocol.KeyInput, error) {
	var headers map[string]string
	if stripeAccount != "" {
		headers = map[string]string{"stripe-account": stripeAccount}
	}
	args, err := protocol.RESTRequestKeyArguments(body, form, headers)
	if err != nil {
		return protocol.KeyInput{}, err
	}
	return protocol.KeyInput{Principal: keyPrincipal(p), Target: targetName, Tool: method + " " + opPath, Arguments: args}, nil
}

// mcpDerivedKeyInput is the RFC-006 derived key input of an HTTP-MCP tool call.
func mcpDerivedKeyInput(p authPrincipal, targetName, tool string, args []byte) protocol.KeyInput {
	return protocol.KeyInput{Principal: keyPrincipal(p), Target: "mcp:" + targetName, Tool: tool, Arguments: args}
}
