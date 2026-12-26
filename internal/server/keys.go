package server

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/store"
)

// keyPrincipal is the principal a derived key is bound to: the
// authenticated principal, or protocol.UnauthenticatedPrincipal when auth is off.
// A child scope is a principal of its own here, or it would be answered with a
// call of its parent, and the parent with one of the child.
func keyPrincipal(p authPrincipal) string {
	if !p.Enforced || p.Principal == "" {
		p.Principal = protocol.UnauthenticatedPrincipal
	}
	return p.actor()
}

// boundExplicitKey binds a key that the caller chose to the caller and the target.
// Without authentication there is nobody to bind it to, except a child scope.
func boundExplicitKey(p authPrincipal, target, key string) (string, error) {
	if (!p.Enforced || strings.TrimSpace(p.Principal) == "") && p.Child == "" {
		return key, nil
	}
	return protocol.CanonicalKey(protocol.KeyInput{Principal: keyPrincipal(p), Target: target, ExplicitKey: key})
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
	if legacy != "" && legacy != canonical && p.Child == "" {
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
func mcpDerivedKeyInput(p authPrincipal, targetName, tool string, args []byte, occurrence int) protocol.KeyInput {
	return protocol.KeyInput{Principal: keyPrincipal(p), Target: "mcp:" + targetName, Tool: tool, Arguments: args, Occurrence: occurrence}
}

// gateNewMCPCall refuses a call that would be a new run under scopedKey but must
// not become one: a tool that the target does not have, or a repeated intent
// whose previous occurrence (previousKey, if any) is not settled. It returns
// false when it has written the answer.
func (s *Server) gateNewMCPCall(w http.ResponseWriter, ctx context.Context, targetName, tool, scopedKey, previousKey string) bool {
	fail := func(err error) bool {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "idempotency key lookup failed", "detail": err.Error()})
		return false
	}
	if _, err := s.store.GetRunByIdempotencyKey(ctx, scopedKey); err == nil {
		return true
	} else if !errors.Is(err, store.ErrNotFound) {
		return fail(err)
	}
	gone, err := admission.ToolVanished(ctx, s.store, targetName, tool)
	if err != nil {
		return fail(err)
	}
	if gone {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeUnknownTool})
		return false
	}
	if previousKey == "" {
		return true
	}
	previous, err := s.store.GetRunByIdempotencyKey(ctx, previousKey)
	if errors.Is(err, store.ErrNotFound) {
		previous = nil
	} else if err != nil {
		return fail(err)
	}
	refusal := feedback.OpenOccurrence(previous)
	if refusal == nil {
		return true
	}
	status := http.StatusConflict
	if previous != nil {
		w.Header().Set(protocol.HeaderRunID, previous.ID)
		w.Header().Set(protocol.HeaderState, previous.State)
		if previous.State == engine.StateAwaitingApproval {
			status = http.StatusAccepted
		}
	}
	writeJSON(w, status, refusal)
	return false
}
