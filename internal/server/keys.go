package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/admission"
	"github.com/sheringfords/seigo/internal/config"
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

// callerKey reads the key that the caller chose for its intent, or "". The places for
// it say the same thing, so all that are used have to agree. more are the keys in the
// call itself.
func callerKey(h http.Header, more ...string) (string, error) {
	key := ""
	for _, k := range append([]string{h.Get("X-Seigo-Key"), h.Get("Idempotency-Key")}, more...) {
		k = strings.TrimSpace(k)
		if key != "" && k != "" && k != key {
			return "", errors.New("conflicting intent keys: X-Seigo-Key, Idempotency-Key and a key in the call must be the same")
		}
		if key == "" {
			key = k
		}
	}
	return key, nil
}

// boundExplicitKey binds a key that the caller chose to the caller and the target.
// Without authentication there is nobody to bind it to, except a child scope.
func boundExplicitKey(p authPrincipal, target, key string) (string, error) {
	if (!p.Enforced || strings.TrimSpace(p.Principal) == "") && p.Child == "" {
		return key, nil
	}
	return protocol.CanonicalKey(protocol.KeyInput{Principal: keyPrincipal(p), Target: target, ExplicitKey: key})
}

// derivedIntent finds the key of a call that came without one. legacy is the key that
// versions before v0.8 gave to the call, or "": a run that they left open is found, and
// not sent a second time under a new key.
//
// The canonical key contains the principal and the legacy key does not. A legacy run of
// another principal is not this caller's: it is passed over, and does not block the
// caller's own effect.
func (s *Server) derivedIntent(ctx context.Context, tenantID string, p authPrincipal, in protocol.KeyInput, legacy string, id config.EffectIdentity) (admission.Intent, error) {
	keys := func(scope, occurrence int) ([]string, error) {
		in := in
		in.Scope, in.Occurrence = scope, occurrence
		key, err := protocol.CanonicalKey(in)
		if err != nil {
			return nil, err
		}
		out := []string{scopedIdempotencyKey(tenantID, key)}
		if scope == 1 && occurrence == 1 && legacy != "" && p.Child == "" {
			out = append(out, scopedIdempotencyKey(tenantID, legacy))
		}
		return out, nil
	}
	first, err := keys(1, 1)
	if err != nil {
		return admission.Intent{}, err
	}
	return admission.ResolveIntent(ctx, s.store, s.now(), admission.DerivedCall{Name: first[0], Keys: keys, Occurrence: in.Occurrence, Identity: id,
		Mine: func(run store.RunRecord) bool {
			// A run that was admitted without authentication may be this caller's.
			sub := run.Inputs["_seigo_submitter"]
			return !p.Enforced || sub == "" || sub == protocol.UnauthenticatedPrincipal || sub == p.Principal
		}})
}

// writeNoIntent answers a call whose key was not found.
func (s *Server) writeNoIntent(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, admission.ErrIntentKeyRequired):
		writeJSON(w, http.StatusPreconditionRequired, map[string]any{"error": feedback.CodeIntentKeyRequired})
	case errors.Is(err, protocol.ErrInvalidKeyInput):
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
	case errors.Is(err, store.ErrRunPruned):
		writePruned(w, http.StatusConflict, *store.PrunedRun(err), err)
	default:
		s.internalError(w, "look up the idempotency key", err, nil)
	}
}

// writePruned answers for a run that was pruned. The caller may see it.
func writePruned(w http.ResponseWriter, status int, left store.RunRecord, err error) {
	ref := admission.Pruned(&left, err)
	body := map[string]any{"error": ref.Code, "detail": ref.Detail}
	for k, v := range ref.Extras {
		body[k] = v
	}
	writeJSON(w, status, body)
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
// whose previous occurrence is not settled. It returns false when it has written
// the answer.
func (s *Server) gateNewMCPCall(w http.ResponseWriter, ctx context.Context, targetName, tool, scopedKey string, occurrence int, previous *store.RunRecord) bool {
	fail := func(err error) bool {
		if left := store.PrunedRun(err); left != nil {
			writePruned(w, http.StatusConflict, *left, err)
			return false
		}
		s.internalError(w, "look up the idempotency key", err, nil)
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
	if occurrence <= 1 {
		return true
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

// writeDuplicate answers a call without a key of its own whose equal was made already.
// The caller may mean a second effect, so it does not get the old answer as if it were
// the answer to this call.
func writeDuplicate(w http.ResponseWriter, run store.RunRecord, isMCP bool) {
	body := map[string]any{"error": feedback.CodeDuplicateCall, "duplicate_of": run.ID, "run_id": run.ID, "state": run.State,
		"operation_key": run.IdempotencyKey, "first_called_at": run.CreatedAt}
	if a := agentReplyOf(w); isMCP && a != nil {
		extra := ""
		if text, encoding := store.EncodeOutput(run.TargetOutput); text != "" {
			if raw := lastResponse("text/event-stream", []byte(text)); raw != nil {
				text = string(raw)
			}
			extra = "The target answered then"
			if encoding != "" {
				extra += " (" + encoding + ")"
			}
			extra += ": " + text
		}
		a.answer(http.StatusConflict, "", body, extra)
		return
	}
	if run.ExitCode != nil {
		body["original_status"] = *run.ExitCode
	}
	if text, encoding := store.EncodeOutput(run.TargetOutput); encoding != "" {
		body["original_response"], body["original_response_encoding"] = text, encoding
	} else if json.Valid([]byte(text)) {
		body["original_response"] = json.RawMessage(text)
	} else if text != "" {
		body["original_response"] = text
	}
	writeJSON(w, http.StatusConflict, body)
}
