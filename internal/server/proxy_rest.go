package server

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/effectkernel"
	"github.com/sheringfords/seigo/internal/epoch"
	"github.com/sheringfords/seigo/internal/feedback"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/identity"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/rules"
	"github.com/sheringfords/seigo/internal/store"
)

// HeaderBusinessIntent carries a domain-owned business intent identity
// (T12). It is optional; when present it must stay stable across retries.
const HeaderBusinessIntent = "Seigo-Business-Intent"

func (s *Server) handleRESTProxy(w http.ResponseWriter, r *http.Request) {
	principal, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	releaseIntent, ok := s.enforceGitIntent(w, r, principal)
	if !ok {
		return
	}
	defer releaseIntent()
	trimmed := strings.TrimPrefix(r.URL.Path, "/proxy/")
	targetName, rest, _ := strings.Cut(trimmed, "/")
	targetName = strings.TrimSpace(targetName)
	target, ok := s.cfg.Targets[targetName]
	if !ok || strings.TrimSpace(target.BaseURL) == "" {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": feedback.CodeUnknownTarget, "detail": fmt.Sprintf("unknown proxy target %q", targetName)})
		return
	}

	if s.refuseUngranted(w, principal, targetName) {
		return
	}

	upstreamURL, cleanPath, canonQuery, urlErr := resolveSafeUpstreamURL(target.BaseURL, rest, r.URL.RawQuery)
	if urlErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": urlErr.Error()})
		return
	}

	effect := target.EffectForRequest(r.Method, cleanPath)
	if effect != config.EffectUnspecified {
		w.Header().Set("X-Seigo-Effect", string(effect))
	}

	// Read-only HTTP methods pass through when allowed by read_only_routes, or
	// when no read allowlist is configured and neither allow_routes nor policy/approval
	// restricts the target. Otherwise they enter the normal gated kernel path.
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		passthrough := target.AllowsReadRoute(r.Method, cleanPath)
		if !passthrough && target.ReadOnlyRoutes == nil {
			if !target.AllowsRoute(r.Method, cleanPath) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeRouteNotAllowed})
				return
			}
			if !target.RequireApproval && (target.Policy == nil || (target.Policy.Default != config.DefaultDeny && len(target.Policy.DenyIf) == 0 && len(target.Policy.RequireApprovalIf) == 0)) {
				passthrough = true
			}
		}
		if passthrough {
			if !s.enter(w, r, laneData) {
				return
			}
			w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
			if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, cleanPath, nil) {
				return
			}
			if _, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, "http:"+targetName+":read", cleanPath, config.EffectReadOnly); !ok {
				return
			}
			if s.refusedByRules(w, r, principal, rules.SurfaceProxy, rules.Call{Target: targetName, Method: r.Method, Path: cleanPath, Query: canonQuery}) {
				return
			}
			rec, record := s.recordForShadow(w, r, principal, targetName, upstreamURL, nil, false)
			s.forwardCachedPassthrough(rec, r, upstreamURL, target, nil, config.EffectReadOnly, s.clientForRead(target, r.Method, cleanPath))
			record()
			return
		}
	}

	if s.refuseExclusive(w, r, targetName) {
		return
	}
	if !target.AllowsRoute(r.Method, cleanPath) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": feedback.CodeRouteNotAllowed})
		return
	}

	// Mutating HTTP method (POST/PUT/PATCH/DELETE) with strict max body limit (413).
	bodyBytes, err := readBodyStrict(w, r, s.maxBodyBytes)
	if err != nil {
		if errors.Is(err, errOverloaded) {
			writeOverloaded(w)
			return
		}
		if errors.Is(err, errBodyTooLarge) {
			writeJSON(w, http.StatusRequestEntityTooLarge, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("read body: %v", err)})
		return
	}

	if !s.enter(w, r, laneData) {
		return
	}

	// RFC-002 §3.2: a request matching the target's read_only_routes allowlist
	// (e.g. POST /search) performs no external write, so it is forwarded without a
	// durable run. It still crosses the airlock: quarantine and epoch continuity
	// are enforced exactly as for a write.
	if config.RulesFor(effect).Passthrough {
		roAction := "http:" + targetName + ":" + strings.ToLower(r.Method) + ":" + proof.RedactTextSecrets(cleanPath)
		if _, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, roAction, cleanPath, effect); !ok {
			return
		}
		w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
		if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, cleanPath, bodyBytes) {
			return
		}
		if s.refusedByRules(w, r, principal, rules.SurfaceProxy, rules.Call{Target: targetName, Method: r.Method, Path: cleanPath, Query: canonQuery,
			ContentType: r.Header.Get("Content-Type"), Body: string(bodyBytes)}) {
			return
		}
		rec, record := s.recordForShadow(w, r, principal, targetName, upstreamURL, bodyBytes, false)
		s.forwardCachedPassthrough(rec, r, upstreamURL, target, bodyBytes, effect, s.clientForRead(target, r.Method, cleanPath))
		record()
		return
	}

	s.kernel().Serve(r.Context(), &restSurface{
		proxySurface: proxySurface{s: s, w: w, r: r, principal: principal, call: &proxyCall{s: s, targetName: targetName, target: target,
			method: r.Method, url: upstreamURL, contentType: r.Header.Get("Content-Type"), rawBody: bodyBytes}},
		path: cleanPath, query: canonQuery, effect: effect})
}

// restSurface is the way of a REST request into the kernel.
type restSurface struct {
	proxySurface
	path, query string // as the target gets them
	effect      config.EffectClass
}

// Propose implements effectkernel.Surface.
func (p *restSurface) Propose(ctx context.Context) *effectkernel.Proposal {
	s, w, r, principal, target := p.s, p.w, p.r, p.principal, p.call.target
	targetName, upstreamURL, bodyBytes, cleanPath, canonQuery := p.call.targetName, p.call.url, p.call.rawBody, p.path, p.query
	if !p.readAttributes() || !p.readCallback() {
		return nil
	}
	stripeAccount, err := callerStripeAccount(r.Header, target)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return nil
	}
	// Fail-closed strict parsing of a JSON or form body. The query string counts
	// too: the target may read a parameter from either.
	request, err := readRESTParams(r.Header.Get("Content-Type"), canonQuery, stripeAccount, bodyBytes)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return nil
	}
	params := request.Params
	// T15 / seigo.profile.v1: the bytes forwarded must have exactly one
	// meaning for every client and target (no inexact integers, non-finite
	// numbers, lone surrogates, duplicate or case-ambiguous members).
	if request.Form == "" && len(bytes.TrimSpace(bodyBytes)) > 0 {
		if _, perr := protocol.JCS(bodyBytes); perr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "body violates seigo.profile.v1: " + perr.Error()})
			return nil
		}
	}

	// Canonical descriptor includes method, normalized path, canonical query string, and body.
	opPath := cleanPath
	if canonQuery != "" {
		opPath += "?" + canonQuery
	}
	actionName := "http:" + targetName + ":" + strings.ToLower(r.Method) + ":" + proof.RedactTextSecrets(opPath)

	// Enforce Airlock quarantine & Checkpoint Epoch continuity before creating/replaying any run.
	gc, ok := s.enforceIdentityAndEpochGuards(w, r, principal, target, actionName, opPath, p.effect)
	if !ok {
		return nil
	}

	// RFC-004: enforce IFC taint sink guard when target declares ifc: or caller sends taint labels.
	w.Header().Set(protocol.HeaderProtocol, protocol.ProtocolVersion)
	if !s.enforceIFCSinkGuard(w, r, principal, targetName, target, opPath, bodyBytes) {
		return nil
	}

	// RFC-006: the caller names its intent, or the operator said how to tell one from
	// the call.
	explicitKey, err := callerKey(r.Header)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return nil
	}
	tenantID, scopedKey := s.tenantFromRequest(r), ""
	var scope *store.IntentScope
	if explicitKey != "" {
		key, err := boundExplicitKey(principal, targetName, explicitKey)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("invalid explicit key: %v", err)})
			return nil
		}
		scopedKey = scopedIdempotencyKey(tenantID, key)
	} else {
		in, err := restDerivedKeyInput(principal, targetName, r.Method, opPath, bodyBytes, request.Form, stripeAccount)
		legacyKey := ""
		// Versions before v0.8 refused forms and sent no account.
		if err == nil && request.Form == "" && stripeAccount == "" {
			legacyKey, err = identity.Fingerprint("http:"+targetName, r.Method+" "+opPath, bodyBytes)
		}
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("compute operation identity: %v", err)})
			return nil
		}
		intent, err := s.derivedIntent(ctx, tenantID, principal, in, legacyKey, target.IdentityFor("", r.Method, cleanPath))
		if err != nil {
			s.writeNoIntent(w, err)
			return nil
		}
		scopedKey, scope, p.call.derived = intent.Key, intent.Scope, true
	}

	inputs := map[string]string{
		"_seigo_target":       targetName,
		"_seigo_submitter":    principal.Principal,
		"_seigo_git_intent":   strings.TrimSpace(r.Header.Get("X-Seigo-Git-Intent")),
		"_seigo_git_lease_id": strings.TrimSpace(r.Header.Get("X-Seigo-Git-Lease-Id")),
		"_http_method":        r.Method,
		"_http_url":           upstreamURL,
		"_http_path":          cleanPath,
		"_http_body":          string(bodyBytes),
		"_content_type":       r.Header.Get("Content-Type"),
	}
	if stripeAccount != "" {
		inputs[inputStripeAccount] = stripeAccount
	}
	if err := reconcile.CheckReservedMetadata(target.Reconcile, params); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return nil
	}
	if err := planStripeStamp(inputs, target, r.Header, request); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return nil
	}
	bindShadowOrigin(ctx, inputs)
	guard.PersistToInputs(inputs, gc.req)
	bindIFCContext(inputs, r, principal)
	// InputHash binds the key to the immutable canonical descriptor (target, method, path+query, body)
	// and to the IFC context the request was admitted under.
	descriptor := restDescriptor(targetName, r.Method, cleanPath, canonQuery, r.Header.Get("Content-Type"), stripeAccount, bodyBytes)
	descriptorHash, err := admittedInputHash(descriptor, inputs)
	if err != nil {
		s.internalError(w, "hash the request", err, nil)
		return nil
	}
	// T12: a business intent identity binds once to the first operation key.
	// Re-planning the same business action under a fresh key is refused,
	// across retries, restarts and memory-epoch rollback.
	if intentID := strings.TrimSpace(r.Header.Get(HeaderBusinessIntent)); intentID != "" {
		claims := &epoch.BusinessIntents{KV: s.store}
		bound, cErr := claims.Claim(ctx, tenantID, "target:"+targetName, intentID, scopedKey)
		if errors.Is(cErr, epoch.ErrBusinessIntentReplanned) {
			writeProblem(w, http.StatusConflict, problemTypeBusinessIntentReplanned, "Business Intent Already Admitted",
				"this business intent was already admitted under a different operation key; retry with the original key or use a new intent", map[string]any{
					"error":           "business_intent_replanned",
					"business_intent": intentID,
					"claimed_at":      bound.ClaimedAt,
				})
			return nil
		}
		if cErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "business_intent_claim_failed"})
			return nil
		}
		inputs["_seigo_business_intent"] = intentID
	}

	// v0.8 B1/B2: pin the semantic snapshot and bind the validated epoch.
	snapshot, ok := s.admitSemantics(w, ctx, targetName, target, "", false, gc, inputs)
	if !ok {
		return nil
	}

	return p.proposal(store.RunRecord{
		ActionName: actionName, IdempotencyKey: scopedKey, Scope: scope, Inputs: inputs, InputHash: descriptorHash, SemanticSnapshot: snapshot,
		CommandRendered: r.Method + " " + proof.RedactTextSecrets(upstreamURL),
	}, gc.req, "http-proxy", "idempotency key already used for a different target, path, query, or body", func(run store.RunRecord) bool {
		// A shadow call is verified for one address and content type.
		return run.ActionName == actionName && sameAdmittedRequest(target, run, descriptor) &&
			(ctx.Value(shadowDispatchKey{}) == nil || sameUpstream(run, upstreamURL, r.Header.Get("Content-Type")))
	})
}
