package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/sheringfords/seigo/internal/config"
	"github.com/sheringfords/seigo/internal/engine"
	"github.com/sheringfords/seigo/internal/evidence"
	"github.com/sheringfords/seigo/internal/guard"
	"github.com/sheringfords/seigo/internal/policy"
	"github.com/sheringfords/seigo/internal/proof"
	"github.com/sheringfords/seigo/internal/protocol"
	"github.com/sheringfords/seigo/internal/reconcile"
	"github.com/sheringfords/seigo/internal/shadow"
	"github.com/sheringfords/seigo/internal/store"
)

const maxShadowBody = 2 << 20

// shadowDispatchKey marks requests that a promotion sends. Only this package
// can create the context value.
type shadowDispatchKey struct{}

func (s *Server) newShadowManager() *shadow.Manager {
	guards, _ := s.store.(store.ShadowStore)
	sessions, _ := s.store.(shadow.Store) // both databases are
	return shadow.NewManager(shadow.Options{
		Store: sessions, Guards: guards, Identity: s.identity, Fence: s.gitFence, Config: s.cfg.Shadow, Now: s.now,
		Dir:            filepath.Join(s.stateDir, "shadow"),
		RequireMasking: s.strictShadowMasking,
		PolicyRevision: func(t string) string { return policyRevision(s.cfg.Targets[t]) + " " + s.cfg.Targets[t].BaseURL },
		Admit: func(ctx context.Context, principal string) error {
			if s2, ok := s.store.(store.Stage2Store); ok {
				if _, revoked, err := s2.IsPrincipalRevoked(ctx, principal); err != nil || revoked {
					return errors.New("principal " + principal + " is revoked or cannot be checked")
				}
			}
			return s.guards.CheckQuarantine(guard.Request{Context: ctx, AgentID: principal})
		},
		CheckCall: func(in shadow.Intent) error {
			req, err := policy.ReadRequest(in.ContentType, in.Query, []byte(in.Body))
			if err != nil {
				return err
			}
			if !s.cfg.Targets[in.Target].AllowsRoute(in.Method, in.Path) {
				return errors.New("the target's allow_routes does not list this call")
			}
			return denyByPolicy(s.cfg.Targets[in.Target], req.Params)
		},
		Granted: func(principal, app string, intents []shadow.Intent) error {
			if !s.cfg.AgentMayUseApp(principal, app) {
				return fmt.Errorf("no app grant: %q may not use the shadow app %q", principal, app)
			}
			for _, in := range intents {
				if !s.cfg.AgentMayReach(principal, in.Target) {
					return fmt.Errorf("no target grant: %q may not reach the target %q", principal, in.Target)
				}
			}
			return nil
		},
		Dispatch: s.dispatchShadowIntent,
		Caught:   s.countCatches,
		Started: func(ctx context.Context, creator, tenant string, in shadow.Intent) (keyUsed, same bool, err error) {
			run, same, err := s.shadowRun(ctx, creator, tenant, in)
			return run != nil, same, err
		},
		Outcome:          s.shadowOutcome,
		Enrollment:       s.currentEnrollment,
		TargetURL:        func(t string) string { return s.cfg.Targets[t].BaseURL },
		AllowLocalVerify: s.allowShadowVerify,
		Worker:           s.shadowWorker,
		Settle: func(ctx context.Context) {
			ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			s.shadowCaptures.Settle(ctx)
		},
	})
}

// currentEnrollment identifies the device enrollment that principal has now.
func (s *Server) currentEnrollment(ctx context.Context, principal string) (string, error) {
	s2, ok := s.store.(store.Stage2Store)
	if !ok {
		return "", nil
	}
	e, exists, err := s2.GetWorkloadEnrollment(ctx, principal)
	if err != nil {
		return "", errors.New("the workload enrollment of " + principal + " cannot be checked")
	}
	if !exists {
		return "", nil
	}
	if e.Revoked {
		return "", errors.New("the workload enrollment of " + principal + " is revoked")
	}
	return fmt.Sprintf("%d:%s", e.Incarnation, e.JKT), nil
}

// shadowWorker returns the enrollment that an external verifier has now.
func (s *Server) shadowWorker(ctx context.Context, id string) (uint64, string, error) {
	if err := errors.Join(s.shadow.Admit(ctx, id), s.shadow.Admit(ctx, shadow.VerifierPrefix+id)); err != nil {
		return 0, "", err
	}
	s2, ok := s.store.(store.Stage2Store)
	if !ok {
		return 0, "", errors.New("this store holds no enrollments")
	}
	e, exists, err := s2.GetWorkloadEnrollment(ctx, shadow.VerifierPrefix+id)
	switch {
	case err != nil:
		return 0, "", errors.New("the enrollment of worker " + id + " cannot be checked")
	case !exists:
		return 0, "", errors.New("worker " + id + " is not enrolled (seigo verifier enroll)")
	case e.Revoked:
		return 0, "", errors.New("the enrollment of worker " + id + " is revoked")
	}
	return e.Incarnation, e.JKT, nil
}

// denyByPolicy refuses a call of a promotion that the target's policy refuses.
// The steward's promotion is the approval that the policy may ask for; it does
// not stand in for a policy that allows nothing.
func denyByPolicy(t config.TargetConfig, params map[string]any) error {
	_, err := policy.Decide(t.Policy, params, t.RequireApproval)
	return err
}

func (s *Server) registerShadowRoutes() {
	if s.store == nil || s.identity == nil {
		return
	}
	s.shadow = s.newShadowManager()
	s.on(laneShadow, "POST /v1/shadow/sessions", s.handleShadowCreate)
	s.on(laneCaller, "GET /v1/shadow/sessions", s.handleShadowList)
	s.on(laneCaller, "GET /v1/shadow/sessions/{id}", s.shadowAction(RoleAgent, s.shadow.Get))
	s.on(laneShadow, "DELETE /v1/shadow/sessions/{id}", s.shadowAction(RoleAgent, s.shadow.Discard))
	s.on(laneShadow, "PUT /v1/shadow/sessions/{id}/changes", s.handleShadowChanges)
	s.on(laneCaller, "DELETE /v1/shadow/sessions/{id}/api", s.shadowAction(RoleAgent, s.shadow.ResetRehearsal))
	s.on(laneCaller, "/v1/shadow/sessions/{id}/api/{target}/{path...}", s.handleShadowRehearse)
	s.on(laneShadow, "POST /v1/shadow/sessions/{id}/verify", s.shadowAction(RoleAgent, s.shadow.Verify))
	s.on(laneApproval, "POST /v1/shadow/sessions/{id}/promote", s.shadowAction(RoleOperator, s.shadow.Promote))
	s.on(laneApproval, "POST /v1/shadow/sessions/{id}/settle", s.shadowAction(RoleOperator, s.shadow.SettlePromotion))
	s.on(laneShadow, "POST /v1/shadow/sessions/{id}/replay", s.shadowAction(RoleAgent, s.shadow.Replay))
	s.on(laneCaller, "POST /v1/shadow/sessions/{id}/evidence", s.handleShadowEvidence)
	s.registerShadowGuardRoutes()
	s.on(laneNone, gitPrefix, s.handleGit) // it has gitSlots
}

// handleShadowEvidence takes the signed bundle of an external test engine.
func (s *Server) handleShadowEvidence(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	var b evidence.Bundle
	if !decodeWiringBody(w, r, &b) {
		return
	}
	sess, err := s.shadow.SubmitEvidence(r.Context(), s.shadowCaller(r.Context(), p), r.PathValue("id"), b)
	s.writeShadow(w, http.StatusOK, sess, err)
}

// shadowCaller derives the caller from authentication only.
func (s *Server) shadowCaller(ctx context.Context, p authPrincipal) shadow.Caller {
	// An error here is a revoked enrollment; the engine asks again and refuses.
	enrollment, _ := s.currentEnrollment(ctx, p.Principal)
	return shadow.Caller{Principal: p.Principal, Tenant: s.boundTenant(p), Operator: p.Role == RoleOperator,
		Global: s.isGlobalOperator(p), Enforced: p.Enforced, Enrollment: enrollment}
}

// shadowContext keeps a long step running when the client disconnects or the
// connection breaks. Only a server that stops and runs out of time ends it.
func (s *Server) shadowContext(r *http.Request) (context.Context, context.CancelFunc) {
	return s.detached(r.Context())
}

// shadowAction serves an operation that takes nothing from the request but the
// session ID. A body is refused, so nobody believes that a field in it counts.
func (s *Server) shadowAction(role string, do func(context.Context, shadow.Caller, string) (*shadow.Session, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.requireRole(w, r, role)
		if !ok {
			return
		}
		if body, err := readBodyStrict(w, r, 1024); err != nil || len(bytes.TrimSpace(body)) > 0 && !bytes.Equal(bytes.TrimSpace(body), []byte("{}")) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "this request takes no body"})
			return
		}
		caller := s.shadowCaller(r.Context(), p)
		caller.SeenWitness = r.Header.Get("X-Seigo-Seen-Witness")
		ctx, cancel := s.shadowContext(r)
		defer cancel()
		sess, err := do(ctx, caller, r.PathValue("id"))
		s.writeShadow(w, http.StatusOK, sess, err)
	}
}

func (s *Server) writeShadow(w http.ResponseWriter, status int, sess *shadow.Session, err error) {
	if err == nil {
		writeJSON(w, status, sess)
		return
	}
	code := "shadow_failed"
	status = http.StatusInternalServerError
	for _, c := range []struct {
		err    error
		status int
		code   string
	}{
		{shadow.ErrNotFound, 404, "not_found"},
		{shadow.ErrVerifier, 502, "verifier_failed"},
		{shadow.ErrStewardOnly, 403, "steward_required"},
		{shadow.ErrStewardRole, 403, "steward_required"},
		{shadow.ErrLocalVerify, 403, "local_verify_disabled"},
		{shadow.ErrVerifyRole, 403, "operator_required"},
		{shadow.ErrForbidden, 403, "forbidden"},
		{shadow.ErrRejected, 422, "verification_failed"},
		{shadow.ErrChanged, 409, "session_changed"},
		{shadow.ErrUnseen, http.StatusPreconditionRequired, "witness_required"},
		{shadow.ErrEvidence, 409, "evidence_required"},
		{shadow.ErrIncomplete, 409, "promotion_incomplete"},
		{reconcile.ErrBaseDrift, 409, "base_moved"},
		{shadow.ErrWitness, 409, "witness_invalid"},
		{shadow.ErrConflict, 409, "scope_conflict"},
		{shadow.ErrDatabaseBusy, 409, "database_busy"},
		{shadow.ErrNotApplied, 409, "promotion_refused"},
		{shadow.ErrQuota, 429, "session_quota"},
		{shadow.ErrBusy, 409, "busy"},
		{shadow.ErrState, 409, "wrong_state"},
		{shadow.ErrInvalid, 400, "invalid_request"},
	} {
		if errors.Is(err, c.err) {
			status, code = c.status, c.code
			break
		}
	}
	body := map[string]any{"error": code}
	if status == http.StatusInternalServerError {
		body["detail"] = s.hideError("shadow session", err)
	} else {
		body["detail"] = proof.RedactTextSecrets(err.Error())
	}
	if sess != nil {
		body["session"] = sess
	}
	writeJSON(w, status, body)
}

func (s *Server) handleShadowCreate(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	var req shadow.CreateRequest
	if !decodeWiringBody(w, r, &req) {
		return
	}
	ctx, cancel := s.shadowContext(r)
	defer cancel()
	sess, access, err := s.shadow.Create(ctx, s.shadowCaller(ctx, p), req)
	if err != nil {
		s.writeShadow(w, 0, nil, err)
		return
	}
	out := map[string]any{"session": sess, "access": access}
	if sess.Surfaces.API {
		out["api_base"] = "/v1/shadow/sessions/" + sess.ID + "/api"
	}
	if sess.GitRemote {
		out["git_remote"], out["git_branch"] = gitPrefix+sess.App+".git", sess.Branch
	}
	w.Header().Set("Cache-Control", "no-store") // access holds a shadow password
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleShadowList(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	list, err := s.shadow.List(r.Context(), s.shadowCaller(r.Context(), p))
	if err != nil {
		s.writeShadow(w, 0, nil, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": list})
}

func (s *Server) handleShadowChanges(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	body, err := readBodyStrict(w, r, maxShadowBody)
	if errors.Is(err, errOverloaded) {
		writeOverloaded(w)
		return
	}
	var req struct {
		Changes []shadow.Change `json:"changes"`
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err != nil || dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON body"})
		return
	}
	sess, err := s.shadow.SetChanges(r.Context(), s.shadowCaller(r.Context(), p), r.PathValue("id"), req.Changes)
	s.writeShadow(w, http.StatusOK, sess, err)
}

// handleShadowRehearse answers an API call from the configuration and records
// it. It never contacts the target and never reads the target's credentials.
func (s *Server) handleShadowRehearse(w http.ResponseWriter, r *http.Request) {
	p, ok := s.requireRole(w, r, RoleAgent)
	if !ok {
		return
	}
	bad := func(status int, detail string) {
		writeJSON(w, status, map[string]any{"error": "invalid_request", "detail": detail})
	}
	switch r.Method {
	case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		bad(http.StatusMethodNotAllowed, "only writes are rehearsed; send reads to /proxy/<target>")
		return
	}
	body, err := readBodyStrict(w, r, 64*1024)
	if err != nil {
		bad(http.StatusRequestEntityTooLarge, "the request body is too large to rehearse")
		return
	}
	name := r.PathValue("target")
	if s.refuseUngranted(w, p, name) {
		return
	}
	target := s.cfg.Targets[name]
	in := shadow.Intent{Target: name, Method: r.Method, ContentType: r.Header.Get("Content-Type"), Body: string(body)}
	in.Path, in.Query = "/"+r.PathValue("path"), r.URL.RawQuery
	var policyErr error
	if target.BaseURL != "" {
		// The same checks as the proxy, so that promotion is not refused later.
		if _, in.Path, in.Query, err = resolveSafeUpstreamURL(target.BaseURL, r.PathValue("path"), r.URL.RawQuery); err != nil {
			bad(http.StatusBadRequest, err.Error())
			return
		}
		if config.RulesFor(target.EffectForRequest(r.Method, in.Path)).Passthrough {
			bad(http.StatusBadRequest, "this route is read-only; send it to /proxy/"+name)
			return
		}
		if len(r.Header.Values(headerStripeAccount)) > 0 {
			bad(http.StatusBadRequest, "a rehearsed call cannot name a Stripe-Account; configure it in the target's headers")
			return
		}
		call, err := policy.ReadRequest(in.ContentType, in.Query, body)
		if err == nil && call.Form == "" && len(bytes.TrimSpace(body)) > 0 {
			_, err = protocol.JCS(body)
		}
		if err != nil {
			bad(http.StatusBadRequest, err.Error())
			return
		}
		if policyErr = denyByPolicy(target, call.Params); !target.AllowsRoute(r.Method, in.Path) {
			policyErr = errors.New("the target's allow_routes does not list this call")
		}
	}
	key, alt := strings.TrimSpace(r.Header.Get("Idempotency-Key")), strings.TrimSpace(r.Header.Get("X-Seigo-Key"))
	if key != "" && alt != "" && key != alt {
		bad(http.StatusBadRequest, "conflicting X-Seigo-Key and Idempotency-Key headers")
		return
	}
	if in.Key = key; key == "" {
		in.Key = alt
	}
	res, err := s.shadow.Rehearse(r.Context(), s.shadowCaller(r.Context(), p), r.PathValue("id"), in, policyErr)
	if err != nil {
		s.writeShadow(w, 0, nil, err)
		return
	}
	w.Header().Set("X-Seigo-Shadow", "simulated")
	if res.Violation != "" {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "shadow_violation", "detail": res.Violation})
		return
	}
	if res.Deduplicated {
		w.Header().Set("X-Seigo-Deduplicated", "true")
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(res.Status)
	_, _ = io.WriteString(w, res.Body)
}

// refuseExclusive blocks direct writes to a target that is reserved for
// promotions.
func (s *Server) refuseExclusive(w http.ResponseWriter, r *http.Request, target string) bool {
	if !s.cfg.Shadow.ExclusiveTarget(target) || r.Context().Value(shadowDispatchKey{}) != nil {
		return false
	}
	writeJSON(w, http.StatusForbidden, map[string]any{"error": "shadow_only",
		"detail": "this target accepts writes only through a promoted shadow session"})
	return true
}

// shadowRun finds the run that holds the intent's idempotency key, if any, and
// reports whether it was admitted for this very call.
func (s *Server) shadowRun(ctx context.Context, creator, tenant string, in shadow.Intent) (*store.RunRecord, bool, error) {
	key, err := protocol.CanonicalKey(protocol.KeyInput{Principal: creator, Target: in.Target, ExplicitKey: strings.TrimSpace(in.Key)})
	if err != nil {
		return nil, false, err
	}
	run, err := s.store.GetRunByIdempotencyKey(ctx, scopedIdempotencyKey(tenant, key))
	if errors.Is(err, store.ErrNotFound) {
		return nil, false, nil
	}
	if err != nil || run == nil {
		return nil, false, err
	}
	return run, runMatchesIntent(s.cfg.Targets[in.Target], *run, in), nil
}

// shadowOutcome reads what became of an intent, for a promotion that is
// settled. It decides by the stored run alone and sends nothing.
func (s *Server) shadowOutcome(ctx context.Context, creator, tenant string, in shadow.Intent) (shadow.CallResult, error) {
	run, same, err := s.shadowRun(ctx, creator, tenant, in)
	if err != nil {
		return shadow.CallResult{}, err
	}
	if run == nil {
		return shadow.CallResult{Outcome: shadow.OutcomeNotSent}, nil
	}
	if !same { // the key belongs to another request, so this call was never sent
		return shadow.CallResult{Outcome: shadow.OutcomeFailed, State: "IDEMPOTENCY_CONFLICT"}, nil
	}
	res := shadow.CallResult{RunID: run.ID, State: run.State, Outcome: shadow.OutcomePending}
	switch run.State {
	case engine.StateReported, engine.StateVerified:
		if res.Outcome = shadow.OutcomeSucceeded; run.ExitCode != nil && *run.ExitCode/100 != 2 {
			res.Outcome = shadow.OutcomeFailed
		}
	case engine.StateReconciled:
		if res.Outcome = shadow.OutcomeFailed; run.ReconciliationDisposition == engine.DispositionSucceeded {
			res.Outcome = shadow.OutcomeSucceeded
		}
	case engine.StateFailed:
		res.Outcome = shadow.OutcomeFailed
	}
	return res, nil
}

// runMatchesIntent compares everything that decides what was sent and where:
// the admitted descriptor, the full upstream URL and the content type.
func runMatchesIntent(target config.TargetConfig, run store.RunRecord, in shadow.Intent) bool {
	upstream, cleanPath, query, err := resolveSafeUpstreamURL(target.BaseURL, strings.TrimPrefix(in.Path, "/"), in.Query)
	return err == nil &&
		sameAdmittedRequest(target, run, restDescriptor(in.Target, in.Method, cleanPath, query, in.ContentType, "", []byte(in.Body))) &&
		sameUpstream(run, upstream, in.ContentType)
}

func sameUpstream(run store.RunRecord, upstreamURL, contentType string) bool {
	return run.Inputs["_http_url"] == upstreamURL && run.Inputs["_content_type"] == contentType
}

// dispatchShadowIntent sends one verified intent through the same admission
// kernel as any proxied call: durable key, policy, approval, credentials from
// the broker, probe-first recovery. The run belongs to the session's creator
// at every attempt, so resuming finds the same run and the steward is never
// recorded as the submitter. The author's workload must still have the
// enrollment it had when it created the session, as on any direct call.
func (s *Server) dispatchShadowIntent(ctx context.Context, creator, tenant, enrollment string, in shadow.Intent) shadow.CallResult {
	pending := func(detail string) shadow.CallResult {
		return shadow.CallResult{Outcome: shadow.OutcomePending, Detail: detail}
	}
	conflict := shadow.CallResult{Outcome: shadow.OutcomeFailed, State: "IDEMPOTENCY_CONFLICT", Detail: "the idempotency key was used for another request"}
	p := authPrincipal{Role: RoleAgent, Principal: creator, Enforced: true}
	if s.boundTenant(p) != tenant {
		return pending("the session's creator no longer belongs to its tenant")
	}
	if now, err := s.currentEnrollment(ctx, creator); err != nil || now != enrollment {
		return pending("the author's workload enrollment changed since the session was created")
	}
	// The key may belong to an earlier run of another request, or of the same
	// request to another address. That run says nothing about this call, which
	// can never be sent under this key. The kernel asks again when it admits the
	// call, in case the key is taken in between.
	if run, same, err := s.shadowRun(ctx, creator, tenant, in); err != nil {
		return pending("the earlier run cannot be read")
	} else if run != nil && !same {
		return conflict
	}
	u := &url.URL{Path: "/proxy/" + in.Target + in.Path, RawQuery: in.Query}
	ctx = context.WithValue(ctx, authContextKey{}, authenticatedRequest{principal: p, ok: true})
	ctx = context.WithValue(ctx, shadowDispatchKey{}, true)
	req, err := http.NewRequestWithContext(ctx, in.Method, u.String(), strings.NewReader(in.Body))
	if err != nil {
		return pending("cannot build the request")
	}
	if in.ContentType != "" {
		req.Header.Set("Content-Type", in.ContentType)
	}
	req.Header.Set("Idempotency-Key", in.Key)
	rec := &captureResponseWriter{header: http.Header{}}
	s.handleRESTProxy(rec, req)

	// The kernel's stored run decides, not the response.
	target := s.cfg.Targets[in.Target]
	runID := rec.header.Get("X-Seigo-Run-Id")
	if runID == "" {
		var body struct {
			RunID string `json:"run_id"`
		}
		_ = json.Unmarshal(rec.body.Bytes(), &body)
		runID = body.RunID
	}
	if runID == "" {
		return pending("not admitted")
	}
	run, err := s.store.GetRunByID(ctx, runID)
	if err != nil || run == nil {
		return pending("the run cannot be read")
	}
	if run.PrincipalID != creator || runTenant(*run) != tenant {
		return pending("the run belongs to someone else")
	}
	if !runMatchesIntent(target, *run, in) {
		if rec.code() == http.StatusUnprocessableEntity { // refused at admission, not sent
			return conflict
		}
		return pending("the run does not match the verified call")
	}
	ok := rec.code()/100 == 2
	res := shadow.CallResult{RunID: run.ID, State: run.State, Outcome: shadow.OutcomePending, Detail: "run " + run.ID + " is " + run.State}
	switch {
	case run.State == engine.StateReported, run.State == engine.StateVerified,
		run.State == engine.StateReconciled && run.ReconciliationDisposition == engine.DispositionSucceeded:
		if ok {
			res.Outcome = shadow.OutcomeSucceeded
		} else if run.ExitCode != nil && *run.ExitCode == rec.code() { // the target's own final answer
			res.Outcome = shadow.OutcomeFailed
		}
	case run.State == engine.StateFailed, run.State == engine.StateReconciled:
		res.Outcome = shadow.OutcomeFailed
	}
	return res
}
