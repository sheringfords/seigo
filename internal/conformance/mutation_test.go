// Package conformance holds the v1.0 mutation suite: each mutant removes one
// guard from the real source and the named oracle test must FAIL.
//
// Mutants are compiled with `go test -overlay`, so the working tree is never
// modified. Every mutant first checks that its target text occurs exactly
// once (a refactor that moves the guard makes the mutant fail loudly rather
// than silently test nothing), then runs the oracle test unmutated (control,
// must pass) and mutated (must fail).
//
// The DST harness carries one more mutant of its own ("probe_always_absent",
// sim.TestT15_ReplayTwiceAndMinimizeFailingSchedule).
//
// The suite compiles each package several times, so it only runs when
// SEIGO_MUTATION=1.
package conformance

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type mutant struct {
	name      string
	invariant string
	file      string // repo-relative
	old, new  string
	// more holds additional replacements in the same file, for guards that
	// are duplicated on purpose (defense in depth): removing only one would
	// be an equivalent mutant.
	more [][2]string
	pkg  string // ./internal/...
	run  string // -run regex of the oracle test
}

var mutants = []mutant{
	{
		name: "remove dispatch fence (owner+generation CAS on completion)", invariant: "I3",
		file: "internal/store/store.go",
		old:  "WHERE id = ? AND state = 'DISPATCHED' AND dispatch_owner = ? AND dispatch_generation = ?`,\n\t\t\tr.State,",
		new:  "WHERE id = ? AND state = 'DISPATCHED' AND (dispatch_owner = ? OR 1) AND (dispatch_generation = ? OR 1)`,\n\t\t\tr.State,",
		pkg:  "./internal/store", run: "^TestBackendContractSQLite$",
	},
	{
		name: "remove shared ancestor budget charge", invariant: "I4",
		file: "internal/store/relational_sqlite.go",
		old:  "\t\t\tif _, err := conn.ExecContext(ctx, `UPDATE capability_leases SET used_calls = used_calls + 1, updated_at = ? WHERE lease_id = ?`, nowUTC, id); err != nil {",
		new:  "\t\t\tif id != leaseID {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\tif _, err := conn.ExecContext(ctx, `UPDATE capability_leases SET used_calls = used_calls + 1, updated_at = ? WHERE lease_id = ?`, nowUTC, id); err != nil {",
		pkg:  "./internal/linearize", run: "^TestRealCapabilityBudgetHistoryIsLinearizable$",
	},
	{
		name: "skip the approval check on REST admission", invariant: "I2",
		file: "internal/server/server.go",
		old:  "(key=%s)\", r.Method, proof.RedactTextSecrets(upstreamURL), opKey),\n\t}); err != nil {\n\t\twriteJSON(w, http.StatusInternalServerError, map[string]any{\"error\": fmt.Sprintf(\"persist authorized event: %v\", err)})\n\t\treturn\n\t}\n\n\tif polRes.Decision == policy.DecisionRequireApproval {",
		new:  "(key=%s)\", r.Method, proof.RedactTextSecrets(upstreamURL), opKey),\n\t}); err != nil {\n\t\twriteJSON(w, http.StatusInternalServerError, map[string]any{\"error\": fmt.Sprintf(\"persist authorized event: %v\", err)})\n\t\treturn\n\t}\n\n\tif false && polRes.Decision == policy.DecisionRequireApproval {",
		pkg:  "./internal/server", run: "^TestT13_HintsNeverChangeAdmissionAndCacheIsScoped$",
	},
	{
		name: "accept an expired DPoP proof", invariant: "I5",
		file: "internal/lease/dpop.go",
		old:  "if claims.IAT > now.Add(v.ClockSkew).Unix() || claims.IAT <= now.Add(-v.MaxAge-v.ClockSkew).Unix() {",
		new:  "if claims.IAT > now.Add(v.ClockSkew).Unix() {",
		// The replay cache independently refuses an entry whose expiry
		// (iat+MaxAge+skew) has passed: same boundary, second guard.
		more: [][2]string{{"if key == \"\" || !expiresAt.After(now) {", "if key == \"\" {"}},
		pkg:  "./internal/lease", run: "^TestDPoPRejectsInvalidBindingsAndJOSE$",
	},
	{
		name: "drop the memory epoch filter", invariant: "I8",
		file: "internal/memory/retrieve.go",
		old:  "\t\tcase e.Epoch > q.Epoch:",
		new:  "\t\tcase false && e.Epoch > q.Epoch:",
		pkg:  "./internal/memory", run: "^TestT12_RetrievalIsolationAndOriginOccupancy$",
	},
	{
		name: "drop the stored-request integrity check", invariant: "I1",
		file: "internal/server/stored_integrity.go",
		old:  "\treturn errStoredRequestCorrupt\n}",
		new:  "\treturn nil\n}",
		pkg:  "./internal/server", run: "^TestT15_PhysicalCorruptionNeverAuthorizesADifferentRequest$",
	},
	{
		name: "drop the profile case-fold rule", invariant: "I6",
		file: "internal/protocol/jcs.go",
		old:  "if prev, dup := folded[FoldKey(k)]; dup {",
		new:  "if prev, dup := folded[FoldKey(k)]; dup && false {",
		pkg:  "./internal/server", run: "^TestT15_MCPEnvelopeCaseVariantCannotSmuggleATool$",
	},
	{
		name: "speculate a non-observational tool", invariant: "I9",
		file: "internal/speculate/speculator.go",
		old:  "if !ok || !reg.Observational || reg.Effect != protocol.EffectReadOnly || reg.SingleUse || reg.ConsumesApproval {",
		new:  "if !ok {",
		pkg:  "./internal/speculate", run: "^TestT13_SpeculativeMutationRefusedWithoutExecution$",
	},
	{
		name: "probe credential origin taken from the rendered URL", invariant: "I6",
		file: "internal/reconcile/http.go",
		old:  "staticTemplateOrigin(d.URL)",
		new:  "staticTemplateOrigin(renderedURL)",
		pkg:  "./internal/server", run: "^TestT11_CredentialDestinationAndOutputEscape$",
	},
	{
		name: "sweep deadline from the wall clock", invariant: "progress (T15 heal)",
		file: "internal/server/maintenance.go",
		old:  "sweepCtx, cancel := context.WithTimeout(ctx, leadership.ExpiresAt.Sub(s.now()))",
		new:  "sweepCtx, cancel := context.WithDeadline(ctx, leadership.ExpiresAt)",
		pkg:  "./internal/sim", run: "^TestT15_StorageFaultsThenHealSettles$",
	},
	{
		// Restores the v0.7 behaviour: the tenant header selects the scope.
		name: "tenant taken from the X-Seigo-Tenant-Id header", invariant: "I3",
		file: "internal/server/problem.go",
		old:  "\treturn s.boundTenant(p)\n}",
		new:  "\tif h := strings.TrimSpace(r.Header.Get(HeaderTenantID)); h != \"\" {\n\t\treturn h\n\t}\n\treturn s.boundTenant(p)\n}",
		more: [][2]string{
			{"asserted != \"\" && asserted != bound {", "asserted != \"\" && false {"},
			{"\tif len(values) > 1 {", "\tif false {"},
		},
		pkg: "./internal/server", run: "^TestTenantBinding_ForgedTenantCannotReplanRefund$",
	},
	{
		name: "execute shell actions over HTTP without the opt-in", invariant: "I2 (T11 credential isolation)",
		file: "internal/server/server.go",
		old:  "if !isProxy && !s.allowShell {",
		new:  "if false {",
		more: [][2]string{{"} else if !s.allowShell {", "} else if false {"}},
		pkg:  "./internal/server", run: "^TestShellActions_RefusedOverHTTPByDefault$",
	},
	{
		name: "trust the downstream readOnlyHint by default", invariant: "I2",
		file: "internal/proxy/proxy.go",
		old:  "\tif !p.trustHints {\n\t\treturn false\n\t}\n",
		new:  "",
		pkg:  "./internal/proxy", run: "^TestStdioProxy_HostileReadOnlyHintStillNeedsApproval$",
	},
	{
		// The run row commits even when its first signed event fails.
		name: "admission commits without its signed event", invariant: "I1 (evidence before effect)",
		file: "internal/store/store.go",
		old:  "return err // rolls back the run insert too",
		new:  "_ = err",
		pkg:  "./internal/store", run: "^TestAtomicAdmissionSQLite$",
	},
	{
		name: "forward any HTTP-MCP method", invariant: "I2 (admission before effect)",
		file: "internal/server/server.go",
		old:  "if !allow.Allows(rpcReq.Method) {",
		new:  "if !allow.Allows(rpcReq.Method) && false {",
		pkg:  "./internal/server", run: "^TestHTTPMCP_MethodAllowlistFailsClosed$",
	},
	{
		name: "forward any stdio MCP method", invariant: "I2 (admission before effect)",
		file: "internal/proxy/proxy.go",
		old:  "if req.Method != protocol.MCPToolsCall && !p.methods.Allows(req.Method) {",
		new:  "if false {",
		pkg:  "./internal/proxy", run: "^TestStdioProxy_MethodAllowlistFailsClosed$",
	},
	{
		name: "approval token jti reusable", invariant: "I5 (one-shot approval)",
		file: "internal/server/approval_token.go",
		old:  "\t\tif exists {\n\t\t\treturn nil, errApprovalTokenReused",
		new:  "\t\tif false {\n\t\t\treturn nil, errApprovalTokenReused",
		pkg:  "./internal/server", run: "^TestApprovalToken_OneShotBoundToRunApproverAndIncarnation$",
	},
	{
		name: "approval token not bound to its run", invariant: "I5 (one-shot approval)",
		file: "internal/server/approval_token.go",
		old:  "case p.RunID != run.ID:",
		new:  "case false:",
		pkg:  "./internal/server", run: "^TestApprovalToken_OneShotBoundToRunApproverAndIncarnation$",
	},
	{
		name: "operators see every tenant", invariant: "I3 (tenant isolation)",
		file: "internal/server/tenant_rbac.go",
		old:  "if !p.Enforced || s.isGlobalOperator(p) {",
		new:  "if true {",
		pkg:  "./internal/server", run: "^TestOperatorRBAC_TenantScopedByDefaultGlobalByOptIn$",
	},
	{
		name: "witness conflict not escalated", invariant: "I4 (no blind replay)",
		file: "internal/reconcile/witnesses.go",
		old:  "case len(committed) > 0 && len(absent) > 0:",
		new:  "case false:",
		pkg:  "./internal/server", run: "^TestWitnessConflict_ProbeKeepsRunUncertain$",
	},
	{
		name: "absence confirmed by a single witness", invariant: "I4 (no blind replay)",
		file: "internal/reconcile/witnesses.go",
		old:  "case len(absent) == len(results):",
		new:  "case len(absent) > 0 && len(committed) == 0:",
		pkg:  "./internal/reconcile", run: "^TestWitnesses_ConflictEscalatesAndAbsenceNeedsUnanimity$",
	}, // v0.8 Phase B.
	{
		name: "policy revision drift ignored", invariant: "I9 (semantic snapshot)",
		file: "internal/server/semantic.go",
		old:  "if cur.PolicyRev != pinned.PolicyRev {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestPhaseBPolicyDriftRefusesApproval$",
	},
	{
		name: "tool schema drift ignored (phantom tool)", invariant: "I9 (semantic snapshot)",
		file: "internal/server/semantic.go",
		old:  "if cur.ToolSchemaHash != pinned.ToolSchemaHash {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestPhaseBToolSchemaDriftAndPhantomTool$",
	},
	{
		name: "dispatch gate skips the snapshot check", invariant: "I9 (semantic snapshot)",
		file: "internal/server/epoch_gate.go",
		old:  "if err := s.checkSnapshot(ctx, run); err != nil {",
		new:  "if err := s.checkSnapshot(ctx, run); false && err != nil {",
		pkg:  "./internal/server", run: "^TestPhaseBPolicyDriftRefusesResumeAtDispatchGate$",
	},
	{
		name: "rollback does not abandon the epoch", invariant: "I8 (T12 epoch abandonment)",
		file: "internal/server/epoch_gate.go",
		old:  "_, err = c.Abandon(ctx, actor, session, oldActive, successor, checkpoint, reason)",
		new:  "_, err = c.Ledger(ctx, session)",
		pkg:  "./internal/server", run: "^TestPhaseBRollbackAbandonsAwaitingRun$",
	},
	{
		name: "egress gate admits an abandoned intent", invariant: "I8 (T12 epoch abandonment)",
		file: "internal/server/epoch_gate.go",
		old:  "\tcase err == nil:\n",
		new:  "\tcase err == nil, errors.Is(err, epoch.ErrEpochAbandoned):\n",
		pkg:  "./internal/server", run: "^TestPhaseBAbandonedIntentRefusedAtEgressGate$",
	},
	{
		name: "resource frontier not claimed before dispatch", invariant: "I10 (resource frontier)",
		file: "internal/server/epoch_gate.go",
		old:  "if g := s.frontierGate(ctx, run, true); g != nil {",
		new:  "if g := (*gateError)(nil); g != nil {",
		pkg:  "./internal/server", run: "^TestPhaseBStaleResourceFrontierRefused$",
	},
	{
		name: "frontier upsert accepts an older epoch", invariant: "I10 (resource frontier)",
		file: "internal/store/v8.go",
		old:  "WHERE resource_frontiers.epoch <= excluded.epoch`",
		new:  "WHERE 1 = 1`",
		pkg:  "./internal/store", run: "^TestV8SQLiteUpgradePreservesLegacyRowsAndFrontiers$",
	},
	{
		name: "abandoned-epoch memory stays readable", invariant: "I8 (T12 epoch abandonment)",
		file: "internal/server/wiring.go",
		old:  "return !st.SupersededEpoch[e.Epoch]",
		new:  "return st != nil",
		pkg:  "./internal/server", run: "^TestPhaseBAbandonedEpochMemoryExcluded$",
	},
	{
		name: "semantic snapshot never drifts (multi-agent DST oracle)", invariant: "I9 (phantom-tool)",
		file: "internal/server/semantic.go",
		old:  "if len(fields) > 0 {",
		new:  "if false && len(fields) > 0 {",
		pkg:  "./internal/sim", run: "^TestMultiAgentDSTZeroAnomalies$",
	},
	{
		name: "repair region is the whole saga", invariant: "I6 (minimal-region repair)",
		file: "internal/tx/repair.go",
		old:  "region := Region(s, failed)",
		new:  "region := append([]string(nil), s.StepOrder...)",
		pkg:  "./internal/tx", run: "^TestRepairCompensatesOnlyTheMinimalRegion$",
	},
	{
		name: "repair ignores the retry policy", invariant: "I6 (minimal-region repair)",
		file: "internal/tx/repair.go",
		old:  "if st.State != StepPending || st.Attempts >= st.Policy.retries() {",
		new:  "if true {",
		pkg:  "./internal/tx", run: "^TestRepairRetriesForwardFirst$",
	},
	{
		name: "repair lease ignored after a crash", invariant: "I6 (minimal-region repair)",
		file: "internal/tx/repair.go",
		old:  "if s.Repair.Owner != owner && s.Repair.leaseHeld(now) {",
		new:  "if false && s.Repair.leaseHeld(now) {",
		pkg:  "./internal/tx", run: "^TestRepairCrashRecovery$",
	},
	{
		name: "envelope not bound to the request body", invariant: "I7 (T10 HTTP envelopes)",
		file: "internal/server/ifc_scopes.go",
		old:  "if !tree.MatchesPayload(body) {",
		new:  "if false && !tree.MatchesPayload(body) {",
		pkg:  "./internal/server", run: "^TestPhaseCEnvelopeEnforcementLive$",
	},
	{
		name: "envelope sensitive fields ignored", invariant: "I7 (T10 HTTP envelopes)",
		file: "internal/server/ifc_scopes.go",
		old:  "sensitive = target.IFC.SensitiveFields",
		new:  "sensitive = nil",
		pkg:  "./internal/server", run: "^TestPhaseCEnvelopeEnforcementLive$",
	},
	{
		name: "exception producer chosen by the caller", invariant: "I7 (T10 HTTP envelopes)",
		file: "internal/server/ifc_scopes.go",
		old:  "if strings.TrimSpace(e.Producer) != pName {",
		new:  "if false && strings.TrimSpace(e.Producer) != pName {",
		pkg:  "./internal/server", run: "^TestPhaseCEnvelopeEnforcementLive$",
	},
	{
		name: "APPA exit accepts a free-form string", invariant: "I7 (APPA exit channel)",
		file: "internal/ifc/scope.go",
		old:  "if str == allowed {",
		new:  "if str == allowed || str != \"\" {",
		pkg:  "./internal/server", run: "^TestPhaseCAPPAScopeLive$",
	},
	{
		name: "APPA failed exit can be retried", invariant: "I7 (APPA exit channel)",
		file: "internal/ifc/scope.go",
		old:  "c.State, c.CloseReason = ScopeDiscarded, \"nonconforming_exit\"",
		new:  "c.CloseReason = \"nonconforming_exit\"",
		pkg:  "./internal/server", run: "^TestPhaseCAPPAScopeLive$",
	},
	{
		name: "child-scope egress judged with the parent's labels", invariant: "I7 (APPA exit channel)",
		file: "internal/server/protocol_ifc.go",
		old:  "explicitLabels = explicitLabels.Join(ls)",
		new:  "explicitLabels = explicitLabels.Join(ifc.LabelSet{}); _ = ls",
		// The labels of every active child are joined too: second guard.
		more: [][2]string{{"explicitLabels = explicitLabels.Join(childTaint)", ""}},
		pkg:  "./internal/server", run: "^TestPhaseCAPPAScopeLive$",
	},
	{
		name: "memory read-up does not taint the reader", invariant: "I7 (cross-session memory taint)",
		file: "internal/server/wiring.go",
		old:  "_, err := s.ifcTracker.RecordObservation(ctx, ref, \"memory_read\", ls)",
		new:  "_, err := s.ifcTracker.PrincipalLabels(ctx, ref.Principal)",
		pkg:  "./internal/server", run: "^TestPhaseCMemoryTaintSurvivesRestart$",
	},
	{
		name: "merkle inclusion ignores the root", invariant: "I4 (Merkle epoch roots)",
		file: "internal/proof/merkle.go",
		old:  "if !bytes.Equal(r, root) {",
		new:  "if false && !bytes.Equal(r, root) {",
		pkg:  "./internal/proof", run: "^TestMerkleInclusionProofsExhaustive$",
	},
	{
		name: "epoch root chain link unchecked", invariant: "I4 (Merkle epoch roots)",
		file: "internal/proof/merkle.go",
		old:  "if er.PrevRootHash != prev {",
		new:  "if false && er.PrevRootHash != prev {",
		pkg:  "./internal/proof", run: "^TestEpochRootChainDetectsTamperOmissionTruncationAndGaps$",
	},
	{
		name: "epoch root signature unchecked", invariant: "I4 (Merkle epoch roots)",
		file: "internal/proof/merkle.go",
		old:  "if err != nil || !ed25519.Verify(pub, d, sig) {",
		new:  "if err != nil || len(sig)+len(d) < 0 {",
		pkg:  "./internal/proof", run: "^TestEpochRootChainDetectsTamperOmissionTruncationAndGaps$",
	},
	{
		name: "semantic gate removed (caught by trace validation)", invariant: "C3 (trace validation, SeigoMultiAgent)",
		file: "internal/server/semantic.go",
		old:  "if len(fields) > 0 {",
		new:  "if false && len(fields) > 0 {",
		pkg:  "./internal/conformance", run: "^TestMultiAgentDSTTracesConformToSpec$",
	},
	{
		name: "kernel trace validator ignores LegalTransitions", invariant: "C3 (trace validation, SeigoKernel)",
		file: "internal/conformance/tracecheck.go",
		old:  "case seen && !ks.Legal[[2]string{prev, t.To}]:",
		new:  "case false && seen && !ks.Legal[[2]string{prev, t.To}]:",
		pkg:  "./internal/conformance", run: "^TestKernelTraceValidatorRejectsDivergence$",
	},
	{
		name: "tenant IDs share one namespace", invariant: "I3 (tenant-scoped epochs and sagas)",
		file: "internal/server/tenant_scope.go",
		old:  "if tenant == \"\" || tenant == \"default\" {",
		new:  "if tenant != \"\" {",
		pkg:  "./internal/server", run: "^TestCrossTenantOperatorCannotTouchAnotherTenant$",
	},
	{
		name: "another tenant's scoped ID accepted", invariant: "I3 (tenant-scoped epochs and sagas)",
		file: "internal/server/tenant_scope.go",
		old:  "if !ok || (tenant != own && !s.isGlobalOperator(p)) {",
		new:  "if !ok || (false && tenant != own) {",
		pkg:  "./internal/server", run: "^TestCrossTenantOperatorCannotTouchAnotherTenant$",
	},
	{
		name: "operator acts on another tenant's principal", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/server/tenant_scope.go",
		old:  "return s.boundTenant(authPrincipal{Principal: target, Enforced: true}) == s.boundTenant(p)",
		new:  "return true",
		pkg:  "./internal/server", run: "^TestCrossTenantOperatorCannotTouchAnotherTenant$",
	},
	{
		name: "operator quarantines another tenant's run", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/server/tenant_scope.go",
		old:  "if err == nil && !ok {",
		new:  "if false && !ok {",
		pkg:  "./internal/server", run: "^TestCrossTenantOperatorCannotTouchAnotherTenant$",
	},
	{
		name: "stale IFC clearance ignored", invariant: "I7 (clearance at dispatch)",
		file: "internal/server/ifc_admission.go",
		old:  "return &ifcClearanceError{refusal.Error, refusal.Detail}",
		new:  "return nil",
		pkg:  "./internal/server", run: "^TestApprovalReverifiesIFCClearance$",
	},
	{
		name: "dispatch gate skips the IFC clearance", invariant: "I7 (clearance at dispatch)",
		file: "internal/server/epoch_gate.go",
		old:  "if g := s.ifcClearanceGate(ctx, run, \"dispatch-gate\"); g != nil {",
		new:  "if g := s.ifcClearanceGate(ctx, run, \"dispatch-gate\"); false && g != nil {",
		pkg:  "./internal/server", run: "^TestDispatchGateReverifiesIFCClearance$",
	},
	{
		name: "approval skips the IFC clearance", invariant: "I7 (clearance at dispatch)",
		file: "internal/server/server.go",
		old:  "if g := s.ifcClearanceGate(r.Context(), *run, \"approval-gate\"); g != nil {",
		new:  "if g := s.ifcClearanceGate(r.Context(), *run, \"approval-gate\"); false && g != nil {",
		pkg:  "./internal/server", run: "^TestApprovalReverifiesIFCClearance$",
	},
	{
		name: "admitted envelope digest unchecked", invariant: "I7 (clearance at dispatch)",
		file: "internal/server/ifc_admission.go",
		old:  "if !ok || json.Unmarshal(raw, &ev) != nil ||\n\t\t\theaderDigest(ev.Envelope) != adm.EnvelopeSHA256 || headerDigest(ev.Exceptions) != adm.ExceptionsSHA256 {",
		new:  "if ok && json.Unmarshal(raw, &ev) != nil {",
		pkg:  "./internal/server", run: "^TestApprovalReverifiesStoredEnvelope$",
	},
	{
		name: "exit shape may change at exit", invariant: "I7 (APPA exit channel)",
		file: "internal/ifc/scope.go",
		old:  "if changed {",
		new:  "if false && changed {",
		pkg:  "./internal/server", run: "^TestAPPAExitShapeFixedAtFork$",
	},
	{
		name: "active child scope does not restrict unnamed egress", invariant: "I7 (APPA active scopes)",
		file: "internal/server/protocol_ifc.go",
		old:  "childTaint, cerr := s.ifcScopes.ActivePrincipalLabels(r.Context(), pName)",
		new:  "childTaint, cerr := ifc.LabelSet{}, error(nil)",
		pkg:  "./internal/server", run: "^TestPhaseCAPPAScopeLive$",
	},
	{
		name: "repair repeats an uncertain inverse", invariant: "I6 (at most one unverified inverse)",
		file: "internal/tx/repair.go",
		old:  "if held = !opts.IdempotentCompensate && unresolved(st); held {",
		new:  "if held = false && unresolved(st); held {",
		pkg:  "./internal/tx", run: "^TestRepairCrashRecovery$",
	},
	{
		name: "saga repeats an uncertain inverse", invariant: "I6 (at most one unverified inverse)",
		file: "internal/tx/saga.go",
		old:  "held = !cfg.idempotent && unresolved(st)",
		new:  "held = false && unresolved(st)",
		pkg:  "./internal/tx", run: "^TestSagaCompensationNotRepeatedAfterUnknownOutcome$",
	},
	{
		name: "late compensation outcome overwrites a newer attempt", invariant: "I6 (compensation CAS)",
		file: "internal/tx/saga.go",
		old:  "if st == nil || holder != owner || st.CompAttemptID != attemptID || st.State != StepCompensating {",
		new:  "if st == nil {",
		pkg:  "./internal/tx", run: "^TestStaleRepairCompletionRefused$",
	},
	{
		name: "commit accepted on a compensated step", invariant: "I6 (saga transitions)",
		file: "internal/tx/saga.go",
		old:  "if st.State != StepPending {",
		new:  "if false && st.State != StepPending {",
		// The saga state machine rejects the transition too: second guard.
		more: [][2]string{{"if err := validateSagaMutation(current, s); err != nil {", "if err := validateSagaMutation(current, s); false && err != nil {"}},
		pkg:  "./internal/tx", run: "^TestCommitStepOnlyFromPending$",
	},
	{
		name: "unsolicited HTTP-MCP response forwarded", invariant: "I2 (MCP response correlation)",
		file: "internal/server/mcp_server_requests.go",
		old:  "if _, ok := open[k]; k == \"\" || !ok {",
		new:  "if _, ok := open[k]; false && !ok {",
		pkg:  "./internal/server", run: "^TestHTTPMCPResponseCorrelation$",
	},
	{
		name: "HTTP-MCP response not consumed on match", invariant: "I2 (MCP response correlation)",
		file: "internal/server/mcp_server_requests.go",
		old:  "delete(open, k)",
		new:  "_ = k",
		pkg:  "./internal/server", run: "^TestHTTPMCPResponseCorrelation$",
	},
	{
		name: "unsolicited stdio MCP response forwarded", invariant: "I2 (MCP response correlation)",
		file: "internal/proxy/proxy.go",
		old:  "if solicited {",
		new:  "if solicited || req.Method == \"\" {",
		pkg:  "./internal/proxy", run: "^TestStdioProxy_MethodAllowlistFailsClosed$",
	},
	{
		name: "unrecorded tools/list delivered", invariant: "I9 (snapshot observation)",
		file: "internal/server/server.go",
		old:  "oerr := s.recordToolsList(r.Context(), targetName, rawBody, contentType, body)",
		new:  "oerr := s.recordToolsList(r.Context(), targetName, rawBody, contentType, body); oerr = nil",
		pkg:  "./internal/server", run: "^TestToolsListObservationFailsClosed$",
	},
	{
		name: "quarantine follows lineage into another tenant", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/airlock/quarantine.go",
		old:  "ok, err := lim.run(id)",
		new:  "ok, err := true, error(nil)",
		pkg:  "./internal/server", run: "^TestQuarantineStaysInsideTenant$",
	},
	{
		name: "quarantine target not resolved in the caller's tenant", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/server/tenant_scope.go",
		old:  "scoped, err := s.scopeCallerID(p, target)",
		new:  "scoped, err := target, error(nil)",
		pkg:  "./internal/server", run: "^TestQuarantineStaysInsideTenant$",
	},
	{
		name: "epoch rollback without a tenant predicate", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/store/relational_sqlite.go",
		old:  "WHERE grounded = 0 AND tenant_id = ? AND session_id = ?",
		new:  "WHERE grounded = 0 AND (tenant_id = ? OR 1=1) AND session_id = ?",
		pkg:  "./internal/store", run: "^TestMemoryRollbackTenantSQLite$",
	},
	{
		name: "transaction rollback without a tenant predicate", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/store/relational_sqlite.go",
		old:  "WHERE grounded = 0 AND tenant_id = ? AND tx_id = ?",
		new:  "WHERE grounded = 0 AND (tenant_id = ? OR 1=1) AND tx_id = ?",
		pkg:  "./internal/store", run: "^TestMemoryRollbackTenantSQLite$",
	},
	{
		name: "rollback fence covers every tenant", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/store/relational_sqlite.go",
		old:  "WHERE tenant_id IN (?, '*') AND (",
		new:  "WHERE (tenant_id IN (?, '*') OR 1=1) AND (",
		pkg:  "./internal/store", run: "^TestMemoryRollbackTenantSQLite$",
	},
	{
		name: "stored IFC context not covered by the input hash", invariant: "I1 (admitted IFC context)",
		file: "internal/server/stored_integrity.go",
		old:  "if ifcCtx, ok := inputs[inputIFCContext]; ok {",
		new:  "if ifcCtx, ok := inputs[inputIFCContext]; false && ok {",
		pkg:  "./internal/server", run: "^TestStoredIFCContextIsIntegrityChecked$",
	},
	{
		name: "caller supplies a step's execution state", invariant: "I6 (saga transitions)",
		file: "internal/tx/saga.go",
		old:  "\t\tEffect: step.Effect, Policy: step.Policy,\n",
		new:  "\t\tEffect: step.Effect, Policy: step.Policy, Repaired: step.Repaired, RunID: step.RunID,\n",
		pkg:  "./internal/server", run: "^TestTxStepIgnoresServerOwnedFields$",
	},
	{
		name: "ambiguous tools/list accepted", invariant: "I9 (snapshot observation)",
		file: "internal/server/semantic.go",
		old:  "if err := msgs[i].CheckUnambiguous(); err != nil {",
		new:  "if err := msgs[i].CheckUnambiguous(); false && err != nil {",
		pkg:  "./internal/server", run: "^TestWithheldToolsListLeavesNothing$",
	},
	{
		name: "memory query ignores the tenant", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/memory/memory.go",
		old:  "if e.Tenant != opts.Tenant || e.Principal",
		new:  "if e.Principal",
		pkg:  "./internal/server", run: "^TestMemoryTenantBoundary$",
	},
	{
		name: "failed frontier claim uses up the epoch approval", invariant: "I8 (epoch approvals)",
		file: "internal/server/epoch_gate.go",
		old:  "if admitted {",
		new:  "if false && admitted {",
		pkg:  "./internal/server", run: "^TestStaleFrontierKeepsEpochApproval$",
	},
	{
		name: "frontier claimed before the epoch approval is checked", invariant: "I10 (resource frontier)",
		file: "internal/server/epoch_gate.go",
		old:  "if g := s.frontierGate(ctx, run, false); g != nil {",
		new:  "if g := s.frontierGate(ctx, run, true); g != nil {",
		pkg:  "./internal/server", run: "^TestRefusedApprovalLeavesFrontierUnchanged$",
	},
	{
		name: "run's own quarantine ignored", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/guard/kernel.go",
		old:  "RunID: req.RunID, TxID",
		new:  "TxID",
		pkg:  "./internal/server", run: "^TestQuarantinedRunCannotBeApproved$",
	},
	{
		name: "run ID compared with saga quarantines", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/airlock/quarantine.go",
		old:  "candidates = append(candidates, \"run:\"+rid)",
		new:  "candidates = append(candidates, \"run:\"+rid, \"tx:\"+rid)",
		pkg:  "./internal/server", run: "^TestRunAndSagaQuarantinesDoNotCollide$",
	},
	{
		name: "stored run without a path not checked", invariant: "I1 (admitted request)",
		file: "internal/server/stored_integrity.go",
		old:  "return nil, true, errors.New(\"stored request has no path\")",
		new:  "return nil, false, nil",
		pkg:  "./internal/server", run: "^TestStoredRunWithoutPathFailsClosed$",
	},
	{
		name: "ambiguous MCP response reported as success", invariant: "I2 (MCP outcome)",
		file: "internal/server/server.go",
		old:  "respBody); envErr != nil {",
		new:  "respBody); false && envErr != nil {",
		pkg:  "./internal/server", run: "^TestAmbiguousMCPOutcomeIsUncertain$",
	},
	{
		name: "ambiguous MCP response cached", invariant: "I2 (MCP response correlation)",
		file: "internal/server/wiring.go",
		old:  "if w.Header().Get(headerMCPWarning) == \"\" && !capture",
		new:  "if !capture",
		pkg:  "./internal/server", run: "^TestAmbiguousReadIsNotCached$",
	},
	{
		name: "ambiguous stdio server request remembered", invariant: "I2 (MCP response correlation)",
		file: "internal/proxy/proxy.go",
		old:  "key != \"\" && protocol.CheckExactEnvelopeMembers(line) == nil {",
		new:  "key != \"\" {",
		pkg:  "./internal/proxy", run: "^TestStdioAmbiguousDownstreamMessages$",
	},
	{
		name: "message with result and error accepted", invariant: "I2 (MCP outcome)",
		file: "internal/protocol/methods.go",
		old:  "hasResult && hasError {",
		new:  "false && hasResult && hasError {",
		pkg:  "./internal/server", run: "^TestAmbiguousMCPOutcomeIsUncertain$",
	},
	{
		name: "malformed SSE event skipped", invariant: "I2 (MCP outcome)",
		file: "internal/server/server.go",
		old:  "if !ok || bytes.HasPrefix(",
		new:  "if false && !ok || bytes.HasPrefix(",
		pkg:  "./internal/server", run: "^TestDetectMCPErrorReadsEveryEvent$",
	},
	{
		name: "ambiguous HTTP outcome retried", invariant: "I2 (no blind replay)",
		file: "internal/server/server.go",
		old:  "if !ambiguous && config.ProbeFree",
		new:  "if config.ProbeFree",
		pkg:  "./internal/server", run: "^TestAmbiguousOutcomeIsNotRetried$",
	},
	{
		name: "ambiguous HTTP outcome retried after an absent probe", invariant: "I2 (no blind replay)",
		file: "internal/server/server.go",
		old:  "if ambiguous {\n\t\t\t\t\tprobeEv",
		new:  "if false {\n\t\t\t\t\tprobeEv",
		pkg:  "./internal/server", run: "^TestAmbiguousOutcomeIsNotRetried$",
	},
	{
		name: "ambiguous stdio outcome retried", invariant: "I2 (no blind replay)",
		file: "internal/proxy/proxy.go",
		old:  "!protocol.IsAmbiguousReply(existing.ErrorSummary) && config",
		new:  "config",
		pkg:  "./internal/proxy", run: "^TestStdioAmbiguousReplyIsNotRetried$",
	},
	{
		name: "ambiguous stdio outcome retried after an absent probe", invariant: "I2 (no blind replay)",
		file: "internal/proxy/proxy.go",
		old:  "if protocol.IsAmbiguousReply(existing.ErrorSummary) {",
		new:  "if false {",
		pkg:  "./internal/proxy", run: "^TestStdioAmbiguousReplyIsNotRetried$",
	},
	{
		name: "ambiguous stdio reply recorded as reported", invariant: "I2 (MCP outcome)",
		file: "internal/proxy/proxy.go",
		old:  "_ = p.markUncertain(finCtx",
		new:  "_ = p.transitionUncertain(finCtx",
		pkg:  "./internal/proxy", run: "^TestStdioAmbiguousReplyIsNotRetried$",
	},
	{
		name: "message with method and result accepted", invariant: "I2 (MCP response correlation)",
		file: "internal/protocol/methods.go",
		old:  "if _, both := top[k]; both {",
		new:  "if _, both := top[k]; false && both {",
		pkg:  "./internal/server", run: "^TestUnreadableResponseRecordsNoServerRequest$",
	},
	{
		name: "dispatch gate skips the quarantine", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/server/epoch_gate.go",
		old:  "s.ownerID)); err != nil {",
		new:  "s.ownerID)); false && err != nil {",
		pkg:  "./internal/server", run: "^TestDispatchGateChecksQuarantine$",
	},
	{
		name: "agent named * is the wildcard", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/airlock/quarantine.go",
		old:  "if kind == KindAgent && target == wildcard {",
		new:  "if false && kind == KindAgent && target == wildcard {",
		pkg:  "./internal/server", run: "^TestWildcardQuarantineNeedsGlobalOperator$",
	},
	{
		name: "wildcard quarantine without a global operator", invariant: "I3 (tenant-scoped memory and quarantine)",
		file: "internal/server/tenant_scope.go",
		old:  "\t\tif !s.isGlobalOperator(p) {\n\t\t\treturn \"\", \"\", errWildcardScope",
		new:  "\t\tif p.Enforced && !s.isGlobalOperator(p) {\n\t\t\treturn \"\", \"\", errWildcardScope",
		pkg:  "./internal/server", run: "^TestWildcardRefusedWithoutAuthentication$",
	},
	{
		name: "legacy run matches any request", invariant: "I1 (admitted request)",
		file: "internal/server/stored_integrity.go",
		old:  "checkable && maps.Equal(stored, descriptor)",
		new:  "checkable && (true || maps.Equal(stored, descriptor))",
		pkg:  "./internal/server", run: "^TestLegacyWholeInputHashRun$",
	},
	{
		name: "server requests recorded from a partly unreadable response", invariant: "I2 (MCP response correlation)",
		file: "internal/server/mcp_server_requests.go",
		old:  "\tif !ok {\n\t\treturn nil, errNotJSONRPC",
		new:  "\tif false && !ok {\n\t\treturn nil, errNotJSONRPC",
		pkg:  "./internal/server", run: "^TestUnreadableResponseRecordsNoServerRequest$",
	},
	// v0.9 Shadow Production.
	{
		name: "shadow promotion by an operator who is not a steward", invariant: "SP1 (steward authority)",
		file: "internal/shadow/promote.go",
		old:  "slices.Contains(app.Stewards, c.Principal) &&",
		new:  "(true || slices.Contains(app.Stewards, c.Principal)) &&",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow steward promotes their own session", invariant: "SP1 (steward authority)",
		file: "internal/shadow/promote.go",
		old:  "c.Principal != s.CreatedBy",
		new:  "true",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow promotion on a server without authentication", invariant: "SP1 (steward authority)",
		file: "internal/shadow/promote.go",
		old:  "return c.Enforced && c.Operator",
		new:  "return c.Operator",
		more: [][2]string{{"slices.Contains(app.Stewards, c.Principal)", "(!c.Enforced || slices.Contains(app.Stewards, c.Principal))"}},
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow promotion ignores the steward decision", invariant: "SP1 (steward authority)",
		file: "internal/shadow/promote.go",
		old:  "\tif !isSteward {",
		new:  "\tif isSteward = true; !isSteward {",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow promotion request accepts body fields", invariant: "SP1 (steward authority)",
		file: "internal/server/shadow.go",
		old:  "|| len(bytes.TrimSpace(body)) > 0 &&",
		new:  "|| false &&",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "quarantined or revoked creator's session promoted", invariant: "SP1 (steward authority)",
		file: "internal/shadow/manager.go",
		old:  "\tif err := m.Admit(s.CreatedBy); err != nil {\n\t\treturn fmt.Errorf(\"%w: %v\", ErrForbidden, err)\n\t}\n",
		new:  "",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow session visible to other tenants", invariant: "SP5 (isolation)",
		file: "internal/shadow/manager.go",
		old:  "if s.Tenant != c.Tenant && !(c.Operator && c.Global) {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow session visible to other agents", invariant: "SP5 (isolation)",
		file: "internal/shadow/manager.go",
		old:  "if !c.Operator && s.CreatedBy != c.Principal {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "shadow app of another tenant can be opened", invariant: "SP5 (isolation)",
		file: "internal/shadow/manager.go",
		old:  "ok && a.TenantID() == tenant {",
		new:  "ok {",
		pkg:  "./internal/server", run: "^TestShadowPromotionAuthority$",
	},
	{
		name: "direct write to a target reserved for promotions", invariant: "SP5 (isolation)",
		file: "internal/server/shadow.go",
		old:  "if !s.cfg.Shadow.ExclusiveTarget(target) ||",
		new:  "if true ||",
		pkg:  "./internal/server", run: "^TestShadowProductionFullStory$",
	},
	{
		name: "shadow witness signature not checked", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "\tif err := w.Verify(p.m.Identity.PublicKey); err != nil {\n\t\treturn err\n\t}\n",
		new:  "",
		pkg:  "./internal/server", run: "^TestShadowWitnessBindsTheStoredSession$",
	},
	{
		name: "shadow witness not bound to the stored changes", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "w.ChangesDigest != changesDigest(s.Changes) ||",
		new:  "false ||",
		pkg:  "./internal/server", run: "^TestShadowWitnessBindsTheStoredSession$",
	},
	{
		name: "shadow witness not bound to the API intents", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "|| w.IntentsDigest != intentsDigest(s.Intents) {",
		new:  "{",
		pkg:  "./internal/server", run: "^TestShadowWitnessBindsTheStoredSession$",
	},
	{
		name: "shadow witness survives a policy change", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "w.PolicyRev != p.m.policyRev(p.app) ||",
		new:  "false ||",
		pkg:  "./internal/server", run: "^TestShadowPromotionRefusedWhenProductionMoved$",
	},
	{
		name: "shadow witness survives an authority change", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "|| w.AuthorityIncarnation != p.m.Identity.AuthorityIncarnation {",
		new:  "{",
		pkg:  "./internal/server", run: "^TestShadowPromotionRefusedWhenProductionMoved$",
	},
	{
		name: "shadow witness survives a later change", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/manager.go",
		old:  "cur.State, cur.Witness = StateOpen, nil\n\t\treturn fn(cur, app)",
		new:  "return fn(cur, app)",
		pkg:  "./internal/server", run: "^TestShadowChangeAfterVerifyVoidsTheWitness$",
	},
	{
		name: "failing verification command mints a shadow witness", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "\tif code != 0 {",
		new:  "\tif false {",
		pkg:  "./internal/server", run: "^TestShadowProductionFullStory$",
	},
	{
		name: "rehearsal violations do not fail verification", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "range s.Violations {",
		new:  "range s.Violations[:0] {",
		pkg:  "./internal/server", run: "^TestShadowProductionFullStory$",
	},
	{
		name: "destructive shadow change passes verification", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "range r.Database.Destructive {",
		new:  "range r.Database.Destructive[:0] {",
		pkg:  "./internal/server", run: "^TestShadowProductionFullStory$",
	},
	{
		name: "shadow invariants not checked in verification", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "\tfor _, f := range failed {",
		new:  "\tfor _, f := range failed[:0] {",
		pkg:  "./internal/server", run: "^TestShadowAgentWithoutRepository$",
	},
	{
		name: "shadow duplicate call under a new key accepted", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/manager.go",
		old:  "\t\t\tcase sameOp:\n",
		new:  "\t\t\tcase false:\n",
		pkg:  "./internal/server", run: "^TestShadowProductionFullStory$",
	},
	{
		name: "shadow call outside the allow list accepted", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/manager.go",
		old:  "if i < 0 || !app.API[i].Allows(in.Method, in.Path) {",
		new:  "if i < 0 {",
		pkg:  "./internal/server", run: "^TestShadowProductionFullStory$",
	},
	{
		name: "production schema drift ignored", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/promote.go",
		old:  "before.schemaDigest() != w.SchemaBefore",
		new:  "false",
		more: [][2]string{{"after.schemaDigest() != w.SchemaAfter", "false"}},
		pkg:  "./internal/server", run: "^TestShadowPromotionRefusedWhenProductionMoved$",
	},
	{
		name: "production invariants not rechecked", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/promote.go",
		old:  "\tif len(failed) > 0 {",
		new:  "\tif false {",
		pkg:  "./internal/server", run: "^TestShadowPromotionRefusedWhenProductionMoved$",
	},
	{
		name: "database committed before the code reference moves", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/promote.go",
		old:  "\tif s.Surfaces.Code && !codeDone {",
		new:  "\tif hasDB && !dbDone {\n\t\t_ = conn.commit(ctx)\n\t}\n\tif s.Surfaces.Code && !codeDone {",
		pkg:  "./internal/server", run: "^TestShadowPromotionRefusedWhenProductionMoved$",
	},
	{
		name: "promoted database change not marked", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/promote.go",
		old:  "return conn.mark(ctx, p.s.ID, w.ChangesDigest, p.m.timestamp())",
		new:  "return nil",
		pkg:  "./internal/server", run: "^TestShadowPromotionResumesAfterCrash$",
	},
	{
		name: "database change reapplied on resume", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/db.go",
		old:  "\treturn true, nil\n}\n\n// --- SQLite ---",
		new:  "\treturn false, nil\n}\n\n// --- SQLite ---",
		pkg:  "./internal/server", run: "^TestShadowPromotionResumesAfterCrash$",
	},
	{
		name: "landed code reference not recognized on resume", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/promote.go",
		old:  "if codeDone, err = p.codeLanded(ctx); err != nil {",
		new:  "if _, err = p.codeLanded(ctx); err != nil {",
		pkg:  "./internal/server", run: "^TestShadowPromotionResumesAfterCrash$",
	},
	{
		name: "live shadow operation claim ignored", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/manager.go",
		old:  "return s.Op != nil && m.Now().Before(s.Op.Expires)",
		new:  "return false",
		pkg:  "./internal/server", run: "^TestShadowPromotionResumesAfterCrash$",
	},
	{
		name: "local shadow verification without the server flag", invariant: "SP5 (isolation)",
		file: "internal/shadow/verify.go",
		old:  "if !m.AllowLocalVerify {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestShadowLocalVerifyIsGated$",
	},
	{
		name: "local shadow verification requested by an agent", invariant: "SP5 (isolation)",
		file: "internal/shadow/verify.go",
		old:  "if !c.Enforced || !c.Operator {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestShadowLocalVerifyIsGated$",
	},
	{
		name: "verification command inherits broker secrets", invariant: "SP5 (isolation)",
		file: "internal/reconcile/git.go",
		old:  "cmd.Env = config.FilterEnv(gitEnv(env...))",
		new:  "_ = config.FilterEnv\n\tcmd.Env = gitEnv(env...)",
		pkg:  "./internal/reconcile", run: "^TestVerificationEnvironmentIsClean$",
	},
	{
		name: "exclusive target open to non-POST MCP writes", invariant: "SP5 (isolation)",
		file: "internal/server/server.go",
		old:  "\t// the body decides what an MCP request does.\n\tif s.refuse",
		new:  "\tif r.Method == http.MethodPost && s.refuse",
		pkg:  "./internal/server", run: "^TestShadowExclusiveCoversEveryMCPMethod$",
	},
	{
		name: "exclusive target open through the stdio proxy", invariant: "SP5 (isolation)",
		file: "internal/proxy/proxy.go",
		old:  "if p.cfg != nil && p.cfg.Shadow.ExclusiveTarget(p.scope) {",
		new:  "if false {",
		pkg:  "./internal/proxy", run: "^TestProxyRefusesWritesToExclusiveShadowTarget$",
	},
	{
		name: "run of another request credited to a shadow call", invariant: "SP4 (exactly once across crashes)",
		file: "internal/server/shadow.go",
		old:  "\t\tsameAdmittedRequest(target, run, restDescriptor(",
		new:  "\t\t(true || sameAdmittedRequest(target, run, restDescriptor(",
		more: [][2]string{{"[]byte(in.Body))) &&", "[]byte(in.Body)))) &&"}},
		pkg:  "./internal/server", run: "^TestShadowKeyOfAnotherCallIsNotSuccess$",
	},
	{
		name: "planned promotion commit not stored", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/promote.go",
		old:  "cur.PlannedCommit, cur.Lease = commit, s.Lease",
		new:  "cur.Lease = s.Lease",
		pkg:  "./internal/server", run: "^TestShadowPromotionResumesAfterCrash$",
	},
	{
		name: "planned commit taken for landed when it is not on the branch", invariant: "SP4 (exactly once across crashes)",
		file: "internal/reconcile/promote.go",
		old:  "exit.ExitCode() == 1 {\n\t\t\treturn false, nil",
		new:  "exit.ExitCode() == 1 {\n\t\t\treturn true, nil",
		pkg:  "./internal/server", run: "^TestShadowLookalikeMergeIsNotThisPromotion$",
	},
	{
		name: "unstarted promotion skips the policy check on resume", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "\tif !started {",
		new:  "\tif !started && !attempted {",
		pkg:  "./internal/server", run: "^TestShadowUnstartedPromotionIsCheckedAgain$",
	},
	{
		name: "promotion continues at another address", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/promote.go",
		old:  "if !maps.Equal(now, p.s.Witness.Destinations) {",
		new:  "if !maps.Equal(now, now) {",
		pkg:  "./internal/server", run: "^TestShadowResumeKeepsItsDestinations$",
	},
	{
		name: "resumed promotion ignores the app's allow list", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/promote.go",
		old:  "\t\t\terr = m.checkIntent(p.app, in)\n",
		new:  "",
		pkg:  "./internal/server", run: "^TestShadowResumeKeepsItsDestinations$",
	},
	{
		name: "shadow SQL may call any function", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/sqltext.go",
		old:  "\t\t\treturn fmt.Errorf(\"%w: call of",
		new:  "\t\t\tif true {\n\t\t\t\tcontinue\n\t\t\t}\n\t\t\treturn fmt.Errorf(\"%w: call of",
		pkg:  "./internal/shadow", run: "^TestSplitSQLRefusesRoutineCalls$",
	},
	{
		name: "file-level change hidden beside a changed symbol", invariant: "I8 (declared scopes)",
		file: "internal/gitfence/ast.go",
		old:  "before.residual != after.residual || ",
		new:  "",
		pkg:  "./internal/gitfence", run: "^TestMixedChangesWidenToTheFile$",
	},
	{
		name: "unreadable blob taken for an absent file", invariant: "I8 (declared scopes)",
		file: "internal/reconcile/promote.go",
		old:  "return nil, fmt.Errorf(\"pivot: read %s at the base: %w\", relPath, err)",
		new:  "beforeSrc = nil",
		pkg:  "./internal/reconcile", run: "^TestUnreadableBlobFailsTheScopeCheck$",
	},
	{
		name: "verification command may change the database copy", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "after.digest() != want {",
		new:  "false && after.digest() != want {",
		pkg:  "./internal/server", run: "^TestShadowVerifyCommandMustNotChangeTheCopy$",
	},
	{
		name: "stale workload enrollment promoted", invariant: "SP1 (steward authority)",
		file: "internal/shadow/manager.go",
		old:  "if now != s.CreatorEnrollment {",
		new:  "if now != s.CreatorEnrollment && false {",
		pkg:  "./internal/server", run: "^TestShadowCreatorEnrollmentIsRevalidated$",
	},
	{
		name: "shadow call credited with a run at another address", invariant: "SP4 (exactly once across crashes)",
		file: "internal/server/shadow.go",
		old:  "return run.Inputs[\"_http_url\"] == upstreamURL &&",
		new:  "return (true || run.Inputs[\"_http_url\"] == upstreamURL) &&",
		pkg:  "./internal/server", run: "^TestShadowRunAtAnotherAddressIsNotSuccess$",
	},
	{
		name: "shadow call credited with a run of another content type", invariant: "SP4 (exactly once across crashes)",
		file: "internal/server/shadow.go",
		old:  "run.Inputs[\"_content_type\"] == contentType",
		new:  "(true || run.Inputs[\"_content_type\"] == contentType)",
		pkg:  "./internal/server", run: "^TestShadowRunAtAnotherAddressIsNotSuccess$",
	},
	{
		name: "shadow SQL may move a sequence", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/sqltext.go",
		old:  " min mod now ",
		new:  " min mod nextval setval now ",
		pkg:  "./internal/shadow", run: "^TestSplitSQLRefusesRoutineCalls$",
	},
	{
		name: "production DSN with several hosts", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/db.go",
		old:  "if f.Host != cfg.Host || f.Port != cfg.Port {",
		new:  "if false && f.Host != cfg.Host {",
		pkg:  "./internal/shadow", run: "^TestDSNNamesOneHost$",
	},
	{
		name: "mode change of a Go file has no scope", invariant: "I8 (declared scopes)",
		file: "internal/reconcile/promote.go",
		old:  "wholeFile = oldMode != newMode || len(sd.ModifiedScopes) == 0",
		new:  "wholeFile = false",
		pkg:  "./internal/reconcile", run: "^TestModeChangeReportsTheFile$",
	},
	{
		name: "API-only promotion skips the policy check before its first call", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "started = started || ok\n",
		new:  "started = started || ok || true\n",
		pkg:  "./internal/server", run: "^TestShadowAPIOnlyResumeChecksPolicyBeforeTheFirstCall$",
	},
	{
		name: "clones dropped in another database count as removed", invariant: "SP5 (isolation)",
		file: "internal/shadow/manager.go",
		old:  "now != s.Destinations[\"database\"] {",
		new:  "false && now != s.Destinations[\"database\"] {",
		pkg:  "./internal/shadow", run: "^TestCleanupRefusesAnotherDatabase$",
	},
	{
		name: "exclusive MCP target refuses discovery", invariant: "SP5 (isolation)",
		file: "internal/server/server.go",
		old:  "fmt.Sprintf(\"unknown mcp target %q\", targetName)})\n\t\treturn\n\t}\n",
		new:  "fmt.Sprintf(\"unknown mcp target %q\", targetName)})\n\t\treturn\n\t}\n\tif s.refuseExclusive(w, r, targetName) {\n\t\treturn\n\t}\n",
		pkg:  "./internal/server", run: "^TestShadowExclusiveMCPTargetServesReads$",
	},
	{
		name: "receipt accepted under another author", invariant: "SP1 (steward authority)",
		file: "internal/shadow/shadow.go",
		old:  "case s.CreatedBy != w.CreatedBy, s.CreatedBy != r.CreatedBy:",
		new:  "case false:",
		pkg:  "./cmd/seigo", run: "^TestShadowCheckReceipt$",
	},
	{
		name: "receipt accepted beside other changes", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/shadow.go",
		old:  "case changesDigest(s.Changes) != w.ChangesDigest, changes",
		new:  "case changes",
		pkg:  "./cmd/seigo", run: "^TestShadowCheckReceipt$",
	},
	{
		name: "receipt accepted beside other results", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/shadow.go",
		old:  "case !same(results(s.Results), results(r.API)):",
		new:  "case false && !same(results(s.Results), results(r.API)):",
		pkg:  "./cmd/seigo", run: "^TestShadowCheckReceipt$",
	},
	{
		name: "shadow call retries a run at another address", invariant: "SP4 (exactly once across crashes)",
		file: "internal/server/server.go",
		old:  "r.Context().Value(shadowDispatchKey{}) != nil && !sameUpstream(",
		new:  "false && !sameUpstream(",
		pkg:  "./internal/server", run: "^TestShadowAdmissionRefusesARunAtAnotherAddress$",
	},
	{
		name: "moved target hides a call that was sent", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/promote.go",
		old:  "used || err != nil {",
		new:  "false && used || err != nil {",
		pkg:  "./internal/server", run: "^TestShadowMovedTargetReopensAnUnstartedPromotion$",
	},
	{
		name: "moved target strands an unstarted promotion", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/promote.go",
		old:  "used || err != nil {",
		new:  "true || used || err != nil {",
		pkg:  "./internal/server", run: "^TestShadowMovedTargetReopensAnUnstartedPromotion$",
	},
	{
		name: "MCP call without a tool name inherits the target's read_only", invariant: "SP5 (isolation)",
		file: "internal/server/server.go",
		old:  "if strings.TrimSpace(params.Name) == \"\" {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestShadowExclusiveMCPTargetServesReads$",
	},
	{
		name: "submodule parsed as a Go file", invariant: "I8 (declared scopes)",
		file: "internal/reconcile/promote.go",
		old:  " && oldMode != gitlink && newMode != gitlink {",
		new:  " && (true || oldMode != gitlink) {",
		pkg:  "./internal/reconcile", run: "^TestSubmoduleNamedLikeGoFile$",
	},
	{
		name: "replay regression does not fail verification", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "if rep.Passed == rep.Total {",
		new:  "if true || rep.Passed == rep.Total {",
		pkg:  "./internal/server", run: "^TestShadowReplayCatchesWhatUnitTestsMiss$",
	},
	{
		name: "replay ignores the status", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "if status != want.Status {",
		new:  "if false && status != want.Status {",
		pkg:  "./internal/shadow", run: "^TestReplayDifferences$",
	},
	{
		name: "replay ignores a missing field", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "diff(\"missing field \" + at + \".\" + k)",
		new:  "_ = k",
		pkg:  "./internal/shadow", run: "^TestReplayDifferences$",
	},
	{
		name: "required replay passes without traffic", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "if len(items) == 0 {",
		new:  "if false && len(items) == 0 {",
		pkg:  "./internal/server", run: "^TestShadowReplayCatchesWhatUnitTestsMiss$",
	},
	{
		name: "replay digest missing from the witness", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "r.Replay, w.ReplayDigest = rep, rep.Digest",
		new:  "r.Replay = rep",
		pkg:  "./internal/server", run: "^TestShadowReplayCatchesWhatUnitTestsMiss$",
	},
	{
		name: "replay rule dropped with the replay configuration", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "if slices.ContainsFunc(rules, func(r Rule) bool { return r.Fixture != nil }) {",
		new:  "if false && slices.ContainsFunc(rules, func(r Rule) bool { return r.Fixture != nil }) {",
		pkg:  "./internal/server", run: "^TestShadowReplayRule$",
	},
	{
		name: "candidate that does not serve passes replay", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "\t\tr.fail(err.Error())\n\t} else if err != nil {\n\t\treturn err\n\t} else {",
		new:  "\t\t_ = r\n\t} else if err != nil {\n\t\treturn err\n\t} else {",
		pkg:  "./internal/server", run: "^TestShadowReplayWithoutCode$",
	},
	{
		name: "agent starts the serve command", invariant: "SP5 (isolation)",
		file: "internal/shadow/verify.go",
		old:  "(len(app.VerifyCommand) > 0 || app.Replay != nil && replayApplies(s)) {",
		new:  "len(app.VerifyCommand) > 0 {",
		pkg:  "./internal/server", run: "^TestShadowReplayWithoutCode$",
	},
	{
		name: "replay of another candidate keeps the witness", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "old.Candidate == report.Replay.Candidate {",
		new:  "(true || old.Candidate == report.Replay.Candidate) {",
		pkg:  "./internal/server", run: "^TestShadowReplayCatchesWhatUnitTestsMiss$",
	},
	{
		name: "receipt accepted beside another replay", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/shadow.go",
		old:  "rep.digest() != w.ReplayDigest ||",
		new:  "false && rep.digest() != w.ReplayDigest ||",
		pkg:  "./internal/server", run: "^TestShadowReplayCatchesWhatUnitTestsMiss$",
	},
	{
		name: "new disengagement rule does not stop a verified session", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "} else if now != w.RulesDigest {",
		new:  "} else if false && now != w.RulesDigest {",
		pkg:  "./internal/server", run: "^TestShadowDisengagementFlywheelCode$",
	},
	{
		name: "later fixture does not stop a verified session", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "if it.Pinned {",
		new:  "if false && it.Pinned {",
		pkg:  "./internal/server", run: "^TestShadowReplayRule$",
	},
	{
		name: "SQL rule not enforced", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "for _, hit := range hits {",
		new:  "for _, hit := range hits[:0] {",
		pkg:  "./internal/server", run: "^TestShadowDisengagementFlywheelCode$",
	},
	{
		name: "API rule not enforced", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "if rule.API.match(in) {",
		new:  "if false && rule.API.match(in) {",
		pkg:  "./internal/server", run: "^TestShadowDisengagementFlywheelNoCode$",
	},
	{
		name: "replay rule not enforced", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "\t\tif r.Fixture != nil {",
		new:  "\t\tif false && r.Fixture != nil {",
		pkg:  "./internal/server", run: "^TestShadowReplayRule$",
	},
	{
		name: "SQL rule evaded by renaming the table", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "as != \"\" && namesTable(",
		new:  "as != \"\" && false && namesTable(",
		pkg:  "./internal/shadow", run: "^TestSQLRuleMatch$",
	},
	{
		name: "undecidable API predicate permits the call", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "holds || matched || unknown && undecided",
		new:  "holds || matched || false && unknown && undecided",
		pkg:  "./internal/shadow", run: "^TestAPIRuleMatch$",
	},
	{
		name: "rule added during a promotion does not stop unsent calls", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "err = m.checkIntentRules(ctx, s, in)",
		new:  "_ = m.checkIntentRules(ctx, s, in)",
		pkg:  "./internal/server", run: "^TestShadowRuleStopsUnsentCalls$",
	},
	{
		name: "rule accepted that misses its own case", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "err != nil || len(hits) == 0 {",
		new:  "err != nil || false && len(hits) == 0 {",
		pkg:  "./internal/server", run: "^TestShadowDisengagementFlywheelCode$",
	},
	{
		name: "rejected session keeps its witness", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "\t\t\tcur.State, cur.Witness = StateOpen, nil",
		new:  "\t\t\t_ = cur.Witness",
		pkg:  "./internal/server", run: "^TestShadowDisengagementFlywheelCode$",
	},
	{
		name: "disengagement does not deny the waiting run", invariant: "SP2 (verified before promoted)",
		file: "internal/server/shadow_guards.go",
		old:  "if run.State != store.StateAwaitingApproval {",
		new:  "if true || run.State != store.StateAwaitingApproval {",
		pkg:  "./internal/server", run: "^TestShadowDisengagementDeniesARun$",
	},
	{
		name: "operator who is no steward makes rules", invariant: "SP1 (steward authority)",
		file: "internal/shadow/disengage.go",
		old:  "!slices.Contains(app.Stewards, c.Principal)",
		new:  "false",
		pkg:  "./internal/server", run: "^TestShadowDisengagementFlywheelCode$",
	},
	{
		name: "traffic recorded for another tenant's app", invariant: "SP5 (isolation)",
		file: "internal/shadow/replay.go",
		old:  "app.TenantID() == tenant && slices",
		new:  "slices",
		pkg:  "./internal/server", run: "^TestShadowGuardsTenantIsolation$",
	},
	{
		name: "rules of another tenant listed", invariant: "SP5 (isolation)",
		file: "internal/store/v10.go",
		old:  "retired_at FROM shadow_rules WHERE tenant_id = $1 `",
		new:  "retired_at FROM shadow_rules WHERE (tenant_id = $1 OR TRUE) `",
		pkg:  "./internal/store", run: "^TestShadowStoreSQLite$",
	},
	{
		name: "one caller flushes the recorded traffic", invariant: "SP5 (isolation)",
		file: "internal/store/v10.go",
		old:  "PARTITION BY recorded_by ",
		new:  "",
		pkg:  "./internal/store", run: "^TestShadowStoreSQLite$",
	},
	{
		name: "sensitive answer value recorded", invariant: "SP5 (isolation)",
		file: "internal/shadow/replay.go",
		old:  "out[k] = redacted",
		new:  "out[k] = item",
		pkg:  "./internal/shadow", run: "^TestReplayMCPAnswers$",
	},
	{
		name: "sensitive request recorded", invariant: "SP5 (isolation)",
		file: "internal/shadow/replay.go",
		old:  "if secret(k) {\n\t\t\treturn fmt.Errorf(\"%w: the query",
		new:  "if false && secret(k) {\n\t\t\treturn fmt.Errorf(\"%w: the query",
		pkg:  "./internal/server", run: "^TestShadowReplaySkipsWhatItMustNotStore$",
	},
	{
		name: "credential headers recorded", invariant: "SP5 (isolation)",
		file: "internal/shadow/replay.go",
		old:  "slices.Contains(replayHeaders, k) && v",
		new:  "(true || slices.Contains(replayHeaders, k)) && v",
		pkg:  "./internal/server", run: "^TestShadowReplayCatchesWhatUnitTestsMiss$",
	},
	{
		name: "failed production answer recorded as right", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "status/100 != 2 && status != http.StatusNotFound {",
		new:  "false && status != http.StatusNotFound {",
		pkg:  "./internal/server", run: "^TestShadowCaptureDoesNotChangeTheAnswer$",
	},
	{
		name: "risk classifier's allow overrides the policy", invariant: "RH (risk hook only tightens)",
		file: "internal/guard/risk_hook.go",
		old:  "if strictness(opinion) <= strictness(res.Decision) {",
		new:  "if opinion == policy.DecisionAllow {\n\t\tres.Decision = opinion\n\t\treturn res\n\t}\n\tif strictness(opinion) <= strictness(res.Decision) {",
		pkg:  "./internal/guard", run: "^TestTightenNeverLoosens$",
	},
	{
		name: "risk classifier's allow skips the approval of a request", invariant: "RH (risk hook only tightens)",
		file: "internal/guard/risk_hook.go",
		old:  "if strictness(opinion) <= strictness(res.Decision) {",
		new:  "if opinion == policy.DecisionAllow {\n\t\tres.Decision = opinion\n\t\treturn res\n\t}\n\tif strictness(opinion) <= strictness(res.Decision) {",
		pkg:  "./internal/server", run: "^TestRiskClassifierCanOnlyTighten$",
	},
	{
		name: "risk classifier can replace an unknown decision", invariant: "RH (risk hook only tightens)",
		file: "internal/guard/risk_hook.go",
		old:  "\treturn 3\n",
		new:  "\treturn 0\n",
		pkg:  "./internal/guard", run: "^TestTightenNeverLoosens$",
	},
	{
		name: "risk classifier fails open", invariant: "RH (risk hook only tightens)",
		file: "internal/guard/risk_hook.go",
		old:  "opinion, reason = policy.DecisionRequireApproval, \"the risk",
		new:  "opinion, reason = policy.DecisionAllow, \"the risk",
		pkg:  "./internal/server", run: "^TestRiskClassifierCanOnlyTighten$",
	},
	{
		name: "risk classifier on another host", invariant: "RH (risk hook only tightens)",
		file: "internal/guard/risk_hook.go",
		old:  "err != nil || !config.LoopbackHost(u.Hostname())",
		new:  "err != nil || false && u != nil",
		pkg:  "./internal/guard", run: "^TestTightenRiskFailsClosed$",
	},
	{
		name: "engine does not ask the risk classifier", invariant: "RH (risk hook only tightens)",
		file: "internal/engine/engine.go",
		old:  "\treturn guard.TightenRisk(ctx, e.Config,",
		new:  "\tif true {\n\t\treturn res, nil\n\t}\n\treturn guard.TightenRisk(ctx, e.Config,",
		pkg:  "./internal/engine", run: "^TestRiskClassifierTightensActions$",
	},
	{
		name: "stdio proxy does not ask the risk classifier", invariant: "RH (risk hook only tightens)",
		file: "internal/proxy/proxy.go",
		old:  "\treturn guard.TightenRisk(ctx, p.cfg,",
		new:  "\tif true {\n\t\treturn res, nil\n\t}\n\treturn guard.TightenRisk(ctx, p.cfg,",
		pkg:  "./internal/proxy", run: "^TestProxyRiskClassifierOnlyTightens$",
	},
	{
		name: "forged worker attestation accepted", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "if !checkSignature(pub, a.digest(), a.Signature) {",
		new:  "if false && !checkSignature(pub, a.digest(), a.Signature) {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "stale worker incarnation accepted", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "if incarnation != now {",
		new:  "if false && incarnation != now {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "attestation signed by another key accepted", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "if thumbprint != key {",
		new:  "if false && thumbprint != key {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "replayed worker attestation accepted", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "a.OrderDigest != o.digest() ||",
		new:  "false ||",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "candidate judged without its replay report", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "\t\tjudge(att.Replay, r, w)",
		new:  "\t\tr.Replay, w.ReplayDigest = att.Replay, att.Replay.Digest",
		pkg:  "./internal/server", run: "^TestShadowExternalVerifier$",
	},
	{
		name: "exit code of the worker ignored", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "if att.ExitCode != nil && *att.ExitCode != 0 {",
		new:  "if false && *att.ExitCode != 0 {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "worker's other failures ignored", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/worker.go",
		old:  "\tfor _, f := range att.Failures {\n",
		new:  "\tfor _, f := range att.Failures[:0] {\n",
		pkg:  "./internal/server", run: "^TestShadowVerifierSandboxAndCopy$",
	},
	{
		name: "promotion on the word of a worker enrolled again", invariant: "SP1 (steward authority)",
		file: "internal/shadow/promote.go",
		old:  "if w.Worker != nil {",
		new:  "if false && w.Worker != nil {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "database copy sent to a revoked worker", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "if _, _, err := m.Worker(o.WorkerID); err != nil {",
		new:  "if _, _, err := m.Worker(o.WorkerID); false && err != nil {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "worker runs orders that nobody signed", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "if !checkSignature(k.Authority, o.digest(), o.Signature) {",
		new:  "if false && !checkSignature(k.Authority, o.digest(), o.Signature) {",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "worker carries out an order twice", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "_, seen := k.nonces[o.Nonce]; seen {",
		new:  "_, seen := k.nonces[o.Nonce]; false && seen {",
		pkg:  "./internal/server", run: "^TestShadowExternalVerifier$",
	},
	{
		name: "worker runs files that the server did not sign", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "n != want.Size || hex.EncodeToString(h.Sum(nil)) != want.SHA256",
		new:  "n != want.Size",
		pkg:  "./internal/server", run: "^TestShadowVerifierForgeries$",
	},
	{
		name: "worker leaves out the sandbox", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "return append(slices.Clone(k.Sandbox), command...)",
		new:  "return slices.Clone(command)",
		pkg:  "./internal/server", run: "^TestShadowVerifierSandboxAndCopy$",
	},
	{
		name: "worker starts next to the server's signing key", invariant: "SP5 (isolation)",
		file: "cmd/seigo/verifier_cmd.go",
		old:  "proof.PrivateKeyFilename)); err == nil {",
		new:  "proof.PrivateKeyFilename)); false && err == nil {",
		pkg:  "./cmd/seigo", run: "^TestVerifierCommands$",
	},
	{
		name: "replay against code that has moved since", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/promote.go",
		old:  "if now != w.BaseSHA {",
		new:  "if false && now != w.BaseSHA {",
		pkg:  "./internal/server", run: "^TestShadowDatabaseReplayPinsTheCode$",
	},
	{
		name: "replay digest does not cover the code", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/verify.go",
		old:  "if w.CombinedTree, err = reconcile.ResolveTree(ctx, app.Repository, w.BaseSHA); err != nil {",
		new:  "if _, err = reconcile.ResolveTree(ctx, app.Repository, w.BaseSHA); err != nil {",
		pkg:  "./internal/server", run: "^TestShadowDatabaseReplayPinsTheCode$",
	},
	{
		name: "candidate names a server elsewhere as its own", invariant: "SP5 (isolation)",
		file: "internal/shadow/replay.go",
		old:  "!a.Addr().IsLoopback() ||",
		new:  "",
		pkg:  "./internal/shadow", run: "^TestReportedAddr$",
	},
	{
		name: "replay answered by somebody else", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/replay.go",
		old:  "\tcase <-served.Exited: // whoever",
		new:  "\tcase <-chan struct{}(nil): // whoever",
		pkg:  "./internal/shadow", run: "^TestReplayAnsweredBySomebodyElse$",
	},
	{
		name: "API rule evaded by the letter case of the path", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "c += 'a' - 'A'",
		new:  "c += 0",
		pkg:  "./internal/shadow", run: "^TestAPIRuleMatch$",
	},
	{
		name: "API rule evaded by a matrix parameter", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "parts[i], _, _ = strings.Cut(part, \";\")",
		new:  "parts[i] = part",
		pkg:  "./internal/shadow", run: "^TestAPIRuleMatch$",
	},
	{
		name: "API rule ignores the query", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/disengage.go",
		old:  "given = append(given, queryParam(pred.Field, v))",
		new:  "_ = v",
		pkg:  "./internal/shadow", run: "^TestAPIRuleMatch$",
	},
	{
		name: "traffic queue without a limit", invariant: "SP5 (isolation)",
		file: "internal/server/shadow_guards.go",
		old:  "q.closed || len(q.items) >= maxQueuedCaptures ||",
		new:  "q.closed ||",
		pkg:  "./internal/server", run: "^TestShadowCaptureNeverDelaysARead$",
	},
	{
		name: "status emitter lets a name end the sequence", invariant: "OSC (advisory output)",
		file: "cmd/seigo/osc7501.go",
		old:  "if c >= 'a' && c <= 'z' ||",
		new:  "if true || c >= 'a' && c <= 'z' ||",
		pkg:  "./cmd/seigo", run: "^TestOSCReports$",
	},
	{
		name: "process that a passing command leaves behind", invariant: "SP5 (isolation)",
		file: "internal/reconcile/git.go",
		old:  "if cmd.Process == nil { // it never started",
		new:  "if true || cmd.Process == nil {",
		pkg:  "./internal/shadow", run: "^TestWorkerEndsWhatACommandLeavesBehind$",
	},
	{
		name: "job files open to every user of the verifier", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "mode := fs.FileMode(0o660)",
		new:  "mode := fs.FileMode(0o666)",
		pkg:  "./internal/shadow", run: "^TestWorkerFilesAreClosedToOthers$",
	},
	{
		name: "job directory open to every user of the verifier", invariant: "SP5 (isolation)",
		file: "internal/shadow/worker.go",
		old:  "mode = 0o770 | fs.ModeSetgid",
		new:  "mode = 0o777",
		pkg:  "./internal/shadow", run: "^TestWorkerFilesAreClosedToOthers$",
	},
	{
		name: "device bound in the place of a verifier", invariant: "SP1 (steward authority)",
		file: "internal/server/wiring.go",
		old:  "if strings.HasPrefix(strings.ToLower(strings.TrimSpace(req.WorkloadID)), shadow.VerifierPrefix) {",
		new:  "if false {",
		pkg:  "./internal/server", run: "^TestStage2_T06_AttestedEnrollmentAndCloneResistance$",
	},
	{
		name: "operator token sent to a proxy", invariant: "OSC (advisory output)",
		file: "cmd/seigo/osc7501.go",
		old:  "Transport: &http.Transport{Proxy: nil}",
		new:  "Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}",
		pkg:  "./cmd/seigo", run: "^TestTokenAvoidsProxies$",
	},
	{
		name: "shadow SQL may end the transaction", invariant: "SP3 (production unchanged on refusal)",
		file: "internal/shadow/sqltext.go",
		old:  "\treturn fmt.Errorf(\"%w: only INSERT",
		new:  "\tif verb == \"COMMIT\" {\n\t\treturn nil\n\t}\n\treturn fmt.Errorf(\"%w: only INSERT",
		pkg:  "./internal/shadow", run: "^TestSplitSQLRefusesEscapes$",
	},
	{
		name: "shadow SQL may touch the marker table", invariant: "SP4 (exactly once across crashes)",
		file: "internal/shadow/sqltext.go",
		old:  "strings.Contains(strings.ToLower(name), \"seigo_shadow\") ||",
		new:  "",
		pkg:  "./internal/shadow", run: "^TestSplitSQLRefusesEscapes$",
	},
	{
		name: "deleted rows hidden by inserted ones", invariant: "SP2 (verified before promoted)",
		file: "internal/shadow/shadow.go",
		old:  "\tfor name := range deleted {",
		new:  "\tfor name := range map[string]int64{} {",
		pkg:  "./internal/shadow", run: "^TestDiffStatesFindsDestruction$",
	},
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, _ := os.Getwd()
	return filepath.Clean(filepath.Join(wd, "..", ".."))
}

func goTest(t *testing.T, root, pkg, run, overlay string) (bool, string) {
	t.Helper()
	args := []string{"test", "-count=1", "-v", "-run", run}
	args = append(args, pkg)
	cmd := exec.Command("go", args...)
	cmd.Dir = root
	if overlay != "" {
		// By environment, so that binaries which a test builds and starts are
		// mutated too.
		cmd.Env = append(os.Environ(), "GOFLAGS=-overlay="+overlay)
	}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return err == nil, out.String()
}

func TestMutantsAreKilled(t *testing.T) {
	if os.Getenv("SEIGO_MUTATION") != "1" {
		t.Skip("set SEIGO_MUTATION=1 to run the mutation suite")
	}
	root := repoRoot(t)
	for _, m := range mutants {
		m := m
		t.Run(m.name, func(t *testing.T) {
			path := filepath.Join(root, m.file)
			src, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			edits := append([][2]string{{m.old, m.new}}, m.more...)
			mut := string(src)
			for _, e := range edits {
				if n := strings.Count(mut, e[0]); n != 1 {
					t.Fatalf("mutation target %q occurs %d times in %s (want exactly 1): the guard moved, update the mutant", e[0], n, m.file)
				}
				mut = strings.Replace(mut, e[0], e[1], 1)
			}
			ok, out := goTest(t, root, m.pkg, m.run, "")
			if !ok || !strings.Contains(out, "--- PASS") || strings.Contains(out, "no tests to run") {
				t.Fatalf("control: oracle %s did not run and pass on unmutated code:\n%s", m.run, out)
			}
			dir := t.TempDir()
			mutated := filepath.Join(dir, filepath.Base(m.file))
			if err := os.WriteFile(mutated, []byte(mut), 0o600); err != nil {
				t.Fatal(err)
			}
			ov, _ := json.Marshal(map[string]map[string]string{"Replace": {path: mutated}})
			ovPath := filepath.Join(dir, "overlay.json")
			if err := os.WriteFile(ovPath, ov, 0o600); err != nil {
				t.Fatal(err)
			}
			ok, out = goTest(t, root, m.pkg, m.run, ovPath)
			if strings.Contains(out, "build failed") || strings.Contains(out, "[setup failed]") {
				t.Fatalf("mutant did not compile; it proves nothing:\n%s", out)
			}
			if ok || !strings.Contains(out, "--- FAIL") {
				t.Fatalf("MUTANT SURVIVED (%s): oracle %s passed with the guard removed", m.invariant, m.run)
			}
			t.Logf("killed (%s) by %s", m.invariant, m.run)
		})
	}
}
