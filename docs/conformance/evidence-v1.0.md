# Seigo v1.0 conformance evidence

Status: draft, produced with Stage 5 of v0.8 (T15). This page lists what is
claimed, by which test, and on what kind of evidence. Four classes are kept
apart on purpose. A result in one class is never offered as evidence for
another. In particular, a simulation pass is not a crash-recovery result, and
a database linearizability result says nothing about external business
effects.

Every test named here can be run from the repository. Each row says whether
it exercises real code paths or a model.

## 1. Model evidence

The TLC run below was recorded for this version on the development host
(x86_64 macOS) with TLC2 2.19 (`tla2tools.jar` v1.7.4, SHA-256
`936a2620…1e050e88`), Temurin JRE 21, run by `scripts/check_tlc.sh`. The same
script runs in `.github/workflows/tlc.yml` on GitHub.

**`spec/SeigoKernel.tla` has changed since then (§2.41), and TLC has not run on the new text**: the machine of this section has no Java. The
three rows of the kernel, its negative controls and its 13 traces are therefore about the text before §2.41. What there is for
the new text is the Go mirror, and it is no substitute for TLC. Run `scripts/check_tlc.sh` before a release.

**What "no error" means here.** Each result below holds for the bounds in its row, and under these assumptions. TLC checks none of them:

| Modeled | Assumed |
|---|---|
| Runs, workers and retries up to the bound. Every order of their steps | Larger numbers bring nothing new. That is usual, and not proved |
| A process that stops at any step, and leases that end at any time | A step of the spec is one transaction of the store. The store commits all of it or nothing, and keeps it |
| Answers that are lost, late, or an error after the effect | A target declared `atomic_errors` changed nothing when it answers with an error. A target declared `idempotent` keeps each key for its `dedupe_retention` |
| Probes that see an effect too late, or say nothing | A probe does not say the opposite of the truth. After the timeout and 5 seconds a request no longer arrives |
| Approvals, revocations and quarantine as single facts | The policy, the parsers and the operator give the right fact. Signatures cannot be forged |

The specs are not the Go code. The Go tables, the traces of §2.27 and the mirror compare the two, for the runs that they saw. The model has no pruning
(§2.43): there a run is over and stays.

| Claim | Evidence | Status |
|---|---|---|
| Run state machine safety (`spec/SeigoKernel.tla` before §2.41, SHA-256 `0eb848fb…73fb641d`; cfg `78797c0b…8a31dd9d`) | TLC over `spec/SeigoKernel.cfg` (2 runs, 2 workers, MaxRetries 1, RateLimit 2, MaxGen 3, DedupeRuns {r2}, Steps {s1, s2}, which are interchangeable) | **TLC: 11,374,825 distinct states, no error** (14 invariants, 3 action properties, deadlock check on). The Go mirror counted the same number with `SEIGO_MODEL_FULL=1`. |
| Callbacks (the same file): a callback is sent any number of times and never changes an effect | TLC over `spec/SeigoKernelCallback.cfg` (2 runs, 1 worker, Steps {s1}, Callbacks {r1}) | **TLC: 1,616,428 distinct states, no error** (`CallbackNeverMutatesEffect`). |
| APPA bit ledger (`spec/APPALedger.tla`, SHA-256 `651a0482…7602210c`; cfg `501dca21…3147fd13`) | TLC over `spec/APPALedger.cfg` | **TLC: 799,849 distinct states, no error.** |
| Multi-agent anomaly invariants (`spec/SeigoMultiAgent.tla`, SHA-256 `ffeaa2cb…6bacd354`; cfg `9c3ed5fe…3a599f01`) | TLC over `spec/SeigoMultiAgent.cfg` (3 runs of which 2 tool runs, MaxEpoch 3, MaxContract 2, MaxPolicy 1, StrictEpochGuard FALSE) | **TLC: 10,418,694 distinct states, no error.** Contracts 1 and 2 announce the same version. |
| Lines for locks (`FifoSpec` in the same file; cfg `b218b5ff…04cfcf23`): no calls wait for each other, epochs only rise, first come is first served | TLC over `spec/SeigoMultiAgentFifo.cfg` (3 keys; 4 calls with 2 locks each, whose names make a ring; locks may end at any time) | **TLC: 463,654 distinct states, no error** (4 invariants, 1 action property, deadlock check on). |
| Sagas (`spec/SeigoSaga.tla`, SHA-256 `138aa42f…ed53b7cd`): undo, repair of a region, pivots, retained steps, late inverses | TLC over `spec/SeigoSaga.cfg` (4 steps, a fan, one retained) and `spec/SeigoSagaPivot.cfg` (4 steps, one pivot, steps started out of order, 2 runs per step) | **TLC: 88,181 and 172,416 distinct states, no error** (8 invariants, `EndsStay`). |
| Liveness under fairness | TLC over `SeigoKernelLive.cfg` (2 runs, 1 worker), `SeigoKernelLiveUndo.cfg` (1 run, 1 step), `SeigoSagaLive.cfg` (a chain of 3), `SeigoMultiAgentLive.cfg` (2 runs) | **No error**, 89,721, 735, 1,837 and 55,612 distinct states. What L1 to L4 and MA-L1 say, and what they assume: §2.27. |
| Negative controls | the script removes one guard or one fairness condition of a spec at a time and requires TLC to reject it | **30 of 30 rejected**, by the invariant or the temporal property that the guard is for (`scripts/check_tlc.sh` names them). |
| Runtime traces are steps of the specs | 13 kernel traces (server under faults, several replicas on SQLite and PostgreSQL, commits without an answer, heartbeats that stop and approvals that never come) and 18 multi-agent traces of the server's DST, as TLA+ modules (§2.27, §2.9) | **TLC: 31 of 31 accepted**, 4 of 4 false ones rejected. |
| Go transition tables equal the TLA+ relations | `store.TestTransitionTableMatchesTLASpec`, `tx.TestCompTransitionsMatchTLASpec`, `tx.TestSagaTablesMatchTLASpec` | Implementation check of text agreement. |
| Go mirror of the multi-agent model | `linearize.TestMultiAgentModelExhaustive` | Default bound 2 runs (1 tool run): 184,578 states, five negative controls. `SEIGO_MODEL_FULL=1` explores the cfg bound. |

Phase C changed `SeigoMultiAgent.tla` (§2.9: `ToolRuns`, `policy`,
`Rollback(from)`, `TargetFail`, `RefuseRetain`, `StrictEpochGuard`), so the
Phase B figure of 528,600 Go-mirror states no longer applies. Bounded model
checking shows the invariants for these constants only; it is not a proof for
unbounded runs, epochs or workers.

## 2. Implementation evidence

All rows run the production Go code. "Modeled" marks a fault that is
simulated at an interface rather than produced physically.

### 2.1 Storage faults at named durable boundaries (T15)

| Fault | Boundary | Test | Real or modeled |
|---|---|---|---|
| Single-bit flips anywhere after the header page (60 trials × 3 runs) | SQLite main file, then reboot and approval dispatch | `server.TestT15_PhysicalCorruptionNeverAuthorizesADifferentRequest/random_bit_flips` | Real file, injected bytes |
| Targeted corruption of a stored request body and path | `runs.input_json` | `.../targeted_body_byte`, `.../targeted_path_byte` | Real file, injected bytes |
| Misdirected page writes (one page written over another, 20 trials) | SQLite main file | `.../misdirected_page_writes` | Real file, injected bytes |
| Torn WAL tail (15 cut points) | SQLite WAL | `server.TestT15_TornWALTailIsDiscardedConsistently` | Real crash snapshot, truncated |
| Disk full | `CreateRunIfNotExists`, `AppendEvent`, `UpdateKV` | `store.TestT15_DiskFullFailsClosedAndRecovers` | Real SQLITE_FULL via `max_page_count`. The OS ENOSPC path is not reproduced. |
| Lost commit acknowledgement | Admission and completion | `server.TestT15_LostCommitAckNeverCausesASecondSend` | Real store, error injected after a real commit |
| Process death | Admission loop | `store.TestT15_RealSIGKILLLosesNoAcknowledgedAdmission` (real `SIGKILL`) and `server.TestStage2_T02_RealOSSIGKILLMidCommitAndRestart` | Real OS process and signal |
| Busy, crash before durable, `SIGKILL` before or after a durable op | Every `store.Backend` call | `sim.TestT15_StorageFaultsThenHealSettles` | **Modeled** (`dst.FaultyBackend`) |

**Oracle.** No request that reaches the target may differ from an admitted
request in method, path or body, and none may be sent twice. Detection may
come from SQLite (open error, read error, `quick_check`) or from Seigo's
stored-request integrity check. A run that survives corruption silently is
accepted only when the dispatched request is exactly the admitted one.

**Store contract (documented here for the first time).**

- **SQLite.** No page checksums are enabled, so a flipped byte inside a
  record can be read back silently. Seigo does not repair corruption. Instead:
  - before any dispatch from stored inputs (approval or controlled retry),
    the admitted descriptor is recomputed from the stored target, method,
    path, query and body and compared with `input_hash`; a mismatch fails
    closed (`stored-request-corrupt`, and the run moves to FAILED). Rows
    admitted by v0.7 over MCP store the hash of the whole inputs map
    instead; that form is also accepted, and it covers the same fields;
  - structural damage surfaces as SQLite errors or as a `quick_check`
    failure in `CheckHealth`;
  - a torn WAL tail is discarded by SQLite's frame checksums, which leaves
    a consistent prefix.
- **What is outside the contract.**
  - Storage that loses writes it already acknowledged with fsync, such as a
    lying disk or a truncated WAL. These faults are survivable without
    inconsistency, but they can erase admissions.
  - A coordinated rewrite of both the inputs and `input_hash` by someone with
    database write access. The signed event chain detects this when a proof
    is exported, not at every dispatch.
- **PostgreSQL.** Page corruption is detectable only if the cluster runs with
  `data_checksums`. The stored-request check applies to both backends.

**Healing bound.** After faults stop, three logical recovery rounds must leave
every run either terminal or in an explicit state: UNCERTAIN,
AWAITING_APPROVAL, or RETRYABLE_CONFLICT (never dispatched, key reclaimable).
Each round advances the clock 10 minutes, runs a sweep, retries in-flight
client calls with the same key and payload, and probes.

### 2.2 Deterministic replay and minimization (T15)

`sim.TestT15_ReplayTwiceAndMinimizeFailingSchedule` runs the real kernel
under DST with a mutant (`probe_always_absent`: reconciliation reports
CONFIRMED_ABSENT without looking). The test checks four things:

1. the oracle fails (duplicate effect);
2. the same seed replays twice with identical step-trace hash, fault-trace
   hash and violations;
3. `dst.Shrink` reduces the fault set to a 1-minimal schedule that still
   fails, twice;
4. the unmodified kernel passes the same minimal schedule with healing.

"0 violations" of `make sim` and of the DST tests means: no oracle of [RFC-005](../rfcs/RFC-005-deterministic-simulation-testing.md) failed in these schedules.

- **Modeled:** the network to one target (loss, timeouts, 5xx, delay, a heavy tail), busy storage, stops before and after a commit, a
  clock that jumps, repeated calls, approvals and probes. The targets of §2.43 also fail after the effect.
- **Real:** the kernel, the HTTP handlers and SQLite.
- **Assumed:** a commit is all or nothing and stays, one thing happens at a time, and the probe tells the truth, unless the
  test is about false probes. Section 5 lists what the simulator cannot show.

### 2.3 Linearizability of the admission objects

The checker is `internal/linearize`, an in-repo Wing-Gong-Lowe search over a
sequential model. It uses invocation and return intervals, and it handles
incomplete operations: an operation with an unknown outcome may take effect
once after its invocation, or not at all.

| Object | Model | Test | Backends |
|---|---|---|---|
| Capability budget with a shared ancestor budget (coupled state across keys) | `linearize.BudgetModel` | `TestRealCapabilityBudgetHistoryIsLinearizable` | SQLite, PostgreSQL 14 (when `SEIGO_TEST_PG_DSN` is set) |
| Run admission by operation key | `linearize.AdmissionModel` | `TestRealRunAdmissionHistoryIsLinearizable` | SQLite, PostgreSQL 14 |

The negative controls:

- a deliberately non-atomic budget implementation is rejected
  (`TestNegativeControlNonAtomicBudgetIsCaught`);
- a double spend that passes when each key is checked alone fails the
  coupled check (`TestCoupledBudgetRejectsDoubleSpendThatPerKeyAccepts`);
- the mutation suite removes the ancestor charge from the real store, and the
  real history check fails.

Scope: this is database-level admission only. It is not evidence about
external business effects or multi-node PostgreSQL failover.

### 2.4 Wire profile and cross-language vectors

`protocol/vectors/v1/profile.json` (`seigo.profile.v1`) holds 51 positive and
negative cases. The expected acceptance and canonical form are hand-written.
Keys are derived from that hand-written canonical text with the published
formula, independently of every SDK canonicalizer. The cases cover:

- duplicate members;
- case-variant members;
- number boundaries, including the lossy-but-agreed underflow and excess
  precision cases;
- Unicode: surrogates, NFC versus NFD, UTF-16 key order, U+2028;
- unknown members, and top-level `_meta`;
- structure.

| Implementation | Test |
|---|---|
| Go `protocol.JCS` / `CanonicalKey`, plus the server body parser | `protocol.TestProfileV1Vectors` |
| REST admission route | `server.TestT15_RESTAdmissionMatchesProfileAcceptance` |
| Python SDK | `python3 sdk/python/test_vectors.py` |
| TypeScript SDK | `node sdk/ts/test_vectors.mjs` |

**Case-fold rule.** Fold ASCII A-Z to lowercase, map U+212A to `k` and
U+017F to `s`, and compare every other code point exactly. Sibling members
that are equal under this fold are rejected. These are exactly the members a
case-insensitive decoder such as Go's `encoding/json` would confuse with ASCII
field names, and every client can reproduce the rule exactly.

The same profile parse now runs on the REST body, the HTTP-MCP JSON-RPC
envelope and the stdio proxy. `server.TestT15_MCPEnvelopeCaseVariantCannotSmuggleATool`
demonstrated the attack it closes, before the fix and on the real route: a
case-variant `name` or `method` made Seigo classify a read-only tool while
the target executed an effectful one, with no approval and no durable run.

**Derived keys (closed in Phase A).** `seigo serve` now derives REST and
HTTP-MCP keys with `protocol.CanonicalKey` (RFC-006 §2.1), and two vectors in
the REST and MCP shapes are checked by Go, Python and Node. Legacy keys are
looked up only to find runs admitted before the upgrade
(`server.TestDerivedKeys_*`). Since v1.0 the stdio `seigo proxy` derives the
same key as the HTTP-MCP route (§2.12).

### 2.5 Mutation suite

`SEIGO_MUTATION=1 go test ./internal/conformance` compiles each mutant with
`go test -overlay` and never modifies the working tree. For each mutant it:

- checks that the guard text occurs exactly once;
- runs the oracle test unmutated, which must run and pass;
- runs it mutated, which must fail. Programs that a test builds and starts are
  mutated as well.

Mutants with the same oracle share its unmutated run. `make mutants` runs all of them, and
only that is the proof. `make mutants-changed` runs those whose file, or a test in the package of
their oracle, changed since `origin/main`. A change elsewhere can weaken an oracle too.

`make race` and CI leave the C code of SQLite, translated to Go, out of the race detector, and nothing
else: `conformance.TestRaceFlagsKeepTheDetector` has a data race in `internal/store` that these flags must
find. The release workflow runs the detector on SQLite too. Tests of `internal/server` that are not
about crashes or corruption open their database with `store.OpenTestCopy`, which does not sync. It
returns an error in a program that is no test (`store.TestOpenTestCopyNeedsATest`).

| Mutant | Invariant | Oracle that must fail |
|---|---|---|
| Remove the dispatch fence (owner + generation CAS) | I3 | `store.TestBackendContractSQLite` |
| Remove the shared ancestor budget charge | I4 | `linearize.TestRealCapabilityBudgetHistoryIsLinearizable` |
| Skip the approval check on REST admission | I2 | `server.TestT13_HintsNeverChangeAdmissionAndCacheIsScoped` |
| Accept an expired DPoP proof (both guards) | I5 | `lease.TestDPoPRejectsInvalidBindingsAndJOSE` |
| Drop the memory epoch filter | I8 | `memory.TestT12_RetrievalIsolationAndOriginOccupancy` |
| Drop the stored-request integrity check | I1 | `server.TestT15_PhysicalCorruptionNeverAuthorizesADifferentRequest` |
| Drop the profile case-fold rule | I6 | `server.TestT15_MCPEnvelopeCaseVariantCannotSmuggleATool` |
| Speculate a non-observational tool | I9 | `speculate.TestT13_SpeculativeMutationRefusedWithoutExecution` |
| Probe credential origin from the rendered URL | I6 | `server.TestT11_CredentialDestinationAndOutputEscape` |
| Sweep deadline from the wall clock | progress | `sim.TestT15_StorageFaultsThenHealSettles` |
| Tenant taken from the `X-Seigo-Tenant-Id` header (the v0.7 behaviour) | I3 | `server.TestTenantBinding_ForgedTenantCannotReplanRefund` |
| Execute shell actions over HTTP without the opt-in | I2 | `server.TestShellActions_RefusedOverHTTPByDefault` |
| Trust the downstream `readOnlyHint` by default (stdio proxy) | I2 | `proxy.TestStdioProxy_HostileReadOnlyHintStillNeedsApproval` |
| Reconciliation reports ABSENT without looking (DST harness) | I2 | `sim.TestT15_ReplayTwiceAndMinimizeFailingSchedule` |
| Admission commits without its signed event | I1 | `store.TestAtomicAdmissionSQLite` |
| Forward any HTTP-MCP method | I2 | `server.TestHTTPMCP_MethodAllowlistFailsClosed` |
| Forward any stdio MCP method | I2 | `proxy.TestStdioProxy_MethodAllowlistFailsClosed` |
| Approval token jti reusable | I5 | `server.TestApprovalToken_OneShotBoundToRunApproverAndIncarnation` |
| Approval token not bound to its run (same input hash) | I5 | `server.TestApprovalToken_OneShotBoundToRunApproverAndIncarnation` |
| Operators see every tenant | I3 | `server.TestOperatorRBAC_TenantScopedByDefaultGlobalByOptIn` |
| Witness conflict not escalated | I4 | `server.TestWitnessConflict_ProbeKeepsRunUncertain` |
| Absence confirmed by a single witness | I4 | `reconcile.TestWitnesses_ConflictEscalatesAndAbsenceNeedsUnanimity` |
| Policy revision drift ignored | I9 | `server.TestPhaseBPolicyDriftRefusesApproval` |
| Tool schema drift ignored (phantom tool) | I9 | `server.TestPhaseBToolSchemaDriftAndPhantomTool` |
| Pre-dispatch gate skips the snapshot check | I9 | `server.TestPhaseBPolicyDriftRefusesResumeAtDispatchGate` |
| Rollback does not abandon the epoch | I8 | `server.TestPhaseBRollbackAbandonsAwaitingRun` |
| Egress gate admits an abandoned intent | I8 | `server.TestPhaseBAbandonedIntentRefusedAtEgressGate` |
| Resource frontier not claimed before dispatch | I10 | `server.TestPhaseBStaleResourceFrontierRefused` |
| Frontier upsert accepts an older epoch | I10 | `store.TestV8SQLiteUpgradePreservesLegacyRowsAndFrontiers` |
| Abandoned-epoch memory stays readable | I8 | `server.TestPhaseBAbandonedEpochMemoryExcluded` |
| Semantic snapshot never drifts (multi-agent DST oracle) | I9 | `sim.TestMultiAgentDSTZeroAnomalies` |
| Repair region is the whole saga | I6 | `tx.TestRepairCompensatesOnlyTheMinimalRegion` |
| Repair ignores the retry policy | I6 | `tx.TestRepairRetriesForwardFirst` |
| Repair lease ignored after a crash | I6 | `tx.TestRepairCrashRecovery` |
| Envelope not bound to the request body | I7 | `server.TestPhaseCEnvelopeEnforcementLive` |
| Envelope sensitive fields ignored | I7 | `server.TestPhaseCEnvelopeEnforcementLive` |
| Exception producer chosen by the caller | I7 | `server.TestPhaseCEnvelopeEnforcementLive` |
| APPA exit accepts a free-form string | I7 | `server.TestPhaseCAPPAScopeWithGrantLive` |
| APPA failed exit can be retried | I7 | `server.TestPhaseCAPPAScopeWithGrantLive` |
| Child-scope egress judged with the parent's labels | I7 | `server.TestPhaseCAPPAScopeLive` |
| Memory read-up does not taint the reader | I7 | `server.TestPhaseCMemoryTaintSurvivesRestart` |
| Merkle inclusion ignores the root | I4 | `proof.TestMerkleInclusionProofsExhaustive` |
| Epoch-root chain link unchecked | I4 | `proof.TestEpochRootChainDetectsTamperOmissionTruncationAndGaps` |
| Epoch-root signature unchecked | I4 | `proof.TestEpochRootChainDetectsTamperOmissionTruncationAndGaps` |
| Semantic gate removed (caught by trace validation) | C3 | `conformance.TestMultiAgentDSTTracesConformToSpec` |
| A success without an effect is explained | C3 | `conformance.TestRefinementRejectsWhatTheSpecForbids` |
| A second send of an applied run is explained | C3 | `conformance.TestRefinementRejectsWhatTheSpecForbids` |
| An effect that no claim sent is explained | C3 | `conformance.TestRefinementRejectsWhatTheSpecForbids` |
| Tenant IDs share one namespace | I3 | `server.TestCrossTenantOperatorCannotTouchAnotherTenant` |
| Another tenant's scoped ID accepted | I3 | `server.TestCrossTenantOperatorCannotTouchAnotherTenant` |
| Operator acts on another tenant's principal | I3 | `server.TestCrossTenantOperatorCannotTouchAnotherTenant` |
| Operator quarantines another tenant's run | I3 | `server.TestCrossTenantOperatorCannotTouchAnotherTenant` |
| Stale IFC clearance ignored | I7 | `server.TestApprovalReverifiesIFCClearance` |
| Dispatch gate skips the IFC clearance | I7 | `server.TestDispatchGateReverifiesIFCClearance` |
| Approval skips the IFC clearance | I7 | `server.TestApprovalReverifiesIFCClearance` |
| Admitted envelope digest unchecked | I7 | `server.TestApprovalReverifiesStoredEnvelope` |
| Exit shape may change at exit | I7 | `server.TestAPPAExitShapeFixedAtFork` |
| Active child scope does not restrict unnamed egress | I7 | `server.TestPhaseCAPPAScopeLive` |
| Repair repeats an uncertain inverse | I6 | `tx.TestRepairCrashRecovery` |
| Saga repeats an uncertain inverse | I6 | `tx.TestSagaCompensationNotRepeatedAfterUnknownOutcome` |
| Late compensation outcome overwrites a newer attempt | I6 | `tx.TestStaleRepairCompletionRefused` |
| Commit accepted on a compensated step | I6 | `tx.TestCommitStepOnlyFromPending` |
| Unsolicited HTTP-MCP response forwarded | I2 | `server.TestHTTPMCPResponseCorrelation` |
| HTTP-MCP response not consumed on match | I2 | `server.TestHTTPMCPResponseCorrelation` |
| Unsolicited stdio MCP response forwarded | I2 | `proxy.TestStdioProxy_MethodAllowlistFailsClosed` |
| Unrecorded tools/list delivered | I9 | `server.TestToolsListObservationFailsClosed` |
| Quarantine follows lineage into another tenant | I3 | `server.TestQuarantineStaysInsideTenant` |
| Quarantine target not resolved in the caller's tenant | I3 | `server.TestQuarantineStaysInsideTenant` |
| Epoch rollback without a tenant predicate | I3 | `store.TestMemoryRollbackTenantSQLite` |
| Transaction rollback without a tenant predicate | I3 | `store.TestMemoryRollbackTenantSQLite` |
| Rollback fence covers every tenant | I3 | `store.TestMemoryRollbackTenantSQLite` |
| Stored IFC context not covered by the input hash | I1 | `server.TestStoredIFCContextIsIntegrityChecked` |
| Caller supplies a step's execution state | I6 | `server.TestTxStepIgnoresServerOwnedFields` |
| Ambiguous tools/list accepted | I9 | `server.TestWithheldToolsListLeavesNothing` |
| Memory query ignores the tenant | I3 | `server.TestMemoryTenantBoundary` |
| Failed frontier claim uses up the epoch approval | I8 | `server.TestStaleFrontierKeepsEpochApproval` |
| Frontier claimed before the epoch approval is checked | I10 | `server.TestRefusedApprovalLeavesFrontierUnchanged` |
| Run's own quarantine ignored | I3 | `server.TestQuarantinedRunCannotBeApproved` |
| Run ID compared with saga quarantines | I3 | `server.TestRunAndSagaQuarantinesDoNotCollide` |
| Stored run without a path not checked | I1 | `server.TestStoredRunWithoutPathFailsClosed` |
| Ambiguous MCP response reported as success | I2 | `server.TestAmbiguousMCPOutcomeIsUncertain` |
| Ambiguous MCP response cached | I2 | `server.TestAmbiguousReadIsNotCached` |
| Ambiguous stdio server request remembered | I2 | `proxy.TestStdioAmbiguousDownstreamMessages` |
| Message with result and error accepted | I2 | `server.TestAmbiguousMCPOutcomeIsUncertain` |
| Malformed SSE event skipped | I2 | `server.TestDetectMCPErrorReadsEveryEvent` |
| Ambiguous HTTP outcome retried | I2 | `server.TestAmbiguousOutcomeIsNotRetried` |
| Ambiguous HTTP outcome retried after an absent probe | I2 | `server.TestAmbiguousOutcomeIsNotRetried` |
| Ambiguous stdio outcome retried | I2 | `proxy.TestStdioAmbiguousReplyIsNotRetried` |
| Ambiguous stdio outcome retried after an absent probe | I2 | `proxy.TestStdioAmbiguousReplyIsNotRetried` |
| Ambiguous stdio reply recorded as reported | I2 | `proxy.TestStdioAmbiguousReplyIsNotRetried` |
| Message with method and result accepted | I2 | `server.TestUnreadableResponseRecordsNoServerRequest` |
| Dispatch gate skips the quarantine | I3 | `server.TestDispatchGateChecksQuarantine` |
| Agent named `*` is the wildcard | I3 | `server.TestWildcardQuarantineNeedsGlobalOperator` |
| Wildcard quarantine without a global operator | I3 | `server.TestWildcardRefusedWithoutAuthentication` |
| Legacy run matches any request | I1 | `server.TestLegacyWholeInputHashRun` |
| Server requests recorded from a partly unreadable response | I2 | `server.TestUnreadableResponseRecordsNoServerRequest` |
| Shadow promotion by an operator who is not a steward | SP1 | `server.TestShadowPromotionAuthority` |
| Shadow steward promotes their own session | SP1 | `server.TestShadowPromotionAuthority` |
| Shadow promotion on a server without authentication | SP1 | `server.TestShadowPromotionAuthority` |
| Shadow promotion ignores the steward decision | SP1 | `server.TestShadowPromotionAuthority` |
| Shadow promotion request accepts body fields | SP1 | `server.TestShadowPromotionAuthority` |
| Quarantined or revoked creator's session promoted | SP1 | `server.TestShadowPromotionAuthority` |
| Shadow session visible to other tenants | SP5 | `server.TestShadowPromotionAuthority` |
| Shadow session visible to other agents | SP5 | `server.TestShadowPromotionAuthority` |
| Shadow app of another tenant can be opened | SP5 | `server.TestShadowPromotionAuthority` |
| Direct write to a target reserved for promotions | SP5 | `server.TestShadowProductionFullStory` |
| Shadow witness signature not checked | SP2 | `server.TestShadowWitnessBindsTheStoredSession` |
| Shadow witness not bound to the stored changes | SP2 | `server.TestShadowWitnessBindsTheStoredSession` |
| Shadow witness not bound to the API intents | SP2 | `server.TestShadowWitnessBindsTheStoredSession` |
| Shadow witness survives a policy change | SP2 | `server.TestShadowPromotionRefusedWhenProductionMoved` |
| Shadow witness survives an authority change | SP2 | `server.TestShadowPromotionRefusedWhenProductionMoved` |
| Shadow witness survives a later change | SP2 | `server.TestShadowChangeAfterVerifyVoidsTheWitness` |
| Failing verification command mints a shadow witness | SP2 | `server.TestShadowProductionFullStory` |
| Rehearsal violations do not fail verification | SP2 | `server.TestShadowProductionFullStory` |
| Destructive shadow change passes verification | SP2 | `server.TestShadowProductionFullStory` |
| Shadow invariants not checked in verification | SP2 | `server.TestShadowAgentWithoutRepository` |
| Shadow duplicate call under a new key accepted | SP2 | `server.TestShadowProductionFullStory` |
| Shadow call outside the allow list accepted | SP2 | `server.TestShadowProductionFullStory` |
| Production schema drift ignored | SP3 | `server.TestShadowPromotionRefusedWhenProductionMoved` |
| Production invariants not rechecked | SP3 | `server.TestShadowPromotionRefusedWhenProductionMoved` |
| Database committed in spite of a failed check | SP3 | `server.TestShadowPromotionRefusedWhenProductionMoved` |
| Promoted database change not marked | SP4 | `server.TestShadowPromotionResumesAfterCrash` |
| Database change reapplied on resume | SP4 | `server.TestShadowPromotionResumesAfterCrash` |
| Landed code reference not recognized on resume | SP4 | `server.TestShadowOldOrderStillResumes` |
| Live shadow operation claim ignored | SP4 | `server.TestShadowPromotionResumesAfterCrash` |
| Local shadow verification without the server flag | SP5 | `server.TestShadowLocalVerifyIsGated` |
| Local shadow verification requested by an agent | SP5 | `server.TestShadowLocalVerifyIsGated` |
| Verification command inherits broker secrets | SP5 | `reconcile.TestVerificationEnvironmentIsClean` |
| Exclusive target open to non-POST MCP writes | SP5 | `server.TestShadowExclusiveCoversEveryMCPMethod` |
| Exclusive target open through the stdio proxy | SP5 | `proxy.TestProxyRefusesWritesToExclusiveShadowTarget` |
| Run of another request credited to a shadow call | SP4 | `server.TestShadowKeyOfAnotherCallIsNotSuccess` |
| Planned promotion commit not stored | SP4 | `server.TestShadowPromotionResumesAfterCrash` |
| Planned commit taken for landed when it is not on the branch | SP4 | `server.TestShadowLookalikeMergeIsNotThisPromotion` |
| Unstarted promotion skips the policy check on resume | SP2 | `server.TestShadowUnstartedPromotionIsCheckedAgain` |
| Promotion continues at another address | SP3 | `server.TestShadowResumeKeepsItsDestinations` |
| Resumed promotion ignores the app's allow list | SP3 | `server.TestShadowResumeKeepsItsDestinations` |
| Shadow SQL may call any function | SP3 | `shadow.TestSplitSQLRefusesRoutineCalls` |
| File-level change hidden beside a changed symbol | I8 | `gitfence.TestMixedChangesWidenToTheFile` |
| Unreadable blob taken for an absent file | I8 | `reconcile.TestUnreadableBlobFailsTheScopeCheck` |
| Verification command may change the database copy | SP2 | `server.TestShadowVerifyCommandMustNotChangeTheCopy` |
| Stale workload enrollment promoted | SP1 | `server.TestShadowCreatorEnrollmentIsRevalidated` |
| Shadow call credited with a run at another address | SP4 | `server.TestShadowRunAtAnotherAddressIsNotSuccess` |
| Shadow call credited with a run of another content type | SP4 | `server.TestShadowRunAtAnotherAddressIsNotSuccess` |
| Shadow SQL may move a sequence | SP3 | `shadow.TestSplitSQLRefusesRoutineCalls` |
| Production DSN with several hosts | SP3 | `shadow.TestDSNNamesOneHost` |
| Mode change of a Go file has no scope | I8 | `reconcile.TestModeChangeReportsTheFile` |
| API-only promotion skips the policy check before its first call | SP2 | `server.TestShadowAPIOnlyResumeChecksPolicyBeforeTheFirstCall` |
| Clones dropped in another database count as removed | SP5 | `shadow.TestCleanupRefusesAnotherDatabase` |
| Exclusive MCP target refuses discovery | SP5 | `server.TestShadowExclusiveMCPTargetServesReads` |
| Receipt accepted under another author | SP1 | `cmd/seigo.TestShadowCheckReceipt` |
| Receipt accepted beside other changes | SP2 | `cmd/seigo.TestShadowCheckReceipt` |
| Receipt accepted beside other results | SP2 | `cmd/seigo.TestShadowCheckReceipt` |
| Shadow call retries a run at another address | SP4 | `server.TestShadowAdmissionRefusesARunAtAnotherAddress` |
| Moved target hides a call that was sent | SP4 | `server.TestShadowMovedTargetReopensAnUnstartedPromotion` |
| Moved target strands an unstarted promotion | SP3 | `server.TestShadowMovedTargetReopensAnUnstartedPromotion` |
| MCP call without a tool name inherits the target's read_only | SP5 | `server.TestShadowExclusiveMCPTargetServesReads` |
| Submodule parsed as a Go file | I8 | `reconcile.TestSubmoduleNamedLikeGoFile` |
| Replay regression does not fail verification | SP2 | `server.TestShadowReplayCatchesWhatUnitTestsMiss` |
| Replay ignores the status | SP2 | `shadow.TestReplayDifferences` |
| Replay ignores a missing field | SP2 | `shadow.TestReplayDifferences` |
| Required replay passes without traffic | SP2 | `server.TestShadowReplayCatchesWhatUnitTestsMiss` |
| Replay digest missing from the witness | SP2 | `server.TestShadowReplayCatchesWhatUnitTestsMiss` |
| Replay rule dropped with the replay configuration | SP2 | `server.TestShadowReplayRule` |
| Candidate that does not serve passes replay | SP2 | `server.TestShadowReplayWithoutCode` |
| Agent starts the serve command | SP5 | `server.TestShadowReplayWithoutCode` |
| Replay of another candidate keeps the witness | SP2 | `server.TestShadowReplayCatchesWhatUnitTestsMiss` |
| Receipt accepted beside another replay | SP2 | `server.TestShadowReplayCatchesWhatUnitTestsMiss` |
| New disengagement rule does not stop a verified session | SP2 | `server.TestShadowDisengagementFlywheelCode` |
| Later fixture does not stop a verified session | SP2 | `server.TestShadowReplayRule` |
| SQL rule not enforced | SP2 | `server.TestShadowDisengagementFlywheelCode` |
| API rule not enforced | SP2 | `server.TestShadowDisengagementFlywheelNoCode` |
| Replay rule not enforced | SP2 | `server.TestShadowReplayRule` |
| SQL rule evaded by renaming the table | SP2 | `shadow.TestSQLRuleMatch` |
| Undecidable API predicate permits the call | SP2 | `shadow.TestAPIRuleMatch` |
| Rule added during a promotion does not stop unsent calls | SP2 | `server.TestShadowRuleStopsUnsentCalls` |
| Rule accepted that misses its own case | SP2 | `server.TestShadowDisengagementFlywheelCode` |
| Rejected session keeps its witness | SP2 | `server.TestShadowDisengagementFlywheelCode` |
| Disengagement does not deny the waiting run | SP2 | `server.TestShadowDisengagementDeniesARun` |
| Operator who is no steward makes rules | SP1 | `server.TestShadowDisengagementFlywheelCode` |
| Traffic recorded for another tenant's app | SP5 | `server.TestShadowGuardsTenantIsolation` |
| Rules of another tenant listed | SP5 | `store.TestShadowStoreSQLite` |
| One caller flushes the recorded traffic | SP5 | `store.TestShadowStoreSQLite` |
| Sensitive answer value recorded | SP5 | `shadow.TestReplayMCPAnswers` |
| Sensitive request recorded | SP5 | `server.TestShadowReplaySkipsWhatItMustNotStore` |
| Credential headers recorded | SP5 | `server.TestShadowReplayCatchesWhatUnitTestsMiss` |
| Failed production answer recorded as right | SP2 | `server.TestShadowCaptureDoesNotChangeTheAnswer` |
| Risk classifier's allow overrides the policy | RH | `guard.TestTightenNeverLoosens` |
| Risk classifier's allow skips the approval of a request | RH | `server.TestRiskClassifierCanOnlyTighten` |
| Risk classifier can replace an unknown decision | RH | `guard.TestTightenNeverLoosens` |
| Risk classifier fails open | RH | `server.TestRiskClassifierCanOnlyTighten` |
| Risk classifier on another host | RH | `guard.TestTightenRiskFailsClosed` |
| Engine does not ask the risk classifier | RH | `engine.TestRiskClassifierTightensActions` |
| Stdio proxy does not ask the risk classifier | RH | `proxy.TestProxyRiskClassifierOnlyTightens` |
| Forged worker attestation accepted | SP2 | `server.TestShadowVerifierForgeries` |
| Stale worker incarnation accepted | SP2 | `server.TestShadowVerifierForgeries` |
| Attestation signed by another key accepted | SP2 | `server.TestShadowVerifierForgeries` |
| Replayed worker attestation accepted | SP2 | `server.TestShadowVerifierForgeries` |
| Candidate judged without its replay report | SP2 | `server.TestShadowExternalVerifier` |
| Exit code of the worker ignored | SP2 | `server.TestShadowVerifierForgeries` |
| Worker's other failures ignored | SP2 | `server.TestShadowVerifierSandboxAndCopy` |
| Promotion on the word of a worker enrolled again | SP1 | `server.TestShadowVerifierForgeries` |
| Database copy sent to a revoked worker | SP5 | `server.TestShadowVerifierForgeries` |
| Worker runs orders that nobody signed | SP5 | `server.TestShadowVerifierForgeries` |
| Worker carries out an order twice | SP5 | `server.TestShadowExternalVerifier` |
| Worker runs files that the server did not sign | SP5 | `server.TestShadowVerifierForgeries` |
| Worker leaves out the sandbox | SP5 | `server.TestShadowVerifierSandboxAndCopy` |
| Worker starts next to the server's signing key | SP5 | `seigo.TestVerifierCommands` |
| Replay against code that has moved since | SP2 | `server.TestShadowDatabaseReplayPinsTheCode` |
| Replay digest does not cover the code | SP2 | `server.TestShadowDatabaseReplayPinsTheCode` |
| Candidate names a server elsewhere as its own | SP5 | `shadow.TestReportedAddr` |
| Replay answered by somebody else | SP2 | `shadow.TestReplayAnsweredBySomebodyElse` |
| API rule evaded by the letter case of the path | SP2 | `shadow.TestAPIRuleMatch` |
| API rule evaded by a matrix parameter | SP2 | `shadow.TestAPIRuleMatch` |
| API rule ignores the query | SP2 | `shadow.TestAPIRuleMatch` |
| Traffic queue without a limit | SP5 | `server.TestShadowCaptureNeverDelaysARead` |
| Status emitter lets a name end the sequence | OSC | `seigo.TestOSCReports` |
| Process that a passing command leaves behind | SP5 | `shadow.TestWorkerEndsWhatACommandLeavesBehind` |
| Job files open to every user of the verifier | SP5 | `shadow.TestWorkerFilesAreClosedToOthers` |
| Job directory open to every user of the verifier | SP5 | `shadow.TestWorkerFilesAreClosedToOthers` |
| Device bound in the place of a verifier | SP1 | `server.TestStage2_T06_AttestedEnrollmentAndCloneResistance` |
| Operator token sent to a proxy | OSC | `seigo.TestTokenAvoidsProxies` |
| Shadow SQL may end the transaction | SP3 | `shadow.TestSplitSQLRefusesEscapes` |
| Shadow SQL may touch the marker table | SP4 | `shadow.TestSplitSQLRefusesEscapes` |
| Deleted rows hidden by inserted ones | SP2 | `shadow.TestDiffStatesFindsDestruction` |
| HTTP repair runs an inverse without the shell opt-in | B4 | `server.TestTxRepairNeedsShellActions` |
| Resolution denies an inverse that succeeded | B4 | `server.TestTxResolveHeldInverse` |
| Resolution leaves the run of the inverse uncertain | B4 | `server.TestTxResolveHeldInverse` |
| Step resolved without a reason | B4 | `server.TestTxResolveHeldInverse` |
| Lease revoked by another tenant | I3 | `server.TestLeasesStayInsideTenant` |
| Lease spent by another tenant | I3 | `server.TestLeasesStayInsideTenant` |
| Lease attenuated from another tenant's | I3 | `server.TestLeasesStayInsideTenant` |
| Resource locks share one namespace | I3 | `server.TestResourceLocksStayInsideTenant` |
| Caller locks a key of the server's own | I3 | `server.TestResourceLocksStayInsideTenant` |
| Approved run locks in the default tenant | I3 | `server.TestApprovedRunLocksItsTenant` |
| Git intents share one namespace | I3 | `server.TestGitFenceStaysInsideTenant` |
| Git lease used from another tenant | I3 | `server.TestGitFenceStaysInsideTenant` |
| Stdio call sent after a snapshot drift | I9 | `server.TestStdioSnapshotDriftRefused` |
| Stdio tools/list shown but not recorded | I9 | `server.TestStdioUnreadableToolsListWithheld` |
| Stdio call sent in an abandoned epoch | I8 | `server.TestStdioEpochAbandonmentRefused` |
| Stdio intent missing from the epoch ledger | I8 | `server.TestStdioEpochAbandonmentRefused` |
| Refused stdio retry recorded as failed | I2 | `server.TestStdioRefusedRetryStaysUncertain` |
| Stdio key without the principal | I1 | `server.TestStdioKeyMatchesSDKVectors` |
| Stdio run under a legacy key sent again | I1 | `server.TestStdioFindsRunUnderLegacyKey` |
| Stdio answers with an HTTP-MCP run | I1 | `server.TestStdioKeyIsSharedWithHTTPMCP` |
| Sandbox profile with a network | SP5 | `shadow.TestSandboxProfileArgv` |
| Sandbox profile as root | SP5 | `shadow.TestSandboxProfileRefusals` |
| Container left running after a timeout | SP5 | `shadow.TestWorkerEndsTheContainer` |
| Worker ignores its sandbox profile | SP5 | `shadow.TestWorkerRunsCommandsInTheProfile` |
| Replay in a sandbox profile without a network | SP2 | `shadow.TestSandboxProfileRefusesReplayAndPostgres` |
| Exit accepts a second spelling of an integer | I7 | `ifc.TestExitHasOneSpellingPerInteger` |
| Exit cap rounded to a float | I7 | `ifc.TestExitCapIsExact` |
| Exit value declassifies the child's secret | I7 | `server.TestPhaseCAPPAScopeLive` |
| Grant declassifies labels it does not name | I7 | `ifc.TestDeclassifyingGrant` |
| Refused exit says why | I7 | `server.TestPhaseCAPPAScopeWithGrantLive` |
| Unreadable exit body leaves the child active | I7 | `server.TestPhaseCAPPAScopeWithGrantLive` |
| Fork of a child scope not charged | I7 | `ifc.TestLedgerIsCumulativeAndNeverRefunds` |
| Closed child scope refunded | I7 | `ifc.TestLedgerIsCumulativeAndNeverRefunds` |
| Budget grant made in the database | I7 | `ifc.TestDeclassifyingGrant` |
| Expired grant still pays | I7 | `ifc.TestDeclassifyingGrant` |
| One run backs two saga steps | I6 | `tx.TestOneRunBacksOneStep` |
| Runs of older sagas not bound | I6 | `tx.TestRunBindingBackfill` |
| Run used up by a step that cannot commit | I6 | `tx.TestRunBindingFailuresAreSafe` |
| Lease limit ignores a call without an amount | I4 | `lease.TestAmountLimitNeedsAnAmount` |
| Amount in the query string ignored | I4 | `guard.TestLeaseAmountFailsClosed` |
| Rate window compares times as text | I2 | `policy.TestRateWindowComparesTimes` |
| Rate window ignores the caller's clock | I2 | `policy.TestRateWindowComparesTimes` |
| Risk classifier's verdict not recorded | I2 | `engine.TestRiskClassifierTightensActions` |
| Code-mode call outside the registered tools | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Code-mode call beyond the budget | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Code-mode route matched by text prefix | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Expired code-mode execution runs on | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Revoked code-mode execution runs on | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Code-mode execution taken over by other code | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Sandbox may register executions | AD3 | `codemode.TestSandboxCannotWidenItsExecution` |
| Two calls of a program share a key | AD1 | `codemode.TestEachCallOfAProgramIsItsOwnEffect` |
| Program goes on after an uncertain call | AD2 | `codemode.TestUncertainCallHoldsTheProgram` |
| Code-mode program changes a call it made | AD1 | `codemode.TestProgramThatLeavesItsPathIsHalted` |
| Code-mode program goes on after a key conflict | AD1 | `codemode.TestProgramThatLeavesItsPathIsHalted` |
| Adapter path leaves its target | AD3 | `effect.TestCallValidation` |
| Adapter follows a redirect with its token | AD3 | `effect.TestRedirectDoesNotCarryTheToken` |
| Uncertain effect reported as failed | AD2 | `effect.TestOutcomesLive` |
| Lost answer reported as failed | AD2 | `effect.TestOutcomesLive` |
| Draft can have an effect | I9 | `inference.TestDraftsLive` |
| Uncertain step fails its workflow | AD2 | `workflow.TestOnlyAbsentEffectsFailAStep` |
| Workflow steps share a key across a separator | AD1 | `workflow.TestStepKeyVectors` |
| Saga step recorded with another run | AD1 | `workflow.TestSagaRecordRefusesASecondRun` |
| Evidence signed by anybody | SP2 | `evidence.TestBundleIsBoundToOneCandidate` |
| Evidence about another candidate | SP2 | `evidence.TestBundleIsBoundToOneCandidate` |
| Evidence with too few cases | SP2 | `evidence.TestBundleIsBoundToOneCandidate` |
| Evidence never ages | SP2 | `evidence.TestBundleIsBoundToOneCandidate` |
| Promotion without the required evidence | SP2 | `server.TestShadowPromotionNeedsExternalEvidence` |
| Failed evidence replaced by a later pass | SP2 | `server.TestShadowPromotionNeedsExternalEvidence` |
| Stored evidence not verified again | SP2 | `server.TestShadowEvidenceWithoutRepository` |
| Missing evidence costs the witness | SP2 | `server.TestShadowPromotionNeedsExternalEvidence` |
| Receipt accepts other evidence | SP2 | `server.TestShadowPromotionNeedsExternalEvidence` |
| Failures that a JUnit suite states ignored | SP2 | `evidence.TestSummarize` |
| Go test report cut off counts as clean | SP2 | `evidence.TestSummarize` |
| Crashed analyzer counts as clean | SP2 | `evidence.TestSummarize` |
| Caller sets its own inference priority | I9 | `inference.TestWaitClassBecomesPriority` |
| Caller sets vLLM's priority header | I9 | `inference.TestWaitClassBecomesPriority` |
| Read of an unlisted path through the draft adapter | I9 | `inference.TestDraftsLive` |
| Compensation over HTTP runs shell inverses without the flag | I2 | `server.TestTxCompensateNeedsShellActions` |
| Inverse of a saga that changed after the check runs without the flag | I2 | `server.TestTxCompensateNeedsShellActions` |
| Default allowance lets a 128-bit secret out | I7 | `ifc.TestDefaultBudgetScenarios` |
| Allowance flag ignored | I7 | `cmd/seigo.TestServeAPPABudget` |
| Sandbox starts with a way out | SP5 | `shadow.TestInitSandboxFailsClosed` |
| Sandbox starts with another loopback than asked | SP5 | `shadow.TestInitSandboxFailsClosed` |
| Verifier's fork forgotten | SP2 | `shadow.TestChainSeesCopiesAndNothingElse` |
| Attestation with a used number accepted | SP2 | `shadow.TestChainSeesCopiesAndNothingElse` |
| Attestation that continues another chain accepted | SP2 | `shadow.TestChainRefusesOtherHistories` |
| Database copy sent to a verifier that has a clone | SP5 | `server.TestShadowClonedVerifierIsDetected` |
| Promotion on the word of a cloned verifier | SP2 | `server.TestShadowClonedVerifierIsDetected` |
| Verifier signs what it could forget | SP2 | `shadow.TestChainIsStoredBeforeSigning` |
| Doctor ignores the authority key | I4 | `cmd/seigo.TestDoctorFirstOp` |
| Recipe replaces an existing file | AD3 | `cmd/seigo.TestRexRecipeRuns` |
| Recipe takes shell code for an address | AD3 | `cmd/seigo.TestRecipes` |
| Expired child scope leaves its parent clean | I7 | `server.TestAPPAExpiryTaintsTheParentLive` |
| Expired child scope drops out of the index unnoticed | I7 | `ifc.TestExpiredScopeTaintsTheParent` |
| Restriction lifted before the parent is tainted | I7 | `ifc.TestExpiredScopeTaintsTheParent` |
| Step with an earlier run of other arguments fails its workflow | AD2 | `workflow.TestChangedStepDoesNotFailLive` |
| Unbound principal falls back to the default tenant | I3 | `server.TestUnboundPrincipalIsRefused` |
| A tenant binding without a name is accepted | I3 | `server.TestAuthConfigTenantBindings` |
| Run list applies the limit before the tenant | I3 | `store.TestTenantRunsAreCountedAlone` |
| Event stream ignores the tenant of the event | I3 | `server.TestOperatorRBAC_EventStreamIsTenantScoped` |
| Legacy key finds the run of another principal | I1 | `server.TestDerivedKeys_LegacyRunOfAnotherPrincipal` |
| Failed migration commits what it did | I1 | `store.TestMigrationCommitsWithItsVersion` |
| Migration runs again when its turn comes | I1 | `store.TestConcurrentOpenMigratesOnce` |
| SQLite migration skips a column that is missing | I1 | `store.TestSQLiteMigrationSkipsOnlyPresentColumns` |
| Circuit breaker lets one call too many through | I4 | `store.TestCircuitClaimsCannotOvershoot` |
| Circuit breaker does not count calls in flight | I4 | `server.TestCircuitBreakerHoldsForSimultaneousCalls` |
| Engine claims without the circuit breaker's limits | I4 | `engine.TestCircuitLimitHoldsForSimultaneousRuns` |
| Stdio proxy claims without the circuit breaker's limits | I4 | `proxy.TestStdioCircuitCountsCallsInFlight` |
| Event digest without its domain | I4 | `proof.TestEventDigestHasADomain` |
| Bundle goes back to the old event schema | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Bundle under an untrusted key ID | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Bundle with a public key that is not its own | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Bundle without a run ID | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Bundle with the events of another run | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Bundle with the events of another action | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Bundle with another idempotency key | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Second spelling of a signature | I4 | `proof.TestBothVerifiersRefuseTheSameBundles` |
| Profile without limits starts | SP5 | `cmd/seigo.TestProfileNeedsLimitsOrAFlag` |
| Unreadable limits mean none | SP5 | `shadow.TestInitSandboxFailsClosed` |
| Relative path in the list of files | SP3 | `shadow.TestInitSandboxFailsClosed` |
| Old token of an execution keeps working | AD1 | `codemode.TestTokenLookup` |
| Server keeps the lease call of a refused dispatch | I4 | `server.TestCircuitRefusalCostsNoLeaseCall` |
| Engine keeps the lease call of a refused dispatch | I4 | `engine.TestCircuitRefusalCostsNoLeaseCall` |
| Stdio proxy keeps the lease call of a refused dispatch | I4 | `proxy.TestStdioCircuitCountsCallsInFlight` |
| Refund gives the call back to the ancestors only | I4 | `server.TestCircuitRefusalCostsNoLeaseCall` |
| Refund goes below zero | I4 | `store.TestRelational50GoroutineConcurrencySQLite` |
| Restored run takes its action name as resource | I3 | `server.TestApprovedRunKeepsItsResource` |
| Legacy run without authentication is passed over | I1 | `server.TestDerivedKeys_LegacyRunWithoutAuthentication` |
| Profile hides that Unix sockets are open | SP3 | `shadow.TestIsolationSaysWhatTheKernelDoes` |
| Digest replaces bytes that are not UTF-8 | SP1 | `shadow.TestDigestHasNoFallback` |
| Digest falls back when a value has no canonical form | SP1 | `shadow.TestDigestHasNoFallback` |
| One agent may take every session | I3 | `server.TestShadowSessionQuotas` |
| One tenant may take every session | I3 | `server.TestShadowSessionQuotas` |
| Sessions without a limit | I3 | `server.TestShadowSessionQuotas` |
| Push to another branch of production | SP3 | `server.TestGitRemoteRefusals` |
| Git remote without opt-in | SP3 | `server.TestGitRemoteIsOptIn` |
| Git remote without authentication | I3 | `server.TestGitRemoteIsOptIn` |
| Push into the session of another agent | I3 | `server.TestGitRemoteCandidatesAreNotRewritten` |
| Witness outlives a push | SP2 | `server.TestGitRemoteFullStory` |
| Broken push leaves a session | SP3 | `server.TestGitRemoteBrokenPack` |
| Candidate that was never recorded is verified | SP2 | `server.TestGitRemoteCrashBeforeRecord` |
| Force push rewrites a candidate | SP2 | `server.TestGitRemoteCandidatesAreNotRewritten` |
| Hidden branches can be fetched | SP3 | `server.TestGitRemoteHidesOtherRefs` |
| Witness trusts the key inside it | SP1 | `witness.TestVectors` |
| Witness key ID is not checked | SP1 | `witness.TestVectors` |
| Witness signature is not checked | SP1 | `witness.TestVectors` |
| Unsigned text in the witness signature | SP1 | `witness.TestVectors` |
| Witness Merkle root is not checked | I4 | `witness.TestVectors` |
| Witness claims more than its events | I4 | `witness.TestVectors` |
| Witness without a claim boundary | I4 | `witness.TestVectors` |
| Envelope signature is not checked | SP1 | `witness.TestVectors` |
| Witness with duplicate keys | SP1 | `witness.TestVectors` |
| Witness number in another spelling | SP1 | `witness.TestVectors` |
| Export signs events that do not verify | I4 | `server.TestWitnessOfAPromotion` |
| Export puts a run into any session | I4 | `server.TestWitnessOfAPromotion` |
| Export guesses the effect class | I2 | `server.TestWitnessOfAPromotion` |
| Export of other inputs than were admitted | I4 | `cmd/seigo.TestWitnessExportRefusals` |
| Any object fetched by its ID | SP3 | `server.TestGitRemoteHidesOtherRefs` |
| Hidden trees and blobs can be fetched | SP3 | `server.TestGitRemoteHidesOtherRefs` |
| Commits of other branches count as visible | SP3 | `server.TestGitRemoteHidesOtherRefs` |
| Fetch acknowledges hidden objects | SP3 | `server.TestGitRemoteHidesOtherRefs` |
| Deepen-not reaches Git | SP3 | `server.TestGitRemoteHidesOtherRefs` |
| Refused push keeps its objects | SP3 | `server.TestGitRemoteRefusedPushesLeaveNoObjects` |
| Small push is unpacked | SP3 | `server.TestGitRemoteRefusedPushesLeaveNoObjects` |
| Quarantine without a size limit | SP3 | `server.TestGitRemoteQuarantineIsBounded` |
| Query string is not judged | I7 | `server.TestRESTQueryParametersReachPolicy` |
| Form is not read as a form | I7 | `server.TestRESTFormBodyIsJudgedKeyedAndForwarded` |
| 429 is a final failure | I2 | `server.TestStatusThatLeavesTheOutcomeOpenIsUncertain` |
| 409 is a final failure | I2 | `server.TestStatusThatLeavesTheOutcomeOpenIsUncertain` |
| Redirect is a final failure | I2 | `server.TestStatusThatLeavesTheOutcomeOpenIsUncertain` |
| Caller that leaves cancels the write | I2 | `server.TestCallerDisconnectDoesNotCancelTheWrite` |
| Connected account is not part of the key | I1 | `server.TestStripeAccountIsPartOfTheOperation` |
| Stripe absence without a stamp | I2 | `reconcile.TestStripeProbeReadsEveryPageOfTheRightAccount` |
| Stripe absence from the first page | I2 | `reconcile.TestStripeProbeReadsEveryPageOfTheRightAccount` |
| Stripe probe asks the wrong account | I2 | `reconcile.TestStripeProbeReadsEveryPageOfTheRightAccount` |
| GitHub marker inside a longer name | I2 | `reconcile.TestGitHubMarkerMustBeExact` |
| GitHub 404 of a hidden repository is absence | I2 | `reconcile.TestGitHubMarkerMustBeExact` |
| Refusal without the request's id | AF1 | `server.TestMCPAnswersAreFramed` |
| Held call answered with 202 | AF1 | `server.TestMCPAnswersAreFramed` |
| 401 is turned into 200 | AF1 | `server.TestMCPAnswersAreFramed` |
| Replay keeps the old id | AF1 | `server.TestMCPReplayAnswersTheNewID` |
| Error page reaches an MCP client as it is | AF1 | `server.TestMCPTargetErrorPage` |
| Bridge is silent when the server is gone | AF1 | `cmd/seigo.TestBridgeAnswersEveryRequest` |
| Bridge drops requests without an answer | AF1 | `cmd/seigo.TestBridgeAnswersEveryRequest` |
| Agent is told the rule | AF2 | `feedback.TestDeniedDisclosure` |
| Agent is told the cause for the log | AF2 | `feedback.TestRead` |
| Open outcome is told as retryable | AF2 | `feedback.TestRead` |
| Operator's command is told to the model | AF2 | `feedback.TestOperatorHintIsNoInstruction` |
| Repeated refusal is a failure | AF2 | `server.TestMCPAnswersAreFramed` |
| Repeated stdio refusal is a failure | AF2 | `proxy.TestStdioRefusalIsStable` |
| Held stdio call is sent without approval | I5 | `proxy.TestStdioHeldCallCanBeApproved` |
| Approval of other input counts | I5 | `proxy.TestStdioHeldCallCanBeApproved` |
| Approval overrides a deny rule | I5 | `proxy.TestStdioHeldCallCanBeApproved` |
| Forged approval event counts | I5 | `proxy.TestStdioForgedApprovalIsRefused` |
| Next occurrence while one is open | I2 | `feedback.TestOpenOccurrence` |
| Stdio occurrences are not gated | I2 | `proxy.TestStdioOccurrences` |
| HTTP occurrences are not gated | I2 | `server.TestMCPOccurrenceChain` |
| Occurrences share a key | I1 | `protocol.TestOccurrenceKeys` |
| Pause uses the operation up | I2 | `proxy.TestStdioPauseEnds` |
| List or object is compared with == | I7 | `policy.TestRulesDoNotDecideOnAListOrObject` |
| List or object is compared with != | I7 | `policy.TestRulesDoNotDecideOnAListOrObject` |
| List or object is looked up with in | I7 | `policy.TestRulesDoNotDecideOnAListOrObject` |
| Only repeated parameters are undecided | I7 | `policy.TestRulesDoNotDecideOnAListOrObject` |
| Refused retry tells the rule | AF2 | `server.TestRefusedRetryTellsNoRule` |
| Detail tells the rule | AF2 | `feedback.TestExtendTellsNoOperatorCommandOrRule` |
| REST body has the operator's command | AF2 | `feedback.TestExtendTellsNoOperatorCommandOrRule` |
| Caller changes the Stripe stamp | I2 | `server.TestStripeStampCannotBeErasedOrForged` |
| Caller changes the Stripe stamp over MCP | I2 | `server.TestStripeStampCannotBeErasedOrForged` |
| Caller clears all Stripe metadata | I2 | `server.TestStripeStampCannotBeErasedOrForged` |
| Stripe stamp in a nested object | I2 | `server.TestStripeStampCannotBeErasedOrForged` |
| Local approval without the run ID typed | I5 | `cmd/seigo.TestApproveLocal` |
| Null device is taken for a terminal | I5 | `cmd/seigo.TestNullDeviceIsNoTerminal` |
| Unauthenticated body is read in full | AF1 | `server.TestUnauthenticatedBodyIsBarelyRead` |
| Target timeout without a limit | I6 | `config.TestTargetTimeoutHasALimit` |
| Resource prefix matches inside a name | I7 | `lease.TestResourcePrefixEndsAtASegment` |
| Child lease leaves the segment of its parent | I7 | `lease.TestAttenuationStaysInTheSegment` |
| Caller names the resource of its own lease | I7 | `server.TestLeaseScopeIsWhatTheCallTouches` |
| Lease_resource template is ignored | I7 | `server.TestLeaseScopeIsWhatTheCallTouches` |
| Query string names another resource than the body | I7 | `guard.TestDeriveResource` |
| Separator inside a resource value | I7 | `guard.TestDeriveResource` |
| Parameters that touch in lease_resource | I7 | `config.TestLeaselessTargetsAndLeaseResource` |
| Nested witnesses forget who confirmed absence | I4 | `reconcile.TestWitnessesNest` |
| Outbox row claimed twice | I2 | `store.TestOutboxRowHasOneHolder` |
| Outbox outcome recorded without the claim | I2 | `store.TestOutboxRowHasOneHolder`, `…OutcomeIsRecordedOnce` |
| Stopped sweep forgets a delivery | I2 | `notify.TestDeliveryIsRecordedWhenTheSweepStops` |
| Times compared as text of varying width | I3 | `store.TestFixedTimeSortsLikeTime` |
| Old times are not rewritten | I3 | `store.TestV12RewritesStoredTimes` |
| Sweep stops after the first page of open runs | I2 | `server.TestSweepReadsOpenRunsOnlyAndAllOfThem` |
| Deep health open to everybody | I3 | `server.TestPlainHealthIsCheapAndDeepHealthIsForOperators` |
| Unknown file in the migrations directory is skipped | SP2 | `reconcile.TestMigrationLayouts` |
| Down migration is run | SP2 | `reconcile.TestMigrationLayouts` |
| Down section of a migration is run | SP2 | `reconcile.TestUpSection` |
| Missing migrations directory means no migrations | SP2 | `reconcile.TestMigrationLayouts` |
| Clone holds the objects of other sessions | SP5 | `reconcile.TestCloneHoldsOnlyTheBranch` |
| Password of a clone in plain text | SP5 | `shadow.TestScramVerifierHidesThePassword` |
| Column dropped and added again passes | SP2 | `shadow.TestReplacedDataIsDestructiveSQLite` |
| Values lost in a rebuilt table | SP2 | `shadow.TestReplacedDataIsDestructiveSQLite` |
| Transaction after an index build | SP2 | `shadow.TestPlanChangesSplitsThePhases` |
| Half-built index counts as built | SP3 | `shadow.TestOnlinePending` |
| Index of another definition counts as built | SP3 | `shadow.TestOnlinePending` |
| Made-up ID in a later call | SP4 | `server.TestShadowPlaceholderInALaterCall` |
| Escaped made-up ID | SP4 | `shadow.TestPlaceholdersNeverReachAnAPI` |
| Code lands before the database | SP3 | `server.TestShadowSettleAfterTheBranchMoved` |
| Anybody settles a promotion | SP1 | `server.TestShadowSettleAfterTheBranchMoved` |
| Settled promotion hides what is missing | SP2 | `server.TestShadowSettleAfterTheBranchMoved` |
| Promotion settled at another database | SP3 | `server.TestShadowSettleNeedsTheSameDatabase` |
| Limits do not reach the command | SP5 | `shadow.TestUnshareLoopbackArgv` |
| Relay into PostgreSQL with any login | SP5 | `shadow.TestDatabaseLinkAllowsOneLogin` |
| Login stated twice to the relay | SP5 | `shadow.TestDatabaseLinkAllowsOneLogin` |
| Relay goes on without TLS | SP5 | `shadow.TestDatabaseLinkUsesTLS` |
| Command runs without its relay | SP2 | `shadow.TestProfileWithoutRelay` |
| Relay that does not start is trusted | SP2 | `shadow.TestProfileWithoutRelay` |
| Replayed candidate at an address outside | SP5 | `shadow.TestReplayInTheProfile` |
| Relay passes on requests to cancel | SP5 | `shadow.TestDatabaseLinkAllowsOneLogin` |
| Relay passes on server options | SP5 | `shadow.TestDatabaseLinkAllowsOneLogin` |
| Relay passes on any parameter | SP5 | `shadow.TestDatabaseLinkAllowsOneLogin` |
| Worker's own parameters in the address of the copy | SP5 | `shadow.TestDatabaseLinkAllowsOneLogin` |
| Relay opens connections without a pause | SP5 | `shadow.TestDatabaseLinkPacesConnections` |
| Time limit of a promotion ends an index build | SP4 | `shadow.TestIndexBuildKeepsItsClaim` |
| Claim runs out during an index build | SP4 | `shadow.TestIndexBuildKeepsItsClaim` |
| Index build goes on without the claim | SP4 | `shadow.TestIndexBuildKeepsItsClaim` |
| No time limit after an index build | SP4 | `shadow.TestIndexBuildKeepsItsClaim` |
| Index that is being built is replaced | SP3 | `shadow.TestOnlinePending` |
| Migration drops the fraction of a time | I3 | `store.TestV12RewritesStoredTimes` |
| Plain health check names the version | I3 | `server.TestPlainHealthIsCheapAndDeepHealthIsForOperators` |
| Unknown compensation error counts as not applied | B4 | `tx.TestUnknownCompensationErrorIsUncertain` |
| Timeout of an inverse counts as a refusal | B4 | `tx.TestUnknownCompensationErrorIsUncertain` |
| Order around the pivot is not in the DAG | B4 | `tx.TestPivotOrderIsEnforcedOnExecution` |
| Step without an inverse before a pivot | B4 | `tx.TestPivotOrderIsEnforcedOnExecution` |
| Compensation does not look at the pivot or at open runs | B4 | `tx.TestPivotBlocksBothRecoveries` |
| Repair does not look at the pivot or at open runs | B4 | `tx.TestPivotBlocksBothRecoveries` |
| Pivot with an unknown outcome counts as not run | B4 | `tx.TestPivotBlocksBothRecoveries` |
| Caller's word that a pivot failed is enough | B4 | `tx.TestPivotBlocksBothRecoveries` |
| Run found by its operation key is ignored | B4 | `tx.TestStepInFlightHoldsCompensation` |
| Two steps with one operation key | I11 | `tx.TestAttachRun` |
| Attached run is replaced while it may act | B4 | `tx.TestAttachRun` |
| Another run commits the step of an attached one | I11 | `tx.TestAttachRun` |
| Retained step loses what it was built on | B4 | `tx.TestRetainedDependentHoldsRepair` |
| New compensation key while the old request may arrive | B4 | `tx.TestNoNewKeyInsideTheSettlingWindow` |
| Opposite resolution after a crash | B4 | `tx.TestResolutionSurvivesCrashBetweenRunAndSaga` |
| Resolution is not recorded before the run is settled | B4 | `tx.TestResolutionSurvivesCrashBetweenRunAndSaga` |
| Resolution calls an inverse applied that failed | B4 | `tx.TestSettleIsSymmetric` |
| Earlier attempt without an outcome is settled over | B4 | `tx.TestSettleIsSymmetric` |
| Operator settles a request that may still arrive | I2 | `engine.TestCrashWhileDispatchedTransitionsToUncertainAndBlocksReplay` |
| Probe settles a request that may still arrive | I2 | `engine.TestSignoffItem2_EngineAbsentProbeRefusedBeforeQuiescence` |
| State changes and its event is lost | I3 | `store.TestAtomicAdmissionSQLite` |
| Event of another run beside a state change | I3 | `store.TestAtomicAdmissionSQLite` |
| Witness of a state that no signed event shows | EW | `cmd/seigo.TestWitnessExportRefusals` |
| Malformed row ends the sweep | I3 | `server.TestSweepSkipsMalformedRows` |
| Two guard kernels in one process | I4 | `server.TestServerSharesGuardKernel` |
| Operation key is not bound to its sender | I11 | `server.TestTxSeesRunsOfOpenSteps` |
| Cache key rounds large integers | I7 | `speculate.TestT13_ArgumentsKeepEveryDigit` |
| Stdio proxy records the clock of the machine | I3 | `proxy.TestStdioProxyHasOneClock` |
| Credential of a child opens the API of its parent | I7 | `server.TestChildCredentialIsConfined` |
| Child names another scope | I7 | `server.TestChildCredentialIsConfined` |
| Child calls without its own scope | I7 | `server.TestLabelCeiling` |
| Read of a child taints its parent | I7 | `server.TestChildCredentialIsConfined` |
| Store keeps the credential of a child | I7 | `server.TestChildCredentialIsConfined` |
| Any secret opens a child scope | I7 | `server.TestChildCredentialEnds` |
| Credential of a child outlives its scope | I7 | `server.TestChildCredentialEnds` |
| Credential of a child outlives its principal | I7 | `server.TestChildCredentialEnds` |
| Child and parent share their keys | I11 | `server.TestChildRunsAreNotTheParents` |
| Parent reads the runs of its child | I7 | `server.TestChildRunsAreNotTheParents` |
| Parent sees what its child observed | I7 | `server.TestLabelCeiling` |
| Exit tells what the child observed | I7 | `server.TestLabelCeiling` |
| Restriction of the parent tells what its child observed | I7 | `server.TestLabelCeiling` |
| Child observes labels above its ceiling | I7 | `server.TestLabelCeiling` |
| Child calls a target whose answer it must not have | I7 | `server.TestLabelCeiling` |
| Caller invents a label name | I7 | `server.TestLabelsMustBeRegistered` |
| Child quarantines its parent | I7 | `server.TestChildCannotQuarantineItsParent` |
| Answer of a write carries no labels | I7 | `server.TestDurableAnswersCarryOutputLabels` |
| Answer goes out although its labels were not stored | I7 | `server.TestDurableAnswersCarryOutputLabels` |
| Answer read again carries no labels | I7 | `server.TestDurableAnswersCarryOutputLabels` |
| Reader learns how many hidden memories there are | I8 | `memory.TestT12_HiddenTaintIsNotCounted` |
| Restored database revives a spent approval token | I5 | `server.TestRestoredDatabaseDoesNotReviveAuthority` |
| Restored database revives a spent lease | I4 | `server.TestRestoredDatabaseDoesNotReviveAuthority` |
| Lease of another incarnation is attenuated | I4 | `server.TestRestoredDatabaseDoesNotReviveAuthority` |
| Sweep does not report its leadership | I4 | `server.TestSweepRenewsAuthorityAfterFailover` |
| Leadership after a gap keeps its incarnation | I4 | `authority.TestLeadershipAndIncarnation` |
| Takeover keeps the incarnation of the other server | I4 | `authority.TestLeadershipAndIncarnation` |
| Database behind its checkpoint is served | I4 | `authority.TestCheckpointFindsARestoredDatabase` |
| Checkpoint does not see a backup of the same incarnation | I4 | `authority.TestCheckpointFindsARestoredDatabase` |
| Lost checkpoint goes unnoticed | I4 | `authority.TestCheckpointFindsARestoredDatabase` |
| Any answer accepts a restored database | I4 | `authority.TestCheckpointFindsARestoredDatabase` |
| Running leader works on with a restored database | I4 | `authority.TestCheckpointFindsARestoredDatabase` |
| Slow clock numbers an incarnation again | I4 | `authority.TestClockBehindTheCheckpoint` |
| Start does not raise the incarnation | I4 | `authority.TestEveryStartIsANewIncarnation` |
| Incarnations count from one again after a restore | I4 | `authority.TestEveryStartIsANewIncarnation` |
| Misspelled blocked label blocks nothing | I7 | `server.TestCheckLabels` |
| Failed sweep ends the incarnation | I4 | `authority.TestFailedSweepKeepsTheIncarnation` |
| Sweep that fails early looks like a gap | I4 | `authority.TestFailedSweepKeepsTheIncarnation` |
| Authority goes on without its checkpoint | I4 | `server.TestUnwritableCheckpointStopsAuthority` |
| Restore is accepted where nothing was restored | I4 | `authority.TestAcceptWithoutAnyCheckpoint` |
| Child names what its parent uses | I7 | `server.TestChildHasNoSharedNames` |
| Stale write is told the version | I7 | `server.TestChildHasNoSharedNames` |
| Look at a run leaves its session clean | I7 | `server.TestRunReadTaintsItsSession` |
| Look at a proof leaves its session clean | I7 | `server.TestRunReadTaintsItsSession` |
| Rollback stops at the source session | I12 | `memory.TestCrossSessionLineageRollback` |
| Pinned sensitive argument loses envelope requirement | I11 | `server.TestPinnedSensitiveArgumentsRequireIntegrity` |
| Manifest rug pull replaces the pin | I11 | `admission.TestPinnedManifestRugPull` |
| Caller forges memory origin | I12 | `memory.TestHTTPOriginCapFlooding` |
| Query skips transitive lineage | I12 | `memory.TestCrossSessionLineageRollback` |
| Source revocation permits future writes | I12 | `memory.TestOriginRevocationAndInfluencedRuns` |
| Tools list taints the principal | I11 | `server.TestIFCToolsListThenCall` |
| Lineage propagation rewrites quarantined rows | I12 | `store.TestV13PropagationDoesNotRewriteQuarantinedRows` |
| Memory writes take the global lock | I12 | `store.TestPostgresMemoryLockScopes` |
| Revocation does not wait for the tenant's writers | I12 | `store.TestPostgresMemoryLockScopes` |
| Stdio snapshot always names the manifest | I9 | `proxy.TestStdioSnapshotSurvivesUpgrade` |
| Alternating lists grow the drift history | I11 | `admission.TestManifestDriftHistoryIsBounded` |
| Drift history is not capped | I11 | `admission.TestManifestDriftHistoryIsBounded` |
| Local manifest approval skips the terminal | I11 | `seigo.TestManifestLocalCLI` |
| Influence attributes another principal's runs | I12 | `server.TestMemoryRevocationAndInfluenceAreTenantScoped` |
| Memory influence read is not recorded | I12 | `memory.TestOriginRevocationAndInfluencedRuns` |
| Claim used twice in memory | linear handles | `permit.TestDispatchClaimIsSpentInMemoryFirst` |
| Claim not bound to its run in memory | linear handles | `permit.TestDispatchClaimIsBound` |
| Claim not used in the store | linear handles | `permit.TestDispatchClaimIsUsedOnceAcrossReopen` |
| Spent claim can be used after a restart | linear handles | `permit.TestDispatchClaimIsUsedOnceAcrossReopen` |
| Claim of an earlier generation is used | linear handles | `permit.TestDispatchClaimIsBound` |
| Claim not bound to the operation | linear handles | `permit.TestDispatchClaimIsBound` |
| Claim not bound to the resource | linear handles | `permit.TestDispatchClaimIsBound` |
| Claim outlives its incarnation | linear handles | `permit.TestDispatchClaimEnds` |
| Used claim settles the run of its first user | linear handles | `permit.TestDispatchClaimIsUsedOnceAcrossReopen` |
| Approval permit used twice in memory | linear handles | `permit.TestApprovalPermitIsUsedOnceAcrossReopen` |
| Approval permit good for another run | linear handles | `permit.TestApprovalPermitIsUsedOnceAcrossReopen` |
| Server sends without using the claim | linear handles | `server.TestDispatchClaimSendsOnce` |
| Server dispatches without using the approval | linear handles | `server.TestApprovalPermitDispatchesOnce` |
| Engine runs a command without using the claim | linear handles | `engine.TestCommandNeedsAClaim` |
| Proxy forwards without using the claim | linear handles | `proxy.TestForwardNeedsAClaim` |
| Live run of another proxy taken for a crash | I1 | `proxy.TestLiveRunOfAnotherProxyIsLeftAlone` |
| Stopping server lets new requests in | bounded drain | `server.TestShutdownLetsCallsInFlightSettle` |
| Server does not wait for calls in flight | bounded drain | `server.TestShutdownLetsCallsInFlightSettle` |
| Hanging target is not cut off | bounded drain | `server.TestShutdownCutsOffATargetThatHangs` |
| Event stream holds up a server that stops | bounded drain | `server.TestShutdownEndsEventStreams` |
| Target that does not read holds a proxy call | bounded drain | `proxy.TestDownstreamThatDoesNotRead` |
| Idle proxy session does not stop | bounded drain | `proxy.TestIdleSessionStops` |
| Client that does not read holds a stopped proxy | bounded drain | `proxy.TestSessionWithAClientThatDoesNotReadStops` |
| Detached child holds a killed command | bounded drain | `engine.TestCommandWithADetachedChildEnds` |
| Wait class of an untrusted caller goes ahead | I9 | `inference.TestWaitClassBecomesPriority` |
| Wrong priority token accepted | I9 | `inference.TestWaitClassBecomesPriority` |
| Priority without a configured token | I9 | `inference.TestNoPriorityTokenMeansNoPriority` |
| Short priority token accepted | I9 | `inference.TestNothingIsOnByDefault` |

SP1 to SP5 belong to Shadow Production (§2.11): SP1 steward authority, SP2
nothing is promoted unverified, SP3 a refusal leaves production unchanged, SP4
exactly once across crashes, SP5 isolation between agents and tenants. B4 is
minimal-region saga repair (§2.8, §2.12).

The shell-action mutant now removes the refusal that runs before an approval
token is consumed. A mutant that does not compile is reported as an error,
not as a survivor.

Removing only the iat check from DPoP verification is an *equivalent* mutant.
The replay cache independently refuses an entry whose expiry has passed, and
that expiry is the same boundary. The suite therefore removes both guards.

### 2.6 Scope limits stated for 1.0

These are product-scope limits, not test gaps. Library-level tests exist, but
the behaviour is **not** claimed for the HTTP product at 1.0.

- **Memory epoch and origin isolation (T12) is wired (Phase B, §2.8).**
  At v0.7 it was library-level only. Now:
  - runs admitted under a checkpoint session record `_seigo_epoch` and
    `_seigo_epoch_branch`, and their signed `admitted` event carries them;
  - `POST /v1/epochs/rollback` abandons the active epoch through
    `internal/epoch/abandon.go`. That cancels its pending intents, fails
    their runs with a signed `epoch_abandoned` event, and makes the egress
    gate refuse them. The maintenance sweep finishes a rollback that was
    interrupted after the ledger update;
  - `GET /v1/memory/retrieve` serves `memory.Retrieve`, filtering on tenant,
    reader, epoch, origin and derivation. `/v1/memory/query` and
    `/v1/memory/retrieve` both exclude entries written in a superseded
    epoch.

  Both filter on the caller's bound tenant.

  The stdio proxy registers intents too, for calls of the session it was
  started with (§2.12).

  The business-intent guard on REST admission (`Seigo-Business-Intent`) is
  covered by `server.TestT12_BusinessIntentBlocksReplannedRefundOnRESTRoute`.
- **IFC envelopes (T10) are wired into the HTTP sink guard (Phase C, §2.9).**
  At v0.7 `ifc/tree.go` and `ifc/flow.go` were library-level only. Remaining
  limits: the envelope must cover the exact forwarded body (for MCP, the
  whole JSON-RPC request); attachments are not supported on HTTP (an
  envelope with attachments fails closed); envelopes carry no expiry or
  nonce, so a valid envelope can be replayed for the same body; the stdio
  proxy does not read envelopes.
- **Taint inside a model is out of scope.** Seigo labels what crosses its
  boundary: proxy requests and responses, memory reads and writes, recorded
  observations. Neural or causal taint inside an LLM (what a model "learned"
  from tainted context and carried into an output Seigo cannot link to an
  input) is excluded, as are side channels (timing, traffic volume, crash,
  shared GPU). A harness that sends tainted text to a model and then calls a
  sink without telling Seigo which session or child scope it acts for
  bypasses the label check; that is the trust assumption.
- **The Speculator (T13) is not wired to any route of `seigo serve`.** Only the
  separate, opt-in `seigo inference serve` uses it (§2.14). The route-level T13 test shows only that hints never change
  admission and that the passthrough read cache is scoped.
- **Shell actions are not sandboxed.** HTTP approve/probe of configured
  shell actions, and saga repair or compensation that has to run one, is off
  by default (`--allow-shell-actions`). When it is
  enabled, commands run as the server's OS user and can read any file that
  user can read, including file-provider secrets. There is no credential
  isolation for shell actions.
- **Tenancy is bound to authentication.** The tenant comes from
  `principal_tenants` in `seigo.yaml`, keyed by token label or namespaced
  workload ID. `X-Seigo-Tenant-Id` is only an assertion: a mismatch returns
  `403 tenant-mismatch`. With no authentication configured, every request is
  in the `default` tenant. Operators are scoped to their bound tenant for
  runs (§2.7) and for epochs, sagas, quarantine, memory rollback and
  principal revocation (§2.10); `global_operators` is the explicit
  cross-tenant role. If the map names anyone, a principal that is not in it is
  refused (§2.16). Leases, resource locks and git
  fencing are scoped as well (§2.12).

### 2.7 Phase A guards (v0.8)

| Guard | Tests | Evidence class | Gaps |
|---|---|---|---|
| MCP method allowlist (exact, case-sensitive; fail closed) | `proxy.TestStdioProxy_MethodAllowlist*`, `server.TestHTTPMCP_MethodAllowlist*`, `protocol.TestMCPMethodAllowlistExactAndFailClosed`, `protocol.TestCheckExactEnvelopeMembers`; v0.7.1 tests ported unchanged | implementation (real `proxy.Serve` and HTTP handler, recording downstream) | Messages the downstream server sends to the client are not filtered. Unlisted notifications (including `notifications/cancelled`) are dropped unless opted in. |
| Run row and first signed event in one transaction | `store.TestAtomicAdmissionSQLite`, `store.TestAtomicAdmissionPostgres` (trigger makes the event insert fail inside the transaction), `store.TestAtomicAdmission_SIGKILLLeavesNoRunWithoutEvidence` (real SIGKILL), `dst.TestAtomicAdmission_*`, tightened DST oracle | implementation (SQLite, PostgreSQL 14, real process kill); the DST kill is a model at whole-operation granularity | Power loss and fsync lies are not covered. The DST model cannot split the transaction; atomicity itself is shown by the trigger and SIGKILL tests. |
| Derived keys via `CanonicalKey`, legacy fallback | `server.TestDerivedKeys_CanonicalAndLegacyFallback`, `server.TestDerivedKeys_LookupErrorFailsClosed`; REST- and MCP-shaped vectors in Go, Python and Node | implementation + cross-language vectors | Stdio: §2.12. With auth off, the principal in the key is `local-unauthenticated`. |
| Signed one-shot approval tokens | `server.TestApprovalToken_OneShotBoundToRunApproverAndIncarnation` | implementation (real Ed25519, transactional KV consume) | The token is signed by the server key: it proves the server issued it to the authenticated approver, not that the approver signed it. Consumed jtis are never garbage-collected. |
| Tenant-scoped operator RBAC | `server.TestOperatorRBAC_TenantScopedByDefaultGlobalByOptIn`, `server.TestOperatorRBAC_EventStreamIsTenantScoped` | implementation | The list holds at most 100 runs, and there is no next page (§2.16). Sagas, quarantine, epochs and memory rollback: §2.10. Leases, resource locks and git fences: §2.12. |
| Witness conflict escalation | `reconcile.TestWitnesses_*`, `server.TestWitnessConflict_ProbeKeepsRunUncertain` | implementation (real HTTP probes) | Witnesses run one after another with the same per-probe timeout. Live provider witnesses are not tested. |
| `seigo policy test` | `cmd/seigo.TestPolicyTestCLI_*` | implementation | Only content rules are evaluated (no circuit breaker or rate limit). Variants come from a fixed catalogue, not a search. |

### 2.8 Phase B guards (v0.8)

The four anomaly classes are named after arXiv:2606.17182. **The paper was not consulted.** The definitions used here are Seigo's own operationalization (see `internal/linearize/anomalies.go`):

- **stale-generation:** an effect is applied twice, or by a superseded lease generation.
- **phantom-tool:** an effect is applied under a tool contract other than the admitted one; a tool that has disappeared counts as "absent".
- **causal-cascade:** an effect is applied although its epoch was abandoned before egress admission.
- **tool-effect reordering:** on one resource, an older-epoch effect is applied after a newer-epoch effect.

| Guard | Tests | Evidence class | Gaps |
|---|---|---|---|
| Semantic snapshot `(policy_rev, tool_schema_hash, memory_epoch_watermark)` pinned at admission (migration v8), verified at approval and before every dispatch; drift returns `409 semantic-snapshot-drift`, records a signed event, and nothing is dispatched | `server.TestPhaseBPolicyDriftRefusesApproval` (0 upstream calls; token not consumed; positive control), `…ResumeAtDispatchGate` (real resource-lock conflict, then retry), `…ToolSchemaDriftAndPhantomTool` (redefined and removed tool), `…LegacyRunWithoutSnapshotPasses`, `store.TestV8*UpgradePreservesLegacyRowsAndFrontiers` | implementation (HTTP handlers, SQLite, PostgreSQL migration) | The tests change the in-process config. A real config change applies only on restart. The watermark is recorded but not compared: epoch drift is handled by the epoch gates. Tool definitions are learned only from `tools/list` responses seen through `/mcp/<target>`; the exact freshness contract is in §2.10. A page of a paginated list never marks a tool absent. Stdio: §2.12. A drifted approval leaves the run awaiting approval, so it can be approved again if the configuration reverts. |
| Epoch binding and abandonment (T12) | `server.TestPhaseBRollbackAbandonsAwaitingRun`, `server.TestPhaseBAbandonedIntentRefusedAtEgressGate` (crash between the ledger update and the tracker fork; sweep) | implementation | Only runs that carry `X-Seigo-Session-Id` are bound. The crash window is produced by calling the ledger step directly, not by killing a process. |
| Per-(tenant, session, resource) frontier, claimed atomically before dispatch; an older epoch returns `409 stale-resource-frontier` | `server.TestPhaseBStaleResourceFrontierRefused` (a test hook runs a competing request at a fixed point inside a live one; negative control: equal epochs both apply), `store` frontier suite on SQLite and PostgreSQL (40 concurrent claims), `linearize.TestRealFrontierClaimHistoryIsLinearizable` | implementation | Epochs from different sessions are not comparable, so each session has its own frontier: writes to one resource from two sessions are **not** ordered against each other. Frontier rows are never garbage-collected. The frontier is claimed before the upstream call, so a dispatch that then fails still advances it. |
| Memory routes filter abandoned epochs; writes are stamped with the bound tenant | `server.TestPhaseBAbandonedEpochMemoryExcluded` (the tracker-only rollback isolates the epoch filter from the memory fence; also the full handler path), `server.TestPhaseBMemoryTenantBinding` | implementation | See §2.6. |
| No anomalies across agents: checker | `linearize.TestAnomalyChecker*` (each class detected; the per-run check misses the coupled classes) | unit (hand-built histories) | None. |
| No anomalies across agents: real store primitives | `linearize.TestRealMultiAgentGatesProduceNoAnomalies`, `…WithoutGatesShowsAnomalies` (negative control, up to 5 rounds) | implementation primitives (lease CAS, persisted fence, `epoch.Coordinator`, `ClaimResourceFrontier`) composed by the test the way the server composes them | Phantom-tool is not in this composition; it is covered by the server and DST tests. |
| No anomalies across agents: multi-agent DST through the real server | `sim.TestMultiAgentDSTZeroAnomalies` (6 seeds × 160 steps; 4 agents; rollbacks, advances, tool redefinition and removal, policy changes, approvals, replays), `sim.TestMultiAgentDSTReproducible` | implementation (real compiled server over HTTP, SQLite); the schedule is seeded and sequential | Requests are issued one at a time, so in-request races come only from the hook test and the `-race` store histories. The DST assumes every redefinition is re-listed (MCP `list_changed`). In these seeds the epoch-abandoned and stale-frontier refusals never fired: the tracker's exact-epoch check at approval refused first. Those gates are exercised by the server tests above. |
| Minimal-region saga repair: per-step Retry/Timeout/Compensate policy; region = failed step + transitive dependents, compensated in reverse topological order; persisted, signed, resumable plan | `tx.TestRepairCompensatesOnlyTheMinimalRegion` (negative control: whole-saga compensation undoes 5 steps), `…RetriesForwardFirst`, `…AfterRetriesExhaustedClosesRegion`, `…RetainPolicy`, `…FailsClosed`, `…PlanIsDeterministic` (40 registration orders yield one plan, equal to the signed plan), `…CrashRecovery` (interrupted inverse, held as uncertain unless the executor is declared idempotent; in-process "death" by panic with the lease held) | implementation (file-backed coordinator, Ed25519 events; inverse and retry actions are test callbacks) | These tests are library-level, and their crash is a panic. The HTTP and CLI routes, the store-backed coordinator and a killed process are covered in §2.12. `POST /v1/tx/{id}/compensate` still compensates the whole saga; that is what it is for. |

### 2.9 Phase C (v0.8)

| Item | Tests | Evidence class | Gaps |
|---|---|---|---|
| Signed labeled envelopes at the HTTP sink guard (T10): `X-Seigo-IFC-Envelope` verified against the server key and `Options.IFCEnvelopeKeys`; the payload must equal the forwarded body; per-target `require_envelope` and `sensitive_fields`; declassification/endorsement exceptions (`X-Seigo-IFC-Exceptions`) from a separate authority with the caller as producer; strict control profile; the session-context check still runs. A taint-lookup error now runs the guard instead of skipping it. | `server.TestPhaseCEnvelopeEnforcementLive` (missing, tampered, stripped, foreign-key, non-base64 and body-mismatched envelopes; untrusted `/to`; secret leaf blocked, then admitted by a valid exception, refused for another producer or another value; a clean envelope still refused after the session read untrusted web data); upstream request counts checked | implementation (real handlers, SQLite, Ed25519) | See §2.6. Exception keys and producer keys come from `server.Options`; there is no `seigo.yaml` setting or rotation API for them yet. Under a storage fault on the taint lookup, requests to targets with no `ifc:` block are now refused (fail closed); this changes availability under storage faults. |
| Disposable tainted child scopes (APPA-style): `POST /v1/ifc/scopes`, `GET /v1/ifc/scopes/{id}`, `POST …/taint`, `POST …/exit`; exit shapes enum / bool / bounded int / fixed-field object, no string kind, capacity ≤ 64 bits per exit; child observations never raise the principal or parent session; every exit attempt retires the child; a refused exit → `403 appa_exit_refused` (§2.13); `X-Seigo-IFC-Scope` egress carries the child's labels; a retired or expired scope fails closed (`403 ifc_scope_inactive`) | `ifc.TestExitShapeCapacityAndValidation`, `ifc.TestExitShapeConformIsStrict` (13 smuggling forms), `ifc.TestChildScopeKeepsParentCleanAndRetiresOnExit`, `server.TestPhaseCAPPAScopeLive` (child egress blocked, parent egress refused while the tainted child is active and allowed after exit, exit envelope admitted by a `require_envelope` target with `sensitive_fields`, five smuggling attempts each retire the child, string shapes refused at fork, foreign principal refused, principal still clean) | implementation; since v1.2 the labels are bounded by a ceiling (§2.20) | Seigo cannot verify that the harness really runs the child in a separate model context. Enum values are chosen by the parent at fork; an enum with many values is still a channel (bounded by the 64-bit cap). A principal can fork many children: the cap is per exit, not per principal or per time window. Scopes are never garbage-collected. |
| Cross-session memory taint: `GET /v1/memory/retrieve?taint_session=true` reads above the session label and durably records the returned entries' labels on the IFC session and principal (kv_state) before responding; writes already joined provenance and session taint | `server.TestPhaseCMemoryTaintSurvivesRestart` (write in one process; clean session cannot see it; read-up after a restart taints the session; egress blocked; after a second restart a brand-new session of the principal is still blocked) | implementation (SQLite closed and reopened between three servers) | Read-up is opt-in; without it a session only sees entries whose labels flow to its own. `/v1/memory/query` has no read-up. Taint is principal-wide by design (inherited from RFC-004), so one tainted read taints every later session of that principal. |
| Merkle epoch roots in `internal/proof`: RFC 6962 SHA-256 tree (leaf 0x00, node 0x01), `BuildMerkleRoot`, `InclusionProof`, `VerifyInclusionProof` (RFC 9162 algorithm, O(log N)), Ed25519-signed epoch roots chained by previous-root digest, `VerifyEpochRootChain` (optional pinned head), `VerifyEpochBatches`, a `MerkleAttestation` next to the unchanged proof bundle; `GET /v1/runs/{id}/proof?merkle=<batch>[&inclusion_seq=n]`, `seigo proof <run> --merkle-batch --merkle-out`, `seigo verify <bundle> --merkle <file> [--merkle-head <hex>]` | `proof.TestMerkleRootKnownValues` (RFC 6962 empty-leaf value), `…InclusionProofsExhaustive` (every leaf of every size ≤ 70; tampered leaf, index, proof node and truncated proof rejected), `…EpochRootChainDetectsTamperOmissionTruncationAndGaps` (tampered, omitted, truncated and reordered leaves; missing middle epoch; truncated chain against a pinned head; edited, foreign-key, forked and re-rooted chains), `…MerkleAttestationOverBundle`, `server.TestPhaseCProofEndpointMerkle`, `cmd/seigo.TestMerkleAttestationFileRoundTrip` | implementation | These roots are not anchored, those of §2.35 are: dropping trailing epochs leaves a valid shorter chain unless the verifier pins a head out of band. The attestation is produced on request from the stored events, so it attests what the store holds at that moment; epoch roots are not yet produced continuously as events are appended, and there is no cross-run global log. An audit path alone does not bind the tree size; the signed epoch root does. |
| The kernel half of this row was replaced in §2.27. Runtime trace validation (TraceFix-style): committed run-state changes of the real kernel under the RFC-005 DST with network and storage faults and SIGKILL (`sim.TransitionRecorder` beneath `dst.FaultyBackend`), checked against `Init`, `LegalTransitions` and `TerminalStates` parsed from `SeigoKernel.tla`; multi-agent DST schedules projected onto `SeigoMultiAgent.tla` actions and replayed per resource with the four invariants checked in every state; both rendered as TLA+ modules for TLC | `conformance.TestKernelDSTTracesConformToSpec` (5 seeds, 341 transitions, 8 of the 15 legal pairs exercised), `…KernelTraceValidatorRejectsDivergence` (incl. the real trace against a spec without one used pair), `…MultiAgentDSTTracesConformToSpec` (6 seeds × 3 resources; 354 Admit, 41 Dispatch, 40 Apply, 1 TargetFail, 108 RefuseRetain, 134 FailCancelled, 71 Advance, 53 Rollback, 68 Redefine, 52 Repolicy), `…MultiAgentTraceValidatorRejectsDivergence` (one bad trace per anomaly class and a stale-epoch admission), `…ExportNegativeTLATraces`; TLC: 23 of 23 trace modules accepted, 2 bad traces rejected (§1) | implementation trace vs. spec. The kernel check is a projection onto the `state` variable only; leases, generations, deliveries and the `applied` counter are not observed. The multi-agent projection is derived from HTTP responses and store reads in the DST driver, not from instrumentation inside the gate. | Seven LegalTransitions pairs never occurred in these traces (`AWAITING_APPROVAL→FAILED`, `DISPATCHED→VERIFIED`, `DISPATCHED→FAILED`, `PENDING→FAILED`, `RETRYABLE_CONFLICT→*`), so those are unchecked against runtime. Validation found four places where `SeigoMultiAgent.tla` did not describe the server; the spec was generalized to match (each change keeps the invariants, re-checked by TLC): (1) the semantic snapshot pins the target **policy** for every run, not only the tool contract for MCP runs; (2) a gate refusal leaves the run `AWAITING_APPROVAL` (`RefuseRetain`), and **the server never takes the spec's terminal `Refuse`**; runs end refused only through rollback (`FailCancelled`) or target failure; (3) the v0.6 guard kernel dispatches only the session's **current** epoch (`StrictEpochGuard`), which is stricter than the v0.8 gates, so a run admitted before an `advance` can never be approved and stays awaiting until its epoch is abandoned. This is a liveness gap, not a safety gap; (4) a rollback abandons several epochs (`Rollback(from)`). The model check keeps `StrictEpochGuard = FALSE`, showing the v0.8 gates sufficient without the guard kernel; traces are checked with TRUE. |

### 2.10 Independent-review fixes (v0.8)

An independent review of the Phase C head found the defects below. Each fix
has a regression test through the real code path named in the row. The
implementation is the evidence class throughout; no row is a model.

| Fix | Tests | Gaps |
|---|---|---|
| **Tenant scope of epochs, sagas, quarantine and memory rollback.** Session and saga IDs supplied by a caller are resolved inside its authenticated tenant (`default` keeps the bare ID, tenant T is stored as `tenant/<T>/<ID>`). The full form is accepted only for the caller's own tenant or from a global operator. Memory rollback and quarantine check the named principal or run against the operator's tenant. | `server.TestCrossTenantOperatorCannotTouchAnotherTenant` (tenant A naming tenant B's session, saga, run or principal is refused; the same bare IDs in A leave B's epoch, run and memory unchanged; a global operator succeeds), `…ScopedIDForms`, `…ApproveDoesNotMutateForeignRun` | Leases, resource locks and git fencing: §2.12. Session and saga records that a non-default tenant wrote before this change are not migrated and fail closed. |
| **IFC clearance at approval and dispatch.** The admitted context (principal, session, child scope, labels, digests of envelope and exceptions) is stored with the run. The same sink guard runs again on the stored request before the approval token is consumed, and again in the pre-dispatch gate. A run that no longer clears is refused with `403 ifc-clearance-stale` and a signed `ifc_clearance_stale` event. | `server.TestApprovalReverifiesIFCClearance` (REST and MCP; scope retired, expired or tainted, submitter tainted; 0 upstream calls each; control dispatches), `…DispatchGateReverifiesIFCClearance`, `…ApprovalReverifiesStoredEnvelope` | A refusal at approval leaves the run awaiting approval; at the dispatch gate it fails the run, or marks it `UNCERTAIN` when an earlier attempt was dispatched. The check runs just before egress and is not atomic with it: taint recorded after the check does not stop that request. |
| **APPA exit fixed at fork.** The digest of the exit shape is stored at fork. An exit that presents another shape is refused (`403 appa_exit_refused`) and retires the child. While a principal has an active tainted child scope, every egress and memory write of that principal carries the child's ceiling (§2.20), whether or not the scope is named. A request with a child's own credential carries that child's only. | `server.TestAPPAExitShapeFixedAtFork`, `…APPAActiveChildTaintsMemoryWrites`, `…PhaseCAPPAScopeLive` | A scope that expires or is discarded stops restricting the principal, on the assumption that the harness discarded the child's context. At most 64 active scopes per principal. |
| **Saga compensation outcomes.** An inverse whose earlier attempt has no known outcome is not started again unless the caller declares the executor idempotent. Outcomes are written by compare-and-swap on owner, attempt and state. `CommitStep` accepts only a `PENDING` step. | `tx.TestSagaCompensationNotRepeatedAfterUnknownOutcome`, `…StaleRepairCompletionRefused`, `…StaleSagaCompensationCompletionRefused`, `…CommitStepOnlyFromPending`, `…CompensationRefusedDuringRepair`, `…RepairCrashRecovery` | A held non-idempotent inverse can be continued only by declaring the executor idempotent; there is no operator "resolve" command. The engine compensator is declared idempotent because each inverse runs under a stable idempotency key. These tests use the file-backed coordinator, not the store-backed one. |
| **Correlated MCP responses.** A client response is forwarded only if Seigo saw the server ask, for the same tenant, principal, target and `Mcp-Session-Id`; a match is consumed. Unsolicited or repeated answers get `403` on HTTP and are dropped on stdio. | `server.TestHTTPMCPResponseCorrelation`, `proxy.TestStdioProxy_MethodAllowlistFailsClosed`, `protocol.TestMCPMessages`, `…MCPIDKey` | At most 256 (HTTP, one hour) or 1024 (stdio) outstanding requests per peer. An answer is consumed before it is forwarded, so one lost to a network failure cannot be resent. |
| **Tool-list observation fails closed**; contract below. | `server.TestToolsListObservationFailsClosed` | See the contract. |
| **Intent settling and frontier scope.** Finished runs settle their intent in the abandonment ledger; epoch approvals are recorded there; frontiers are per checkpoint session. | `server.TestEpochApprovalSettleAndFrontierScope`, `…SweepSettlesAdmittedIntent` | Two sessions writing one resource are not ordered against each other. |
| **Foreign-tenant memory** is dropped before exclusions are counted. | `memory.TestT12_RetrievalIsolationAndOriginOccupancy` | None. |
| **Merkle verification is explicit.** `seigo verify --merkle-head` without `--merkle` is a usage error (exit 2). `?merkle=…&verify=true` verifies the attestation. | `cmd/seigo.TestVerifyMerkleHeadNeedsAttestation`, `server.TestMerkleExportVerifies` | The server verifies its own attestation; an independent verifier should run `seigo verify`. |
| **Trace recorder read errors** fail the trace test instead of silently shortening the trace. | The database records the changes itself now (§2.27). | None. |

A second review of those fixes narrowed the remaining defects to the following.

| Fix | Tests | Gaps |
|---|---|---|
| **Quarantine stays inside the tenant.** The target is resolved once to an exact run, saga or principal, authorized, and only that is quarantined. Descendants of another tenant are neither fenced nor followed; the automatic IFC quarantine has the same boundary. `*` needs a global operator. A run that names another tenant's parent run is refused at admission. | `server.TestQuarantineStaysInsideTenant` (target by saga, run and principal; `default` operator naming a scoped saga ID; global operator as control) | The cross-tenant provenance edge is written directly by the test, because the API no longer accepts one. A descendant that is reachable only through another tenant's run is not fenced; a global operator can fence it. Provenance is recorded at dispatch, so a run still awaiting approval is not listed as a descendant; its dispatch is refused when its agent, parent run or saga is quarantined. Quarantining such a run by its own ID also refuses it (third review, below). |
| **Memory rollback carries a tenant predicate** (migration v9: `tenant_id` on `memory_entries` and `memory_fences`), so equal bare IDs of two tenants never mix. | `store.TestMemoryRollbackTenantSQLite`, `store.TestMemoryRollbackTenantPostgres` (upgrade of a v8 database with rows of several tenants under one session and saga ID), `server.TestMemoryTenantBoundary` | Rows that a non-default tenant wrote under a bare ID are protected from other tenants, but its own rollback now names the scoped ID and does not match them either. Fences written before v9 recorded no tenant and keep refusing writes of every tenant under their IDs. |
| **The input hash covers the admitted IFC context.** Removing or altering it is refused with `409` before the clearance check and before an approval token is consumed. A retry of the same operation from another session is still the same operation. | `server.TestStoredIFCContextIsIntegrityChecked` (REST and MCP; stripped, emptied and altered in the database file) | Like the rest of the stored-request check, it detects a change of the inputs, not a coordinated rewrite of inputs and `input_hash`; the signed `admitted` event is the control for that. |
| **Steps carry only what the caller declares.** `AddStep` drops run ID, state, counters and repair flags. | `tx.TestAddStepIgnoresExecutionState`, `server.TestTxStepIgnoresServerOwnedFields` | None. |
| **Withheld responses leave nothing behind.** Server requests in a response are recorded only once the response is certain to be delivered. | `server.TestWithheldToolsListLeavesNothing` | "Delivered" means handed to the client's connection. |
| **Strict `tools/list` keys.** A repeated key, keys that differ only in case anywhere in the message, or a misspelled `result`, `tools`, `nextCursor` or `name` withholds the list. | `server.TestWithheldToolsListLeavesNothing` | A tool whose schema has two properties that differ only in case cannot be listed; its calls would be refused anyway. |
| **`/v1/memory/query` filters on the bound tenant.** | `server.TestMemoryTenantBoundary` | None. |
| **A frontier refusal keeps the epoch approval.** Reordered by the third review, below. | `server.TestStaleFrontierKeepsEpochApproval` (stale frontier; frontier storage failure) | None. |

A third review found no blockers and left these.

| Fix | Tests | Gaps |
|---|---|---|
| **A run's own quarantine is enforced.** Approval, retry and the pre-dispatch gate check the run's own ID with its agent, parent run and saga. A refused approval returns `403 quarantined`, consumes no token and leaves the run awaiting approval. | `server.TestQuarantinedRunCannotBeApproved` (REST and MCP; approval route and dispatch path), `server.TestDispatchGateChecksQuarantine` (quarantine set between admission and egress) | The check is not atomic with egress: a quarantine set after the gate does not stop a request already being sent. |
| **`*` is not a name.** Only an explicit wildcard request by a listed global operator fences every agent; without authentication it is refused, because nobody is a global operator. Automatic quarantine and recorded lineage never act as the wildcard. A principal named `*` is refused at startup and never authenticates; `X-Seigo-Agent-Id: *` is `400`. | `server.TestWildcardQuarantineNeedsGlobalOperator`, `server.TestWildcardRefusedWithoutAuthentication` | `seigo quarantine '*'` still fences every agent: the CLI writes to the store directly, so access to the state directory or the database is its authorization. |
| **Runs admitted by v0.7 stay reachable.** An MCP run stored with the hash of its whole inputs map is matched with a retry by comparing its stored request, once that hash verifies. A run that stores an IFC context never takes this path. | `server.TestLegacyWholeInputHashRun` (same, different and altered request; approval; replay; a v0.8 run whose context was removed) | The row is written by the test in the v0.7.1 layout, not by a v0.7.1 binary. |
| **Server requests are recorded all or none.** One unreadable or ambiguous part in a response means none of its server requests becomes answerable, and `X-Seigo-MCP-Warning` says so. | `server.TestUnreadableResponseRecordsNoServerRequest` | The response itself is still delivered, except for `tools/list`. The stdio proxy correlates message by message (each message is checked on its own). |
| **A refused run never owns a frontier.** The gate reads the frontier, admits the intent (which consumes the epoch approval) and claims the frontier last. If that claim fails, nothing was sent and the approval is released. | `server.TestRefusedApprovalLeavesFrontierUnchanged` (equal epoch, no frontier, and 8 concurrent runs with one approval), `server.TestStaleFrontierKeepsEpochApproval`, `epoch.TestReleaseEgress` | A crash or storage failure between admission and release leaves the approval consumed, which fails closed. |

A fourth review left these.

| Fix | Tests | Gaps |
|---|---|---|
| **Run and saga quarantines are separate.** The guard compares a run ID only with run quarantines and a saga ID only with saga quarantines. | `server.TestRunAndSagaQuarantinesDoNotCollide` (both directions; one across tenants) | Refusing the child of a quarantined run no longer fences the child's saga as a side effect. |
| **A stored REST run without `_http_path` fails closed** with `409`, unless the hash of its whole inputs map verifies. | `server.TestStoredRunWithoutPathFailsClosed` | Proxy runs stored without a path and without such a hash can no longer be approved or retried. |
| **A message with `method` and `result` or `error` is ambiguous.** In a response it makes no server request answerable (`tools/list` is withheld); from a client it is refused with `-32700` on HTTP and stdio. | `server.TestUnreadableResponseRecordsNoServerRequest`, `server.TestRequestWithResultRefused`, `protocol.TestCheckExactEnvelopeMembers` | None. |
| **`X-Seigo-Agent-Id: *` is `400` on every route**, before authentication. | `server.TestReservedAgentIDRefusedOnEveryRoute` | None. |

A fifth review left these.

| Fix | Tests | Gaps |
|---|---|---|
| **An ambiguous response proves no outcome.** The envelope of every message in the response to an admitted HTTP-MCP call is checked before the outcome is classified: exact spelling, no repeated member, no `method` with `result` or `error`, one `result.isError`. A violation, or an SSE event that is not JSON-RPC, leaves the run `UNCERTAIN` with `X-Seigo-MCP-Warning`. The stdio proxy applies the same check to the reply of a call. | `server.TestAmbiguousMCPOutcomeIsUncertain`, `proxy.TestStdioAmbiguousDownstreamMessages`, `protocol.TestCheckExactEnvelopeMembers` | Ambiguous keys inside a tool's own data do not change the outcome. When a run is dispatched by approval, the approver sees the `UNCERTAIN` run but not the warning header. |
| **Ambiguous stdio messages are not remembered** as server requests, so an answer to one is dropped. | `proxy.TestStdioAmbiguousDownstreamMessages` | The message itself still reaches the client. |
| **Read-only responses with a warning are not cached.** | `server.TestAmbiguousReadIsNotCached` | None. |

A sixth review left these.

| Fix | Tests | Gaps |
|---|---|---|
| **A message with both `result` and `error` is ambiguous** (JSON-RPC 2.0 §5), also when one of them is `null`. The HTTP outcome is classified from the same messages the envelope check reads, and every one of them must be readable, whichever events surround it. | `protocol.TestCheckExactEnvelopeMembers`, `server.TestAmbiguousMCPOutcomeIsUncertain`, `server.TestDetectMCPErrorReadsEveryEvent` | A server that sends `"error": null` beside a result, as JSON-RPC 1.0 did, leaves each call `UNCERTAIN`. |
| **An ambiguous stdio reply records no `target_reported` event**, as on HTTP. | `proxy.TestStdioAmbiguousReplyIsNotRetried` | An empty, non-object or non-boolean-`isError` result, and a failure mid-call, still record one. |
| **A run left `UNCERTAIN` by an ambiguous reply is never sent again automatically**, on HTTP or stdio, whatever its effect class and even if a probe finds no write. An operator reconciles it; a probe that confirms the write still does so too. | `server.TestAmbiguousOutcomeIsNotRetried`, `proxy.TestStdioAmbiguousReplyIsNotRetried` | The mark is the beginning of the stored reason, which is not signed. This includes read-only calls that were admitted as runs, and replies that are not JSON at all. The probe-absent path on stdio is tested through its refusal only: the control stops at the quiescence window. |
| **A replayed 4xx response keeps `X-Seigo-MCP-Warning`**, and so does the `409` for an ambiguous run. | `server.TestAmbiguousFailureReplayKeepsWarning`, `server.TestAmbiguousMCPOutcomeIsUncertain` | The content type is not stored: a stored body that does not begin like JSON is read as SSE. |

**Tool snapshot freshness contract.** The `tool_schema_hash` pinned on a run
is the digest of the tool's definition in the *last* `tools/list` response
that passed through `/mcp/<target>`. Precisely:

1. A successful `tools/list` response (JSON or SSE) is delivered to the
   client only after its definitions are durably stored. A response that
   cannot be read without ambiguity gives `502`; a storage failure gives
   `500`. Neither delivers the list.
2. Only a complete, unpaginated list can mark a tool absent. A page of a
   paginated list only adds or updates definitions.
3. The pinned digest is compared at approval and before every dispatch. A
   difference is refused with `409 semantic-snapshot-drift`.
4. **Not guaranteed:** Seigo does not poll the target. A target that changes a
   tool silently is not detected until the next `tools/list` through Seigo.
   The comparison is not atomic with the upstream call, so a change in
   between is not detected. Concurrent lists are last-writer-wins. There is
   no maximum age: a definition stays current until another list replaces it.
5. The stdio proxy follows the same contract for the lists that pass through
   it. What it saw is kept apart from what the HTTP route saw (§2.12).

### 2.11 Shadow Production (v0.9)

Every row runs the real server handlers, admission kernel, Git and SQLite, with
an independent HTTP server that counts API requests. Exceptions are stated.

| Property | Tests | Gaps |
|---|---|---|
| **A failed rehearsal leaves production unchanged** (branch, schema, rows, API requests): destructive migration, duplicate, disallowed or over-limit call, clean merge with broken combined code, failed invariant. | `server.TestShadowProductionFullStory`, `…AgentWithoutRepository`; `examples/shadow-prod/demo.py` (real binary and CLI) | An `UPDATE` that overwrites values is reported as a changed table; only invariants and tests can reject it. |
| **Only a steward promotes.** Authority comes from authentication, tenant and `stewards:`. Authors, other operators, other tenants, revoked, quarantined or re-enrolled authors, and servers without authentication are refused; a request body is refused. | `server.TestShadowPromotionAuthority`, `…CreatorEnrollmentIsRevalidated` | Re-enrollment is detected for enrolled workloads only; a bearer token has no enrollment. |
| **Agents cannot start their own code on the server.** `verify_command` needs the server flag and an operator; its environment holds none of the server's variables. | `server.TestShadowLocalVerifyIsGated`, `reconcile.TestVerificationEnvironmentIsClean` | With the flag there is still no sandbox (below). |
| **Reserved targets stay reserved.** `exclusive: true` refuses direct writes over REST, HTTP-MCP with any method, and the stdio proxy. MCP discovery and tools that `tool_effects` declares `read_only` still work. | `server.TestShadowProductionFullStory`, `…ExclusiveCoversEveryMCPMethod`, `…ExclusiveMCPTargetServesReads`, `proxy.TestProxyRefusesWritesToExclusiveShadowTarget` | A second target entry with the same base URL is not covered. Methods in `mcp_passthrough_methods` are forwarded: the operator vouches that they write nothing. The stdio proxy must be started with the same `seigo.yaml` and scope name. |
| **What was verified is what lands.** The witness binds base, combined tree, changes, intents, policy, authority, author, and the database and API addresses. A verification command that alters the database copy fails. Altering the stored session, or any later change, refuses promotion. | `server.TestShadowWitnessBindsTheStoredSession`, `…ChangeAfterVerifyVoidsTheWitness`, `…RefusedWhenProductionMoved`, `…ResumeKeepsItsDestinations`, `…VerifyCommandMustNotChangeTheCopy` | Addresses are compared as configured, not by where DNS leads. The verification command decides what "works"; Seigo only records its exit status. |
| **Production drift is caught.** Moved branch, changed schema and rows that now break an invariant refuse promotion before anything is committed. | `server.TestShadowPromotionRefusedWhenProductionMoved` | Row changes that no invariant covers do not refuse it. |
| **Exactly once across crashes.** Stops after the branch moved, after the database commit and after an API call resume without repeating a step; concurrent promotions apply once. The exact commit is stored before the branch moves, and only that commit counts as landed. An answer that belongs to another request under the same key, or to the same request at another address or content type, is never a success, and such a call is not sent. A promotion that has only noted that calls begin is checked in full again, and opens again if the target has moved. | `server.TestShadowPromotionResumesAfterCrash`, `…ConcurrentPromotions`, `…APIOutcomes`, `…LookalikeMergeIsNotThisPromotion`, `…UnstartedPromotionIsCheckedAgain`, `…KeyOfAnotherCallIsNotSuccess`, `…RunAtAnotherAddressIsNotSuccess`, `…APIOnlyResumeChecksPolicyBeforeTheFirstCall`, `…AdmissionRefusesARunAtAnotherAddress`, `…MovedTargetReopensAnUnstartedPromotion` | **Simulated crashes:** the promotion stops at a stage and a new server resumes on the same store. No process is killed. API exactly-once rests on the kernel's effect classes (§2.1). |
| **PostgreSQL.** Clone while production is connected, agent login refused by production, deferred constraints, transaction escape, crash between branch and commit, removal of clones and roles. Clone logins can connect to no other database. Drift of functions, triggers, domains and sequence definitions, and a new owner of a routine or relation, is refused. Copies are never reported as removed when the configuration names another database. The promotion login works without administrative rights and is refused with them. | `server.TestShadowProductionPostgres`, `…PostgresPrivileges`, `shadow.TestPostgresDigests`, `shadow.TestDSNNamesOneHost`, `shadow.TestCleanupRefusesAnotherDatabase`. Removing the routine digest, the trigger state, the role check, the cluster-wide check, event trigger tags, policy roles, sequence definitions, sequence positions or the owner check made them fail (checked by hand, not in §2.5). | Recorded on 14.18 only, on a throwaway cluster. **CI skips it** (needs `SEIGO_SHADOW_PG_DSN`). |
| **Change SQL cannot leave its transaction.** Statements are split and allow-listed; PostgreSQL also gets one statement per message and may call only listed built-in functions. | `shadow.TestSplitSQLRefusesEscapes`, `…RefusesRoutineCalls`, `…AllowsPlainChanges`, `shadow.TestDiffStatesFindsDestruction` | Uncommon built-ins are refused too. SQLite has no function list. |
| **A receipt is checked in context.** The offline check ties it to the session and witness around it, including author, changes, API calls and results, and fails for a partial promotion. | `cmd/seigo.TestShadowCheckReceipt`, `server.TestShadowReceiptIsBoundToItsSession` | A bare receipt has no context to check. Of the session's `last_verification` only the replay is compared, and `events` are not; events carry their own signatures. |
| **Recorded traffic must be answered as before.** With `replay:` configured, Seigo serves the candidate itself from the combined tree and the changed database copy, sends the recorded reads and compares status, content type and JSON body. `200 → 500`, a missing or new field and another value fail verification, as do an empty corpus and a candidate that does not start. The witness carries `replay_digest`; the same candidate and traffic give the same digest. | `server.TestShadowReplayCatchesWhatUnitTestsMiss` (code; HTTP and MCP; the unit tests pass), `…ReplayWithoutCode` (database only), `shadow.TestReplayDifferences`, `…ReplayMCPAnswers` | The baseline is what production answered when it was recorded. If its data changed since, an unchanged candidate can fail until the request is recorded again. Bodies that are not JSON are not compared. Only one request at a time is sent, without credentials. |
| **Recorded traffic holds no known secret.** Only four harmless request headers are stored; answers lose `sensitive_fields` and secret-looking fields; a request that holds one is not recorded. Captured samples are bounded per app, one caller cannot flush another's, and failed answers are not recorded. | `server.TestShadowReplaySkipsWhatItMustNotStore`, `…CaptureDoesNotChangeTheAnswer`, `store.TestShadowStoreSQLite`, `…Postgres` | Recognition is by field name. Personal data under other names, in a URL path or in free text is stored until you list the field. |
| **One intervention becomes a permanent rule.** A steward's disengagement compiles into an SQL, API or replay rule. A rule that would not have stopped the recorded case is refused. Later sessions that repeat the mistake fail verification with nobody involved, and a session that was verified before the rule existed is refused at promotion because `rules_digest` changed. | `server.TestShadowDisengagementFlywheelCode` (code), `…FlywheelNoCode` (API only and database only), `…ReplayRule`, `…DisengagementDeniesARun`, `…RuleStopsUnsentCalls`, `shadow.TestSQLRuleMatch`, `…APIRuleMatch`, `…CorpusPrefersRules` | Rules compare SQL tokens and call fields, not meaning. See below. |
| **Another machine runs the candidate.** A separate `seigo verifier serve` process, with an environment of `PATH`, `HOME` and `TMPDIR` only, runs the tests and the replay; the server has local verification off. Passing, failing tests and a replay regression give the right verdict. Refused with no witness: a changed attestation, another session's, one from another key, a repeated one, a verifier with an old incarnation, revoked or quarantined, or one that is down. A witness from a verifier that has been enrolled again since is refused at promotion. The verifier refuses orders that are changed, signed by another server, expired or repeated, and files that differ from the order. | `server.TestShadowExternalVerifier`, `…VerifierForgeries`, `…VerifierSandboxAndCopy`, `…VerifierTLS` (all start the real binary), `…ProductionPostgres` (the verifier restores the copy with a login of its own), `cmd/seigo.TestVerifierCommands`, `config.TestShadowVerifierConfig`, `shadow.TestWorkerAdmitsOnlyFreshOrders` | Both processes run on **one machine**, as one user, over HTTP on loopback. One test uses TLS with a private CA. A sandbox that really changes the user was not exercised: that test uses `env`. Container profiles: §2.12. |
| **One job on a verifier does not reach the next.** Whatever a command's exit code, its process group is killed before its result counts, and a candidate fails if that is not possible. A job's directory and files are closed to all other users (`mode & 0007 == 0`), and open to a group only with `--sandbox-group`. Neither sharing nor removing them follows a link. Verifiers are enrolled under `verifier:<id>`, which no device can be bound to. | `shadow.TestWorkerEndsWhatACommandLeavesBehind`, `…WorkerFilesAreClosedToOthers`, `…WorkerFollowsNoLinks`, `server.TestShadowVerifierForgeries`, `server.TestStage2_T06_AttestedEnrollmentAndCloneResistance` | **A process that starts a session of its own (`setsid`) leaves the group and survives**, as the same user that later candidates run as. Only a container or PID namespace per command ends it: use `--sandbox-profile` (§2.12) or a `--sandbox` of your own, which Seigo does not check. The group test uses the tester's own group, not another user. |
| **Sessions without code are bound to the code they were replayed on.** The witness names the target's commit and tree, and promotion is refused once the branch has moved. | `server.TestShadowDatabaseReplayPinsTheCode` | The branch is read once more right before the database commit, not atomically with it. |
| **Nobody else can answer for the candidate.** It binds a free port itself and reports it. | `server.TestShadowReplayFindsThePort`, `shadow.TestReplayAnsweredBySomebodyElse`, `…ReportedAddr` | The fallback for programs that do not report uses `lsof` and accepts one listening port in the candidate's process group. A candidate that names another local port on purpose is caught only if it stops running; one that forwards to production is not. |
| **Recording never delays a read.** A store that hangs does not hold up production reads; a full queue drops; shutdown records what is waiting. | `server.TestShadowCaptureNeverDelaysARead` | A server that is killed loses what was queued. `verify` waits at most two seconds for the queue. |
| **Remote profile.** The server reports each requirement from its own running state. | `server.TestRemoteProfile`, `cmd/seigo.TestDoctorRemote` | It checks settings. It cannot see the network, the verifier's sandbox or what else an agent holds. |
| **Traffic and rules stay in their tenant and app.** Only operators of the tenant read them and only the app's stewards change them. | `server.TestShadowGuardsTenantIsolation`, `store.TestShadowStoreSQLite`, `…Postgres` | Apps of one tenant that capture the same target each record its traffic. |
| **The same on PostgreSQL** (migration v10): Seigo's state, the app's database and the replayed candidate, across a restart. | `server.TestShadowGuardsPostgres`, `store.TestShadowStorePostgres` (also the upgrade from v9) | Recorded on 14.18 and 16.4 on macOS, and verified on PostgreSQL 18 in GitHub Actions CI on every pull request. |

**What a PostgreSQL promotion can do.** The change runs with the rights of
`promotion_dsn_env`, or of `dsn_env` if that is not set. Seigo refuses
superusers and roles with replication, `BYPASSRLS` or server file and program
access; a `promotion_dsn_env` role must also lack `CREATEDB` and `CREATEROLE`.
Without it, the promotion login can create databases and roles, because cloning
needs that; the statement and function lists are then the only barrier.
Triggers, column defaults, views, operators, casts and overloads of a listed
function can still run code that is already in the production database, with
those rights. Seigo does not block this: it puts their definitions in the schema
digest, so they must be the ones that verification ran. Seigo does not check
what else the promotion role may read or write, and does not notice changed
`GRANT`s. A clone cannot carry production's owners, so those are compared
between production at creation and production at promotion.

**Sequences.** `nextval` and `setval` are refused in changes, but an `INSERT`
into a table with a `serial` or identity column still moves its sequence, and
PostgreSQL does not undo that when a promotion is refused. This leaves a gap in
the numbers, no other change. Verification fails if its command moves a sequence
of the database copy.

**One server.** A URL with several hosts is refused. One host name that resolves
to several servers is not detected.

**What a rule catches.** An SQL rule counts a table when the statement names it
anywhere, in any spelling, or by a name that a rename or new view in the same
changes gave it; a `DELETE` rule also fails when the table simply lost rows. It
does not see through views that existed before, nor recognize another statement
with the same effect: for that, write an invariant. An API rule compares target,
method, path, and fields of the JSON body and the query. Path spellings that many
servers treat alike (ASCII case, percent-encoding, `;matrix` parameters) count
as equal, and a field given in several places matches if any of its values does.
A predicate that cannot be decided counts as matched. A replay rule needs `replay:` and does not apply to sessions that
change neither code nor database.

**When rules are read.** At the start of verification and again when promotion
begins. A rule added in the moment between that second check and the first
change to production is not seen, except by API calls: each one that was not
sent yet is checked again. If a rule stops such a call, the promotion stays
`PROMOTING` until the rule is retired.

Not covered by any test:

- `serve_command` runs like the verification command: not sandboxed, as the
  server's user. A candidate could recognize the replay and answer it specially.
- With `--allow-local-shadow-verify` the verification command is not sandboxed.
  It runs candidate code as the server's user, which can read that user's files
  and, depending on the system, the server's memory and environment. An external
  verifier moves that risk to another machine; it does not remove it there.
- MCP servers that need an `initialize` session cannot be replayed.
- If the author is revoked or enrolled again, or an address or allow list
  changes, after a promotion has begun to change production, the promotion
  stops and stays `PROMOTING`. It finishes when the configuration is restored;
  for a changed author there is no way to finish it, but a steward can settle it.
- Databases that are added to the PostgreSQL cluster after a session was created
  are not checked; PostgreSQL lets every login connect to them by default.
- Shadow copies hold production data until the session ends, unmasked except for the columns under `masking` (§2.38). Sessions
  do not expire; `shadow.limits` bounds their number (§2.17).
- PostgreSQL is cloned with `pg_dump`, not `CREATE DATABASE … TEMPLATE`, which
  needs production to have no connections. Databases with extensions that
  need a superuser cannot be cloned.
- Only promotion takes a `gitfence` lease (§2.17). Overlapping sessions exist and
  verify side by side; the lease, the merge and the compare-and-swap of the branch
  protect production.
- Promotion moves the branch only. If the production repository has that branch
  checked out, its working tree is not updated; use a bare repository or deploy
  from the branch.
- If the branch moves after the database committed, or production's schema changes
  after a server of an earlier version moved the branch, the promotion cannot finish
  by itself. A steward can settle it (§2.19).

### 2.12 Risk classifier, status emitter and computer use (v0.9)

| Property | Tests | Gaps |
|---|---|---|
| **A classifier can only tighten.** Over every pair of decisions the result is never weaker than the policy's. With a classifier that answers "allow" to everything, calls that a rule denies or holds for approval stay denied or held, and nothing is sent. No answer, a late one, a redirect, or anything malformed means approval or denial. | `guard.TestTightenNeverLoosens`, `…RiskOverHTTP`, `…RiskFailsClosed`; through real admission: `server.TestRiskClassifierCanOnlyTighten` (REST and MCP), `engine.TestRiskClassifierTightensActions`, `proxy.TestProxyRiskClassifierOnlyTightens` | The classifier in the tests is a stub: no model was run, and nothing here says how well one would judge. Read-only calls and shadow rehearsals are not sent to it. A person's approval is final: it is not asked again when an approved run is sent. |
| **The status emitter only reads and cannot be used to inject.** | `cmd/seigo.TestOSCStream` (real server and event stream), `…OSCReports`, `…TokenAvoidsProxies` (the token goes past a proxy from the environment), `…PlaintextWarning` | Checked against the published text of the protocol (revision 0.4), not in a terminal that implements it. |
| **Computer use.** Sensitive apps denied, all typing and other clicks held for approval, a call budget, and quarantine. | `server.TestComputerUseExample` | The MCP server is a stub that records calls. No desktop was controlled. |

### 2.12 Kernel completeness (v1.0)

Saga repair over HTTP and CLI, parity of the stdio proxy, tenant scope of the
last operator-global objects, and sandbox profiles for the verifier.

| Property | Tests | Gaps |
|---|---|---|
| **Minimal-region repair is live.** `POST /v1/tx/{id}/repair` and `seigo tx repair` compensate the failed step and what depends on it, and nothing else. The plan names the operator, is signed and stored before anything runs, and is continued by a second call for the same step. Operators only, inside their tenant. Inverses are shell actions, so over HTTP a repair that has one to run needs `--allow-shell-actions`. | `server.TestTxRepairKeepsIndependentBranches` (real shell inverses; the independent branch stays committed), `…TxRepairNeedsShellActions`, `…TxRepairSurvivesSIGKILL` (a server process is killed with SIGKILL while an inverse runs; another resumes the stored plan, holds that step, and finishes once an operator has resolved it; each inverse is sent once), `cmd/seigo.TestTxRepairAndResolveCommands` | implementation, SQLite. In the SIGKILL test the stored lease of the dead process is rewritten to have expired, instead of waiting for it. The forward `retry` policy of a step is **not** carried out by HTTP or CLI: they know no way to run a forward action, so they go straight to compensation. A repair does not roll back memory that the saga wrote. |
| **A held step is settled by a person.** `POST /v1/tx/{id}/steps/{step}/resolve` and `seigo tx resolve` accept `applied` or `not_applied` with a reason, only for a step in `COMPENSATION_UNCERTAIN`. They send nothing. The signed event names the operator, reason, attempt and engine run, and the uncertain run is reconciled the same way. `not_applied` is refused when a run of the inverse is recorded as succeeded, and both are refused while one may still be active. | `server.TestTxResolveHeldInverse` (applied; not applied, then repaired again; contradicting a reconciled or a finished run, the latter written into the database by the test) | Seigo cannot check what the operator says. The run is reconciled before the saga record: a crash in between leaves the step held, and the same call completes it. The transition `UNCERTAIN → FAILED` that an operator causes is not in the TLA+ model. |
| **One key on every transport.** The stdio proxy derives `CanonicalKey(principal, "mcp:" + scope, tool, arguments)`, as HTTP-MCP does, and finds runs stored under the older key. | `server.TestStdioKeyMatchesSDKVectors` (the vector that the Go, Python and Node suites check), `…StdioKeyIsSharedWithHTTPMCP` (both orders; neither transport answers with, or repeats, the other's run), `…StdioFindsRunUnderLegacyKey` | The stdio proxy authenticates nobody: `--principal` is the word of whoever starts it. If a scope and an HTTP target share name and principal, the second transport gets a conflict instead of the first one's result. |
| **Stdio refuses drift.** A run is pinned to the policy and tool definition in force when it was admitted. Before every dispatch both are compared, and a difference is refused with a signed event. A tools/list is shown to the client only once it is recorded. | `server.TestStdioSnapshotDriftRefused` (policy; redefined tool; control), `…StdioRefusedRetryStaysUncertain`, `…StdioUnreadableToolsListWithheld` | The freshness contract of §2.10 applies. The policy changes between two proxy processes, because one process reads its configuration once. The command line of the downstream server is a part of the snapshot, so changing it refuses parked runs. |
| **Stdio respects epochs.** With `--session-id` and `--epoch`, a run is bound to the epoch and registered in the session's ledger. A rollback cancels it; one that was claimed but not yet sent is refused, and so is one behind the resource frontier. | `server.TestStdioEpochAbandonmentRefused` (rollback over HTTP between claim and send; ledger update without tracker fork; parked run; stale frontier; control) | The session is fixed when the proxy starts: after a rollback or advance it refuses every call until it is started again. Without the flags no run is bound. The competing step is placed by a wrapper around the store. |
| **Leases, locks and git scopes stay in their tenant.** The tenant is a part of a lease's signed ID, of the lock key behind `X-Seigo-Resource-Key` and of the gitfence registry. `default` keeps its bare names. Another tenant's are refused, except to `global_operators`. Callers cannot name Seigo's own locks. | `server.TestLeasesStayInsideTenant`, `…ResourceLocksStayInsideTenant`, `…ApprovedRunLocksItsTenant`, `…GitFenceStaysInsideTenant`, `gitfence.TestGitFenceForTenantInMemory`, `tenancy` unit tests | There is no route that reads a lease or releases a lock by force, so revoking a lease and reading a lock's version are what the tests cover. A git lease is released only by the principal that took it, not by an operator, global or not. The stdio proxy and the CLI work in `default`. Upgrade effects: see the changelog. |
| **Sandbox profiles.** `--sandbox-profile docker\|podman` runs each candidate command in a container of its own: no network, no capabilities, read-only image, 256 processes, 512 MB, the worker's own (non-root) user, only the job's directory and database copy mounted, never pulled. The container is removed by name afterwards, also when the command was killed; if that fails there is no verdict. `unshare` gives new user, PID, mount, network and IPC namespaces. The worker tries the profile before it listens. | `shadow.TestSandboxProfileArgv` (exact commands), `…SandboxProfileRefusals`, `…WorkerRunsCommandsInTheProfile`, `…WorkerEndsTheContainer`, `…SandboxProfileRefusesReplayAndPostgres`, `server.TestShadowVerifierSandboxProfile` (the real binary) | **The `docker` program in these tests is a model** that isolates nothing: they show what is asked for, not that it holds. `shadow.TestSandboxProfileLive` checks the real thing; CI runs it with Docker. Podman was never run. For `unshare` see §2.15 and §2.16. A profile has no network. Replays and PostgreSQL copies go through a relay (§2.19), and are refused (`422`) where there is none. |
| **Shadow sessions on PostgreSQL 16.** Reading the schema failed there (`operator is not unique: text \|\| "char"`), so no session could be verified. | `server.TestShadowProductionPostgres`, `…ShadowGuardsPostgres`, `…ShadowPostgresPrivileges`, `shadow.TestPostgresDigests`, on 14.18 and 16.4 | Found by running the tests for CI. Other major versions were not tried. |

This work found that `POST /v1/tx/{id}/compensate` ran shell inverses without
`--allow-shell-actions`. §2.15 closes it.

A stdio call that needs approval is held in `AWAITING_APPROVAL`. The stdio
proxy has no way to approve it, and an approval on a server does not send it.

### 2.13 Hardening after the math and physics review (v1.0)

A review of the formal claims found the defects below. Each row is one, with
the test that fails without the fix. All tests run the production code.

| Property | Tests | Gaps |
|---|---|---|
| **An exit cannot say more than was counted.** `-0` used to pass an integer shape and keep its spelling, so a shape of 0 bits could carry one bit per field. Integers now have one spelling, and the answer is written from the checked values, not from the input. | `ifc.TestExitHasOneSpellingPerInteger`, `…ConformOutputsNeverExceedOutcomes` (150 random shapes; at least 40 must reach exactly the counted number) | Shapes with more than 200 values are not enumerated. |
| **The cap is exact.** Values are counted with `big.Int` and compared with 2^64. `{int[-1, MaxInt64], bool}` is refused. | `ifc.TestExitCapIsExact` | None known. |
| **One refusal.** `403 appa_exit_refused`, without detail, for every refused exit. A body that cannot be parsed also retires the child. | `server.TestPhaseCAPPAScopeWithGrantLive`, `…APPAExitShapeFixedAtFork` | A `500` is still distinct. Response time is not equalised. |
| **Secrets stay secret at the exit.** Confidentiality and domain labels follow the value into the parent, unless an operator's signed grant names them (RFC-004 §2.1). | `server.TestPhaseCAPPAScopeLive`, `…WithGrantLive`, `ifc.TestDeclassifyingGrant` (expired, foreign and altered grants) | Expiry: §2.15. Label names have to be registered (§2.20). |
| **Leakage adds up.** Every fork is charged to the principal, in the write that registers it, and never refunded. | `ifc.TestLedgerIsCumulativeAndNeverRefunds`, `…LedgerHoldsUnderConcurrentForks`, `…ForkChargeIsRoundedUpExactly`, `spec/APPALedger.tla` | Concurrency was tested on the in-memory store; on SQLite and PostgreSQL it rests on the `UpdateKV` contract tests. Grants are signed, the spent total is not: a writer of the database can lower it. After a change of the signing key, old grants stop counting. The ledger is per principal, so an operator who issues many principals to one agent multiplies its allowance. |
| **One run, one saga step.** A run that backs a step cannot back another, in any saga, so one payment is not refunded twice. Runs of older sagas are bound on first use. | `tx.TestOneRunBacksOneStep`, `…RunBindingRace` (12 coordinators), `…RunBindingFailuresAreSafe`, `…RunBindingBackfill`; `StepRunInjective`, `CompensationsLeqEffects` | If older sagas already share a run, both steps stay committed. Two *different* runs for one real effect are not detected. |
| **A lease with `max_amount` needs an amount.** Absent, `null`, not a number, or also named in the query string: refused, and the lease keeps its budget. | `guard.TestLeaseAmountFailsClosed`, `lease.TestAmountLimitNeedsAnAmount` | Seigo reads the field named by `amount_field`. A target that takes the amount from somewhere else is not covered. |
| **No offline revocation check.** `VerifyOfflineWithRevocations` is removed: it trusted a local clock and a sequence number that the caller held. | `lease` tests; nothing else used it | None. `VerifyOffline` never covered revocation. |
| **The rate window compares times.** It compared RFC 3339 text of varying width, and always used the wall clock. It now stores nanoseconds and takes the server's clock. | `policy.TestRateWindowComparesTimes` | `seigo run` and `seigo proxy` have no injected clock and use the wall clock. |
| **The classifier's verdict is on record.** Each answer is a signed `risk_classified` event: policy decision, opinion, reason, result, digest of the address. The decision can be recomputed from it. | `server.TestRiskClassifierCanOnlyTighten` (HTTP and MCP), `engine.TestRiskClassifierTightensActions` | For the stdio proxy the event is written by the same function but not asserted. The classifier's `reason` is stored as text of at most 300 characters. |

Other proposals of the review are **not** implemented: refusing a stale parent
across a provenance-closed region, causal order for pivots, and detection of
forked histories between servers.

### 2.14 Adapters (v1.0)

The adapters run outside the kernel. "Real" means the real adapter over HTTP
against the real server and store. The target is always a stub that counts the
effects it had, and can drop its answer after having one. In §2.5, AD1 means one
effect per step or call, AD2 that an unknown outcome is never reported as absent,
and AD3 that a caller cannot widen what it was given.

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **Each call of a generated program is its own effect**, with its own run, approval and evidence. A program that is run again after an approval, on a new gateway, has no effect twice. | `codemode.TestEachCallOfAProgramIsItsOwnEffect`, `…ConcurrentCallsHaveOneEffectEach`, `…SandboxClients` (python3 and node) | real | Executions live in the gateway's memory. After a restart it does not know that later calls should wait for an uncertain one, and a changed call to another target is not recognized. No real sandbox product was used. |
| **A program stops where the outcome is open or it leaves its path.** | `codemode.TestUncertainCallHoldsTheProgram`, `…ProgramThatLeavesItsPathIsHalted` | real | As above. |
| **A sandbox cannot widen its execution**: tools, routes, count, time, key, lease, registration. | `codemode.TestSandboxCannotWidenItsExecution`, `…RegistrationIsChecked`, `effect.TestCallValidation` | real | Whether the sandbox can reach a tool past the gateway is the sandbox's property. |
| **Outcomes are what Seigo recorded**, whatever the target writes in its answer. | `effect.TestOutcomesLive`, `…RedirectDoesNotCarryTheToken`, `workflow.TestAnswerVectors` (39 cases, also Python and Node) | real; the vectors use a stub server | A read has no run, so its error codes may be the target's. |
| **A workflow step has one effect** through a lost worker, an approval, a lost answer and a lost history. An uncertain effect never fails a step, and neither does any refusal but `policy_denied`, which comes after the look for an earlier run. | `workflow.TestDurableWorkflowLive`, `…SDKHelpersLive` (python3 and node), `…StepKeyVectors`, `…OnlyAbsentEffectsFailAStep`, `…ChangedStepDoesNotFailLive` (MCP and REST), `…RefusalBeforeTheLookupDoesNotFailLive` (expired token, quarantine, renamed target), `…DeniedStepFailsLive`, `…SagaRecordRefusesASecondRun` | real adapter; the engine is a **model** of 40 lines | A step that was refused and never sent waits as well, until someone acts on its code. A lease or label refusal was not run as a case of its own. Never run with Temporal or Restate. The two snippets in the docs were not run. |
| **Promotion needs the required bundles** about exactly this witness, by the configured key, with enough cases and fresh. A failure is final. The receipt names them. | `server.TestShadowPromotionNeedsExternalEvidence` (code, SQLite, API), `…ShadowEvidenceWithoutRepository` (API only), `evidence.TestBundleIsBoundToOneCandidate`, `…Summarize`, `main.TestEvidenceSignCommand` | real; the engines are keys in the test, the reports short samples | No real fuzzer or analyzer was run. The database was SQLite. Seigo cannot tell whether the engine tested the tree it names. A failure that nobody submits is not seen. |
| **Wait classes become priorities**; a caller's own is removed, and only a caller with the token goes ahead. | `inference.TestWaitClassBecomesPriority`, `…NoPriorityTokenMeansNoPriority` | real adapter, **stub** engine; field names, bounds and directions taken from the engines' documentation | No engine was run and nothing was measured. |
| **A draft never has an effect**, even if an operator lists one by mistake, and a cached answer is not served after quarantine. | `inference.TestDraftsLive`, `…NothingIsOnByDefault` | real | The draft budget is kept in memory, per session. |

### 2.15 Closing the loop (v1.0)

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **Compensation over HTTP runs no shell command without `--allow-shell-actions`.** The refusal comes before the saga changes and names what would have run. The executor refuses on its own as well. | `server.TestTxCompensateNeedsShellActions`, `…TxCompensateRunsWithShellActions` (real shell inverses) | real | Every inverse is a configured action and therefore a shell command. **There is no HTTP inverse**, so none can be shown to work without the flag; what works without it is a saga with nothing to undo. |
| **The default allowance keeps at least 65 bits of a 128-bit secret.** Scenarios of 10 to 30 child scopes, refused and expired ones included, and an attacker that reads a secret bit by bit, against 64, 128, 256 and 1024 bits. The table and the choice of 64 are in RFC-004 §2.1. | `ifc.TestDefaultBudgetScenarios`, `cmd/seigo.TestServeAPPABudget` (the real binary: flag over file over default) | real ledger; the workloads are **made up** | No recorded workload of real agents was used. A secret of fewer than 64 bits can leave. Two of the four workloads stop at the default, after 22 and 11 of 30 children. The allowance never comes back, so an agent that lives long needs grants. Each principal has its own. |
| **An expired child scope taints its parent**, whether its exit comes too late or never. Every outcome puts the scope's labels on the parent before the scope stops restricting the principal; if that cannot be stored, the request is refused. | `ifc.TestExpiredScopeTaintsTheParent` (late exit, late observation, next egress, next fork, a write to the index in between), `…ExpiredScopeUnderAGrant`, `…ScopeStaysUntilTheParentIsTainted` (a failing write), `server.TestAPPAExpiryTaintsTheParentLive` (HTTP, SQLite) | real | The labels arrive with the principal's next request, not at the moment of expiry. Scopes that an older version had already closed as expired are not repaired. Two requests at once were not tested. |
| **A verifier's network namespace is checked from inside** before every command, and the command starts only if nothing but loopback is up. | `shadow.TestUnshareLoopbackArgv`, `…InitSandboxFailsClosed`; `…SandboxProfileLive` for the real thing | the first two are unit tests of the arguments and the decision | The live test ran on Linux 6.8 and runs in CI. For files and sockets, see §2.29. On macOS the profile refuses to start. For replays, see §2.19. |
| **Two copies of a verifier are told apart** once both have answered, whoever is first. The incarnation is then refused, gets no more database copies, and what it verified is not promoted. Lost and reordered answers and restarts are not taken for a copy. | `shadow.TestChainSeesCopiesAndNothingElse` (40 random histories), `…ChainRefusesOtherHistories`, `…ChainIsStoredBeforeSigning`, `server.TestShadowClonedVerifierIsDetected` (two real processes from one copied directory) | real, SQLite | A copy that answers alone is not noticed, and what it verified can be promoted before the original answers. The clone is a copied directory, not a VM. More than 64 lost answers in a row need a new enrollment. The chain is not modelled in TLA+. |
| **The first operation is checked end to end**: refusal, gate, approval, one effect, recorded answer, evidence under the server's key. | `cmd/seigo.TestDoctorFirstOp` (real binary, server and bridge; also against a running server, with a wrong key, a held call and an unknown target), `…DoctorFirstOpReportsABrokenServer` | real; the target is a stub | It shows that this machine and this build work, not that a harness uses them. |
| **Recipes are well formed, hold no token and replace no file.** | `cmd/seigo.TestRecipes`, `…RexRecipeRuns` (the script, with stand-ins for `rex` and `seigo`) | **model** | No recipe was run in T3 Code, Rex, Executor, Claude Code or Codex. The Executor app was written from its documentation and not compiled. |

### 2.16 Production hardening (v1.0)

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **A migration and its version commit together, and processes that open one database together migrate it once.** | `store.TestMigrationCommitsWithItsVersion`, `…SQLiteMigrationSkipsOnlyPresentColumns`, `…ConcurrentOpenMigratesOnce`, `…PostgresOpenRunsNoDDLWhenCurrent`, `…RunIndexesExistOnBothDatabases` | real, SQLite and PostgreSQL 14 | The crash is an SQL error in the middle, not a killed process. Openers are goroutines with stores of their own, not machines. The PostgreSQL lock belongs to the transaction, so replicas take turns per migration. No mutant covers PostgreSQL. |
| **SQLite reads do not wait for the writer.** | `store.TestSQLiteReadsDoNotWaitForTheWriter` | real | At most 8 readers. Not measured under load. |
| **A principal without a tenant is refused** once the server binds anyone. | `server.TestUnboundPrincipalIsRefused`, `…AuthConfigTenantBindings` | real, over HTTP | A server that binds nobody has one tenant and stays open to every token. |
| **A busy tenant does not hide another's runs.** 120 newer runs of tenant A, and B still sees its own; the same for `/v1/events`. | `server.TestBusyTenantDoesNotHideAnothersRuns`, `…EventStreamKeepsUpWithABusyTenant` | real, SQLite | A stream still reads every tenant's events and drops those of others. On PostgreSQL, event IDs can commit out of order, so a stream can miss one; this is older than v1.0. |
| **The circuit breaker holds for calls that arrive together**, in the server, the engine and the stdio proxy. The claim counts and starts the call in one transaction. | `store.TestCircuitClaimsCannotOvershoot`, `server.TestCircuitBreakerHoldsForSimultaneousCalls`, `engine.TestCircuitLimitHoldsForSimultaneousRuns`, `proxy.TestStdioCircuitCountsCallsInFlight` | real; the store test also on PostgreSQL | An approved run is not limited. Limited claims on PostgreSQL take turns behind one lock. Not modelled in TLA+. |
| **A call that the breaker refuses costs its lease nothing**, and works under the same key later, also with a lease that is limited to a resource. | `server.TestCircuitRefusalCostsNoLeaseCall` (REST and MCP), `engine.TestCircuitRefusalCostsNoLeaseCall`, `proxy.TestStdioCircuitCountsCallsInFlight`, `guard.TestRefundWithoutAStore`, `store.TestRelational50GoroutineConcurrency*` (refunds beside charges, with an ancestor) | real; the store test also on PostgreSQL | A crash or a store error between the refusal and the refund leaves the call charged. Only this refusal refunds: a call that loses its claim to another caller stays charged. The budget model in §2.3 has no refunds. |
| **Retries and approved runs keep the resource of the admission**, for the lease and for the fence of a `pivot`. | `server.TestApprovedRunKeepsItsResource` (the target tries to take the same fence), `guard.TestRestoredRunKeepsItsDefaultResource` | real | Runs from before this version use the action name, as they did. |
| **Agents of one tenant do not share keys.** Explicit keys already contained the principal; a run from before v0.8 of another principal is now passed over. | `server.TestAgentsOfOneTenantDoNotShareKeys`, `…DerivedKeys_LegacyRunOfAnotherPrincipal`, `…DerivedKeys_LegacyRunWithoutAuthentication` | real | After a principal was renamed, its old runs count as another's. |
| **A code-mode token is found without a scan**, and stops working when its execution is registered again or dropped. | `codemode.TestTokenLookup` | real map; no timing was measured | |
| **An event signature fits nothing else, and both bundle verifiers refuse the same bundles.** | `proof.TestEventDigestHasADomain`, `…BothVerifiersRefuseTheSameBundles`, `…VerifyAcrossAKeyChange`, `cmd/seigo.TestVerifyWithATrustedKey`; `receipt_events` vectors in Go, Python and Node | real; the vectors were made by a separate Python program | Events of schema `"1"` are still accepted, so whoever held the key before can still make one. |
| **A new signing key ends old leases, approval tokens and witnesses.** The incarnation fence that claimed this was never set and is gone; §2.20 has the one that replaced it. | `server.TestStage2_T05_LeaseRefusedAfterKeyChange`, `…ApprovalToken_OneShotBoundToRunApproverAndIncarnation`, `cmd/seigo.TestKeyChange` | real | There is no overlap of two keys, and no list of revoked keys: whoever trusts the old public key goes on trusting it. |
| **The `unshare` profile hides the verifier's key**, or does not start. | `shadow.TestInitSandboxFailsClosed`, `…UnshareLoopbackArgv`, `…IsolationSaysWhatTheKernelDoes`; `…SandboxProfileLive` for the real thing | the first three are unit tests of arguments and decisions; the live test is real, and CI runs it | A root directory of its own hides the files now, with Landlock as a second barrier. See §2.29. |
| **The Quickstart works as written.** The test takes the commands out of the README and runs them. | `cmd/seigo.TestREADMEQuickstart`, `…StarterConfig`, `…InitWarnsAboutAMissingTarget`, `…ServiceTemplates` | real program; the target is `seigo example-target` | The time was not measured with a person. The launchd script and the systemd text are checked, but neither was loaded into launchd or systemd. |
| **A backup can be restored, and the signing key changed.** | `cmd/seigo.TestBackupAndRestore`, `…KeyChange`, `store.TestPostgresBackupAndRestore` | real program, `pg_dump` and `pg_restore` | Small databases. A restore forgets every effect after the backup, and no test can show that an operator reconciles them. |

### 2.17 Parallel sessions, Git remote and execution witness

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **Shadow sessions do not wait for each other** to be created, edited or verified. Only promotion takes the scope lease, and one that loses changes nothing and keeps its witness. | `server.TestShadowFleetVerifiesInParallel` (24 sessions of 6 principals on one repository; every verify command waits until all 24 run, so any lock around them would end in a timeout; 8 are then promoted at once), `…ShadowConflictingWorkLandsOnce` | real server, SQLite and Git, in one process; the verify command is a shell script | Not measured: throughput, and more than 24 at once. An external verifier takes one job at a time, so verification through it still queues. Sessions without code never took a lease. Each session still copies the whole database. |
| **Live sessions are limited** for the server (128), a principal (32) and, if set, a tenant. Requests that arrive together cannot pass a limit. | `server.TestShadowSessionQuotas` | real, SQLite | Counts sessions, not bytes or CPU time. |
| **A push lands in quarantine and moves no ref of production.** The target, other branches, tags, other refs, deletions, several refs and rewritten history are refused; a broken or refused push leaves nothing behind, and a session's pushes take at most 1 GiB. Verify and a steward's promotion move the branch. | `server.TestGitRemoteFullStory`, `…Refusals`, `…CandidatesAreNotRewritten`, `…BrokenPack`, `…Migration`, `…ForACreatedSession` (shallow clone), `…LargePush`, `…Fleet` (20 clones at once), `…RaceForOneBranch`, `…RefusedPushesLeaveNoObjects` (4 forced pushes, compared file by file), `…QuarantineIsBounded` (also a thin pack that grows here); `…TestReadPush` | real `git` client over HTTP, one Git version | The client and server Git are the same version, on one machine and without TLS. The limits of 512 MiB and 15 minutes were not reached in a test, and that of 1 GiB was lowered to 3 MiB. No transfer was killed: the test makes the files that one would leave. Objects that a server crash leaves between a push and its record stay until the session ends, and count. |
| **Only the target branch can be fetched**, and only by an authenticated principal of the app's tenant that is not quarantined, if the app has turned the remote on. | `server.TestGitRemoteHidesOtherRefs` (commits, trees, blobs and tags by object ID, `deepen-not`, `filter`, and whether a hidden object exists), `…Fetches` (clone, shallow, deepen, unshallow), `…TestReadFetch`, `…Refusals`, `…QuarantinedAgent`, `…IsOptIn` | real | An agent that knows the ID of a hidden object can refer to it in a commit, and a verify command could print it. Leases and DPoP tokens are not Git credentials. |
| **A crash between a push and its record leaves the recorded candidate.** | `server.TestGitRemoteCrashBeforeRecord` | the state after the crash is **made by the test**; no process is killed | |
| **Nothing without a canonical form is digested or signed.** The old code fell back to another encoding. | `shadow.TestDigestHasNoFallback`, `witness.TestIssueFailsClosed` | unit | Digests of ordinary values did not change; that of a database state did. |
| **Two verifiers agree on every vector**: 33 of JSON, 67 of witnesses and envelopes, with a code for every refusal. | `witness.TestVectors`, `tools/execution-witness-verify_test.mjs`, `witness.TestParserAgainstEncodingJSON` (220,000 inputs against `encoding/json` and the other JCS code) | real; both verifiers were **written by the same author**, and the vectors come from the Go code | No third party has implemented it. The in-toto form was not read by another in-toto or DSSE tool. |
| **An export says no more than the signed events.** A changed row, event, receipt or input digest is refused, and unknown facts are listed as not claimed. | `cmd/seigo.TestWitnessOfRealRuns` (both verifiers on the same files), `…WitnessExportRefusals`, `server.TestWitnessOfAPromotion`, `…OfAPartialPromotion`, `…OfAProxiedCall` | real runs and promotions, SQLite; the forged rows are written by the test | What a run did not record (its effect class, the policy of a CLI action, labels of its session) is missing or restrictive. A run that was denied has no signed event about it. Exports of stdio proxy runs have no test. |

[The security model](../security-model.md) sorts the checks by whether they need
the store. It is a description: the tests of each check are in the sections above.

### 2.18 Harness answers, REST parameters and probes

In §2.5, AF1 means that every request gets a JSON-RPC response of its own, and AF2
that the agent is told what to do and nothing that belongs to the operator.

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **Every request of an MCP client is answered in JSON-RPC under its own `id`**: denied, held, bad token, unknown target or tool, a target or server that is gone, an error page, a replay of an event stream. | `server.TestMCPAnswersAreFramed`, `…MCPReplayAnswersTheNewID`, `…MCPTargetErrorPage`, `cmd/seigo.TestBridgeAnswersEveryRequest`, `…ConnectStdioAgainstServer`, `proxy.TestStdioFaultsAreFramed` | real server, bridge and proxy; the MCP client is the test | No real harness was run. A client without `text/event-stream` in `Accept` still gets error statuses. |
| **The agent gets one directive and no rule, threshold, classifier text or operator command as an instruction.** | `feedback.TestEveryCodeInstructs`, `…Read`, `…OperatorHintIsNoInstruction`, `…DeniedDisclosure`, `server.TestRiskReasonStaysWithTheOperator`, `…RESTRefusalEnvelope`, `…RefusedRetryTellsNoRule`, `feedback.TestExtendTellsNoOperatorCommandOrRule`, `proxy.TestStdioRefusalIsStable` | real | Whether a model follows a directive was not tested. An agent can still find a threshold by trying amounts; nothing detects that. |
| **A call held by the stdio proxy is sent once after an approval** that this installation signed for this input, not against a deny rule of that moment, and only if a person typed the run ID. | `proxy.TestStdioHeldCallCanBeApproved`, `…ForgedApprovalIsRefused`, `cmd/seigo.TestApproveLocal` | real; the prompt was also run by hand in a pseudo-terminal | An agent that opens a terminal of its own, or uses the key in the state directory, can approve itself. The approval has no expiry and cannot be taken back. A crash between approval and dispatch was not injected. |
| **A repeated identical call is a new operation only if it is numbered and the one before is settled.** | `proxy.TestStdioOccurrences`, `server.TestMCPOccurrenceChain`, `feedback.TestOpenOccurrence`, `protocol.TestOccurrenceKeys` | real | Only tested with calls after each other. Two at once share a key, which is what stops them. |
| **Policy sees forms and query strings**, refuses a parameter with two values, and decides nothing on a list or an object. | `policy.TestRepeatedParameterIsIndeterminate`, `…RulesDoNotDecideOnAListOrObject`, `server.TestRESTFormBodyIsJudgedKeyedAndForwarded`, `…RESTQueryParametersReachPolicy`, `…ApprovalRereadsTheStoredQuery` | real, over HTTP | Multipart bodies are not read. `==` does not trim: `" eur"` is not `eur`, though a target may read it so. |
| **A status that leaves the outcome open is not a failure**, and a caller that hangs up does not cancel the write. | `server.TestStatusThatLeavesTheOutcomeOpenIsUncertain`, `…CallerDisconnectDoesNotCancelTheWrite`, `…DetachedWriteIsBoundedByTheTargetTimeout` | real | None known. |
| **A probe says "absent" only from evidence that can show it.** | `reconcile.TestStripeProbeReadsEveryPageOfTheRightAccount`, `…GitHubMarkerMustBeExact`, `server.TestStripeStampMakesAbsenceProvable`, `…StripeStampCannotBeErasedOrForged`, `reconcile.TestPostgresProbeWaitsForOpenTransactions`, `…PostgresProbePreparedTransaction`, `…PostgresProbeOnAStandbyNeverSaysAbsent` | PostgreSQL is real (14.18, a primary and a streaming standby); Stripe and GitHub are **stubs** | The PostgreSQL tests are skipped without a server, so no mutant covers them. Each of the three guards was removed by hand, and a test failed. |

### 2.19 Lease scope, database changes and the verifier's relay

Database tests ran on PostgreSQL 14.18 (a throwaway cluster on macOS) and SQLite.

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **A lease is judged by what the call touches**, never by a name that the caller sends, and a prefix ends at a boundary. | `server.TestLeaseScopeIsWhatTheCallTouches`, `guard.TestDeriveResource`, `lease.TestResourcePrefixEndsAtASegment`, `…AttenuationStaysInTheSegment`, `config.TestLeaselessTargetsAndLeaseResource` | real server, over REST and MCP | Seigo compares names. That the target reads the parameter in the same way is up to the operator's template. |
| **Witnesses combine in any order and nesting** without losing a conflict. | `reconcile.TestWitnessesNest` (every combination of three verdicts, flat and nested) | unit | None known. |
| **One sweeper sends a webhook row at a time**, and its outcome is recorded once. | `store.TestOutboxRowHasOneHolder`, `…OutcomeIsRecordedOnce`, `notify.TestOverlappingDrainsSendEachRowOnce`, `…DeliveryIsRecordedWhenTheSweepStops`, `server.TestLegacyOutboxMovesOnce` | real, SQLite and PostgreSQL, sweepers in one process | Delivery is at least once: a process killed between the send and the record sends again. No process was killed. |
| **Times that SQL compares have one width.** | `store.TestFixedTimeSortsLikeTime`, `…ExpiryIsExactWithinOneSecond`, `…V12RewritesStoredTimes` | real, both databases | The start of a rate-limit window is still compared in the older form, which can be off within one second. A server of an earlier version on the same store writes the old form. |
| **A sweep reads open runs only.** | `store.TestListOpenRunsPages`, `server.TestSweepReadsOpenRunsOnlyAndAllOfThem`; the query plan is checked in `store` | real | Sagas, epochs and other records in the key-value table are still listed whole. No time was measured on a large store. |
| **The plain health check costs one small query**, and the deep one is for operators. | `server.TestPlainHealthIsCheapAndDeepHealthIsForOperators` | real | |
| **Every migration of the merged code runs, or none.** | `reconcile.TestMigrationLayouts`, `…UpSection` | real Git; the files are written by the test in the form of each tool | No migration tool was run. |
| **A dropped or replaced column, a rebuilt table, a detached partition and rows that a trigger removes are destructive**, in the shadow and again in production. | `shadow.TestReplacedDataIsDestructiveSQLite`, `…Postgres`, `shadow.TestDiffStatesFindsDestruction`, `server.TestShadowReplacedColumnIsRefusedSQLite`, `…PhasesPostgres` | real, both databases | An `UPDATE` that overwrites values is not found. In production, PostgreSQL's own row statistics are used, so a row that is deleted while another is added cancels out unless the statement says `DELETE` or a table shrinks. |
| **Locks are short.** Between `BEGIN` and `COMMIT` nothing is written to Git or to Seigo's store, no table is counted in PostgreSQL, and a lock is waited for at most 2 seconds. | `server.TestShadowPhasesPostgres` (another connection holds a lock; the promotion ends with `database_busy` and works afterwards without another verification) | real | An invariant or a statement that is slow holds the locks as long as it runs, up to 120 seconds. SQLite counts rows while it holds the write lock. |
| **`CREATE INDEX CONCURRENTLY` runs after the commit** and can be repeated. | `server.TestShadowPhasesPostgres`, `shadow.TestPlanChangesSplitsThePhases`, `…OnlinePending` | real; **the crash is simulated** and the invalid index comes from a build that failed | No server was killed during a build. |
| **An index build outlives the time limit of a promotion.** It renews the claim on its session and ends when the claim is lost. Nobody else promotes or settles the session while it runs, also when its server is gone, or while the same index is built by hand. | `shadow.TestIndexBuildKeepsItsClaim`, `…OnlinePending`, `server.TestShadowPhasesPostgres` (an open transaction holds up a build for twice the limit) | real, PostgreSQL | The limits are shortened to seconds; no build took 15 minutes. The lock of a dead server is held by another connection of the test. The mutants run without PostgreSQL, so none covers the lock itself. |
| **A promotion that cannot finish can be ended**, with a signed receipt of what landed, also after the branch moved or the schema drifted. | `server.TestShadowSettleAfterTheBranchMoved`, `…AfterTheSchemaDrifted`, `…OpensAnUnstartedPromotion`, `…OfAFinishedPromotionIsComplete`, `…NeedsTheSameDatabase`, `server.TestShadowOldOrderStillResumes` | real, simulated crashes | It cannot be settled while the configured address of the database or the repository is another one. |
| **A made-up ID of a rehearsal reaches no real API** from a session. | `shadow.TestPlaceholdersNeverReachAnAPI`, `server.TestShadowPlaceholderInALaterCall` | real | A number, or a fixed ID of fewer than 6 characters, is not recognized. Calls outside of a shadow session are not checked. |
| **A session's copy is limited**: its clone holds one branch, and its database login 16 connections and no plain password in the log. | `reconcile.TestCloneHoldsOnlyTheBranch`, `shadow.TestCloneRoleIsLimited`, `…ScramVerifierHidesThePassword` | real | The timeouts are defaults that the login can change. |
| **A replay and one PostgreSQL copy work in a sandbox without a network.** The relay to PostgreSQL takes the login and the database of the copy only, refuses requests to cancel and all but a few connection parameters, opens at most 20 connections per second after the first 16, and uses TLS where the worker's address asks for it. The worker never connects to a path that a candidate can write. | `shadow.TestReplayInTheProfile`, `…ShadowSandboxPostgres`, `…DatabaseLinkAllowsOneLogin`, `…DatabaseLinkUsesTLS`, `…DatabaseLinkPacesConnections`, `…LinkedArgv`, `…ProfileWithoutRelay` | the helper, the relays and PostgreSQL are real; **the `docker` program is a model that isolates nothing**, and all of it ran on macOS | **It has not run in a real container or namespace yet.** `shadow.TestSandboxProfileLive` does that with Docker and with `unshare` in CI. Podman was never run. The TLS server is a stub. |

### 2.20 Saga rules, child credentials and the authority incarnation

Tests ran on SQLite, and those of `store` on PostgreSQL 14.18 as well (a throwaway cluster
on macOS). "Real" means that the test uses the shipped code with a real store.

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **A state and its signed event commit together**, and an event of another run is refused. | `store.TestAtomicAdmissionSQLite`, `…Postgres` (the write of the event is made to fail) | real, both databases | The failure is injected in the database. No process was killed between the two. |
| **Nothing is called absent while its request may still arrive**: not by an operator, not by a probe, and no new compensation key is used. | `engine.TestCrashWhileDispatchedTransitionsToUncertainAndBlocksReplay`, `…SignoffItem2_EngineAbsentProbeRefusedBeforeQuiescence`, `tx.TestNoNewKeyInsideTheSettlingWindow`, `server.TestTxResolveHeldInverse` | real; the clock is moved | The window is an assumption about the network: the timeout and 5 seconds. |
| **An unknown error of an inverse is an unknown outcome.** | `tx.TestUnknownCompensationErrorIsUncertain` | real saga; the executor is a function of the test | |
| **Compensation and repair ask the same question about pivots and open runs.** | `tx.TestPivotBlocksBothRecoveries`, `…StepInFlightHoldsCompensation`, `…PivotOrderIsEnforcedOnExecution`, `…RetainedDependentHoldsRepair`, `…AttachRun`, `server.TestTxSeesRunsOfOpenSteps`, `…TxRepairAcceptsOrphansOnlyWhenAsked` | real, over HTTP for the last two; the runs in `tx` are rows that the test writes | A run cannot start between the check and the change any more (§2.27). A step without a known run is only listed. |
| **A resolution survives a crash** between the run and the saga, and an outcome on record is contradicted in neither direction. | `tx.TestResolutionSurvivesCrashBetweenRunAndSaga`, `…SettleIsSymmetric` | real; **the crash is simulated** by an error | |
| **One unreadable row does not stop recovery.** | `server.TestSweepSkipsMalformedRows` (runs, sagas, rollbacks and abandonments damaged with SQL) | real, SQLite | On PostgreSQL the columns are typed, so only text columns can be damaged; that was not tested. |
| **The credential of a child opens nothing of its parent**, and ends with its scope and its principal. | `server.TestChildCredentialIsConfined` (with and without authentication), `…ChildCredentialEnds`, `…ChildRunsAreNotTheParents`, `…ChildCannotQuarantineItsParent` | real server | DPoP-bound callers get none. That a harness gives the child only its own credential is up to the harness. |
| **The parent learns the ceiling and not what the child saw**: two children, one that saw everything and one that saw nothing, give the same status, refusal and exit. | `server.TestLabelCeiling`, `…LabelsMustBeRegistered` | real server | Response times, limits, the lock of a `pivot` and the target itself remain. They were not measured. |
| **A child leaves nothing under a name that its parent uses**, and the refusal of a stale write does not say how often a resource was written. | `server.TestChildHasNoSharedNames` (each header, REST and MCP) | real server | A caller that guesses the version learns that the guess was right. |
| **The answer of a recorded call carries the target's labels**: first, repeated, in the run and in the proof. | `server.TestDurableAnswersCarryOutputLabels` (REST and MCP, with a failing write), `…ApprovedRunCarriesOutputLabels` | real server | A target without `output_labels` adds none. The stdio proxy tracks no labels. |
| **A look at a run is a read of the session that asks.** | `server.TestRunReadTaintsItsSession` (run and proof) | real server | The principal gets the labels as well, on purpose. |
| **A reader is not told how many memories are hidden from it.** | `memory.TestT12_HiddenTaintIsNotCounted` | real | |
| **A restored database does not revive a spent lease or approval token.** | `server.TestRestoredDatabaseDoesNotReviveAuthority` (a real SQLite backup made while the server runs; the control without an incarnation shows that both work again), `…SweepRenewsAuthorityAfterFailover`, `authority.TestLeadershipAndIncarnation` | real, SQLite; the leadership epochs are given by the test | No PostgreSQL backup was restored and no standby was promoted. Offline verification of a lease does not see the incarnation. |
| **A server notices that its database was restored** and does not start until an operator accepts it, once. | `authority.TestCheckpointFindsARestoredDatabase`, `…ClockBehindTheCheckpoint`, `cmd/seigo.TestServeRefusesARestoredDatabase` (the real program) | real; in `authority` the numbers are set back with SQL | A backup from within the last minute is not noticed. Whoever can write both the file and the database can hide a restore. |
| **A failed sweep ends no lease.** The leader gives up and takes the leadership again, and the incarnation stays, also if the authority itself could not read the store. After another leader it does not. | `authority.TestFailedSweepKeepsTheIncarnation` | the real leader loop on SQLite; the work of the sweep is a function that fails | Not run on PostgreSQL. A database that goes back within a leadership is seen only by the checkpoint. |
| **Without a checkpoint that can be written, nothing is issued or spent**, and all of it works again afterwards. | `authority.TestUnwritableCheckpointHasNoIncarnation`, `server.TestUnwritableCheckpointStopsAuthority` | real; the directory of the file is moved away | No disk was filled. |
| **Two integers that are one floating-point number have two cache keys.** | `speculate.TestT13_ArgumentsKeepEveryDigit` | real | |

### 2.21 Grants, version 2 files, changes and the demo

Tests ran on SQLite on macOS.

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **An agent reaches only what is granted**, reads included, by HTTP and by MCP, also when a held call is approved or sent again after the grant is gone, and in shadow sessions. | `server.TestAgentGrantsAreEnforced`, `…GrantsNeedAuthentication`, `…ApprovalAsksForTheGrantAgain`, `…DispatchGateAsksForTheGrant`, `…ShadowFollowsTheGrants` | real server | `seigo proxy` knows no agents, so it applies `allow_tools` (`proxy.TestStdioAllowTools`) and no grants. |
| **A version 2 file means what its compiled version 1 file means**, and what is ambiguous, unknown or a literal secret is refused without repeating it. | `config.TestV2Compiles`, `…V2EffectiveFileMeansTheSame`, `…V2Refuses`, `…V1IsUnchanged`, `…V1NullGrants` | real | A secret in a field that takes free text, such as a URL path, is not recognized. |
| **`seigo config explain` prints no secret field, and no user, password, query value or fragment of a URL.** | `config.TestExplain`, `…ExplainRedactsV1`, `…ExplainRedactsURLs`, `cmd/seigo.TestConfigExplain`, `…ConfigExplainHidesURLCredentials` | real | As above. |
| **What waits for a person is never hidden by newer calls**, and a list that is not complete says so. | `change.TestWaitingIsNeverHidden`, `server.TestChangesList` (roles and tenants) | real | More than 200 waiting calls of one state are cut, with `truncated`. |
| **A steward promotes the verification that they named**, and nothing starts without a name, also when a crash follows the claim. | `server.TestPromoteOnlyWhatWasSeen`, `…PromotionContinuesWithoutSeenWitness`, `cmd/seigo.TestChangeCommandsOnAServer` | real server | Seigo cannot know that a person read what they named. A promotion that an earlier version started continues without a name. |
| **Earlier commands work without a tier.** | `cmd/seigo.TestEveryOldCommandStillWorks` | real | It compares how both forms parse, not every effect. |
| **The demo leaves nothing behind**, also when it is interrupted. | `cmd/seigo.TestDemo`, `…DemoKeep`, `…DemoInterrupted` | real, in one process | A `kill -9` leaves a temporary directory. |

18 mutants were added for these properties. 5 of them went with Studio, which was removed.

### 2.22 Database branches and migration telemetry

Tests ran on macOS with SQLite and with PostgreSQL 18 (a throwaway cluster). The API of Neon is a server
of the test on the same machine. **Nothing was run against Neon itself.**

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **A verification without a copy has no database change**, and only the operator can allow it. Any sign of database work makes a copy. The record says what happened. | `server.TestShadowSkipsTheCopy`, `…ShadowNeverSkipsDatabaseWork`, `shadow.TestDatabaseFile`, `…ReplayNeedsTheCopy`, `…SkippedWitnessHasNoChanges`, `cmd/seigo.TestShadowCheckReceipt` | real, SQLite | Signs are SQL files and words in paths. A file without either that changes the database at run time is not seen. A test that skips itself without a database passes. |
| **Every copy is made of the golden template**, and its login opens nothing else. A template that takes connections, has a foreign server or holds something of a superuser is refused, and nothing stays. | `shadow.TestShadowTemplatePostgres`, `server.TestShadowTemplateStoryPostgres` | real PostgreSQL, roles without superuser rights | Cloned files on APFS only, not on XFS or Btrfs. The load of many copies at once was not measured. |
| **A refresh replaces only a template that Seigo made**, in one step, or changes nothing. | `shadow.TestShadowTemplatePostgres` | real | No process was killed in the middle. |
| **A copy with another schema than production is refused**, each time one is made. | `server.TestShadowTemplateStoryPostgres` | real | Older rows are not noticed. |
| **The API key goes to the configured address only**, and no error, answer or child process shows it, a password or the API's text. | `shadow.TestNeonFollowsNoRedirect`, `…NeonFailures`, `…NeonWaits`, `…NeonKeyAndTransport`, `config.TestShadowBranchSecrets` | real HTTP on loopback | A stand-in for the API. |
| **A branch that failed is removed**, also when the answer was lost, and only copies are ever deleted. | `shadow.TestNeonFailures`, `…NeonRemovesOnlyCopies`, `…NeonBranchLife`, `…NeonDoubtfulCreation`, `server.TestNeonStory` | real HTTP on loopback | After a doubtful creation somebody has to discard the session again; nothing does it by itself. A branch that turns up later than 15 minutes is not found. |
| **The agent never gets the parent's login**, and its own opens only the copy. | `shadow.TestShadowNeonLoginPostgres`, `server.TestNeonStory` (each branch is a PostgreSQL cluster of its own; needs `initdb`, so it does not run in CI) | real PostgreSQL | Neon's own roles and limits may differ. The system databases of the branch's compute stay reachable. |
| **No statement contains a password**, and the login of a branch has no rights besides the copy. | `shadow.TestShadowNeonLoginPostgres` (a proxy records what the client sends), `…RolesTakeNoPassword`, `…NeonBranchLife` | real PostgreSQL | That Neon honours an empty `membership_roles` is from its API description. If it did not, the branch is refused. |
| **The address of a branch checks the server's certificate**, for the agent too. | `shadow.TestNeonAddressChecksTheServer` | the address, as pgx reads it | No connection to a server with a public certificate. |
| **All copies of a session on Neon start at one point.** | `shadow.TestNeonPinsThePoint`, `…NeonFailures` | real HTTP on loopback | |
| **Copies are used and removed only where the session says that they are.** | `shadow.TestCleanupRefusesAnotherDatabase`, `server.TestShadowTemplateStoryPostgres` | real | |
| **Telemetry shows locks, rewrites and rows, and changes no verdict.** | `shadow.TestShadowTelemetryPostgres`, `…TelemetryIsBounded`, `app_test.mjs` | real PostgreSQL | One transaction on a quiet copy: waiting in production is not predicted. |

39 mutants were added for these properties.

### 2.23 Rules on live traffic and protected tests

Tests ran on macOS with SQLite, and the store also with PostgreSQL (a throwaway cluster).

| Property | Tests | Evidence class | Gaps |
|---|---|---|---|
| **A rule stops a live call** on `/proxy` and `/mcp`: when it arrives, at approval, and right before dispatch. A read is stopped too. | `server.TestLiveRuleOnMCP`, `…LiveRuleOnProxy`, `…LiveRuleOnReadOnlyTool`, `…LiveRuleAtApproval`, `…LiveRuleBeforeDispatch`, `…LiveRuleBeforeRetry`, `proxy.TestStdioRules` | real HTTP on loopback | A rule that is made in the moment after the last check does not stop that call. |
| **Rules only tighten.** A policy's denial and approval stay, an observed rule changes no answer, and an unknown mode refuses. | `server.TestLiveRulesOnlyTighten`, `rules.TestEngine`, `store.TestUpgradeKeepsRulesEnforced` | real | |
| **A tenant's rules, counters and catches are its own**, and only stewards of the app change them. | `server.TestLiveRulesStayInTheirTenant`, `…OnlyStewardsChangeRules`, `rules.TestEngine`, `store.TestShadowStoreSQLite`, `…ShadowStorePostgres` | real | |
| **What cannot be decided is refused**: arguments that are missing, malformed, repeated or hidden in a batch, and rules that cannot be read. | `rules.TestMCPRuleMatch`, `…Engine`, `server.TestLiveRulesUnreadable`, `…LiveRulesLostAtDispatch` | real | A tool that takes one value under two argument names needs a rule for each. |
| **The same rule holds in a session.** A promotion obeys the call rules of every app of its tenant: at verification, before it starts, and before each call. | `server.TestMCPRuleInShadow`, `…PromotionObeysTheRulesOfEveryApp`, `…DispatchOfAPromotionObeysEveryRule` | real | |
| **A rule outlives its app.** Taking the app out of the configuration ends no rule. | `server.TestLiveRulesOutliveTheirApp`, `proxy.TestStdioRules` | real | Nobody can retire it until the app is back. |
| **Counters lose nothing under concurrent writers, and no call waits for them** or for a terminal that does not read. | `store.TestShadowStoreSQLite`, `…ShadowStorePostgres`, `server.TestRuleCountersNeverDelayACall`, `proxy.TestStdioCountersNeverDelayACall`, `backlog.TestStuckWarningsHoldUpNobody`, `…FlushGivesUp` | real | What is queued when the process is killed is lost. A call that is tried again after 1000 others counts twice. |
| **A candidate cannot change a protected test** by editing, deleting, renaming, a link, a link above it, a submodule, a package of the same name, other letters or `.gitattributes`. None of its code runs then. | `server.TestCandidateCannotChangeProtectedTests`, `…AttributesCannotRewriteProtectedTests`, `testpaths.TestMatch`, `…Compare`, `…ParseRefuses` | real Git | |
| **A protected path that names nothing fails the verification**, unless the operator listed it as missing. | `server.TestProtectedPathMustExist`, `testpaths.TestUnmatched`, `config.TestVerifierAbsentTestPathsConfig` | real Git | A typing error in `verifier_absent_test_paths` is not seen. |
| **Code that runs beside a protected test cannot change it unseen**, here or on an external verifier. | `server.TestRunningCodeCannotTouchProtectedTests`, `…VerifierProtectsTests`, `testpaths.TestFreeze` | real files on APFS | Not run on Linux, in a container or with a sandbox user of its own. Tampering in the memory of the test program is not seen. Nor is a file that is added and removed again. |

39 mutants were added for these properties.

### 2.24 Refusal by default, startup, transport and release checks

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **A write that no rule matches is refused**, with no policy, an empty one, and a default that nobody knows. `allow` overrides no rule, and `require_approval: true` still holds. | `policy.TestPolicyDefault`, `…FuzzPolicyEval`, `engine.TestActionWithoutPolicyIsRefused`, `proxy.TestStdioPolicyDefault`, `server.TestServerWithoutAuthRefusesEverybody`, `config.TestV2PolicyDefault` | real | Reads by `GET` and MCP discovery are outside the default. |
| **A refused call takes nothing from the rate limit**, and an approval does not send what the policy refuses by then. | `policy.TestDefaultDenyAndLimits`, `engine.TestApprovalDoesNotOverrideALaterRefusal` | real | |
| **The server does not start** without a token for each role, with a blank or shared one, or off loopback without TLS, and has made nothing by then. No message repeats a token. | `main.TestServeRefusesToStart`, `…ServeTokenProblems`, `…RequireRoles`, `…Exposure`, `…SecretFlagWarning` | real program | |
| **TLS works without client certificates, and with a client CA every caller needs one.** `X-Forwarded-*` gives nobody a role. | `main.TestServeTLSWithoutMTLS`, `…ServeMTLSNeedsACertificate`, `…ServeTrustUpstreamTLS` | real program and handshakes | Nothing checks that a proxy really ends TLS. |
| **The Vault token goes out over `https` only**, and follows no redirect. | `broker.TestVaultAddress`, `…VaultTokenIsNotSentInClearText`, `…BrokerVaultProviderAndNoRedirect` | local HTTP and TLS servers | Not run against Vault. |
| **A quarantine stays in its tenant, follows the whole lineage, writes all or nothing, and holds after a restart and a replay.** | `airlock.TestQuarantineStaysInItsTenant`, `…FollowsTheWholeLineage`, `…TestFailedQuarantineWritesNothing`, `…SurvivesRestartAndReplay` | real files and SQLite | Not run on PostgreSQL. |
| **The installer installs only what the release workflow is shown to have built.** | `main.TestInstallScript` | the real script, with a stand-in for `curl` and `gh` | No release with an attestation exists yet, so the real `gh` check has not run. |
| **The OS user of an agent is compared only if the operator names it.** | `main.TestSharedUserWarning` | real | Seigo cannot see who sends a request. |

25 mutants were added for these properties. The fuzz targets `FuzzJCSCanonicalize`, `FuzzPolicyEval` and
`FuzzWitnessVerify` ran for 45 seconds each on the development host without a finding. CI runs each for 15 seconds.

### 2.25 Quiescence, fences, exact proofs and audit gaps

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **An absent verdict counts only if the probe began after the first request had run out of time**, measured with the timeout that the run was sent with. It settles only the dispatch that was probed. | `engine.TestProbeCountsOnlyAfterQuiescence`, `…QuiescenceUsesTheTimeoutOfTheDispatch`, `proxy.TestStdioProbeCountsOnlyAfterQuiescence`, `server.TestProbeBeganBeforeQuiescence` | real SQLite and PostgreSQL 14 for the generation, a moved clock for the time | That no request arrives after the window is an assumption about the network, not a result. |
| **No automatic retry of an effect that the target does not dedupe**, unless an operator opted in. | `config.TestAbsentRetryNeedsOptIn` | real | Seigo cannot see whether a target checks fence tokens, so a fenced target needs the opt-in too. |
| **One pivot holds one fence**, whatever key its callers name. | `guard.TestCallerKeyNeverReplacesThePivotFence` | real | |
| **A session reads its own write.** | `server.TestSessionReadsItsOwnWrite` | real | The cache belongs to one process. A write without the session's headers belongs to no session. |
| **An inclusion proof holds for its run only.** | `proof.TestEventInclusionIsBoundToTheRun` | real | |
| **Two numbers with different values have no canonical form in common.** | `canonjson.TestInexactNumbersAreRefusedInEverySpelling`, `…FuzzNumbersDoNotCollide`, 51 profile vectors in Go, Python and TypeScript | real | |
| **A lease is not charged if an ancestor is missing**, and a signature holds for its kind of document only. | `lease.TestMissingAncestorIsRefused`, `…NewSignaturesCarryADomain`, `…SignaturesBeforeTheDomainStillVerify` | real, with fixtures that version 1.5 signed | Signatures without a domain stay valid. |
| **A lost audit event is reported and counted.** | `conformance.TestNoSilentAuditAppendFailure` (a scan of all code, and a store that refuses events), `server.TestDeepHealthShowsAuditGaps` | the refusal is a stand-in | A count that the store does not accept either is lost when the process ends. Standard error has it. |
| **A database of a later version is refused and left as it is.** | `store.TestNewerSchemaIsRefused` | real, SQLite and PostgreSQL 14 | The check is at the start. A server that already runs does not notice that a later one migrates its database. |
| **An answer with status 500 does not have the text of the error**, and another protocol version is refused on every route. | `server.TestInternalErrorsStayOnTheServer`, `…NoRawErrorInA500`, `…ProtocolHeaderIsChecked` | real | The scan sees literal statuses. Answers with other statuses can have the text of an error. |
| **The output of a command is bounded while it runs.** | `capped.TestOutputEqualsTheCutOfTheWholeText`, `…OutputKeepsNoMoreThanItsLimit`, `engine.TestShellOutputIsBounded` | real | |

15 mutants were added for these properties. The one for PostgreSQL needs `SEIGO_TEST_PG_DSN`.

### 2.26 Layers, claims that are used once, and stopping

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **`policy` and `rules` decide from what they are given.** They reach no network, process, store, broker or configuration, and read no clock. Every package below `internal/` has a layer and imports no later one. | `conformance.TestPackageLayers` (`go/parser`, all build tags), `…PackageLayersFindsViolations`, `…DecisionsLinkNoTransport` (`go list -deps`) | real | Two older imports are on a list that can only get shorter: `net/http` in `memory`, `os/exec` in `statedir`. Everything from `store` on links `os/exec` through the SQLite library. |
| **A dispatch claim is used once**, by one of many goroutines, and not again after the store was opened anew. It holds for its run, owner, generation, action, input and incarnation. | `permit.TestDispatchClaimIsUsedOnceAcrossReopen`, `…DispatchClaimRace`, `…DispatchClaimIsBound`, `…DispatchClaimEnds`, `…DispatchClaimIsSpentInMemoryFirst`, `…RetryClaim` | real, SQLite and PostgreSQL 14 | A crash after the use and before the call leaves a run that was not sent and is UNCERTAIN: that is the safe side. Go cannot stop code inside the process that uses `unsafe` or its own SQL. |
| **Nothing is sent without a good claim or approval.** | `server.TestDispatchClaimSendsOnce`, `…ApprovalPermitDispatchesOnce`, `engine.TestCommandNeedsAClaim`, `proxy.TestForwardNeedsAClaim`, and the scan of `conformance.TestPackageLayers` for claims outside `permit` | real | The approval token is redeemed in one transaction and the run claimed in the next. After a crash between them the run still waits, and needs a new token. |
| **A server that stops records its calls in flight**, and ends in a bounded time if a target hangs. | `server.TestShutdownLetsCallsInFlightSettle`, `…ShutdownCutsOffATargetThatHangs`, `…ShutdownWaitsForACallWithoutCaller`, `…ShutdownEndsEventStreams`, `…InFlight`, `main.TestServeStops` (the real program, with one signal and with two) | real; the first five also run with the race detector | A store that hangs is cut off by its own timeouts, which was not tested. |
| **A proxy session and a command end in a bounded time**, whatever the other side does. | `proxy.TestIdleSessionStops`, `…SessionWithAClientThatDoesNotReadStops`, `…StoppedSessionRecordsTheCallInFlight`, `…DownstreamThatDoesNotRead`, `engine.TestCommandWithADetachedChildEnds` | real | A process that left its group is not killed. It only no longer holds the caller. |
| **A live run is not taken for a crash** by another proxy on the store. | `proxy.TestLiveRunOfAnotherProxyIsLeftAlone` | real, SQLite | |

28 mutants were added for these properties.

### 2.27 One kernel, evidence in the claim, sagas and trace refinement

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **REST, MCP over HTTP, MCP over stdio, approvals and `seigo run` send through one kernel** (`internal/effectkernel`): one gate, one claim, one dispatcher, one way to settle. A surface only says what it wants (`Proposal`), how to send it (`Call`) and how to answer (`Render`). The kernel imports neither `net/http` nor `os/exec`. | The suites of `server`, `proxy` and `engine`, which existed before; `conformance.TestPackageLayers`, `…PackageLayersFindsViolations`, `…KernelDecisionsArePure`; `server.TestStdioKeyIsSharedWithHTTPMCP` | real | A push to the Git remote only records a candidate and has no run. The promotion of a shadow session sends its calls through the REST surface. |
| **A process that ends between any two commits of a call leaves nothing that is sent twice, and no state without its signed event.** An interrupted call is UNCERTAIN, and a retry has the same `Idempotency-Key`. | `effectkernel.TestCrashBetweenCommits`, `…NoChangeWithoutEvidence`, `…ConcurrentProcessesSendOnce`, `…ApprovalAcrossACrash`, `…LeasePaysOnceAcrossACrash`: the same tests on SQLite and on PostgreSQL 14 | real databases; a crash is a process that stops at that point and another one that goes on later, with a moved clock | No operating system was stopped. |
| **The claim, and what allowed it, are one transaction.** So are the use of the claim and the event `dispatched`, and the outcome and its event. A new call takes four transactions. | `store.TestClaimAndUseCarryTheirEvidence`, `permit` | real, both databases | The use of the claim stays apart from the claim: the last checks run between the two. |
| **A capability lease pays once for a dispatch**, however often it is reserved, and gets its call back when nobody sent it. The locks of a call stay while its write may still arrive. | `store.TestLeaseHoldIsChargedOnce`, `effectkernel.TestRefusedDispatchCostsNoLeaseCall`, `…LocksFollowTheOutcome` | real, both databases | A charge that nobody settles for 7 days stays spent. |
| **A run cannot start between the check of a saga's runs and the change of the saga.** The claim reads the key of the run in its transaction, and the saga closes it in the one in which it gives the step up. | `tx.TestClaimAndCompensationExclude`, `…SagaReadsItsRunsInItsTransaction`, `store.TestRunViewWaitsForAClaim` | real, both databases | A step that names neither its run nor its key is only listed (`unlinked_steps`). |
| **Each committed change of a run in the database is a step of `Next`** in `SeigoKernel.tla`, with the values that were recorded. A trigger records the changes, so none is missed. The mapping from row to variables is in `internal/conformance/refine.go`. | `conformance.TestServerRefinesKernelSpec` (5 seeds with faults), `…ReplicasRefineKernelSpec` (three replicas, on both databases, with a target that knows keys and one that does not), `…RefinementRejectsWhatTheSpecForbids`, and TLC on the exported modules | real runs; the steps that no row shows (a request on its way) are found by the test and checked by TLC | A limit of the circuit breaker is mapped to a lock that somebody else holds. The traces are those of these runs and not all possible ones. |
| **A commit whose answer is lost is neither repeated nor forgotten.** | `conformance.TestCommitWithoutAnswer` (a TCP proxy ends the connection after `COMMIT` left and before the answer; the other replica goes on) | real PostgreSQL 14, real sockets | One database server. No standby was promoted. |
| **The refusal of a key that belongs to somebody else says nothing about that run.** | `server.TestForeignKeySaysNothingAboutTheRun` | real; the row is written by the test, because keys name their principal | |

The names L1 to L4 and MA-L1 come from the issue; their meaning was chosen here:

- **L1.** A dispatched run gets an outcome, also when its worker died.
- **L2.** A run with an unknown outcome is settled in the end.
- **L3.** Every run ends and holds no lock.
- **L4.** A compensation that was started ends with the effect undone. The two `…Ends` properties of `SeigoSaga.tla` say it for a whole saga.
- **MA-L1.** The lock of a resource becomes free again, and a run of an abandoned epoch is refused.

They hold **if** the server works, leases that ran out are noticed, a person answers and looks, and an inverse that is
repeated for ever is applied in the end. Without the person, L2 does not hold: a run may stay UNCERTAIN. In the
multi-agent model, a refusal that may be asked again waits for as long as its epoch stands.

The Go mirror of the kernel (`store.TestKernelModel*`) uses the transition table of the program and takes 1 saga step by
default, 2,532,713 states since §2.41. `SEIGO_MODEL_FULL=1` takes the bound of the cfg.

The suite had 745 mutants then. Several from before moved to the kernel, where one stands for the three surfaces that it had to be repeated for.

### 2.28 Overload, connections, shadow tables, failed syncs and the APPA ledger

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **A body is counted before its first byte is read**, and a request without room gets 503 with `Retry-After`: no run, nothing sent. | `server.TestOverloadShedsBeforeTheBodyIsRead` (with and without a length, REST and MCP) | real | At `/mcp/` up to 64 KiB of the body are read afterwards, to find the id of the request. |
| **No tenant and no agent can take the whole budget.** | `admission.TestByteBudgetNoTenantStarvation`, 64 goroutines with `-race` | real | Nine callers that each use all of their 8 MiB fill it together. |
| **The outcome of a call that was sent is recorded even when its answer finds no room.** | `server.TestOverloadNeverDropsAnOutcome`, `admission.TestByteBudgetOverdraft` | real | The budget is overdrawn by up to 4 MiB for each slot. |
| **Operators can stop, revoke, reconcile and approve while every other slot and all memory for bodies are taken.** One caller cannot take a whole lane or its whole line. | `server.TestControlPlaneLaneIsolationUnderSaturation` (data, probe, shadow and callback slots full, then the approval slots as well), `admission.TestBulkhead`, `…BulkheadLine`, `…BulkheadLineIsShared` | real | The lanes share the database: an operator waits there behind the transactions that are ahead. Authentication needs no slot. |
| **Only a read that the target lists goes over a connection that was used before.** A GET that is not listed, and every write, arrives once when the target hangs up. | `server.TestKeepAliveOnlyForListedReads` (counts connections and arrivals; the listed read does arrive twice), `config.TestKeepAliveReads` | real sockets | That a listed read changes nothing is the word of the operator. |
| **A step of a shadow session writes its row and its new events only**, in one transaction. Events are added and never changed. The limits hold for creations at the same time, on several servers. | `store.TestShadowSessionEventsAreAppendOnly`, `…ShadowSessionLimitsAndLists`, `…ShadowSessionHistoryIsComplete`, `…ShadowSessionQueriesUseTheirIndexes` and the shadow suites | real, SQLite and PostgreSQL 14; the query plans on SQLite | Creations take turns on the whole server. A receipt and a list of changes still are one value each. |
| **The upgrade keeps every byte of the signed events.** An unreadable session stays unreadable and stops nobody. | `store.TestShadowSessionsMoveToTheirTables` | real, both databases | Going back needs a backup. |
| **A failed sync ends the use of the store**, and is not tried again. | `store.TestStorePoisonsHandleOnFsyncEIO`, `…OnlyASyncFailurePoisons` | The error is injected after the statement, with the code that SQLite gives | No disk failed. No power was cut. |
| **SQLite gets `F_FULLFSYNC` on macOS, on every connection.** The key file and its directory are synced before the key is used, and `signing.pub` appears whole. | `store.TestPragmasSurviveAReconnect`, `proof.TestIdentityCreationFsyncsParentDirAndAtomicPub`; the source of the driver was read | The settings are read back; the order of the syncs is recorded | What the drive does with a flush is not known. |
| **A charge is never below `log2` of the outcomes**, in integers and without allocation. | `ifc.TestCeilMillibitsNeverUnderestimates` against exact powers | real | Up to 2/1000 bit too high above 2048 outcomes. |
| **Each secret has a budget of its own, and the answers about labels and slots are paid for.** | `ifc.TestPerSecretLabelBudgetIsolation`, `server.TestAPPASettings`; `LabelSpentLeqBudget`, `LabelLeakedLeqLabelSpent`, `LabelIsolation`, `AnswersCharged` and `SlotAnswersArePaid` in `APPALedger.tla` | TLC, 4 scopes: 799,849 distinct states. `scripts/check_tlc.sh` has a control for each that TLC rejects | The model charges whole bits. The time of an exit counts only with `appa_exit_quantum`. |

`server.BenchmarkGateLatency` sends at a fixed rate and counts from the moment when a request was due, so a slow server cannot hide its queue.
`…BenchmarkGateAllocations` and `store.BenchmarkShadowHistory` are its companions. They run on both databases. Their samples are
numbers only, without keys, callers or addresses.

### 2.29 Order of events, limits per scope, clocks, one history and the sandbox

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **An event stream on PostgreSQL skips no event**, also when a transaction with lower numbers commits later. | `store.TestPostgresEventStreamNoSkipOutOfOrderCommit`, `…EventStreamIsComplete`, `…PostgresEventsOfAnotherCluster` | real, PostgreSQL 14 | An open transaction that has written holds the stream back, in any database of the same PostgreSQL. |
| **All streams of a server share one reader.** | `server.TestOneTailForAllStreams`, `…TailPayloadIsRedacted` | real, both databases | A reader that falls behind reads for itself. |
| **The counts of runs are exact**, and a circuit breaker locks only the scopes that it limits, in one order. | `store.TestRunCountsAreExact`, `…PostgresCircuitLocksPerScope` | real, both databases | A claim of a limited action writes one of 16 counter rows. |
| **A rate limit holds for every window**, not on average, also for simultaneous calls. A call over the limit takes no lock. | `store.TestReserveRateKeepsTheWindow`, `…HoldsForSimultaneousCalls`, `…PostgresFloodIsRefusedWithoutALock` | real, both databases | Plain GCRA lets almost twice the limit into some windows. So the arrival time comes from the reservations here. |
| **A stale leader changes nothing.** Each write of the sweep checks the epoch in its transaction, and a successor waits for a write that has begun. | `server.TestStaleLeaderChangesNothing`, `…SweepNeedsALeadership`, `store.TestLeadershipFencesWrites`, `…SuccessorWaitsForTheWrite` | real, both databases | The outcome of a call that was sent, and the return of a lock, need no leadership (`server.TestSweepRecordsACallThatItSent`). |
| **Clocks that differ by up to five minutes** neither free a lock early nor let a DPoP proof pass twice. | `concurrency.TestLocksEndByTheClockOfTheDatabase`, `…LocksInMemoryAreMonotonic`, `lease.TestDPoPReplayWithClocksThatDiffer` | clocks are set in the test | A lease ends by the clock of the server that reads it. |
| **A restored database cannot get a forgotten incarnation back**, whatever the clock says. | `authority.TestTheSameNumberIsNotTheSameIncarnation`, `…CheckpointComparesTheNonce`, `lease.TestLeaseIsBoundToTheNonce` | real | Rests on 64 random bits. |
| **A consistency proof shows that a log only grew.** | `proof.TestConsistencyProofVectors` (Certificate Transparency), `…ConsistencyProofs` (all pairs of sizes up to 40, with forged proofs), `…MerkleTreeGrowsLikeTheWholeTree` | real | Seigo's format of a signed head is its own, not that of RFC 6962. |
| **A verifier signs one history of a session**, and promotion needs its signature on the events. | `shadow.TestVerifierSignsOneHistory`, `…WorkerChecksTheProof`, `…PromotionChecksTheHistory`, `…WorkerCannotUnlearnToCosign`, `server.TestShadowExternalVerifier`, `…ShadowVerifierForgeries` | a real verifier process | One witness, which the operator chooses. A new one trusts the first head that it sees. |
| **The `unshare` profile hides files, sockets with a path or an abstract name, and open files. It filters system calls and limits processors, memory and processes.** | `shadow.TestSandboxProfileLive`, `…SystemCallFilter`, `…DelegatedCgroups`, `…CommandLimits`, `…ProgramsGetNoOpenFiles` | Linux 7.3 on x86-64 in a virtual machine, with Landlock and without. Builds without the filter, the cgroup, the network namespace, read-only mounts or the loss of capabilities fail there. | On arm64 it was only compiled. Other kernels, distributions and systemd units: CI. No attack on the kernel was tried. |
| **The `seatbelt` profile hides files, sockets, the network and other processes.** | `shadow.TestSeatbeltProfileLive`, `…SeatbeltArgv` | macOS 13 | No limits. CI has no macOS. |

The suite had 838 mutants then.

### 2.30 Timeouts, heartbeats, early data and wireless networks

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **A heartbeat extends the lease of its own owner and generation only**, while it lasts, and never beyond `attempt_deadline_at`. | `store.TestHeartbeatIsBoundToItsClaim`, `…HeartbeatOfARunWithoutLimits`, `…RenewalEndsWithTheAttempt`, `server.TestHeartbeatEndpoint`, `…HeartbeatStaysInItsTenant` | real, both databases | A worker proves its claim with an owner and a generation, which are no secret. The token of the caller is what protects the run. |
| **A silent worker loses its claim while its request is on the way.** A late success still settles the run (§2.41), any other late answer is not recorded, and nothing is sent again before the attempt timeout and 5 seconds have passed since then. | `effectkernel.TestSilentWorkerIsFencedOut`, `…SilenceEndsTheClaimInItsOwnProcess`, `sim.TestStalledWorkerIsFencedOutInSimulation` | the kernel on both databases; the server in the simulation, on SQLite | The window is a time, not a bound on the delivery. |
| **After its total deadline a run is not sent.** One that waits for an approval fails, one with an unknown outcome keeps it. | `effectkernel.TestTotalDeadline`, `server.TestApprovalEndsAtTheTotalDeadline`, `store.TestOverdueApprovalsAreListed` | real, both databases; the clock is set in the test | An attempt that began before the deadline may finish. `seigo proxy` for stdio has no total deadline. |
| **These two steps are steps of the spec.** | `LeaseExpire` (`HeartbeatTimeout` until §2.41) and `ApprovalDeadlineExpire` in `SeigoKernel.tla`; `conformance.TestTimeoutsRefineKernelSpec` | TLC; real rows of both databases | A control that lets a heartbeat timeout end the quiescence is rejected (`heartbeat-ends-quiescence`). |
| **A write from TLS early data leaves the store as it was**, row by row, and does not use up its DPoP proof. | `server.TestEarlyDataChangesNothing`, `…EarlyDataDoesNotUseUpAProof` | real, both databases | Seigo learns of early data only from the header that the proxy sets. |
| **A client that disconnects never makes an outcome unknown.** Before the claim the key is free again, from the claim on the call is sent and recorded. | `server.TestDisconnectAroundTheClaim`, `effectkernel.TestCallerThatLeavesAroundTheClaim`, `server.TestCallerDisconnectDoesNotCancelTheWrite` | real, both databases; the connection ends at a point that the test chooses | If the claim itself takes longer than 10 seconds, it is given up, and the lease decides. |
| **On a network whose late deliveries have a heavy tail, no operation is applied twice** if the target knows keys, or if `allow_timed_absent_retry` is off. | `sim.TestWirelessProfileNoDoubleExecution`, the same twice by `FaultTraceHash`; `dst.TestLateDeliveryHasAHeavyTail` | modeled: a delay from 5 seconds to 15 minutes, of which one in k is above k times 5 seconds | The test has a control: with the option on and a target without keys, the same seeds apply an operation twice. The numbers are not measurements of a network. |

### 2.31 Lines for locks, CoDel and lock order

| Claim | Tests | Real or modeled | Limits |
|---|---|---|---|
| **Calls for one resource are served in the order in which they came**, with the fence epochs 1 to 20 for 20 writers. | `concurrency.TestQueueIsFIFO`, `server.TestQueueServesWritersInOrder` | real, in memory and both databases | The order holds within one server. Servers that share a database compete with the first call of each line. |
| **A call that is turned away gets 503 with `Retry-After` and leaves no run**: the line is full, its tenant has too many, it waited too long, the line stands, or the server stops. | `server.TestQueueShedsBeforeARun` (REST and MCP), `effectkernel.TestQueuedCallHasNoRun`, `concurrency.TestQueueLimits` | real | A call that already had a run keeps it, in its state. |
| **A caller that leaves gives up its place at once**, and a lock that it was just given is free again. | `concurrency.TestQueueForgetsWhoLeaves`, `…LockOfACallerThatLeftIsFree` | real; virtual time | |
| **Two calls that need the same two locks never wait for each other**, whatever order they name them in. | `concurrency.TestLocksAreTakenInOneOrder` with `-race`, `guard.TestLocksOfAPivot`; `NoDeadlock` in `SeigoMultiAgent.tla` | real; TLC | Callers of Seigo can name one key, so they could not build such a ring before either. |
| **When a holder crashes, the first in line gets the lock at the end of its time**, with the next epoch. The commit of the crashed one is refused. | `concurrency.TestQueueGoesOnWhenALockEnds`, `dst.TestDST_CrashedHolderWakesTheFirstWaiter`, `sim.TestDeterministicCrashSimulation`; `StrictFenceMonotonicity` | real SQLite, simulated clock; TLC | The fence protects what is behind Seigo's lock. A target that does not check the epoch can still get a late call. |
| **A release calls the first in line, also on another server.** | `concurrency.TestReleaseCallsTheFirstInLine`, `…ReleaseWakesAnotherServer` | virtual time; PostgreSQL 14 | A notification that is lost costs up to 250 ms. |
| **A server that loses its connection listens again** while calls still wait, and stops when nobody waits. | `concurrency.TestListensAgainAfterABrokenConnection` | a store whose connections break in the test | The pause grows from 0.1 to 5 seconds. Until then the first in line looks four times a second. |
| **Of two calls with one key at the same time, the slower one gives its lock back** before it goes on with the run of the other. | `effectkernel.TestSlowerCallOfAKeyGivesItsLockBack` | real, both databases; the race is forced in the test | |
| **CoDel lets a burst pass and cuts a line that stands**, in integers. | `admission.TestCoDelControlLaw`, `…CoDelKeepsTheLastOne`, `…BulkheadCoDelIsPerOwner`, `dst.TestCoDelGoodBurstVsStandingQueue` | virtual time | At twice the load that a lock can serve, a call waits half as long as without CoDel, not 5 ms: CoDel is made for senders that slow down. |
| **A burst does not keep the server down after it ends**, although those turned away come again. | `dst.TestDST_KingmanBurstOverloadNoMetastability`, 6 seeds, each run twice with the same result | modeled arrivals, virtual time | The mean wait is compared with Kingman's formula times two. One key, a load of 0.6, exponential times. |
| **Operators are answered at once during a storm of writes.** | `dst.TestDST_ControlPlaneLivenessUnderWriteStorm` (the whole server), `dst.TestControlPlaneLaneIsolationUnderSaturation` | virtual time, where only waiting takes time | How long the database takes is not measured. |
| **No tenant within its share is refused memory** beside a greedy one. | `dst.TestByteBudgetNoTenantStarvation`, 20 seeds | scheduler of the simulation | |

`scripts/check_tlc.sh` has four controls for `FifoSpec`: locks in the order of the request, a call that jumps the line, a commit without
the fence, and an epoch that is used twice.

The suite had 876 mutants then.

### 2.32 Search attributes and pages of runs

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A bad attribute stops a call before there is a run**: a name that is not declared or names a secret, a value over 128 bytes, a bad type, a header that is there twice. | `config.TestSearchAttributesOfAFile`, `…SearchAttributeValues`, `server.TestBadAttributesStopBeforeARun` | real, both databases, over HTTP and MCP | A secret in the value of a harmless name is stored. Known forms are hidden in answers only. |
| **A run and its attributes commit together or not at all.** | `store.TestAttributesCommitWithTheRun` | real, both databases; the insert of an attribute fails in the test | |
| **Filters and pages agree with a plain model**: the same runs, in the same order, each once. | `store.TestQueryRunsMatchesTheModel` | real, both databases, with many runs of the same time | |
| **No filter and no cursor reaches another tenant**, also a forged one. | `store.TestRunCursorNeverCrossesTenants`, `server.TestListRunsKeepsTenantsApart` | real, both databases | A cursor is checked, not signed. |
| **Runs made during a scan neither repeat nor hide those from before.** | `store.TestPagesUnderConcurrentInserts`, `dst.TestDST_FilteredPagesUnderWriteContention` with 500 writes at once | real, both databases; the second on a SQLite file in WAL mode | A run whose state changes can enter or leave a list that filters by state. |
| **A page seeks in an index**, for equality, a range and the next page. | `store.TestRunQueriesSeekSQLite`, `…SeekPostgres` | the plans of both databases | PostgreSQL chooses by its statistics, so another database can get another plan. The filters without an index are in [operations](../operations.md#find-runs). |
| **An upgrade keeps old runs**, and PostgreSQL orders them by bytes and not by its locale. | `store.TestMigrationV21KeepsOldRuns` | real, both databases | Not timed on a large database. |

40 mutants were added for these properties. Two need `SEIGO_TEST_PG_DSN`. The suite had 916 mutants then.

### 2.33 Waiting for a run, and callbacks

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A change of a run and its callback commit together or not at all.** A trigger on `runs` writes the callback, so no path to a state can leave it out. | `store.TestCallbacksOfARun`, `…CallbackCommitsWithTheChange`, `…RegistrationLosesNoChange` | real, both databases | A run that never had to wait has no callback. |
| **An awakeable of an old incarnation announces nothing more.** Its caller gets one `awakeable.stale` with the state of the run. | `store.TestNewIncarnationRetiresAwakeables`, `…RegisterNothingForASettledRun` | real, both databases | A crash or a start without a checkpoint makes a new incarnation; a clean restart does not (§2.36). Callbacks that were committed before are still sent. |
| **A wait misses no change.** The waiter registers first and reads the run after that. | `server.TestWaitLosesNoWakeUp`, `…WaitSeesAChangeBetweenItsSteps`, `…WaitOutlivesABrokenConnection` | real, with `-race`; the third ends the PostgreSQL connection of the listener | |
| **A change on one server wakes a wait on another in under 50 ms.** | `server.TestWaitWakesAcrossServers` | two servers and one PostgreSQL on one machine: median 1.4 ms from the start of the change, longest 3.5 ms in 3 runs, and 34 ms at most with TLC and the mutation suite on the same 4 CPUs | Not measured over a network. SQLite reads every 50 ms instead. |
| **`/wait` shows a run only to those who can read it**, has slots of its own, and ends when the server drains. | `server.TestWaitKeepsTenantsApart`, `…WaitsAreBounded`, `…ShutdownEndsWaits`, `…WaitAnswers` | real | |
| **A callback URL must be in `callback_allowlist`** when the call comes in and at each attempt. The header never goes upstream. | `config.TestAllowsCallback`, `…CallbackAllowlistOfAFile`, `server.TestCallbackURLMustBeAllowed`, `notify.TestCallbackAsksTheListEachTime` | real, over HTTP and MCP | Below an entry that ends with a slash the caller chooses the path and the query. |
| **A callback connects to public addresses only, and follows no redirect.** The address is judged after the name was resolved, right before the connection. | `notify.TestCallbackIsNotSentToAnAddressInside`, `…PublicAddress`, `…CallbackUsesNoProxy`, `…CallbackRefusesARedirect` | real sockets; no byte reached the server inside | The names in the tests are `localhost` and literal addresses. No name server that changes its answer was used. |
| **Each attempt has the same body and `X-Seigo-Idempotency-Key`, and a valid Ed25519 signature.** | `notify.TestCallbackSignature`, `…CallbackIsRepeatedUnchanged`, `…CallbackDrainIsBounded` | real HTTP over TLS to a local server | Order is not kept. |
| **A callback never makes an effect.** A storm of failed and repeated callbacks leaves one call at the target. | `server.TestCallbackStormSendsTheCallOnce`, `…RepeatedCallRegistersItsCallback`; `CallbackNeverMutatesEffect` | real; TLC. The controls `callback-sends-again` and `callback-approves` are rejected. | |
| **A crash between the approval and the callback loses neither.** The next leader sends the callback at least once, with the same key, and the target gets the call once. | `server.TestDST_CallbackSurvivesACrashAfterTheApproval` | simulated kill before and after each write of the store, SQLite | No real process was killed between the send and its record. A lost answer is a `502` there. |
| **An upgrade keeps old runs.** | `store.TestMigrationV22KeepsOldRuns` | real, both databases | Not timed on a large database. |

60 mutants were added for these properties. Those of the PostgreSQL parts need `SEIGO_TEST_PG_DSN`. The suite had 976 mutants then. It had 971 after Studio was removed.

### 2.34 Probe packs and mod proofs

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A pack that could be wrong by its design is refused**: writes, redirects, an open host, no token of the run, unbounded pagination, matchers that prove nothing, credentials. The check is pure. | `reconcile.TestValidateProbePack` (61 packs, each with one fault), `…ParseProbePackRefuses`, `FuzzValidateProbePack` | unit | Credentials are found by their name and by known forms. One in an unknown form under a harmless name passes. |
| **None of twelve faults settles a run**, and two honest answers do. | `reconcile.TestProbePackGate` (4 packs: list, bare array, one record, `HEAD`) | the real driver over HTTP to a server on 127.0.0.1 | The adversary makes its answers from the pack. No real API was asked. |
| **The gate finds a bad driver.** A driver that believes what it reads fails all twelve cases, one that never settles anything fails the two others, and one that asks another host fails. | `reconcile.TestProbePackGateRefusesBadDrivers`, `…GateFindsContradictions` | the bad drivers are written for the test | |
| **Unknown is never a proof.** Matchers follow Kleene's logic, and a missing field, another type or another spelling of a number is unknown. | `reconcile.TestKleene`, `…JSONPointer` (the examples of RFC 6901), `…LinkHeader`, `…ProbePackEvaluate`, `FuzzJSONPointer`, `FuzzLinkHeader`, `FuzzProbePackEvaluate` | unit; the fuzz targets ran for 20 to 60 seconds each: 14,161 (pointers), 15,508 (`Link`), 142,661 (answers) and 119,797 (packs) inputs | |
| **Only a signed pack is used**, byte for byte the one that passed. Nothing is signed for one that failed. | `reconcile.TestPackAttestation`, `config.TestPackDriverConfig`, `cmd/seigo.TestProbeVerify` | real files and keys | Whoever holds the server's key can sign without the gate. |
| **SoundDisposition holds with a target that lies to its probes.** Over 1,000 seeds no run was found absent that had an effect, none present that had none, and no effect happened twice. | `sim.TestProbePackDSTSoundDisposition`; the control `…NegativeControlAndReplay` lets the `http` driver believe a 404, and the oracle reports it | simulation, SQLite, 16 steps for each seed: 778 absent, 1,627 committed and 1,794 inconclusive verdicts, and each lie at least 56 times | `make sim` runs 1,000 seeds. With the race detector it is 100, because of the time. The target answers in one form only. |
| **An `http` probe does not take a part of an answer for all of it**, and no input chooses its host. | `reconcile.TestHTTPProbeIncompleteAnswers` | real HTTP to a local server | A 404 still means absent by default. Without `has_more` or `Link` a cut list looks whole. |
| **A mod proof names the tests that were frozen**, and a change of the proof is found offline. A witness with a bad one is not signed. | `witness.TestVerifyModProof`, `…IssueRefusesABadModProof`, `server.TestModProofOfAPromotion` (real promotions: another file, another content and another path give another digest) | real, SQLite and Git | The Node verifier accepts the witness and does not check the digest of the proof. |
| **`seigo.execution-witness.v1` is unchanged.** | `witness.TestVectors`: the 66 vectors from before are the same bytes, and one with a mod proof was added. Both verifiers accept it. | real | |

57 mutants were added for these properties. The suite has 1,028. `spec/` did not change, so TLC was not run again for this section.

### 2.35 Signing keys, anchors and TLS 1.3

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A history that was rewritten with the server's own key does not match the anchored root.** The control shows that the same witness and events verify without the anchor. | `witness.TestOfflineWitnessRejectsRewrittenHistoryAgainstAnchoredRoot` | unit, no server | It covers the events that a witness names. Inputs, target and policy rest on the signature. |
| **Two roots for one epoch are found**, in one log and in copies of two logs, whichever comes first. An accusation needs a valid signature. | `proof.TestSplitViewIsEquivocation`, `…AnchorLog`, `…ReadAnchorLog`, `notify.TestAnchorFindsAnotherHistory` | unit; the last with SQLite | The end of a log that somebody withholds is not found. Compare heads. |
| **A stolen key counts only for events from before the theft that are in an epoch up to the checkpoint.** Backdated events, new logs and Merkle attestations of that key are refused. A log that goes on with a good key stays valid. | `proof.TestKeyCompromiseCutoff`, `…CheckpointFixesTheLog`, `cmd/seigo.TestKeyRotationAndAnchors` | unit, and the real program with SQLite | The operator must choose a time before the theft. Nothing distributes a new history. |
| **Every event of a run gets into one epoch**, in the order of the log, also with two servers and after a crash between the writes. A store that went back in time is refused. | `store.TestEpochsHaveEveryEvent`, `…EpochIsCutOnce`, `…EpochsOfAnotherHistory` | `…EpochsHaveEveryEvent` on SQLite and PostgreSQL 14, the others on SQLite | Events of shadow sessions and transactions are not in the log. |
| **An anchor file is only appended to, and a webhook goes to the one HTTPS address.** | `notify.TestFileAnchor`, `…WebhookAnchor` | real files, and HTTPS to a local server | No append-only file system, object store or public service was used. |
| **`verify=true` and `--merkle` do not believe the key inside a proof.** | `server.TestMerkleExportDoesNotTrustItsOwnKey`, `proof.TestMerkleAttestationIsOfTheBundlesKey`, `cmd/seigo.TestMerkleAttestationFileRoundTrip` | real | |
| **An encrypted key opens only with its passphrase.** A change of any field, a cheaper key derivation and a plain key in its place are refused. | `proof.TestEncryptedKey`, `…EncryptKey`, `cmd/seigo.TestEncryptedKeyOfAServer` | unit, and the real program | The key is in the memory of the server in plain form. The passphrase can be weak above 12 bytes. |
| **A key change ends with one key, wherever it stops.** No server starts in between, and a second call completes it. | `proof.TestRotateKey`, `…RotateKeySurvivesACrash` | real files, stopped after each step | Power loss was not tested. |
| **Versions of keys only go up in a run, and a marked key signs nothing.** | `proof.TestKeyVersionsDoNotGoBack`, `…KeyHistoryIsChecked`, `…CompromisedKeyDoesNotSign` | unit | |
| **A key outside of the server signs all records.** A bad signature, a wrong key and a signer that does not answer are errors, and nothing is stored. | `proof.TestExternalSigner`, `…ExternalSignerFailures`, `…RotateExternalSigner`, `witness.TestIssueWithAnExternalSigner`, `cmd/seigo.TestSignerCommand` | the real server with a signer program written for the test | Not run against a KMS or an HSM. |
| **An authenticator cannot give a caller the name or tenant of somebody else.** | `server.TestExternalAuthenticator` | real server, with an authenticator written for the test | Not run against an identity provider. |
| **An audit sink gets every event in order, at least once, and a replicator cannot write.** | `store.TestAuditSink`, `…ReplicatorCannotWrite` | the sink on SQLite and PostgreSQL 14, the replicator on SQLite | No program of this repository uses them. |
| **TLS 1.2 is refused, and the key exchange is `X25519MLKEM768` with a client that offers it.** | `server.TestTLSIsPostQuantum`, `cmd/seigo.TestServeTLSWithoutMTLS` | real handshakes of Go with Go, with and without client certificates | No other TLS library was tried. Certificates are classical. |
| **The composite signature is that of RFC 10073, and neither half works alone.** | `proof.TestCompositeKnownAnswer` (a vector of the RFC), `…CompositeIsNotSeparable`, `…CompositeContext`, `…CompositeIdentity` | unit, only with Go 1.27 | CI builds with Go 1.26 and does not run these. No server signs with it. |
| **`seigo.execution-witness.v1` is unchanged.** | `witness.TestVectors`: all 67 vectors are the same bytes. Both verifiers accept them. | real | |

40 mutants were added for these properties. The suite had 1,068 then, of which 4 need Go 1.27. `spec/` did not change, so TLC was not run
again for this section.

### 2.36 Clean restarts, what targets see, and grants

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A clean stop and start keep leases, approval tokens and waiting callers.** | `server.TestCleanRestartPreservesAuthority`, `authority.TestCleanStopKeepsTheIncarnation`, `cmd/seigo.TestServeRefusesARestoredDatabase` | the server on SQLite; the authority on SQLite and the KV fallback; the real program | Only with `--authority-checkpoint`. Not run on PostgreSQL. |
| **A crash, a restored copy, `--rotate-incarnation` and a start without a checkpoint begin a new incarnation**, and what was issued before is refused. | `authority.TestCopyOfAStoppedDatabase`, `…CleanStopWithoutCheckpoint`, `…CleanStopKeepsTheIncarnation`, `server.TestCleanRestartPreservesAuthority`, `cmd/seigo.TestServeRefusesARestoredDatabase` (with a real `SIGKILL`) | as above | A snapshot that has both the database and the checkpoint file from the same clean stop passes for that stop. Use `--rotate-incarnation` after such a restore. |
| **A rolling restart keeps the incarnation, and a leader that crashed ends it.** A server is admitted only by a leader whose own checkpoint agrees with the database. | `authority.TestRollingRestartKeepsTheIncarnation`, `…NobodyAdmitsAServerToACopy`, `…LeaderOnACopyAdmitsNobody`, `…ForgottenServerDoesNotSpendAfterTheWord` | several servers in one process, on one SQLite database | No rolling restart of real processes was run, and none on PostgreSQL. |
| **A target sees no `X-Seigo-*`, `X-Forwarded-*`, `Forwarded` or `Via` header**, except the fence token and the heartbeat headers that its settings ask for. | `server.TestTargetsDoNotSeeSeigo`, `…CleanEgress` | real HTTP to a local server; the second is a unit test | Requests are built from nothing, so the headers of a proxy are tested in the unit test only. |
| **A target that answers `429` or `503` with `Retry-After` gets nothing more for that run until the pause is over.** The agent is told how long to wait. | `server.TestTargetThatAsksForAPause`, `…RetryAfter` | real HTTP to a local server, SQLite | The pause is about one run, and not about the target. `seigo reconcile --auto` does not wait for it. |
| **A version 1 file that grants one kind of thing refuses the other.** | `config.TestV1GrantsAreClosed` | unit | A file without any grant stays open, and `seigo serve` warns. |
| **`seigo up` makes tokens only for a file that names nobody**, and does not print them. | `cmd/seigo.TestUpMakesTheFirstTokens` | the real program | |
| **`seigo verify` tells the kinds of evidence apart** and does not believe a key inside a receipt. It refuses `--require-terminal` where it cannot check it, as for the ID of a run. | `cmd/seigo.TestVerifyTellsEvidenceApart` | the real program | |
| **The quickstart in the README works, and old commands still do.** | `cmd/seigo.TestREADMEQuickstart`, `…EveryOldCommandStillWorks`, `…HelpTiers` | the real program | The line that downloads Seigo is not run. |

The new reads and writes of the store move the schedules of the simulation. `sim.TestWirelessProfileNoDoubleExecution` has other seeds for that
reason: its control needs seeds with which an unsafe target does apply a write twice. That is so for 8 of the seeds 1 to 30, before this change and after it.
With a safe target none of the 30 has a violation.

30 mutants were added for these properties. The suite had 1,098 then, of which 4 need Go 1.27. `spec/` did not change, so TLC was not run
again for this section.

### 2.37 Effects of workers, `Do`, and custom shadow surfaces

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **One caller gets the claim of an effect, once.** | `server.TestEffectClaimIsSingleUse` (16 callers), `…DoAtOnce` | SQLite and PostgreSQL, `-race` | One server. The compare-and-set of the store is the same as for `/proxy`, whose tests use several. |
| **A settlement needs the owner and the generation of the claim that holds the run.** A late worker gets `lease_lost`, and a repeated settlement changes nothing. | `server.TestEffectSettleIsFenced`, `…Heartbeat` | as above | |
| **Fence tokens grow from claim to claim of one resource**, also across runs. | `server.TestEffectFenceTokensGrow` | as above | Whether a target compares them is up to the target. |
| **The claim and its lock outlive the server that granted them.** | `server.TestEffectClaimOutlivesTheServer`, `effectkernel.TestWorkerClaimOutlivesTheProcess` | as above; unit | No real restart of the program was run for this. |
| **An unknown outcome is not carried out again blindly.** "Absent" counts only if the look began late enough, and permits one retry at most. | `server.TestEffectCrashAndReconcile`, `…AbsentWithoutRetry`, `…UncertainKeepsTheLock`, `effectkernel.TestAfterFinding`, `…FindingIsForOneAttempt` | as above, with a clock that the test moves; unit | The timing assumption of `provider-contracts.md` holds here too. |
| **A probe of the target overrules the word of the caller**, which is recorded under another name. | `server.TestEffectProbeOverrulesTheCaller`, `…CrashAndReconcile` | as above | Without a probe the word of the agent settles the run. |
| **An effect of another tenant is not found, and one of another agent is refused.** | `server.TestEffectTenantsAndAgents` | as above | |
| **An approval counts only with its signature and for its input**, and every check is made again at the claim. | `server.TestEffectApproval`, `…ApprovalIsVerified`, `…ClaimChecksAgain` | as above; the second on SQLite | |
| **`Do` leaves one row after a crash.** A process ends right after or right before its SQL write, and the next `Do` settles it. The receipt verifies offline. No proxy is involved. | `server.TestDoSurvivesACrash`, `…FromPython`, `…FromNode` | a real process that ends itself with `exit`, a SQLite table without a unique key (a file for Node); Go on both stores, the others on SQLite | No `SIGKILL`, and no crash between each two steps. |
| **`Do` copes with lost requests and answers**, panics, cancelled callers and results that are no JSON. | `server.TestDoWithAFaultyNetwork`, `…Outcomes` | an HTTP client that drops them | Lost messages are tested in Go only. |
| **`Do` follows no redirect and waits for no answer without end.** A redirect of any step sends nothing to the other server, and an answer that stalls, trickles, is empty or names no outcome ends one try. | `sdk/go.TestRedirectsAreRefused`, `…StalledAnswers`, `…UnreadableSettlements`, `…TransportOfTheOtherLanguages` | real HTTP between local servers, in Go, Python and Node | No proxy in between. A slow DNS lookup can outlast the timeout in Python. |
| **A custom surface goes from a copy to a promotion that is bound to the witness**, and resumes after a crash. | `server.TestShadowCustomSurfaceFullStory`, `…IsBoundToTheWitness`, `…ResumesAfterCrash`, `…Discard` | a store of JSON documents in a file, written for the test | No real database besides PostgreSQL and SQLite. The crash is simulated. |
| **A surface is not believed** when it skips the witness, keeps no record or names no state. | `shadow.TestSurfaceIsNotBelieved`, `…UnknownSurface` | unit | Seigo notices the first two after the surface wrote. |
| **Callers that bring one new key at the same moment all get the one run.** | `store.TestAdmissionsAtOnce` | SQLite and PostgreSQL, `-race` | On PostgreSQL one of them could get an error before. |

39 mutants were added for these properties, one of which needs `SEIGO_TEST_PG_DSN`. The suite had 1,137 then, of which 4 need Go 1.27. For this section the 266 mutants
of the source files that changed were run, and all were killed. The other 871 were not run again. `spec/` did not change, so TLC was not run again.

### 2.38 Masked shadow copies, and managed PostgreSQL servers

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **The agent and the verification command get a masked copy, and production keeps its rows**, from the creation of a session to its promotion. The file that the agent gets has no old value in any page. | `server.TestShadowMaskingStory`, `…StoryPostgres`, `…TemplatePostgres` | SQLite, PostgreSQL 14 and 18, the template on 18 only | The Neon provider takes the same path and has no test with masking. |
| **Nothing that a copy derives keeps an old value**: triggers, partitions, materialized views that read each other, statistics. The schema and the state of each trigger are as before. | `shadow.TestMaskSQLite`, `…ShadowMaskingPostgres` | as above | Dead rows stay in the files of PostgreSQL, where a copy's login cannot read them. |
| **Statistics that `ANALYZE` does not renew are cleared, or the copy is refused**: a view that masking empties or that has no data, an empty table, partition or partial index, the target 0, a parent whose children left, extended statistics. | `shadow.TestShadowMaskingStatisticsPostgres` | PostgreSQL 14, and 18 with and without the right to clear | Clearing needs PostgreSQL 18. Extended statistics are always refused. |
| **A masking that fails leaves no copy and no session**: a missing table or column, a constraint, a wrong type, hidden rows, a rule, a large object, a short key. The error holds no value. | `shadow.TestMaskFailsClosed`, `…ShadowMaskingFailsClosedPostgres`, `…FailedMaskingLeavesNoCopy`, `server.TestShadowMaskingFailsClosed` | as above | No server was killed in the middle of a masking. The login of such a copy was given to nobody. |
| **A `sensitive` label without a masking that covers it is refused**, when the file is loaded and again before a copy is made. Each column of a labeled table needs an entry. | `config.TestSensitiveNeedsMasking`, `…ShadowMaskingConfig`, `server.TestShadowMaskingFailsClosed` | unit; SQLite | Version 1 files ignore an unknown field, so a misspelled label is not noticed there. |
| **Names and values of the configuration are no SQL.** | `shadow.TestMaskSQLite`, `…ShadowMaskingPostgres` (a table called `odd "t"; DROP TABLE people; --`) | as above | |
| **`hash` and `email` give the same result in SQLite, PostgreSQL and Go**, and masked keys still join. | the same, `shadow.TestMaskingKey`, `…MaskKeysSQLite`, `…ShadowMaskingKeysPostgres` | as above | |
| **The witness, the session and the signed event of the creation say what was masked**, and a masking that is configured later voids the session. | `server.TestShadowMaskingStory`, `…MaskingAddedLater`, `shadow.TestWrongMasking` | SQLite | The record is the word of the server, like the rest of the witness. |
| **`managed_postgres` works for a role that is no superuser, with an unrelated database open to `PUBLIC`.** Production, and anything that `PUBLIC` can use elsewhere, still stops it, also in a closed schema: a relation, a sequence, a large object, or a `SECURITY DEFINER` routine behind a public operator. Without the mode the open database is refused. | `shadow.TestShadowManagedPostgres`, `server.TestShadowMaskingStoryPostgres`, `config.TestShadowIsolationMode` | PostgreSQL 14 and 18 on macOS | Not run on Amazon RDS or on Azure. A right that is granted after the check is not seen. |
| **The witness names the databases that stayed open**, for the agent's copy and for the verified one, and a session or report that names others fails the check of the receipt. A replay on its own changes neither. | `server.TestShadowMaskingStoryPostgres` | as above | |

62 mutants were added for these properties, 34 of which need `SEIGO_SHADOW_PG_DSN`, and one of these PostgreSQL 18. The suite has 1,199, of which 4 need Go 1.27. For this section the 124 mutants
of the source files that changed were run, and all were killed. The other 1,075 were not run again. `spec/` did not change, so TLC was not run again.

### 2.39 Fences at targets, the same effect under another key, exact amounts and lease totals

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A target that uses the handler applies writes in the order of their epochs**, however they arrive. The same epoch counts only with the same `Idempotency-Key`, and changes nothing then. | `sdk/go.TestFenceAdmits`, `…RequireFence`, `…FenceIsAtomicWithTheWrite` (40 writers), `…FenceOfTheOtherLanguages` | the Go handler on SQLite and PostgreSQL, `-race`; Python and Node on SQLite | Python and Node were not run against PostgreSQL. No web framework was tried. |
| **The comparison has to be in the transaction of the write.** A target that compares first applies the late write last. | `sdk/go.TestSeparateComparisonLetsAStaleWriteThrough` | the history of RFC-002 §4.4, in one thread | |
| **A write is reported only after its commit**, and a refused write, a panic or a failed store leaves neither the write nor the epoch. | `sdk/go.TestFenceStoreThatFails`, `…RequireFence` | as above; the failure of the commit is simulated | |
| **A write that is late at the target is refused there, and Seigo takes it for unknown.** | `server.TestTargetRefusesALateWrite` | a real `/proxy`, HTTP and a SQLite target; the first write is held back until its lock is over | One Seigo server. |
| **A call with a new key and the declared fields of another call waits for an operator**, also with other arguments beside them, from another agent, or if it does not state a field. | `server.TestNearDuplicateAfterACheckpointRestoreIsHeld`, `…NearDuplicateOfAWorkerEffect`, `…MCPNearDuplicateIsHeld`, `proxy.TestStdioNearDuplicateIsHeld`, `engine.TestNearDuplicateActionIsHeld`, `effectkernel.TestIdentityDigest` | `/v1/effects` on SQLite and PostgreSQL, the others on SQLite | The restore is played by a client that forgets its key. |
| **Of calls with one effect that arrive together, one is sent.** | `server.TestNearDuplicatesAtTheSameTime`, `store.TestRegisterEffectUnderConcurrency` | SQLite and PostgreSQL, `-race` | |
| **A run counts by its state**: sent or unknown always, a success within the window, a failure never. | `store.TestRegisterEffect`, `server.TestNearDuplicateAfterTheWindow`, `…RefusedCallIsNoDuplicate` | as above, with a clock that the test moves | |
| **Amounts are exact**: 0.1 + 0.2 is 0.3, 2^53 + 1 is not 2^53, and a number and its text are equal. What was read can be read again from JSON and SQL, and longer numbers are refused. | `model.TestDecimalIsExact`, `…IsReadAgain`, `store.TestLongestLeaseTotal`, `…HasOneFormPerValue`, `…AndFloats`, `…JSON`, `server.TestRefusedCallIsNoDuplicate` | unit; `/proxy` | Seigo does not know the unit or the number of minor digits of a currency. |
| **The threshold of a rule stays what the steward wrote**, from the request over the database to another server, and two thresholds that a `float64` cannot tell apart are two rules. The input of a worker is judged as it was sent. | `server.TestLiveRuleNumbersAreExact`, `…WorkerAmountIsExact`, `rules.TestRuleNumbersAreExact` | `/mcp` and `/v1/effects` on SQLite | Keys and input hashes use canonical JSON, which has fractions as a double: 0.1 and 0.10000000000000001 under one key are one call. |
| **A call in another currency, or that names none, is refused** by a policy or lease that has one. | `model.TestParseCurrency`, `server.TestRefusedCallIsNoDuplicate`, `guard.TestLeaseCurrencyAndTokensFailClosed`, `lease.TestLeaseTotalsAndCurrency` | as above | |
| **Calls at the same time do not spend more than the total of a lease or of its ancestors.** A call that was not sent gets its amount back. | `store.TestLeaseTotalsUnderConcurrency`, `…LeaseTotalsRefuse`, `lease.TestTokenTotalUnderConcurrency`, `server.TestLeaseTotalsOverHTTP` | memory, SQLite and PostgreSQL, `-race` | The total counts what calls state, not what a target charged. `spec/` has the number of calls only. |
| **A signed child that allows more than its parent, and a changed row, are refused at use**, for each of 16 ways to widen it. | `lease.TestForgedChildIsRefusedAtUse`, `…ChangedRowIsRefusedAtUse` | as above; the second on SQLite | Whoever has the key can sign a new root. |
| **Leases that older versions signed stay valid**, and cannot carry a field that their signature does not cover. | `lease.TestSignaturesBeforeTheDomainStillVerify` | a lease of version 3 that the code before this change signed | |
| **The jitter of any spread stays inside its bounds.** | `dst.TestJitterOfLargeDurations` | unit, up to the largest `int64` | |

37 mutants were added for these properties, two of which need `SEIGO_TEST_PG_DSN`. The suite has 1,236, of which 4 need Go 1.27. For this section the 158 mutants
of the source files that changed were run, and all were killed. The other 1,078 were not run again. The mutants of the Python and Node files run against a copy of `sdk/`.
`spec/` did not change, so TLC was not run again.

### 2.40 One canonical form, problems, store errors, logs, metrics and traces

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **One package puts JSON into a canonical form**, and only five others use the form from before RFC 8785, each for something that is signed or stored. | `conformance.TestOneCanonicalJSON` | the imports and calls in `internal/` | It sees imports, not a sorting that somebody writes by hand. |
| **The bytes of the three forms are fixed**: order beyond the BMP, numbers, escapes, limits. The 67 witness vectors and all vectors of the protocol are unchanged. | `canonjson.TestFormsAreFixed`, `…FormsRefuse`, `protocol.TestProfileV1Vectors`, `witness.TestVectors`, `node tools/execution-witness-verify_test.mjs` | unit; Go, Python and Node | A comparison of the old writers with the new one on 1,051,227 generated values found no difference. It was made once and is not in the repository. |
| **Every error is a problem whose `outcome` is one of six**, and `retryable` follows from it. A change that failed inside of the server is never `retry`. | `server.TestProblemVectors`, `…ControlPlaneProblems`, `feedback.TestReadControl` | real HTTP on SQLite, 48 answers and 10 routes | Not every route was made to fail with a `500`. |
| **An SDK reports an unknown outcome if, and only if, the effect may have happened.** A used key, a call that is not valid, a stale epoch and a call that is still running are not uncertain. | `sdk/go.TestProblemsOfEffects`, `…VectorsOfTheOtherLanguages`, `sdk/python/test_vectors.py`, `sdk/ts/test_vectors.mjs` | the answers in `protocol/vectors/problems.json`, which the server test writes | Answers of older servers are written by hand. |
| **What a target writes is never taken for a statement of Seigo**, also if its body, its `Content-Type` and its headers are like Seigo's own. | `server.TestProblemVectors`, `…MCPAnswersAreFramed`, the SDK tests above | 12 answers of a target with such fields: new, stored and from a route that only reads | An older server does not mark its own errors about a settled run. The SDKs take them for the target's. |
| **When the store does not take a write or does not answer, the operation fails and can be done again, or the log says what is missing.** | `server.TestNoSilentStateDivergenceOnStoreError`, `store.TestAuditWarningsGoWhereTheServerSays` | SQLite with a store that fails one kind of call; 12 cases | One failure at a time, and not at every call. PostgreSQL was not made to fail. |
| **Nothing is sent whose origin is not on record.** The same key can be sent again afterwards. | the same | `/proxy` | |
| **No token or secret that Seigo knows is in the log**, in a message, a field, a group or an error. | `logging.TestNoSecretReachesTheLog`, `main.TestServeSecrets`, `…ServeLogsJSON` | unit; the real program from start to stop | A secret of an unknown form in a text without a telling name is not found. |
| **Metrics always need a token**, and the one for metrics opens nothing else. An operator of one tenant does not get them. | `server.TestMetricsNeedAToken`, `main.TestMetricsToken` | real HTTP | |
| **The exposition is OpenMetrics 1.0**, the counters are those of the calls that were made, and what the store does not say is left out. | `metrics.TestExposition`, `…ExpositionWithoutTheStore`, `…CountingFromManyGoroutines`, `effectkernel.TestMetricsOfTheKernel`, `server.TestMetricsAndLogOfTheGate` | a parser in the test, `-race` | No Prometheus server has read it. |
| **A key of `tracestate` follows W3C Trace Context Level 1**, and no other grammar. | `tracectx.TestTracestate` | the limits of each part of a key | |
| **The trace ID of a call is in its two events**, also after a wait for an approval, and only a target with `trace_context` gets the headers. A header that is not valid stops nothing. | `server.TestTraceContext`, `tracectx.TestTraceparent`, `…Tracestate`, `…InputsAndHeaders`, `tracectx.FuzzTraceContext` | `/proxy` and `/mcp`, writes and reads | `seigo proxy` over stdio has no headers, so no trace. |
| **Each parser of input that Seigo wrote itself has a fuzz target**, and CI runs all of them. | `conformance.TestFuzzTargets`, `make fuzz` (14 targets then) | 8 seconds each for this section | Short runs. They found one defect: a fence token of the old form with a resource that is not UTF-8 was taken. |

83 mutants were added for these properties. The suite has 1,313, of which 4 need Go 1.27. For this section the 334 mutants of the source files that changed were
run, and all were killed. The other 979 were not run again. `mutants-nightly.yml` runs all of them in 12 shards when a person starts it, and has not run on GitHub yet.
`spec/` did not change, so TLC was not run again.

### 2.41 Durable commits, leases by the clock of the database, and known outcomes

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A PostgreSQL server that may forget a commit is not used.** `fsync=off` is refused, and only the explicit flag or variable opens such a server. Each connection sets `synchronous_commit` to on, also if the role has it off. | `store.TestServerWithoutFsyncIsRefused`, `…OnlyADurableServer`, `…EachConnectionIsPrepared` | two real PostgreSQL 14 servers, one of them with `fsync=off` | No power was cut and no standby was promoted. A pooler was not tested. |
| **A database that is behind its anchor log is not served.** A missing or different event or run of the last checkpoint stops the start. | `notify.TestCheckAnchorFindsLostCommits`, `main.TestServeRefusesARestoredDatabase` | both databases; the real program on SQLite | Commits after the last checkpoint can be lost without a sign. An anchor URL cannot be read back. |
| **A lease on PostgreSQL ends by the clock of the database.** A server whose clock is wrong neither takes a claim early nor uses one late. | `store.TestLeaseHasTheClockOfTheDatabase`, `…RecoveryAsksWhetherTheClaimWasUsed` | real, both databases; the callers have clocks that differ by hours | SQLite has the clock of its one machine. The quiescence window still has the clock of each server and 5 seconds to spare. |
| **A renewal that fails is never skipped.** The call is cut off when the last stored expiry passes, by the monotonic clock. The claim is renewed from the claim on, and checked in the transaction before the call. | `guard.TestLostWhenNoRenewalIsStored`, `effectkernel.TestPausedHolderDoesNotSend`, `…CallEndsWithItsLease` | unit; both databases | A pause between that transaction and the first byte is not excluded. The target has to check the token or the key. |
| **A process in another container is not looked up here.** | `effectkernel.TestWorkerClaimOutlivesTheProcess` | the name of another process space in the row | No container was started. |
| **A clock that went back allows no retry.** | `config.TestClockThatWentBackAllowsNoRetry`, `…ProbeFreeRetryWindow`, `effectkernel.TestClockBehindTheRunAllowsNoRetry` | unit; both databases | It is noticed only against the last change of the run. |
| **An answer of any bytes is recorded and given back unchanged**, with NUL bytes and invalid UTF-8. | `store.TestOutputEncoding`, `…AnswerOfAnyBytes`, `effectkernel.TestAnyAnswerSettles`, `server.TestBinaryAnswerOverHTTP` | real, both databases | The content type is not stored. |
| **A known success is not thrown away.** The outcome is written again until it is stored or the time is over. A success after the claim settles the run at its generation, and no other one, also if the call is sent again while a worker reports. | `effectkernel.TestOutcomeIsWrittenAgain`, `…LateSuccessSettlesTheUncertainRun`, `…WorkerSettlesItsOwnGenerationOnly`, `server.TestEffectHeartbeat` | both databases, with a store that fails, or that commits and does not answer | |
| **The caller gets the success of the target in every case**, with `X-Seigo-Settlement-Warning: not_recorded` if it is not stored. | `server.TestCallerGetsTheSuccess` | real HTTP, both databases | MCP over stdio has only a line in the log. |
| **A crash between the claim and its use leaves the first attempt FAILED**, and a later one UNCERTAIN. | `effectkernel.TestCrashBetweenCommits`, `…UnusedRetryStaysUncertain`, `store.TestRecoveryAsksWhetherTheClaimWasUsed` | real databases; a crash is a process that stops at that point | |
| **Agents that hold all their connections do not keep an operator waiting**, and no statement or lock is waited for without a limit. | `store.TestOperatorsHaveTheirOwnConnections`, `…EachConnectionIsPrepared`, `…MigrationWaitsForAnotherOne`, `server.TestOperatorActsWhileAgentsHoldTheDatabase`, `…RequestsOfOperators`, `config.TestConnectionsFollowTheSlots`, `conformance.TestWorkKeepsTheContextOfItsRequest`, `concurrency.TestReleaseIsAnnouncedForTheCaller` | real PostgreSQL 14, real HTTP; 39 requests of an operator, among them those that revoke, quarantine, roll back, approve and deny | Under `/proxy`, `/mcp`, `/v1/effects` and `/v1/shadow` an operator uses the connections of agents. |
| **A request that ends does not undo a protection.** An agent that hangs up is still quarantined, and a lock is still given back. A revocation that was not written yet ends with its request. | `ifc.TestQuarantineOutlivesTheRequest`, `concurrency.TestLockOfACallerThatLeftIsFree`, `lease.TestRevocationEndsWithItsRequest` | SQLite | |
| **Work that goes on without its caller ends by itself**, after 15 seconds or a limit of its own, also when all connections are taken. What was not written is not taken for done: a lock stays until it expires, and a lease keeps its charge. | `effectkernel.TestSettlementOfABudgetEnds`, `store.TestDetached`, `tx.TestOutcomeOfAnInverseIsWrittenInTime`, `server.TestRollbackThatIsNotAnsweredIsRecovered`, `conformance.TestDetachedWorkHasALimit` | both databases, with every connection taken; the source of all packages | Index builds of a promotion have no limit. The exceptions are named in the last test. |
| **The new steps are steps of the spec**: a lease that ends at any time, a claim that was not used, a late success. | `store.TestKernelModel*`, `conformance.TestServerRefinesKernelSpec`, `…ReplicasRefineKernelSpec`, `…TimeoutsRefineKernelSpec` | the Go mirror, with 15,926,441 states at the bound of the cfg and no violation; real rows of both databases | **TLC has not run.** The rows do not show the difference between a late success and a probe that saw the effect. `scripts/check_tlc.sh` has 3 new controls, which have not run either. |

59 mutants were added for these properties, and 25 from before were adapted. 14 of the new ones need `SEIGO_TEST_PG_DSN` and one `SEIGO_TEST_PG_NOSYNC_DSN`, the DSN of a
second server with `fsync=off`. The suite has 1,372, of which 4 need Go 1.27. For this section the 463 mutants of the source files that changed were run
with both servers, and all were killed. The other 909 were not run again.
Tests that wait for the oldest open transaction, such as `store.TestEpochsHaveEveryEvent`, can fail while another package uses the same PostgreSQL server. Run `internal/store` alone there.

### 2.42 Intent keys, errors of targets, and decisions about what was seen

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A write that names no intent is not sent.** It needs a key, or a declared `effect_identity`. | `server.TestWriteWithoutAnIntentIsRefused`, `…IntentKeyInTheCall`, `proxy.TestStdioIntent`, `engine.TestActionNeedsAnIntent`, `mcp.TestRunActionWithoutAKey`, `main.TestRunNeedsAnIntent`, `config.TestCallersNeedKeys` | REST, MCP over HTTP and stdio, actions | Seigo cannot tell whether a harness that sends a new key for each attempt meant a new write. |
| **A key that was used for another call gets no answer of that call.** | `server.TestRepeatWithTheSameKeyGetsTheAnswer`, `proxy.TestStdioIntent` | all three ways of a proxy | |
| **A derived key holds for a time**: while its run is open, and for the window after that. Callers that begin a new scope at once are in one. | `admission.TestDerivedKeyHasATimeScope`, `…OccurrencesShareAScope`, `…CallersBeginOneScope`, `…UnreadableScopeIsAnError` | both databases | The window has the clock of the server. |
| **No run is left in a scope that is over.** A run is created only in the scope that is in force, and a scope ends only after a second look at its runs under the same lock. | `store.TestRunIsCreatedInItsScopeOnly`, `…RunWaitsForItsScope`, `admission.TestOccurrenceIsNotLeftInAnEndedScope`, `…NoRunIsLostBetweenScopes`, `server.TestDelayedOccurrenceIsNotStranded`, `proxy.TestStdioDelayedOccurrence` | both databases, with a pause between the look and the creation, in both orders; stdio on SQLite | A server of an older version does not look at the scope. |
| **An open run is found after `effect_identity` was changed or taken away**, whatever its scope. | `admission.TestOpenRunIsFoundWithoutItsIdentity` | both databases | |
| **A repeat without a key is told apart from an answer.** It gets `duplicate_call` with the run, and nothing is sent. | `server.TestRepeatWithoutAKeyIsToldApart`, `…CallThatWasToldToComeBackIsNoDuplicate`, `…EqualCallsAtOnceAreOneIntent`, `…ProblemVectors`, `proxy.TestStdioRepeatWithoutAKey`, the SDK vector tests | real HTTP on SQLite; 54 answers read by Go, Python and Node | |
| **A run that an older version left open is found**, and not sent again under another key. | `admission.TestCallWithoutIdentityNeedsAKey`, `…LegacyRunOfAnotherCallerIsPassedOver`, `server.TestDerivedKeys_*` | rows written with the old keys | No upgrade of a deployment. |
| **An error of a target settles nothing**, unless its operator declared it atomic. An error to a second attempt never does. | `server.TestTargetErrors`, `…ErrorAfterALostAnswerStaysUnknown`, `proxy.TestStdioTargetErrors` | `404`, `422`, `isError` and JSON-RPC errors | Whether a target keeps the promise of `atomic_errors` cannot be checked. |
| **An `idempotent` MCP tool gets its key in the call**, the same for every attempt. A configuration without a place for it is refused. | `config.TestIdempotentMCPToolsNeedTheirKey`, `…KeyPlaceFor`, `canonjson.TestCarryKey`, `server.TestMCPCallCarriesItsKey`, `proxy.TestStdioIdempotentCallCarriesItsKey` | HTTP and stdio | |
| **The check of a target finds one that does not keep its word**: that repeats, that looks at the header only, that goes by the content, or whose read shows nothing. | `main.TestVerifyIdempotency`, `…VerifyIdempotencyStdio` | the command against 24 servers and wrong calls | It was run against no real provider. The server does not know whether it was run. |
| **A status alone proves nothing to an `http` probe.** | `reconcile.TestHTTPStatusAloneProvesNothing`, `config.TestHTTPProbeNeedsAnAssertion` | real HTTP | |
| **A decision is about the attempt that was looked at.** An operator or a probe does not settle a later one, and a run is sent again only as often as allowed. | `store.TestReconcileIsFencedOnWhatWasSeen`, `…RetryCapHoldsInTheStore`, `server.TestReconcileNamesWhatWasSeen`, `main.TestReconcileGeneration` | both databases | Without a generation in the request, the decision is about the run as the server read it. |
| **The new steps are steps of the spec**: errors that are not atomic, intents, scopes. | `store.TestKernelModel*`, `conformance.TestServerRefinesKernelSpec`, `…ReplicasRefineKernelSpec`, `…TimeoutsRefineKernelSpec` | the Go mirror: 18,005,929 states at the bound of the cfg, 513,080 to 884,928 with two intents, no violation | **TLC has not run**, because there was no Java. That covers the two new configurations and the 4 new controls in `scripts/check_tlc.sh`. In the spec and its mirror `Ask` finds the key and binds the run (`runOf`, `current`) in one step. A server does that in two, and only the tests of the row "No run is left in a scope that is over" check the boundary between them. The three refinement tests run with `Intents = {}` and `Derived = {}`, because the rows of a server do not say which intent a call had. So no trace of a server was checked against `Ask`, `Answer` or `ScopeEnds`. |

`spec/SeigoKernel.tla` has the SHA-256 `cce81890…cb72a8c9` now, and `spec/SeigoKernel.cfg` `627b1697…a39afc96`.

57 mutants were added for these properties, and 3 from before were adapted. 5 of the new ones need `SEIGO_TEST_PG_DSN`. The suite has 1,429, of which 4 need Go 1.27.
For this section the 209 mutants of the source files that changed were run, and all were killed. After the first review 72 of them were run again,
those of the files that changed then. The other 1,220 were not run again. That a renewal which fails
is not skipped has had mutants since §2.41.

### 2.43 Pruning, alerts, and targets that fail

| Property | Tests | Environment | Gaps |
| :--- | :--- | :--- | :--- |
| **A pruned run does not free its key.** A call under it is refused with `run_pruned` on every path, and nothing is sent. | `store.TestPrunedRunKeepsItsKey`, `server.TestCallUnderAPrunedKeyIsRefused`, `engine.TestActionUnderAPrunedKeyDoesNotRun`, `proxy.TestStdioCallUnderAPrunedKey`, `admission.TestPrunedRunIsNoNewIntent` | both databases in the store; REST, MCP over HTTP and stdio, actions | The row that keeps the key has no signature. Whoever can write to the database can delete it, as they can delete a run. |
| **It does not free its declared effect either**, also when the window gets longer later. | `store.TestPrunedRunKeepsItsEffect` | both databases | |
| **A call that arrives while its run is pruned is not sent.** | `store.TestAdmissionWaitsForPrune`, `…PruneAgainstAdmission` | PostgreSQL with a pause in the middle, and both databases at once | |
| **What is still needed stays**: runs that are not over, live leases, young runs, steps of open sagas, callbacks, open shadow sessions, and events that an audit sink lacks. | `store.TestPruneKeepsWhatIsNeeded`, `…LogGoesOnAfterPrune`, `tx.TestPruneHold`, `config.TestLongestWindow`, `cmd/seigo.TestExportVerifyPrune` | both databases | `prune` reads the windows from the `seigo.yaml` that it is given. A server with another file is not known to it. |
| **A saga and a prune cannot miss each other.** A step takes a run by its ID or its key in the transaction that reads the run, under the lock of its key. A prune holds the same locks before it reads the sagas. So the run stays, or the saga hears that it is gone. | `tx.TestSagaAfterThePruneHasLooked`, `…PruneAfterTheSagaHasLooked` | both databases and both orders, with a pause inside of the transaction: commit, attach, a step with a key, a new saga | A run whose key is in use at that moment stays until the next prune. Callbacks and shadow sessions need no lock of their own: a run that is over takes no new callback, which is checked under its row lock, and a new session is younger than every run that could be pruned. |
| **Only what is anchored is pruned.** The bundle is read back from the disk, verified, and compared with the anchor log and with the rows. | `archive.TestPruneNeedsTheAnchor`, `…ExportAndPrune`, `store.TestPruneRequestIsChecked`, `proof.TestEpochBundle` | both databases, real files | Whether the file is kept afterwards is up to the operator. |
| **`seigo verify` checks a bundle without a server.** A changed run, event, hash, root, signature or order is refused. | `proof.TestEpochBundle`, `cmd/seigo.TestExportVerifyPrune` | the real program | Which runs are not in a bundle does not show. |
| **The log goes on after a prune**: epochs, the check of the anchor at a start, and audit sinks. A prune that stops in the middle can be started again. | `store.TestLogGoesOnAfterPrune`, `…PruneGoesOnAfterAFailure`, `…EpochsOfAnotherHistory` | both databases, the last on SQLite | |
| **Health says that the disk gets full before writes fail.** | `server.TestHealthSaysThatTheDiskGetsFull`, `…TheDiskIsWatched`, `diskspace.TestSpaceIsThatOfDf`, `cmd/seigo.TestServeShowsWhatNeedsAnOperator` | numbers given by the test, and the real disk of macOS compared with `df` | No disk was filled. The check on Linux was compiled and not run. Quotas and the disk of a PostgreSQL server are not seen. |
| **Each alert that is not delivered is logged and counted**, without its URL. | `alert.TestEveryLostAlertIsLoggedAndCounted`, `…FlushSaysWhatItGivesUp`, `notify.TestDrainReportsWhatIsNotDelivered`, `…FailuresAreErrors`, `cmd/seigo.TestAnchorFailuresAreErrors`, `server.TestANotificationThatCannotBeQueuedIsCounted`, `cmd/seigo.TestServeShowsWhatNeedsAnOperator` | real HTTP, and the real program with an anchor that does not answer | An alert whose process is killed before it is sent leaves no trace. One that a process gives up at its end counts as dropped, also if it arrives after all. |
| **The number and the age of unknown outcomes are exposed.** | `store.TestOldestUncertain`, `server.TestOldestUncertainIsExposed` | both databases, and real scrapes | The age counts from the last change of the run. |
| **A target that applies a write and then fails gets it once, and no run says `FAILED` for it.** Errors of six kinds, a redirect, and answers that are malformed, binary, empty or cut off. | `sim.TestTargetsThatFailAfterTheEffect`, `…TargetFailuresReplay` | DST, 500 seeds; SQLite | The control `sim.TestAFalsePromiseOfAtomicErrorsIsSeen`: with `atomic_errors` declared for such a target, runs say `FAILED` falsely. That is the assumption behind the setting. |
| **A probe that says the opposite of the truth causes no second write**, as long as `allow_timed_absent_retry` is off. | `sim.TestProbesThatAreFalse` | DST, 500 seeds; SQLite | The record can be wrong then. With the setting on, a false probe does cause a second write, and the test shows it. |
| **A server that is killed in the middle of a send writes once, and says what it knows.** `SIGKILL` in the middle of the request, after the effect, and in the middle of the answer. The run is `UNCERTAIN` afterwards. It is sent again only to a target that knows the key. | `cmd/seigo.TestKillInTheMiddleOfASend` | the real program and a real socket, on SQLite and PostgreSQL | One call at a time, on one machine. |

There is no new model of this section: `spec/` did not change. That a run is never pruned while a rule still counts it is tested, and not checked with TLC.

67 mutants were added for these properties, and 2 from before were adapted. 3 of the new ones need `SEIGO_TEST_PG_DSN`.
For this section all new mutants and those of the source files that changed were run, and all are killed: 243 before the review, and 66 after it, which are the new ones and those of the files that the review changed. The first run found gaps: four mutants survived. Three
showed cases that the new tests lacked. The fourth was older: the filters of `GET /v1/runs` had replaced the function that `server.TestBusyTenantDoesNotHideAnothersRuns`
was guarding, so its mutant survived since then without notice. It has `store.TestTenantRunsAreCountedAlone` now. The others were not run again, and one of them could have the same fault.

The review found that on PostgreSQL a prune could delete the run of a step that a saga committed at the same moment, because the two held different locks. The tests before it looked at one after the other only.

`make fuzz` has a target more, `FuzzEpochBundle`: whatever verifies says the same as the bundle that was signed.

### 2.4.4 P2 safe-by-default hardening (Issue #68)

| Claim | Test | Real or mocked | Limits |
| :--- | :--- | :--- | :--- |
| **Oversize (>4 MiB) or mid-stream truncated 2xx REST responses settle as `REPORTED_SUCCESS` with `truncated: true`.** Replays preserve upstream `Content-Type`. | `server.TestTruncated2xxResponseSettlesReported`, `server.TestReplayPreservesUpstreamContentType` | real HTTP, SQLite | MCP 2xx responses that truncate stay `UNCERTAIN` because JSON-RPC errors live in the body. |
| **PostgreSQL index migrations and v15 backfill do not block live writes.** | `store.TestMigrationWaitsForAnotherOne`, `store.TestMigrationCommitsWithItsVersion` | real PostgreSQL and SQLite | Verified on single-node PostgreSQL; large-table load timing depends on host I/O. |
| **Startup refuses unsafe state dirs, missing `--authority-checkpoint` on non-loopback listeners, and plaintext `http://` secret brokering to non-loopback hosts.** | `cmd/seigo.TestCheckStateDirRefusesUnsafeBoundaries`, `cmd/seigo.TestRequireAuthorityCheckpointInProduction`, `statedir.TestResolveStateDirOutsideWorkspaceAndGit`, `broker.TestBrokerRefusesNonLoopbackPlaintextHTTP` | real filesystem and config validation | Explicit `--unsafe-*` flags override the startup checks for local testing. The checks read owners and modes, not ACLs, and only at the start. |
| **Approval holds expire after 24 hours by default when `total_deadline` is unset.** | `server.TestApprovalHoldExpiresByDefaultWhenTotalDeadlineUnset` | fake clock, SQLite | |
| **Proxy `GET`/`HEAD`/`OPTIONS` honor `read_only_routes` and do not bypass policy or approval unconditionally.** `/v1/events` subscribers and webhook alert goroutines are capped. | `server.TestProxyReadRouteAllowlist`, `server.TestEventStreamSubscriberCap`, `alert.TestAlertMaxInFlightCap` | real HTTP, SQLite | |
| **Fence tokens (`ft2.`) are Ed25519-signed and verified across Go, Python, and TypeScript SDKs.** | `sdk/go.TestSignedFenceTokenVectorsAndMiddleware`, `sdk/python/test_fence.py`, `sdk/ts/test_fence.mjs` | shared `protocol/vectors/fence_signed.json` | Targets must pass the server public key to reject unsigned `ft1.` tokens. |
| **Shadow strict mode fails closed on unlabelled databases unless `allow_unmasked: true` is set, and raw `pg_dump` files are removed immediately after restore.** All copies of a session have the rows of one moment. | `shadow.TestShadowStrictMaskingFailsClosed`, `…DumpBranchesPostgresStableBaselineAndImmediateDumpCleanup`, `…SessionBasePostgres` | real PostgreSQL 14, `pg_dump` and `pg_restore` | Without `masking`, the closed source database of the session holds raw rows on production's server until the session ends. |
| **All CI workflow actions and container images are pinned by SHA or digest, and builds are reproducible.** | `conformance.TestWorkflowsAndContainersArePinned`, `make repro-check` | real workflows, Dockerfile, docker-compose.yml, real Go builds | |

25 mutants were added for these properties. The suite then had 1,523 mutants, of which 4 need Go 1.27. All 25 new mutants were run and killed. Seven of them need `SEIGO_SHADOW_PG_DSN`.

### 2.45 Agent skill, answers for programs, and shrunk failures (Issue #69)

| Claim | Test | Real or mocked | Limits |
| :--- | :--- | :--- | :--- |
| **The commands of `SKILL.md` work.** The test follows one scenario and runs every block at least once, not in the order of the page: it repeats a call after its answer is lost, and verifies the record of a local command after its probe settled it. A lost answer and a broken command are settled by their probes without a person, and the API and the file of the test each have one write. The table of exit codes has the pairs that `seigo reconcile --auto` gives. | `cmd/seigo.TestSkillWorks`, `…TestSkillNamesWhatExists`, `…TestPrimaryCommandsSpeakJSON` | the real program, server and demo; an HTTP API of the test that breaks the connection after the write | The installer is not run, because the program is there already (`…TestInstallScript` runs it with a server of the test). The MCP target of the page is connected and not called. No language model read the page. |
| **Each primary command answers `--json` with one value**, also for an error and a wrong flag, and ends with the same exit code as without it. | `cmd/seigo.TestPrimaryCommandsSpeakJSON`, `…TestUpSpeaksJSON`, `…TestWantsJSON`, `…TestEveryCodeIsDocumented`, `…TestProblemOfAServer` | the real program | `seigo up --demo --json` is part of `TestSkillWorks`. The answers of a server to `approve`, `deny` and `verify <session>` are tested as text (`…TestChangeCommandsOnAServer`), and only their errors as JSON. |
| **No primary command waits for input without a terminal.** | `cmd/seigo.TestPrimaryCommandsSpeakJSON`, `…TestJSONNeverAsks` | the real program with a pipe on standard input that stays open and silent | The other commands were read for uses of standard input. `seigo mcp`, `proxy`, `wrap` and `connect --stdio` read it by design. |
| **A recorded schedule is the whole run.** It gives the same violations and the same number of effects without the seed's random numbers. | `sim.TestScheduleReplaysARun`, `…TestScheduleText`, `…TestReplayCommand` | DST; four mixes of faults, of which several fail on purpose | The IDs of steps and runs are compared, and not the signed events: their hash depends on a key that each process makes. |
| **The shrinker finds a small schedule, and the same one each time.** A kernel with a deliberate bug fails after 60 steps with 5 faults. One step with one fault is left, no part of which can go. The real kernel passes it. | `sim.TestShrinkFindsTheSmallestSchedule`, `…KeepsTheKindOfFailure`, `…TakesOutFaults`, `…TestSimulationShrinksToOneSchedule`, `…TestMultiAgentShrinksToItsFirstSteps` | DST, with a deliberate bug for each of the three simulations | Minimal means that no single part can be taken out. A smaller schedule of another form can exist. A run of several agents is only cut at its end. |
| **The printed command replays the failure.** | `seigo-sim.TestPrintedCommandReplaysTheFailure` | the function behind the command, with the arguments that it printed | A replay takes less than a second once `seigo-sim` is built. The first `go run` builds it. |
| **`make check-fast` sees what changed**: edits, new files, deleted ones, and commits of the branch. It fails if a package that did not change imports a deleted one. It runs on a clean tree too. | `testrun.TestCheckFastOnACleanTree`, `…OnADirtyTree`, `…SeesTheUsersOfADeletedPackage`, `…LeavesOutSlowTests` | real `git` and `go` in a small module | It leaves out tests that take half a second or more by `testdata/timings.json`, packages that only use a changed one, and the race detector. It names changed tests that it left out. |

The trace of `RunDST` did not change: for 48 runs of 12 seeds with four mixes of faults, the faults, steps, answers and states are the same as on `adf7487`.

33 mutants were added for these properties, and 2 from before were adapted. The suite has 1,556 mutants, of which 4 need Go 1.27. All mutants of the files that changed, and of
the packages whose tests changed, were run: 104, and all are killed. The others were not run again.

### 2.46 seigo-once, one table in the application's PostgreSQL (Issue #76)

| Claim | Test in `packages/once/test` | Real or mocked | Limits |
| :--- | :--- | :--- | :--- |
| **A process that is killed does not make the next one send again.** It is killed after the claim, in `do` before the send, after the send without an answer, and with the answer before the save. 24 more are killed at other times. | `once.test.mjs`: "a process that is killed" | real processes with `SIGKILL`, real PostgreSQL, an HTTP target of the test that counts writes | The server of PostgreSQL is not killed. A target that gets the request late is a `find` that first says no and then yes. |
| **Of 20 callers with one key, one sends.** The others get its result, or `InFlightError`. | "20 callers with one key send once", "20 callers of an unknown write do not send, and agree" | 10 connections from one process | Callers in several processes are only in the crash tests. |
| **A `find` that sees nothing keeps the write unknown**, and so does one that throws or answers something else. | "find that sees nothing, throws, or answers something else keeps it unknown" | real PostgreSQL | `find` itself is not checked. One that says yes falsely settles the write. |
| **An older decision does not replace a newer state.** | "are not settled by a decision about an older send", "an answer of find about an older send", "what find saw first stays, and what a person decided too", "of two people who settle one write, one is refused" | real PostgreSQL | |
| **Nothing is sent before the intent is committed.** In an open transaction `once` refuses. | "commits the intent before do runs", "nothing is sent in an open transaction", "a client that wraps each statement in a transaction for row security works" | real PostgreSQL with row security | With `synchronous_commit = off`, or after a failover that loses commits, the intent can be lost. |
| **The types fit the code and its users.** | `npm run check` (`tsc --strict`, TypeScript 5.9.3) | `types.mts` has the shapes of `pg` and `postgres.js` | TypeScript refuses results that JSON changes, such as a `Date`. It cannot see `NaN`, or what is behind `any`. |
| **The package has under 600 lines of code and installs alone.** | `package.test.mjs` | `npm pack`, `npm install --offline` of the archive | Not published. |
| **Without the package a lost answer makes two mails, and with it one.** The commands of the README show both. | "the commands of the repository's README show the lost reply, before and after" | the demo in a process of its own, real PostgreSQL, the client of the tests in place of `pg`, a mail API on the same machine | The API of the demo behaves like `sendMail` of Microsoft Graph in three ways: it answers 202, it knows no key, and a sent mail can be found. No real mail service was called. Its Sent Items are up to date at once. |

CI runs all of this on PostgreSQL 18 with Node.js 22. By hand it ran on PostgreSQL 14 with Node.js 20, and there also with `pg` 8.23.1, `postgres` 4.4.0, Drizzle and Prisma 6.
The package has no mutants in the suite. Instead, 33 deliberate bugs were put into `index.mjs` by hand, one at a time, and the tests find each of them. The first run missed one, a `find` about an
older send that settles a newer one, and "an answer of find about an older send" was added for it.

## 3. Integration evidence

**None was produced in this stage.** That covers live provider contract
tests, host sleep/restart/restore, real Mac-to-broker and Linux-worker
requests, and hardware attestation challenges. The adapters of §2.14 were not
run against Temporal, Restate, vLLM or SGLang.

## 4. Operational evidence

**None from a deployment.** The runbooks in [operations.md](../operations.md) are
run as tests, with the real program and real `sqlite3`, `pg_dump` and
`pg_restore` (§2.16). Those are drills on small databases on one machine. Not
produced: a drill on a deployment, revocation-freshness expiry there, incident
diagnostics, and upgrade or rollback replay checks.

## 5. Simulator blind spots

The DST environment (`internal/dst`, `internal/sim`) does not represent:

1. **Physical storage faults.** Bit flips, torn pages, misdirected writes and
   full disks are absent from DST, which models storage faults only at the
   `store.Backend` call boundary. Real-file tests cover them (§2.1).
2. **Lying fsync and power loss**, including the loss of acknowledged writes.
   No test covers this.
3. **PostgreSQL.** DST runs SQLite only. Failover, replica lag, PgBouncer and
   advisory-lock session loss are outside it. The leader-lease and
   concurrency suites cover parts of this against a real single node.
4. **True parallelism.** The DST scheduler serializes goroutines it controls.
   Races in code it does not drive (`net/http` internals, the SQLite driver)
   are covered only by `-race` on real-concurrency tests.
5. **Clock fidelity.** The kernel took an injected clock in some places and
   the wall clock in others. The heal phase found this in `Sweep`, which is
   now fixed. Other wall-clock uses (TLS, HTTP client timeouts, SQLite
   `busy_timeout`) remain outside simulated time.
6. **The network beyond the target model.** DST models drop, timeout, 5xx and
   delayed delivery to one in-process target, and errors, redirects and unreadable
   answers after the effect (§2.43). Answers to a probe pack are spoiled too (§2.34). It does not model DNS, TLS,
   redirects to other origins, or slow-loris behaviour.
7. **Stale-read and dedupe-expiry faults.** The injector can make these
   decisions, but `RunDST` does not route its probes through them. Probes that
   are false at random are simulated (§2.43), and a replica that lags is not.
8. **Subprocess and shell actions.** RunDST drives only proxy targets.
9. **Admission atomicity below the store boundary.** The run row and its
   first signed event now commit in one transaction (§2.7), and the oracle
   requires it. DST models that transaction as one operation; it cannot
   split it.
10. **Before T15, the retry path was never simulated.** Duplicate submits
    used a different payload, so every one was a 422 mismatch. This is fixed:
    the harness now resends the original payload.
