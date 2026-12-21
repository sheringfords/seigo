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

| Claim | Evidence | Status |
|---|---|---|
| Run state machine safety (`spec/SeigoKernel.tla`) | TLC over `spec/SeigoKernel.cfg` | **Not produced in this stage.** No TLC is installed on the build host. No model-checking result is claimed. |
| Go transition table equals the TLA+ relation | `store.TestTransitionTableMatchesTLASpec` | This is an implementation check of text agreement, not model checking. |

No claim of the form "TLA-proven" is made. Before any is made, a TLC run must
be recorded with the spec digest, the bounded constants, the explored state
count and at least one negative control (a deliberately broken spec that TLC
rejects).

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

### 2.3 Linearizability of the admission objects

The checker is `internal/linearize`, an in-repo Wing–Gong–Lowe search over a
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

`protocol/vectors/v1/profile.json` (`seigo.profile.v1`) holds 42 positive and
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

**Case-fold rule.** Fold ASCII A–Z to lowercase, map U+212A to `k` and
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
(`server.TestDerivedKeys_*`). **Remaining gap:** the stdio `seigo proxy` still
keys with `identity.ForMCPTool(scope, …)`.

### 2.5 Mutation suite

`SEIGO_MUTATION=1 go test ./internal/conformance` compiles each mutant with
`go test -overlay` and never modifies the working tree. For each mutant it:

- checks that the guard text occurs exactly once;
- runs the oracle test unmutated, which must run and pass;
- runs it mutated, which must fail.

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

The shell-action mutant now removes the refusal that runs before an approval
token is consumed. A mutant that does not compile is reported as an error,
not as a survivor.

Removing only the iat check from DPoP verification is an *equivalent* mutant.
The replay cache independently refuses an entry whose expiry has passed, and
that expiry is the same boundary. The suite therefore removes both guards.

### 2.6 Scope limits stated for 1.0

These are product-scope limits, not test gaps. Library-level tests exist, but
the behaviour is **not** claimed for the HTTP product at 1.0.

- **Memory epoch and origin isolation (T12) is library-level only.**
  `memory.Retrieve` enforces tenant, reader, epoch, origin and derivation
  eligibility before ranking, and `memory.TestT12_*` proves it. The product
  does not use it yet:
  - the HTTP memory route (`/v1/memory/*`) calls `Query`, not `Retrieve`, so
    epoch and origin eligibility are not applied over HTTP;
  - runs do not record `_seigo_epoch`, so step evidence cannot be tied to
    the epoch in which it was admitted;
  - the abandonment coordinator (`internal/epoch/abandon.go`) is not wired
    into any route or the maintenance sweep.

  The business-intent guard on REST admission (`Seigo-Business-Intent`) *is*
  wired, and `server.TestT12_BusinessIntentBlocksReplannedRefundOnRESTRoute`
  covers it.
- **IFC envelopes (T10) are library-level only.** `ifc/tree.go` and
  `ifc/flow.go` are not wired into the HTTP IFC sink guard.
- **The Speculator (T13) is not wired to any route.** It is disabled by
  default. The route-level T13 test shows only that hints never change
  admission and that the passthrough read cache is scoped.
- **Shell actions are not sandboxed.** HTTP approve/probe of configured
  shell actions is off by default (`--allow-shell-actions`). When it is
  enabled, commands run as the server's OS user and can read any file that
  user can read, including file-provider secrets. There is no credential
  isolation for shell actions.
- **Tenancy is bound to authentication.** The tenant comes from
  `principal_tenants` in `seigo.yaml`, keyed by token label or namespaced
  workload ID. `X-Seigo-Tenant-Id` is only an assertion: a mismatch returns
  `403 tenant-mismatch`. With no authentication configured, every request is
  in the `default` tenant. Operators are scoped to their bound tenant for
  runs (§2.7); `global_operators` is the explicit cross-tenant role.
  `/v1/tx`, `/v1/quarantine`, leases, epochs, concurrency, IFC and memory
  routes are still global to operators.

### 2.7 Phase A guards (v0.8)

| Guard | Tests | Evidence class | Gaps |
|---|---|---|---|
| MCP method allowlist (exact, case-sensitive; fail closed) | `proxy.TestStdioProxy_MethodAllowlist*`, `server.TestHTTPMCP_MethodAllowlist*`, `protocol.TestMCPMethodAllowlistExactAndFailClosed`, `protocol.TestCheckExactEnvelopeMembers`; v0.7.1 tests ported unchanged | implementation (real `proxy.Serve` and HTTP handler, recording downstream) | Messages the downstream server sends to the client are not filtered. Unlisted notifications (including `notifications/cancelled`) are dropped unless opted in. |
| Run row and first signed event in one transaction | `store.TestAtomicAdmissionSQLite`, `store.TestAtomicAdmissionPostgres` (trigger makes the event insert fail inside the transaction), `store.TestAtomicAdmission_SIGKILLLeavesNoRunWithoutEvidence` (real SIGKILL), `dst.TestAtomicAdmission_*`, tightened DST oracle | implementation (SQLite, PostgreSQL 14, real process kill); the DST kill is a model at whole-operation granularity | Power loss and fsync lies are not covered. The DST model cannot split the transaction; atomicity itself is shown by the trigger and SIGKILL tests. |
| Derived keys via `CanonicalKey`, legacy fallback | `server.TestDerivedKeys_CanonicalAndLegacyFallback`, `server.TestDerivedKeys_LookupErrorFailsClosed`; REST- and MCP-shaped vectors in Go, Python and Node | implementation + cross-language vectors | The stdio proxy still uses `ForMCPTool`. With auth off, the principal in the key is `local-unauthenticated`. |
| Signed one-shot approval tokens | `server.TestApprovalToken_OneShotBoundToRunApproverAndIncarnation` | implementation (real Ed25519, transactional KV consume) | The token is signed by the server key: it proves the server issued it to the authenticated approver, not that the approver signed it. Consumed jtis are never garbage-collected. |
| Tenant-scoped operator RBAC | `server.TestOperatorRBAC_TenantScopedByDefaultGlobalByOptIn`, `server.TestOperatorRBAC_EventStreamIsTenantScoped` | implementation | The list is filtered after the 100-run page, so a tenant can see fewer than 100 runs while older ones exist. Saga, quarantine, lease, epoch, concurrency, IFC and memory routes are not tenant-scoped. |
| Witness conflict escalation | `reconcile.TestWitnesses_*`, `server.TestWitnessConflict_ProbeKeepsRunUncertain` | implementation (real HTTP probes) | Witnesses run one after another with the same per-probe timeout. Live provider witnesses are not tested. |
| `seigo policy test` | `cmd/seigo.TestPolicyTestCLI_*` | implementation | Only content rules are evaluated (no circuit breaker or rate limit). Variants come from a fixed catalogue, not a search. |

## 3. Integration evidence

**None was produced in this stage.** That covers live provider contract
tests, host sleep/restart/restore, real Mac-to-broker and Linux-worker
requests, and hardware attestation challenges. No vLLM or SGLang adapter
exists; the T13 tests use a synthetic engine.

## 4. Operational evidence

**Not produced in this stage.** That covers backup restoration drills,
trust-root rotation runbooks, revocation-freshness expiry in a deployment,
incident diagnostics, and upgrade or rollback replay checks. Two related
implementation tests exist (`lease.TestDPoPDurableReplayAndDeviceRotation`
and the keyring receipt tests), but they are not operational evidence.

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
   delayed delivery to one in-process target. It does not model DNS, TLS,
   redirects to other origins, partial responses, or slow-loris behaviour.
7. **Stale-read and dedupe-expiry faults.** The injector can make these
   decisions, but `RunDST` does not route its probes through them, so
   reconciliation against a stale replica is not simulated.
8. **Subprocess and shell actions.** RunDST drives only proxy targets.
9. **Admission is not atomic with its signed event.** A crash between
   `CreateRunIfNotExists` and the first `AppendEvent` leaves a run with no
   audit record. The oracle tolerates this only for runs that were never
   dispatched, and reports it as a finding.
10. **Before T15, the retry path was never simulated.** Duplicate submits
    used a different payload, so every one was a 422 mismatch. This is fixed:
    the harness now resends the original payload.
