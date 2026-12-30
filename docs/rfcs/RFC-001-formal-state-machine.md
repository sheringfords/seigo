# RFC-001: Formal State Machine of the Seigo Effect Kernel

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.6.0) |
| Spec | [`spec/SeigoKernel.tla`](../../spec/SeigoKernel.tla), [`spec/SeigoKernel.cfg`](../../spec/SeigoKernel.cfg) |
| Implementation | `internal/store/statemachine.go`, `internal/tx/statemachine.go`, CAS methods in `internal/store` (SQLite + PostgreSQL) |
| Depends on | none |
| Required by | RFC-002, RFC-005, RFC-006 |

## 1. Summary

Seigo's main guarantee is that an agent cannot repeat an effect when the first
attempt may already have worked. Before v0.6 this guarantee was spread across
`engine`, `server`, `proxy` and `tx`. Each transport issued its own
`UPDATE runs SET state = ... WHERE state = ...` statements. The code had no
single statement of which state jumps are legal.

This RFC:

1. Specifies the kernel as a TLA+ module (`SeigoKernel.tla`). The module covers
   the Run lifecycle, CAS transitions out of `PENDING`, monotonic dispatch-lease
   generations, rate-limit admission, and the compensation lifecycle.
2. Defines seven safety properties that every implementation must preserve:
   five named invariants and two supporting ones.
3. Makes the transition relation **executable**. `internal/store` refuses to
   persist any state jump outside `LegalTransitions`, and a Go test fails the
   build if the Go table drifts from the TLA+ text.

## 2. States

| State | Meaning | Terminal |
| :--- | :--- | :---: |
| `PENDING` | Run row created atomically for the idempotency key; gates not yet passed | |
| `RETRYABLE_CONFLICT` | Resource fence held by another run; the same key may be reclaimed later | |
| `AWAITING_APPROVAL` | Policy requires a human approval before dispatch | |
| `DISPATCHED` | A worker holds the dispatch lease `(owner, generation)` and may send the effect | |
| `UNCERTAIN` | The effect may or may not have happened. Blind replay is blocked | |
| `REPORTED_SUCCESS` | The target reported success | ✔ |
| `VERIFIED` (a.k.a. **CONFIRMED**) | The target reported success and an independent `verify_cmd` confirmed it | ✔ |
| `FAILED` | Denied, rate-limited, rejected, or a clean target failure (effect known not applied) | ✔ |
| `RECONCILED` | An authoritative probe or a human recorded a disposition for an `UNCERTAIN` run | ✔ |

The compensation lifecycle (`internal/tx`) is a product state machine attached
to each successful Run:

| Compensation state | Meaning |
| :--- | :--- |
| `NONE` | No compensation requested |
| `COMPENSATING` | Inverse action durably marked as in progress *before* execution |
| `COMPENSATION_UNCERTAIN` | The inverse action may or may not have happened. Replay is blocked until it is reconciled |
| `COMPENSATED` | The inverse action is confirmed (terminal) |

## 3. Transition relation

```
                      ┌──────────────┐  fence held   ┌────────────────────┐
           ┌─────────▶│   PENDING    │──────────────▶│ RETRYABLE_CONFLICT │
           │ CAS      └──────┬───────┘               └───┬─────────┬──────┘
    CreateRunIfNotExists     │ approval required         │         │
                             ▼                           │         │
                    ┌──────────────────┐◀────────────────┘         │
                    │ AWAITING_APPROVAL│                           │
                    └────────┬─────────┘                           │
          policy/rate deny   │ approve + all gates                 │ gates
       ┌─────────────────────┼─────────────────────────────────────┘
       ▼                     ▼
  ┌────────┐  clean   ┌────────────┐ success  ┌──────────────────┐
  │ FAILED │◀─────────│ DISPATCHED │─────────▶│ REPORTED_SUCCESS │
  └────────┘  failure │ (owner,gen)│─────────▶│ VERIFIED         │
                      └──────┬─────┘ verified └──────────────────┘
          timeout / crash /  │  ▲ CONFIRMED_ABSENT probe
          5xx / lease expiry ▼  │ (bounded, gen+1, gates re-checked)
                      ┌────────────┐ probe committed / human ┌────────────┐
                      │ UNCERTAIN  │────────────────────────▶│ RECONCILED │
                      └────────────┘                         └────────────┘
```

The relation as data (the block between `BEGIN-LEGAL-TRANSITIONS` and
`END-LEGAL-TRANSITIONS` in the spec):

| From | To |
| :--- | :--- |
| `PENDING` | `AWAITING_APPROVAL`, `RETRYABLE_CONFLICT`, `DISPATCHED`, `FAILED` |
| `RETRYABLE_CONFLICT` | `AWAITING_APPROVAL`, `DISPATCHED`, `FAILED` |
| `AWAITING_APPROVAL` | `DISPATCHED`, `FAILED` |
| `DISPATCHED` | `REPORTED_SUCCESS`, `VERIFIED`, `FAILED`, `UNCERTAIN` |
| `UNCERTAIN` | `DISPATCHED` (controlled retry), `RECONCILED` |
| terminal states | none |

No transition enters `PENDING`. A run is born there exactly once, through
`CreateRunIfNotExists`, which is atomic on the unique idempotency key.

## 4. Mechanisms the model captures

### 4.1 CAS out of `PENDING`

Every state change is `UPDATE … WHERE id = ? AND state = <from>`. Only the
caller whose CAS affects one row proceeds. Losers re-read the row and
deduplicate. The model's `CAS(r, from, to)` operator is the only way `state`
changes, and it also requires `<<from, to>> ∈ LegalTransitions`.

### 4.2 Dispatch lease generation fencing

`ClaimDispatchLease` and `ClaimAbsentRetryLease` atomically set
`state = DISPATCHED`, `dispatch_owner = w`, and
`dispatch_generation = dispatch_generation + 1`. `CompleteDispatchedRun` and
`RenewDispatchLease` match on `(state = DISPATCHED, owner, generation)`. A
crashed or paused worker ("zombie") keeps a stale generation, so every write it
attempts after recovery or a retry claim is fenced out (`ErrLeaseLost`). In the
model this is `held[w][r]` versus `gen[r]`.

A claim is good for one call. `UseDispatch` sets `dispatch_spent` to the generation right
before the call is sent, in one statement that also checks the owner, the generation,
the action, the input hash and the incarnation of the store. A generation that was spent is refused, in
the same process and after a restart. `internal/permit` is the only package that claims, and gives out a handle
that nobody else can make. If the use fails and nobody else can have sent the call, the run becomes
FAILED, or UNCERTAIN when an earlier generation was sent. The same holds when the process
ended before the use. In the model the use is `Send`, which sets `sent[r]` to `gen[r]`.

### 4.3 Rate-limit admission

`policy.EvaluateAt` counts runs in the configured window before admitting a new
one (`max_runs_per_window`). The model abstracts the window as a monotone
`admitted` set bounded by `RateLimit`. A run that is not admitted moves to
`FAILED` and is never dispatched.

### 4.4 Compensation safety

The compensator persists `COMPENSATING` together with an attempt ID *before* it
runs the inverse action. A timeout becomes `COMPENSATION_UNCERTAIN`. Resuming
(`COMPENSATION_UNCERTAIN → COMPENSATING`) is allowed only after the previous
attempt has been reconciled as absent. `EngineCompensator` refuses to rotate
attempt keys while any prior attempt is `UNCERTAIN`, `DISPATCHED`,
`AWAITING_APPROVAL` or `PENDING`.

An operator or a probe that calls a run absent, and a new attempt key for an
inverse, both wait until the request can no longer arrive: the longer of the
configured and the dispatched timeout, plus 5 seconds, after the last thing known
about the run (`engine.Quiescent`, `ErrNotQuiescent`; over HTTP with
`Retry-After`). Calling it `succeeded` does not wait. In the model this is `Quiet`:
nothing is in flight or late, and the effect has become visible. For an inverse it
is `~compLate`.

An error of the inverse counts as "not applied" only if the executor says so
(`ErrCompensationRejected`). Every other error leaves the step
`COMPENSATION_UNCERTAIN`.

### 4.5 Leases, clocks and pauses

A claim ends by the clock of the database, and a worker is slow, paused or has a clock of
its own. The model has no clock. `LeaseRunsOut` can happen at any time and to any claim, also
while its request is on the way, so it stands for each error of a clock and each pause.
Three things follow:

- `LeaseExpire` takes the run to `UNCERTAIN`, also while `inflight > 0`. The generation
  fences the worker out, and `Quiescent` still counts the request.
- `Send` needs a lease that has not run out (`SendsUnderALease`). The program checks
  this in the transaction that uses the claim, by the clock of the database. The process
  that sends renews the lease, and cancels its request when the last expiry passes
  without a renewal, by its monotonic clock.
- `ClaimUnused` takes a run whose claim ran out before it was used to `FAILED`, if no earlier
  generation was sent. Otherwise the run is `UNCERTAIN` (`FailedIsHarmless`).

`LateSuccess` settles an `UNCERTAIN` run at the same generation, when the target reported
success to the worker that lost its claim.

Expiry is a liveness signal and never evidence of absence. The quiescence window is
counted from the attempt timeout and not from the heartbeat timeout. No renewal and no
heartbeat extends a lease beyond `attempt_deadline_at`.

`ApprovalDeadlineExpire` takes a run from `AWAITING_APPROVAL` to `FAILED` at its total
deadline. Nothing was sent for it, so nothing is uncertain. A claim that came first wins,
because both are a CAS out of `AWAITING_APPROVAL`.

Two assumptions remain. There was an A1, that a lease outlives its request, and nothing
needs it any more. **A2:** a probe sees an effect after a bounded time, so a probe that
runs too early proves nothing. That time also covers a worker that is paused between the
use of its claim and the first byte. **A3:** a target that
dedupes forgets a key only after its stated retention, and Seigo repeats a call
without a probe only within that.

When A2 cannot be guaranteed (for example, a target that queues requests), the
target itself must check the fencing token or the `Idempotency-Key`. RFC-002
defines that boundary.

### 4.6 Errors of a target

`Reject` is an error that the target answers with. The effect may have happened all the
same, unless the run is in `AtomicRuns` (`atomic_errors` in `seigo.yaml`). Only for those
may the worker settle the run as `FAILED` (`ReportFailure`), and for a run of
`DedupeRuns` only at its first generation: the error says nothing about an attempt
before it. Every other error becomes `UNCERTAIN`.

### 4.7 Intents and keys

`Intents` are the effects that callers want. `Ask` gives each one a run: one of its own if
the intent has a key, and the `current` run for the intents of `Derived`, whose calls are all
equal. `ScopeEnds` is the end of the `effect_identity_window`. It needs a run that is over.
`Answer` tells the caller what became of its effect, or that its call is a duplicate.
`SeigoKernelIntent.cfg` has two intents without keys, `SeigoKernelIntentMixed.cfg` one of each
kind. The other configurations have no intents, and every run is wanted from the beginning.

The model has one name for equal calls, so it does not show occurrences, or that two
different calls get different keys.

## 5. Safety properties

| Property | TLA+ name | Statement |
| :--- | :--- | :--- |
| No double execution | `NoDoubleExecution` | `∀r: applied[r] ≤ 1`: the external target applies each Run's effect at most once |
| No policy bypass | `NoPolicyBypass` | Any run ever dispatched passed policy, rate-limit admission and, if required, approval |
| No unreconciled compensation replay | `NoUnreconciledCompensationReplay` | `∀r: compApplied[r] ≤ 1` |
| One run, one saga step | `StepRunInjective` | Two steps, of one saga or of two, never cite the same Run |
| No surplus compensation | `CompensationsLeqEffects` | `∀r`: the number of steps citing `r` whose compensation started is ≤ `applied[r]` |
| Monotonic lease ownership | `MonotonicLeaseOwnership`, `LeaseMonotonic` | Generations only grow. Each generation has a unique holder. The recorded owner holds the current generation |
| Sending under a lease | `SendsUnderALease` | A request leaves only under a lease that has not run out |
| A failure that hides nothing | `FailedIsHarmless` | A run that is `FAILED` has no effect at the target, and nothing of it can still arrive |
| An answer for one intent | `NoSilentReplay` | Of the intents that lead to one run, at most one gets its answer as its own. The others are told that they are duplicates |
| A key of one's own | `ExplicitKeyIsOwn` | An intent with a key of its own shares its run with no other |
| An open run is found | `OpenRunKeepsItsKey` | While a run without an own key is open, an equal call leads to it |
| Terminal immutability | `TerminalImmutability`, `TerminalStutters` | A terminal Run never changes state again |
| Rate-limit admission | `RateLimitAdmission` | `Cardinality(admitted) ≤ RateLimit` |
| Bounded retry | `BoundedRetry` | Controlled retries ≤ `MaxRetries` |
| A callback changes nothing | `CallbackNeverMutatesEffect` | However often a callback is sent, no run, gate or compensation changes and the target gets no request. Checked by TLC only (`SeigoKernelCallback.cfg`): the Go mirror has no callbacks |
| Compensated means undone | `CompensatedIsUndone` | A step is `COMPENSATED` only when its inverse was applied once and nothing of it can still arrive |

`OnlyLegalTransitions` is the action-level form of the transition table.

## 6. Making the spec executable

1. **Single transition table.** `internal/store/statemachine.go` exports
   `LegalRunTransitions`, `IsTerminal` and `ValidateRunTransition`. Every
   state-changing store method validates `(from, to)` *before* it issues SQL and
   fails closed with `ErrIllegalTransition`. This covers both the SQLite and the
   PostgreSQL backends:
   - `ClaimTransition`
   - `TransitionRunState`
   - `ClaimDispatchLease`
   - `CompleteDispatchedRun`
   - `Reconcile`
   - `AutoReconcile`
   - `ClaimAbsentRetryLease`
   - `UpdateRun`
2. **Terminal immutability in SQL.** `UpdateRun` (previously an unconditional
   overwrite) now reads the current state inside the same `BEGIN IMMEDIATE` (or
   `SELECT … FOR UPDATE`) transaction. It refuses to modify a terminal row or to
   make an illegal jump.
3. **Runtime invariant assertions.** `store.CheckRunInvariants` asserts
   structural invariants, for example:
   - `RECONCILED ⇒ disposition ∈ {succeeded, failed, rolled_back}`;
   - `DISPATCHED ⇒ owner or PID recorded`;
   - `retry_count ≤ MaxAbsentRetries`.

   Completion paths call it before they write.

   A state and the signed event that reports it are written in one transaction
   (`TransitionWithEvent`, `CompleteWithEvents`), so neither exists without the
   other.
4. **Saga table.** `internal/tx/statemachine.go` encodes the saga and step
   lifecycles. `Coordinator.mutateSaga` validates every saga-state and
   step-state change and refuses illegal mutations. One example of an illegal
   mutation is overwriting `COMPENSATION_UNCERTAIN` with `FAILED`.
   `CommitStep` first binds the Run to the step in `kv_state` namespace
   `saga_run_binding`, insert-if-absent, and refuses a Run that is bound to
   another step. `spec/SeigoSaga.tla` models whole sagas: the order of the steps,
   pivots, the repair of a region and inverses that arrive late.
5. **Drift detection.** `TestTransitionTableMatchesTLASpec` parses
   `LegalTransitions` and `CompTransitions` out of `SeigoKernel.tla`. It fails if
   the Go tables differ. `TestSagaTablesMatchTLASpec` does the same for `SeigoSaga.tla`.
6. **Refinement.** `internal/conformance/refine.go` maps the row of a run to the
   variables of the spec. The tests take every change that the database committed
   and name the action of `Next` that makes it. TLC checks those steps.
7. **Exhaustive model check in Go.** `TestKernelModelExhaustive` explores the
   same model as `SeigoKernel.cfg` with breadth-first search:
   2 runs, 2 workers, `MaxGen = 3`, `MaxRetries = 1`, and `RateLimit` set to 1
   and 2, with 1 saga step, or 2 with `SEIGO_MODEL_FULL=1`. It uses the *production* `ValidateRunTransition` as its CAS guard and
   asserts every invariant in §5 in every reachable state. This lets CI check
   the design without a JVM. TLC remains the reference checker for the `.tla`
   text.

## 7. Non-goals and limits

- **Liveness needs people.** Every run ends (`L1` to `L3` in the spec), and every
  compensation that was started (`L4`), but only if somebody looks at a run that no
  probe can settle. Without that an `UNCERTAIN` run stays `UNCERTAIN` by design,
  because Seigo prefers a stuck run to a duplicate effect. The spec states each
  condition in `Fairness`.
- **Honest operators.** A human `RECONCILED` disposition is modelled as an
  honest assertion. Ed25519-signed events make the assertion attributable. They
  do not make it true.
- **Single rate window.** The rate window is modelled as a single
  non-resetting window. Window rollover only adds admissions and cannot violate
  per-window safety.

## 8. References

- L. Lamport, *Specifying Systems* (TLA+), 2002.
- M. Kleppmann, "How to do distributed locking", 2016 (fencing tokens).
- H. Garcia-Molina, K. Salem, "Sagas", SIGMOD 1987.
- Jepsen analyses of lease-based systems (lease expiry versus paused processes).
