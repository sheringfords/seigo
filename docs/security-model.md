# Security model

Two views of the kernel that help when you review it, change it, or decide what
may run on another machine: which checks need Seigo's store, and which part
answers for safety. RFC-003 §2 lists the adversaries; the
[evidence](conformance/evidence-v1.0.md) says what is tested and what is not.

## Who is trusted with what (Simplex)

A Simplex architecture lets a controller that nobody has verified run a plant,
because a small verified one stands beside it and takes over before the plant
leaves the region from which it can be brought back.

| Role | In Seigo |
|---|---|
| Untrusted controller | The agent and its model, harness, sandbox and remote host. It may propose anything. |
| Safety controller | The kernel in `seigo serve`: state machine, policy, fencing, reconciliation, compensation. No model is called in it. |
| Decision module | Admission and approval, before every dispatch |
| Safe region | Policy, information-flow labels, leases, epochs and resource frontiers |
| The plant | The target system. Seigo sees what it answers, and what a probe reads. |

What follows from it:

- **The switch comes before the point of no return.** An effect that cannot be
  undone (`pivot`) always needs an operator (`config.RulesFor`), whatever the
  policy or a classifier says. A `compensatable` action must name its inverse
  and a way to look at the outcome.
- **When the state is unknown, the safe action is to stop.** A run without a known
  outcome is `UNCERTAIN`: it is probed or handed to a person. Only effects that
  the operator declared `idempotent` are sent again without that, under the same
  key.
- **Advice can only restrict.** The optional risk classifier is part of the
  untrusted side. `guard.tighten` takes the stricter of two decisions, and an
  unreadable one counts as the strictest. A classifier that lies can stop work
  and cannot let anything through.
- **A caller's own names can only narrow.** `X-Seigo-Resource-Key` picks a lock, and
  a tenant or workload header is an assertion that must match. What a lease allows
  is judged by the resource that Seigo reads from the call.
- **An unclassified effect is the operator's responsibility.** Without `effect:`
  on a target or tool, Seigo does not know that a call is irreversible.

This is a way to describe the design and not a proof. The proof obligations are
the invariants in [`spec/`](../spec) and the tests.

## Which checks need the store (CALM)

A check can be made anywhere, without asking anyone, only if it is *monotone*:
once true, nothing learned later makes it false. A signature is like that. "Not
revoked" and "not yet used" are not: a machine that is cut off, restored from a
snapshot or cloned would still say yes.

So every check in the second table goes to Seigo's store, and no component may
answer it from a cache, a token or its own memory. Where the check also uses
something up, it reads and writes in one transaction. **A change that moves one
of them out of the store is a security bug.**

### Can be verified offline

| Check | Where | What it does not say |
|---|---|---|
| Signature of a lease, with its scope, caveats and ancestors | `lease.VerifyOffline` | Whether it is revoked or has calls left. Expiry is judged by the reader's clock. |
| Signed run evidence and receipts | `proof.VerifyBundleWithKeys`, `protocol.VerifyReceiptWithKeys` | Whether more happened afterwards |
| [Execution witness](witness-v1.md) | `witness.Verify`, `tools/execution-witness-verify.mjs` | Whether you should trust the key: that is your pin. Whether another witness was withheld |
| Merkle epoch roots | `proof.VerifyEpochRootChain` | Whether the tail is cut, unless you hold a later head |
| Shadow witness, receipt and evidence bundle | `shadow.Witness.Verify`, `shadow.Receipt.Verify`, `evidence.Requirement.Verify` | Whether production still is what was tested. A bundle's age is judged by the reader's clock. |
| Joining labels: data only gains them | `ifc.LabelSet.Join` | Whether you know all labels: a stale set is too small. Enforcement reads the store. |

### Needs the store

| Check | Why it is not monotone | What puts it in order |
|---|---|---|
| One run per idempotency key | uniqueness | unique key, `CreateRunWithEventIfNotExists` |
| One dispatch at a time | uniqueness | compare-and-swap of state and generation, `ClaimDispatchLease` |
| Lease not revoked, not expired, calls left | a revocation arrives; a counter runs out | `ConsumeLeaseCall` charges the lease and all its ancestors in one transaction |
| Approval token used once | uniqueness | `consumeApprovalToken` (`UpdateKV`) |
| Epoch not abandoned | an abandonment arrives | `epoch.Coordinator.AdmitEgress`, in the write that an abandonment also needs |
| Resource not behind its frontier | the frontier moves | conditional write, `ClaimResourceFrontier` |
| No child scope restricts the principal | scopes end | `ifc.ScopeManager.ActivePrincipalLabels` reads the live record. A scope leaves it only after its labels are on the parent |
| Bits left for child scopes | a counter runs out | `ifc.ScopeManager.Fork` charges in the write that registers the scope |
| One saga step per run | uniqueness | `tx.Coordinator.bindRun` (`UpdateKV`) |
| Rate limit | a counter runs out | `policy.EvaluateAt` (`UpdateKV`) |
| Circuit breaker on `UNCERTAIN` runs | a count goes up and down | `ClaimDispatchLease` counts in the write that starts the call, and calls in flight count too. `policy.EvaluateAt` only counts, to refuse early. |
| One promotion per session | uniqueness | `shadow.Manager.claim`, and again where it lands: a lock and a marker in the database, compare-and-swap of the branch, idempotency keys |
| One sender per webhook | uniqueness | `ClaimDueWebhookOutbox` gives a row to one sweeper for 45 seconds. Delivery is at least once: a receiver tells a repeat by the event ID |
| Verifier is the enrolled incarnation | it is replaced or revoked | `checkWorker`, at order, answer and promotion |
| Verifier has one history | a copy of it answers | `followChain` keeps the last link; `checkFork` at order and promotion |
| Required external evidence is there, and none has failed | a failure arrives | `checkEvidence`, again at promotion |

No budget is split into shares for offline use. A share on a machine can be
copied with the machine, and *k* clones would spend it *k* times. It is not
needed either: agents and verifiers hold no production credentials, so an
effect passes through Seigo, where the budget is.

### What is not promised

- Resource frontiers order the epochs of **one session**. Epoch numbers of two
  sessions say nothing about which came first, so writes of different sessions
  to one resource are not put into causal order.
- A store restored from an old backup forgets revocations, spent budgets and used
  tokens, and effects that came after it. Treat a restore as an incident:
  [Operations](operations.md) has the steps.
- Copies of `seigo serve` itself, each on its own copy of the store, are not
  detected. Replicas must share one PostgreSQL.
