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
  policy or a classifier allows. What the policy refuses is refused, and nobody is asked. A `compensatable` action must name its inverse
  and a way to look at the outcome.
- **When the state is unknown, the safe action is to stop.** A run without a known
  outcome is `UNCERTAIN`: it is probed or handed to a person. Only effects that
  the operator declared `idempotent` are sent again without that, under the same
  key.
- **Advice can only restrict.** The optional risk classifier is part of the
  untrusted side. `guard.tighten` takes the stricter of two decisions, and an
  unreadable one counts as the strictest. A classifier that lies can stop work
  and cannot let anything through.
- **An unclassified effect is the operator's responsibility.** Without `effect:`
  on a target or tool, Seigo does not know that a call is irreversible.

This is a way to describe the design and not a proof. The proof obligations are
the invariants in [`spec/`](../spec) and the tests.

## The Extension Law

Anything that is added to Seigo from outside, by a user, an agent or another
program, may only tighten. A rule, a classifier, a probe, an adapter, a label or a
piece of evidence is joined with what the kernel already decided, and the stricter of
the two counts. The worst that a bad extension can do is to stop work.

| Extension | How it is joined |
|---|---|
| Risk classifier | `guard.tighten`: the stricter decision. No usable answer counts as approval required, or as a denial |
| `deny_if`, `require_approval_if`, rate and circuit limits | One match is enough to refuse or to hold |
| Labels that a caller or harness reports | Joined to the ones on record. None is removed, and an unregistered one is refused |
| Probe | "Absent" is no permission to send again. It allows one controlled retry of the same run, under the same key, only where the operator set `allow_timed_absent_retry`, only if the probe began after the time in which the first request can still arrive, and after every gate again. That time is an [assumption](provider-contracts.md#the-timing-assumption-of-a-retry-after-absent), not a proof. Without a clear answer the run stays `UNCERTAIN`. A `pivot` is never retried |
| External test evidence, a second witness | Each can stop a promotion. None replaces a check of Seigo |
| [Rules from interventions](shadow-rules.md) | Asked before the policy, on live calls and in shadow sessions. A match refuses, or in the mode `observe` is only counted. No answer of a rule lifts another check, and rules that cannot be read refuse |
| Agent hints, such as MCP tool annotations and speculation | Not a reason to allow. `--trust-tool-annotations` of `seigo proxy` is the operator's exception, off by default |

**Caller-chosen names may only narrow, never grant.** A name that arrives with a
request is a claim. `X-Seigo-Resource-Key` adds a lock. A `pivot` is always locked per
operation (`effect:<path or tool>`, without the query string), and the key is a second lock
beside that one, so two callers with two keys cannot send the same pivot at once. Keys that
start with `effect:` are refused. A tenant or workload header must
equal what authentication says, and `X-Seigo-IFC-Scope` adds the labels of that scope.
What a lease allows is judged by the resource and the amount that Seigo reads from the
call itself. A child scope's ceiling can only add to the labels that its parent has to
expect.

**Authority comes from an operator only**: from the configuration, the flags of `seigo
serve`, a lease, a budget grant or an approval. A lease that is derived from another one
is never wider (RFC-003). Agents cannot write any of these.

**Nothing is allowed by silence.** A write that no rule matches is refused. The operator's
`policy.default` can say `require_approval` or `allow` instead, and `require_approval: true` stands for
the former ([the table](config-v2.md#writes-that-no-rule-matches)). Reads by `GET` and the discovery of MCP tools are
outside of it: they need a token and a grant.

**`auto_approve_if` is the only rule that loosens a decision.** It lifts the approval or the refusal
that a target or action has by default, for calls that match. It is part of the
operator's configuration, and it is bounded:

- it is read after `deny_if`, the limits and `require_approval_if`, and overrides none
  of them;
- it cannot lift the approval of a `pivot`;
- a missing or unreadable value does not match, so the default stays;
- a risk classifier can still ask for approval afterwards.

Its parameters come from the call, so an agent can choose values that match. Write such
a rule only on values that limit the effect itself, such as `amount <= 50`, and combine it
with a rate limit or a lease budget. **Never let an agent write or change it**, and review
a change to it like a change of permissions.

**Grants and allowlists only narrow.** `agent_targets`, `agent_apps`, `allow_routes` and
`allow_tools`, which [version 2](config-v2.md) of `seigo.yaml` always sets, are read before the
policy and again before each dispatch. What is not listed is refused, and nothing in them lifts
another check.

Other settings, such as `effect: idempotent`, tools declared read-only and the `--allow-*`
flags, state a fact about a target or switch on a feature. They too belong to the
operator, and a false one is as dangerous.

A change to Seigo that adds a second rule that loosens, or that lets an extension or a
caller's name turn a refusal into a permission, is a security bug.

## Studio

`seigo studio` is a process between an operator's browser and the server. It adds no authority: the
server checks the operator's token and role for every decision, and an app's stewards for a
promotion. What Studio has to prevent is that something else uses that token.

| Threat | What stops it |
|---|---|
| Another site, or a page on another local port, sends a decision | The page sends its session in a header that only its own origin holds. There is no cookie. `Origin` and `Host` must match exactly, and `Sec-Fetch-Site` must be `same-origin` |
| A name that is rebound to 127.0.0.1 | `Host` must be the literal loopback address and port |
| Text that an agent wrote runs in the page | Everything is inserted as text, and the content security policy allows only Studio's own script |
| The candidate changes between the look and the click | The page names the witness that it showed, and the server refuses to promote another one. It starts no promotion that names none, whoever asks |
| A session token is copied from the browser | Signing out ends it. The access code stays valid until Studio ends, so restart Studio if the code was seen |
| A route that Studio does not know | It forwards seven decisions and four reads, and builds each request itself |

A program that runs as the same user can read the terminal, the browser's storage or the token
itself. Studio does not protect against that. Run it on a machine where no agent has a shell.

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
| Two heads of one log | `proof.EpochHead.Verify`, `…Extends` with a consistency proof | Whether there is a third head that you were not shown |
| Shadow witness, receipt and evidence bundle | `shadow.Witness.Verify`, `shadow.Receipt.Verify`, `evidence.Requirement.Verify` | Whether production still is what was tested. A bundle's age is judged by the reader's clock. |
| Joining labels: data only gains them | `ifc.LabelSet.Join` | Whether you know all labels: a stale set is too small. Enforcement reads the store. |

### Needs the store

| Check | Why it is not monotone | What puts it in order |
|---|---|---|
| One run per idempotency key | uniqueness | unique key, `CreateRunWithEventIfNotExists` |
| One dispatch at a time | uniqueness | compare-and-swap of state and generation, `ClaimDispatchLease` |
| Lease not revoked, not expired, calls left | a revocation arrives; a counter runs out | `ConsumeLeaseCall` charges the lease and all its ancestors in one transaction |
| Approval token used once | uniqueness | `consumeApprovalToken` (`UpdateKV`) |
| Lease or approval token is of the incarnation in force | the server restarts or another one takes over | `authority.Authority.Life` reads the store, number and random part. `Start` and `Lead` begin a new incarnation |
| Request of a run can no longer arrive | time passes | `engine.Quiescent`, before a run is settled as not applied and before a new compensation key |
| No open run behind a saga that is undone | a run starts or ends | `tx.Coordinator` reads the runs of all open steps first. Not in one transaction: see below |
| Credential of a child scope | the scope ends | `ifc.ScopeManager.ByToken` |
| Epoch not abandoned | an abandonment arrives | `epoch.Coordinator.AdmitEgress`, in the write that an abandonment also needs |
| Resource not behind its frontier | the frontier moves | conditional write, `ClaimResourceFrontier` |
| No child scope restricts the principal | scopes end | `ifc.ScopeManager.ActivePrincipalLabels` reads the live record. A scope leaves it only after its labels are on the parent |
| Bits left for child scopes | a counter runs out | `ifc.ScopeManager.Fork` charges in the write that registers the scope |
| One saga step per run | uniqueness | `tx.Coordinator.bindRun` (`UpdateKV`) |
| Rate limit | a counter runs out | `ReserveRate` takes a row for the call while it holds the row of the limit |
| Circuit breaker on `UNCERTAIN` runs | a count goes up and down | `ClaimDispatchLease` reads the counter rows in the write that starts the call, and calls in flight count too. `policy.EvaluateAt` only counts, to refuse early. |
| One promotion per session | uniqueness | `shadow.Manager.claim`, and again where it lands: a lock and a marker in the database, compare-and-swap of the branch, idempotency keys |
| One sender per webhook | uniqueness | `ClaimDueWebhookOutbox` gives a row to one sweeper for 45 seconds. Delivery is at least once: a receiver tells a repeat by the event ID |
| Verifier is the enrolled incarnation | it is replaced or revoked | `checkWorker`, at order, answer and promotion |
| Verifier has one history | a copy of it answers | `followChain` keeps the last link; `checkFork` at order and promotion |
| Session has one history | somebody changes its events | the external verifier signs each head, `checkHistory` at promotion |
| Leader still leads | another server takes over | every write of the sweep reads the epoch in its transaction (`store.WithLeadership`) |
| Required external evidence is there, and none has failed | a failure arrives | `checkEvidence`, again at promotion |

No budget is split into shares for offline use. A share on a machine can be
copied with the machine, and *k* clones would spend it *k* times. It is not
needed either: agents and verifiers hold no production credentials, so an
effect passes through Seigo, where the budget is.

### What is not promised

- Crash safety is about processes that die (`SIGKILL`). Power loss, and a disk that
  reports a write before it is safe, are tested nowhere and can lose acknowledged records.
- Every surface but `/proxy` and `/mcp` of `seigo serve` is experimental. The
  [README](../README.md#what-is-hardened-and-what-is-experimental) lists them.
- Resource frontiers order the epochs of **one session**. Epoch numbers of two
  sessions say nothing about which came first, so writes of different sessions
  to one resource are not put into causal order.
- A store restored from an old backup forgets revocations, quarantines, spent APPA
  budgets, and effects that came after it. Leases and approval tokens from before the
  restore are refused, because every start of `seigo serve` begins a new authority
  incarnation. The rest is not protected. With `--authority-checkpoint`, `seigo serve`
  notices the restore and does not start until an operator accepts it. A database that
  loses transactions under a running server, as in a failover, is noticed only by the
  checkpoint: restart the servers after one. Treat a restore
  as an incident: [Operations](operations.md#restore) has the steps.
- That a request "can no longer arrive" is an assumption about the network: the
  timeout of the call plus 5 seconds. A proxy that holds a request for longer breaks it, and so does TCP
  on a bad wireless network. Only a target that checks keys or fence tokens is safe then:
  [Operations](operations.md#wi-fi-5g-and-late-requests).
- Compensation closes the operation keys of the steps that it gives up, so a run that
  starts under such a key later is never sent. A call that names neither the key nor the
  run of its step is unknown to the saga, and only listed as a step without a run.
- A child scope with its own credential still shares things with its parent: response
  times, limits and the lock that Seigo puts around each `pivot`. These are not
  equalised. It cannot name a resource, session, saga, lease or intent of its own choice.
- Copies of `seigo serve` itself, each on its own copy of the store, are not
  detected. Replicas must share one PostgreSQL.
