# Security model

Two views of the kernel that help when you review it, change it, or decide what
may run on another machine: which checks need Seigo's store, and which part
answers for safety. RFC-003 §2 lists the adversaries; the
[evidence](conformance/evidence-v1.0.md) says what is tested and what is not.

![Agent traffic goes through the deterministic kernel into four verified channels and signed outcomes.](kernel-flow.svg)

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
  An error of a target is no known outcome either, unless the operator declared `atomic_errors`.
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
start with `effect:` are refused. An intent key says which writes are
one. A new one asks for a new write, which every check judges again, and an `effect_identity` holds it for an operator if it looks like an
earlier write. A tenant or workload header must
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

A version 1 file with `agent_targets` or `agent_apps` refuses what neither names. One without both leaves
every target open to every agent token, and `seigo serve` warns about it.

Other settings, such as `effect: idempotent`, tools declared read-only and the `--allow-*`
flags, state a fact about a target or switch on a feature. They too belong to the
operator, and a false one is as dangerous.

A change to Seigo that adds a second rule that loosens, or that lets an extension or a
caller's name turn a refusal into a permission, is a security bug.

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
| Signed fence token (`ft2.`) | `protocol.FenceToken.Verify`, `sdk/go.RequireSignedFence`, `sdk/python.read_fence`, `sdk/ts.readFence` | Whether a newer epoch was already applied on the target. Rejects forged or unsigned tokens so a spoofed epoch cannot lock out a resource. |
| Signed run evidence and receipts | `proof.Keyring.VerifyBundle`, `protocol.VerifyReceiptWithKeys` | Whether more happened afterwards. Without an anchor: whether whoever has the key wrote it later |
| [Execution witness](witness-v1.md) | `witness.Verify`, `tools/execution-witness-verify.mjs` | Whether you should trust the key: that is your pin. Whether another witness was withheld |
| [Mod proof](witness-v1.md#mod-proofs) of a promotion | `witness.VerifyModProof` | Whether the protected tests are good. The digests say which ones they were |
| [Probe pack](probe-packs.md) and its attestation | `reconcile.ValidateProbePack`, `reconcile.OpenAttestedPack` | Whether the API answers as the pack says |
| Merkle epoch roots | `proof.VerifyEpochRootChain` | Whether the tail is cut, unless you hold a later head |
| [Anchored events](keys-and-anchors.md#anchor-the-log) | `proof.Keyring.VerifyAnchorLog`, `proof.AnchorLog.VerifyProof`, `witness.VerifyAnchored` | Whether the end of the log was withheld, and what is not in an epoch yet |
| [Epoch bundle](keys-and-anchors.md#move-old-runs-to-bundles) of pruned runs | `proof.Keyring.VerifyEpochBundle` | Which runs are not in it. Without the anchor log: whether its epochs are the anchored ones |
| Mark of a stolen key | `proof.KeyHistory`, given to you by the operator | Whether a newer history marks a key that yours trusts |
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
| Lease or approval token is of the incarnation in force | the server crashes, or another one takes over | `authority.Authority.Life` reads the store, number and random part. `Start` and `Lead` begin a new incarnation, unless `resume` finds a clean stop |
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

### One enforcement engine

`seigo serve` makes every decision about production. `seigo connect --stdio` holds no rule, no key and no record: it passes messages on to the server. The
stdio proxy (`seigo proxy`, `seigo wrap`) uses the same kernel, but it runs as the user of the agent and knows no grants. It is kept for older setups.

### How often a write reaches its target

There is no promise of "exactly once" that holds for every path. This is what each one gives:

| Path | Enforced by Seigo | Depends on something else |
|---|---|---|
| REST at `/proxy` | At most one send for each key, in one store, unless the operator set `effect: idempotent` or `allow_timed_absent_retry`. A run whose outcome is unknown is not sent again by itself | **Exactly once** needs a target that honors `Idempotency-Key`, within its `dedupe_retention`, or a verified probe driver that tells the truth. Two stores know nothing of each other |
| MCP at `/mcp`, and stdio | The same | `effect: idempotent` is accepted only with `mcp_idempotency`, where `key` names the place in the call and `supported: true` is the word of the operator. A stdio server has no transport header |
| `/v1/effects` and `Do` in the SDKs | One claim at a time. A settled effect gives out no claim | The worker writes, and Seigo records what it reports. Seigo enforces nothing about the write while the worker holds the credential |
| Shadow promotion | One promotion for each session. Each API call has its own key | Forward only and not atomic: code, database and APIs change one after another. A failure in the middle leaves the first changes in place |

By itself, Seigo sends a second time under the same key in two cases only, and both need a declaration of the operator: `effect: idempotent`, and
`allow_timed_absent_retry` after a probe found nothing. If the declaration or the probe is false, there can be two writes.
`sim.TestProbesThatAreFalse` shows that.

### What is not promised

- Crash safety is about processes that die (`SIGKILL`). Power loss, and a disk that
  reports a write before it is safe, are tested nowhere and can lose acknowledged records.
- Every surface but `/proxy` and `/mcp` of `seigo serve` is
  [experimental](#what-is-hardened-and-what-is-experimental).
- Resource frontiers order the epochs of **one session**. Epoch numbers of two
  sessions say nothing about which came first, so writes of different sessions
  to one resource are not put into causal order.
- A store restored from an old backup forgets revocations, quarantines, spent APPA
  budgets, and effects that came after it. Leases and approval tokens from before the
  restore are refused, because `seigo serve` begins a new authority incarnation unless it can show that nothing
  happened since a clean stop. For that a random word must be the same in the database and in the file of
  `--authority-checkpoint`, and each start uses it up. A snapshot that holds both, and is put back as a whole, passes
  as a clean stop: keep the file elsewhere, or start with `--rotate-incarnation`. The rest is not protected. With the file, `seigo serve`
  also notices the restore and does not start until an operator accepts it. A database that
  loses transactions under a running server, as in a failover, is noticed only by the
  checkpoint: restart the servers with `--rotate-incarnation` after one. Treat a restore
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
- The key history has no signature, and Seigo does not distribute it. A verifier with an old copy still
  trusts a key that was marked as stolen since.
- An event names its own time. After a theft only the [anchor log](keys-and-anchors.md) shows which events are older. It has
  no shadow sessions, no transactions, and nothing from the last interval before the theft.
- Records are signed with Ed25519, which a quantum computer could forge. TLS has a hybrid key exchange
  if the client offers it. Its certificates are classical.
- Copies of `seigo serve` itself, each on its own copy of the store, are not
  detected. Replicas must share one PostgreSQL.

- A run that was [moved to an epoch bundle](operations.md#move-old-runs-to-bundles) keeps its key, and a call under it is refused. The answer that the target gave is no longer there. The row
  that keeps the key has no signature: whoever can write to the database can delete it, as they can delete a run.
- The check of the free disk space sees the disk of the state directory. It sees no quota, and not the disk of a PostgreSQL server.
- An effect through `/v1/effects` is carried out by a program that Seigo does not see. The claim keeps honest workers apart. It does not stop
  one that writes without a claim or reports a wrong outcome ([effects API](effects-api.md)).

## What is hardened, and what is experimental

| Surface | State |
| :--- | :--- |
| REST at `/proxy/<target>/...` and MCP over HTTP at `/mcp/<target>` of `seigo serve` | **Primary.** The tests that crash the server, corrupt its store or drop answers concentrate on these. Put production writes here. |
| The stdio proxy (`seigo proxy`, `seigo wrap`), shell actions (`seigo run`), sagas (`seigo tx`) | **Experimental.** They share the kernel. Single crashes are tested, not every point between two commits. |
| Shadow Production, the Git remote, remote verifiers, rules on live traffic | **Experimental.** Promotions are tested against real Git, SQLite and PostgreSQL, and one crash in the middle of one. |
| The effects API (`/v1/effects`) and `Do`, and custom shadow surfaces | **Experimental.** They share the kernel. A worker that is killed before or after its write is tested. |
| Information-flow labels, child scopes, memory lineage, quarantine, code mode | **Experimental** |
| Adapters for Temporal, Restate, vLLM and SGLang, and the Neon provider | **Experimental, tested with stubs only.** Never run against the real systems. |

A surface stays experimental until it has a test suite of its own that kills it between each two commits.

## Know these before you rely on Seigo

- **Control plane as trust anchor:** `seigo serve`, its store, and its Ed25519 key are the trust boundary. The key can be [encrypted, or stay in a KMS](keys-and-anchors.md). If an agent holds raw target credentials or shell access to the Seigo host, it can bypass Seigo.
- **Writes are refused by default, reads are not:** `policy.default` is about writes. A `GET` through `/proxy` and the discovery of MCP tools need a token and a grant, and no policy.
- **Seigo cannot see the OS user of an agent:** It warns at startup unless you name another user with `--agent-uid`. An agent that shares the server's user can read its tokens and its key.
- **Grants are for `seigo serve`:** With a version 2 file, or `agent_targets:` in version 1, an agent reaches only what is granted. Without them every agent token reaches every target, and `seigo serve` warns about it. `seigo proxy` and `seigo wrap` know no agents.
- **The demo runs as you:** `seigo up --demo` shows the rules on one machine under one user, which is not a boundary against an agent with a shell there.
- **Fail-closed tenancy:** Map principals to tenants with `principal_tenants:` in `seigo.yaml`. Once `principal_tenants:` names any principal, every caller (including `global_operators:`) must appear in it or receive `403`.
- **Sandbox limits need a delegated cgroup:** The `unshare` profile gives each command a root directory of its own and limits its processors, memory and processes. The limits need cgroup v2, delegated to the user of the worker. Without it, and always with `seatbelt` on macOS, `seigo verifier serve` starts only with `--allow-no-limits`. No profile is a virtual machine: a bug in the kernel is a way out.
- **Local shadow verify and shell actions are off by default:** Both run as the server OS user and provide no credential isolation. They return `403` unless explicitly enabled (`--allow-local-shadow-verify`, `--allow-shell-actions`).
- **Shadow promotion across Code, DB, and API is not one atomic transaction:** Refusals before the first production change leave production untouched. After that, promotion is forward-only and resumable; partial API failures produce `complete: false` receipts that `check-receipt` rejects unless `--allow-partial` is passed. A steward can end a promotion that cannot finish with `seigo shadow settle`.
- **Shadow DB clones hold real data unless you mask it:** `masking` replaces the columns that you name before the agent or a verification gets a copy. For a table or database with the label `sensitive`, Seigo makes no copy until each column has an entry. Without the label, a column that you forgot is copied as it is. The snapshot on the server stays raw. See [what masking does not cover](shadow-databases.md#hide-sensitive-columns). Traffic replay scrubs fields by name (`sensitive_fields` plus common auth/token/password names).
- **IFC covers the proxy boundary only:** Labels follow data through Seigo (requests, responses, memory, child scopes). Model-internal state and ungoverned egress paths are outside what Seigo can observe. The stdio `seigo proxy` does not track them.
- **The APPA budget bounds one channel, the outcome of a child scope:** 64 bits per principal for life by default (`--appa-default-budget-bits`), so a secret shorter than that is not protected. Response times, limits, locks and what the child sends to targets are not counted. Seigo cannot check that a harness really keeps the context of the child apart.
- **Leases and approval tokens end with an unclean stop:** With `--authority-checkpoint`, a clean stop and the next start keep them. After a crash, a takeover, a restore or `--rotate-incarnation`, and at each start without that flag, a new authority incarnation begins, so that a restored database cannot revive spent ones. Issue leases again then ([operations](operations.md#restarts-and-authority)).
- **A stolen key can rewrite history unless you anchor the log:** With `--anchor-file` or `--anchor-url` the server keeps its signed Merkle roots outside, and `seigo verify --anchor` finds a rewritten run. It is off by default. The anchor does not show a missing end of the log, events of the last interval, or shadow sessions ([keys and anchors](keys-and-anchors.md#what-anchors-do-not-show)). For shadow sessions an external verifier keeps the last head and signs it. It guards only the sessions that it verified, and only while it is not in league with the server.
- **PostgreSQL shadow cloning requirements:** By default it needs `pg_dump`/`pg_restore`, a cloning role, and `REVOKE CONNECT ON DATABASE <name> FROM PUBLIC` on every database in the cluster. The `pg_template` provider needs the same on the server of the copies, and PostgreSQL 18 there, or 15 with full copies. The `neon` provider is experimental: it was tested against a local stand-in for the API, not against Neon.
- **`isolation_mode: managed_postgres` is a weaker boundary:** It is for RDS and Azure, where not every database can be closed to `PUBLIC`. A copy's login still cannot open production or another copy. It can connect to the other open databases and read their catalogs. When Seigo makes a copy, it checks as that login that no table, view, sequence, `SECURITY DEFINER` routine, large object or foreign server there is of use to it. The witness names the open databases. It does not see a right that is granted later. The mode is tested with an ordinary role on PostgreSQL 14 and 18, not on RDS or Azure. See [the checks](shadow-databases.md#a-managed-postgresql-server).
