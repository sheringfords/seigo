# RFC-002: Effect Taxonomy and the Boundary of Fencing

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.6.0) |
| Implementation | `internal/config/effect.go` (`RulesFor`, `ActionRules`, `EffectForRequest`, `ProbeFreeRetryAllowed`); enforcement in `internal/guard/kernel.go` (`ApplyEffect`), `internal/effectkernel/` (for every surface), `internal/tx/saga.go` (pivot ordering) |
| Depends on | RFC-001 |

## 1. Summary

Not every agent tool call has the same failure semantics. A `GET` can be
retried freely. A Stripe refund with an `Idempotency-Key` can be retried with
the same key. A database row insert can be undone by a delete. A wire transfer,
an email or a production schema migration cannot be undone.

Seigo v0.6 makes this explicit. Every action and target, and optionally every
MCP tool, declares an **effect class**. The kernel derives fencing, approval
and reconciliation rules from that declaration instead of treating every
mutation identically.

```yaml
targets:
  payments:
    base_url: https://payments.internal
    require_approval: true        # a pivot is held whatever is allowed, and allows nothing itself
    effect: pivot                 # irreversible: approval + fence + reconcile required
    reconcile: { driver: http, url: "https://payments.internal/v1/transfers/{{.idempotency_key}}", json_field: state, json_equals: done, absent_status: [404] }
  search:
    base_url: https://search.internal
    effect: read_only             # only the allowlisted routes below pass through
    read_only_routes: ["POST /query"]
  tickets:
    base_url: https://mcp.tickets.internal/mcp
    policy: { default: allow }    # without a default, what no rule matches is refused
    effect: compensatable
    reconcile: { driver: http, url: "https://mcp.tickets.internal/v1/ops/{{.idempotency_key}}", json_field: state, json_equals: done }
    dedupe_retention: 24h         # how long the target remembers an Idempotency-Key
    tool_effects:
      list_tickets: read_only     # MCP tools are read_only only when named here
      close_ticket: idempotent
    mcp_idempotency: { key: arguments.request_id, supported: true }   # MCP servers do not see headers
actions:
  refund.issue:
    command: ./ops/refund --charge {{.charge}}
    require_approval: true
    effect: idempotent            # target dedupes on SEIGO_IDEMPOTENCY_KEY
    dedupe_retention: 24h
  user.create:
    command: ./ops/create-user --email {{.email}}
    policy: { default: allow }
    effect: compensatable
    compensate_action: user.delete
```

## 2. Theory

### 2.1 Linearizability and the ambiguous outcome

Herlihy and Wing define linearizability: each operation appears to take effect
atomically at a single point between its invocation and its response.

The agent problem is the *missing response*. Network partitions, timeouts and
process crashes leave the client unable to tell "not applied" from "applied but
the acknowledgement was lost". Jepsen's analyses repeatedly find that systems
treat a timeout as a failure and retry, which turns at-most-once into
at-least-once.

Seigo models this state explicitly as `UNCERTAIN` (RFC-001). It refuses to
resolve it without evidence.

### 2.2 Fencing tokens

Kleppmann's fencing argument: a lease or lock alone cannot prevent a paused
holder (GC pause, VM suspension, partition) from acting after its lease has
expired. Safety requires the **resource** to reject requests that carry a stale
token. A monotonic token is safe only up to the *point of enforcement*.

### 2.3 Sagas

Garcia-Molina and Salem split a long-lived transaction into steps `T1…Tn` with
compensations `C1…Cn`. Later saga literature adds three kinds of step:

- **compensatable transactions**, which can be semantically undone;
- **pivot transactions**, the go/no-go point after which the saga can only move
  forward;
- **retriable transactions**, which are guaranteed to succeed eventually and are
  therefore idempotent.

The four Seigo classes map one-to-one onto this vocabulary, with `read_only`
added for the degenerate case of no effect.

Seigo enforces the pivot ordering rule of the saga literature inside
`internal/tx` (`ErrPivotOrdering`, `ErrPivotCommitted`):

- a `pivot` step can never declare a `compensate_action`;
- every step registered after a pivot must be retriable: no
  `compensate_action`, and neither `compensatable` nor a second `pivot`;
- every step with an effect that is registered before a pivot needs a
  `compensate_action`, because a pivot that fails would otherwise leave a saga
  that can go neither back nor forward. `read_only` steps are exempt;
- the order around the pivot is part of the DAG: the pivot depends on every step
  with an effect before it, and every such step after it depends on the pivot;
- once a pivot step has **committed**, or its run **may have taken effect**,
  neither compensation nor repair undoes a step that was registered before it.
  The saga stays `OPEN` and can only be completed by forward recovery (retrying
  the remaining retriable steps).

Compensation and repair apply one more rule in common. A step that nobody reported as
committed can still have a run that acts. A step names that run by its operation
key when it is added, or by `POST /v1/tx/{id}/steps/{step}/run`. An open run holds the
recovery (`ErrStepInFlight`), and so does one that succeeded without being committed
(`ErrStepUnreported`). Steps without a known run are listed as `unlinked_steps`: Seigo
did not check whether they had an effect. A pivot without a known run cannot be
reported as failed. Repair refuses a plan that undoes what a `retain` step was
built on, unless the request sets `accept_orphans`.

A step's effect is taken from the step itself or, when empty, from the
action's `effect` in `seigo.yaml` (`Coordinator.SetEffectResolver`).

## 3. Taxonomy

| Class | Saga role | Retry on `UNCERTAIN` | Approval | Resource fence | Reconciliation | Compensation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `read_only` | none | **Free** on proxies, and only for allowlisted routes / explicitly named tools: no durable run is created, but the airlock (quarantine, epoch) is still enforced. On CLI actions it is **probe-gated** like an unset class | Never forced | Not required | Proxies: forbidden on a plain `read_only` target. CLI actions: **required** (Seigo cannot observe that a command is side-effect free) | Forbidden |
| `idempotent` | retriable | **Same key, once, inside the dedupe window**: the target dedupes on `Idempotency-Key` / `SEIGO_IDEMPOTENCY_KEY`, so a controlled re-dispatch is safe without a probe while `now - created_at < dedupe_retention / 2`. Past that window the run falls back to the probe path | Policy-driven | Optional | Optional | Not needed |
| `compensatable` | compensatable | **Only after a probe, and with the operator's `allow_timed_absent_retry`**: `CONFIRMED_ABSENT` then allows one controlled retry; otherwise blocked | Policy-driven | Optional | **Required** (`reconcile` driver or `verify_cmd`) | **Required** for actions (`compensate_action`) |
| `pivot` | pivot | **Never automatic**: even `CONFIRMED_ABSENT` escalates to a human | **Always** | **Always** (one per operation: action, path without query, or tool. A resource key of the caller is a second lock below it, never a replacement) | **Required** | Not possible |
| *(unset)* | legacy | As `compensatable`: probe-gated retry with `allow_timed_absent_retry` | Policy-driven | Policy-driven | Optional | Optional |

### 3.1 Enforcement points

The effect class is resolved once, by `config.Action.EffectClass` (actions),
`config.TargetConfig.EffectForRequest(method, path)` (REST requests) or
`config.TargetConfig.EffectFor(tool)` (MCP tools). It is then enforced on every
transport.

### 3.2 `read_only` is an allowlist, not a label

`read_only` is the one class that *removes* protection, so it is the one class
an operator can most easily misdeclare. Seigo therefore narrows it:

- **REST targets.** `effect: read_only` requires `read_only_routes`, a list of
  `"METHOD /path-prefix"` entries (`POST`, `PUT`, `PATCH` or `DELETE`; clean
  absolute paths; no query, fragment, escape or wildcard). Prefix matching is
  segment-aware (`/search` matches `/search/x`, never `/searches`). A mutating
  request that matches no entry gets the unset class: a durable, probe-gated
  run.
- **MCP tools.** A target-level `read_only` is never inherited by a tool. A
  tool is `read_only` only when `tool_effects` names it explicitly.
- **CLI actions.** A shell command cannot be observed to be side-effect free,
  so a `read_only` action must declare a `reconcile` driver and is never a
  probe-free retry (`config.ActionRules`).
- **The airlock still applies.** A passthrough does not create a run, but it
  still runs the identity, quarantine and epoch guards, so a quarantined agent
  cannot read through Seigo either. Passthrough responses are the ingress point
  for RFC-004 taint labelling, which must not be bypassed for `read_only`.

| Rule | CLI (`engine`) | HTTP proxy (`server`) | HTTP MCP (`server`) | stdio MCP (`proxy`) |
| :--- | :--- | :--- | :--- | :--- |
| `read_only` passthrough | never (probe-gated durable run) | Allowlisted `read_only_routes` forwarded without a run, after the airlock guards | Explicit `tool_effects` entries forwarded raw, after the airlock guards | Explicit `tool_effects` entries treated as read-only |
| `pivot` forces approval | `RequireApproval ∨ pivot` | same | same | same |
| `pivot` forces fencing | `GuardPolicy.RequireFencing` + default resource | same | same | same |
| `pivot` blocks absent-retry | `CONFIRMED_ABSENT` keeps the run `UNCERTAIN` and escalates | same | same | same |
| `idempotent` same-key retry | `UNCERTAIN` re-dispatched once with the same key while inside `dedupe_retention / 2` | same, with `Idempotency-Key` forwarded | same, with the key inside the `tools/call` | as HTTP MCP |
| an error of the target | does not apply | `UNCERTAIN`, or `FAILED` with `atomic_errors` | same, also for `isError` and JSON-RPC errors | as HTTP MCP |
| config validation | `compensatable` needs reconcile/verify and `compensate_action`; `pivot` needs reconcile/verify and forbids `compensate_action`; `read_only` needs `reconcile`; `idempotent` needs `dedupe_retention` | `pivot`/`compensatable` targets need `reconcile`; `read_only` needs `read_only_routes`; `idempotent` needs `dedupe_retention` | same, and `idempotent` needs `mcp_idempotency` | as HTTP MCP |

Every rule is expressed as a pure function, `config.RulesFor(class)` (proxies)
and `config.ActionRules(class)` (CLI actions). Tests can therefore assert the
table above directly.

## 4. The boundary of monotonic fencing

The dispatch lease generation (RFC-001 §4.2) and the resource fence token
(`X-Seigo-Fence-Token`, `SEIGO_FENCE_TOKEN`) are monotonic. That property only
yields safety where they are enforced. Seigo states the boundary explicitly.

### 4.1 Inside the boundary (Seigo enforces)

- **Seigo's own store.** Every outcome write is a CAS on
  `(state, owner, generation)`, so a zombie worker cannot record a stale outcome
  or reopen a terminal run.
- **The gateway choke point.** On `seigo serve` and `seigo proxy`, Seigo itself
  sends the outbound request. It sends only while holding the current
  generation. It cancels the request context when the lease is lost, and it
  sets lease TTL = timeout + 30 s, or the heartbeat timeout for a
  worker that sends heartbeats. For targets reached only
  through the gateway, this provides at-most-once *dispatch* per generation.
  With RFC-003's zero-secret broker the agent cannot bypass the gateway,
  because it holds no credential to call the target directly.

### 4.2 Outside the boundary (the target or reconciliation must help)

- **Delivery versus dispatch.** Once bytes leave the gateway, a slow network or
  a target-side queue can apply a request *after* Seigo has given up on it.
  Seigo cannot fence that by itself, and no wait is long enough to exclude it: RFC 6298
  allows a TCP sender to wait 60 s or more before it repeats a lost segment. One of the following must hold:
  1. the target **dedupes on `Idempotency-Key`** (`idempotent` class). A late
     duplicate is a no-op. This is the strongest option;
  2. the target **checks `X-Seigo-Fence-Token`** by the contract of §4.4, in the
     transaction of the write. This is Kleppmann-style storage fencing;
  3. an **authoritative read-only probe** (`reconcile.*` drivers) establishes
     `CONFIRMED_COMMITTED` or `CONFIRMED_ABSENT` before any retry. The probe
     must read the same linearizable source of truth that the effect writes;
     a lagging replica can return a stale `CONFIRMED_ABSENT`. The probe must
     also address the *same resource* the effect wrote; see §4.2.1.

#### 4.2.1 Probe integrity: the probe must not be steerable

A `CONFIRMED_ABSENT` verdict authorises a second dispatch, so anything that can
make a probe look at the wrong place can cause double execution. Concretely: an
agent passes `id = "x/../101"`. The effect's HTTP client normalises
`/charges/x/../101` to `/charges/101` and creates the charge; a naive probe
requests the literal `/charges/x/../101`, receives `404`, and reports
`CONFIRMED_ABSENT`. Seigo closes this in `internal/reconcile` (`safe.go`):

- **Input allowlist.** A probe sees only `run_id`, `idempotency_key`,
  `action` and the inputs the operator lists in `reconcile.probe_inputs`.
  Server-owned (`_`-prefixed) inputs can never be listed. An undeclared
  reference is `INCONCLUSIVE`.
- **Strict URL rendering.** URL templates (`http` driver `url`, `github`
  driver `repo`) may contain only simple `{{.field}}` substitutions. Every
  substituted value must match `[A-Za-z0-9_.:@~-]{1,256}` and contain no `..`;
  path separators, `%`-escapes (including `%2F`), `?`, `#`, `&`, whitespace and
  control characters are rejected, and the value is then path-escaped. A
  violation is `INCONCLUSIVE`, never `CONFIRMED_ABSENT`.
- **No redirects.** Probe HTTP clients never follow redirects (also when a
  caller supplies its own client). A redirect would forward the probe's
  credential headers to another host and let that host decide the verdict;
  a `3xx` is classified as-is (`INCONCLUSIVE` unless explicitly listed).
- **Prefer key-addressed probes.** The most robust probe looks the effect up by
  `{{.idempotency_key}}` (which Seigo derives or the operator supplies, and
  which the target stored with the write) rather than by an agent-chosen
  resource identifier.
- **Credentials held by the agent.** If the agent host holds a raw API key, it
  can call the target directly and no fence applies. RFC-003 removes the key.
- **Pivot effects.** No fencing scheme can make an irreversible effect
  retriable. For `pivot`, Seigo therefore narrows the window instead:
  - **approval** before the first dispatch;
  - a **resource fence** that serializes pivots on the same resource;
  - **no automatic retry** under any probe verdict;
  - human reconciliation.

### 4.3 Decision procedure on `UNCERTAIN`

```
UNCERTAIN ──► class = read_only (proxy) ? ──yes──► re-dispatch (bounded, no probe)
     │no
     ├──► class = idempotent AND now - created_at < dedupe_retention / 2 ?
     │        └─yes─► re-dispatch ONCE with SAME key (bounded)
     │no
     ├──► probe driver configured ? (inputs allowlisted, URL values validated, no redirects: §4.2.1)
     │        ├─ CONFIRMED_COMMITTED ─► RECONCILED(succeeded)
     │        ├─ CONFIRMED_ABSENT ────► class = pivot, or no allow_timed_absent_retry, or
     │        │                         the probe began before quiescence ? stay UNCERTAIN, escalate
     │        │                         : one controlled retry (gen+1)
     │        └─ INCONCLUSIVE ────────► stay UNCERTAIN, escalate
     └──► no driver ─► stay UNCERTAIN, blocked_blind_replay, escalate to human
```

Every retry path goes through `ClaimAbsentRetryLease` (bounded by
`retry_count`, fresh generation). Each path also re-checks the airlock, epoch,
lease and fence guards, so RFC-001's `NoPolicyBypass` and `BoundedRetry` still
hold.

Why half the retention: the retry must reach the target while it still
remembers the key. Measuring from `created_at` (the first dispatch can only be
later) and stopping at half the declared retention leaves the other half as
margin for the retry's own transit time and for clock skew between Seigo and
the target. Operators should declare the retention the target *guarantees*, not
the one it usually achieves. A probe-free retry is recorded as a signed
`effect_retry_authorized` event, never disguised as a probe verdict.

### 4.4 The contract of a target that checks the token

Seigo sends the token only with `fence_token_header: true`. It names a resource, an
epoch that grows by at least one each time the lock of the resource is taken, and a version.
The *holder* is the `Idempotency-Key` of the request. For each resource the target
keeps the last epoch `e` and its holder `h`, at first `e = 0`. A request with the
epoch `f` and the holder `k` is

- **applied** if `f > e`. Every new generation has a strictly higher epoch. The target
  stores `(f, k)`;
- **repeated** if `f = e`, `k = h` and `k` is not empty: one request that arrived
  twice. The target changes nothing and answers as before;
- **stale** in all other cases, also if `f < e` and `k = h`.

`f >= e` alone is wrong. Two holders with one epoch cannot come from one Seigo
database, so the second is a forgery or comes from a database that was put back.

**Atomicity.** The comparison, the storing of `(f, k)` and the change of the
resource are one atomic step. Otherwise this history is possible, with the epochs 1
and 2:

```
write 1: read e = 0, 1 > 0
write 2: read e = 0, 2 > 0, apply, store 2
write 1: apply                       <- the late write wins
```

In SQL the comparison belongs into the statement that stores the epoch, as in
`UPDATE ... SET last_fence_epoch = $1 WHERE resource = $2 AND last_fence_epoch < $1`. That
statement locks the row until the transaction with the write ends.
`sdk/go.TestSeparateComparisonLetsAStaleWriteThrough` runs the history above
against a target that compares first.

`sdk/go/fence.go`, `sdk/python/seigo/fence.py` and `sdk/ts/src/fence.mjs`
implement the contract over a store that the target provides, and
[provider contracts](../provider-contracts.md#how-a-target-checks-the-fence-token) shows how to use
them. The limits are: the token is not signed, a retry after a crash has a higher
epoch and the same key, so the target needs the key too, and a new Seigo database
begins with the epoch 1.

### 4.5 Two keys for one effect

Fences and idempotency keys tell apart the attempts of one call. An agent that is
restored from a checkpoint makes another call: a new key, and often other bytes. No
fence can refuse it, because its epoch is the highest.

`effect_identity` declares the parameters that name the effect. The digest is
SHA-256 over the JSON array of a domain, the tenant, the operation, and each field with its
value, in the order of the names. Numbers count by their exact value, so `42`, `42.0` and `"42"` are equal.
Right after the policy has allowed or held the call, one transaction of the store records the digest with
the run and looks for another run with it. The transactions of one digest run one
after the other, so of two calls that arrive together one sees the other. If there is another run
that acted, may have acted or came first and can still act, the call is held for approval
with the signed event `near_duplicate`.

This is a check of what the agent states, and no proof that two calls are different.

## 5. Compatibility

An unset `effect` keeps v0.5 semantics, except that a `CONFIRMED_ABSENT` probe leads to
a retry only with `allow_timed_absent_retry: true` since Seigo 1.6. Existing `seigo.yaml`
files validate unchanged. Unknown effect names fail config loading (fail-closed).

## 6. References

- M. Herlihy, J. Wing, "Linearizability: A Correctness Condition for Concurrent Objects", TOPLAS 1990.
- K. Kingsbury, Jepsen analyses, jepsen.io (2013-).
- M. Kleppmann, *Designing Data-Intensive Applications*, ch. 8 ("Fencing tokens").
- H. Garcia-Molina, K. Salem, "Sagas", SIGMOD 1987.
- C. Richardson, *Microservices Patterns*, ch. 4 (compensatable / pivot / retriable transactions).
- Stripe API, "Idempotent requests".
