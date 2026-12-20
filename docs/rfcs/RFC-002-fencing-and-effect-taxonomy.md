# RFC-002: Effect Taxonomy and the Boundary of Fencing

| Field | Value |
| :--- | :--- |
| Status | Accepted (v0.6) |
| Implementation | `internal/config/effect.go`, effect enforcement in `internal/guard`, `internal/engine`, `internal/server`, `internal/proxy` |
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
    effect: pivot                 # irreversible: approval + fence + reconcile required
    reconcile: { driver: http, url: "https://payments.internal/v1/transfers/{{.key}}" }
  search:
    base_url: https://search.internal
    effect: read_only             # POST /query is a read: passthrough, no run persisted
  tickets:
    base_url: https://mcp.tickets.internal/mcp
    effect: compensatable
    tool_effects:
      list_tickets: read_only
      close_ticket: idempotent
actions:
  refund.issue:
    command: ./ops/refund --charge {{.charge}}
    effect: idempotent            # target dedupes on SEIGO_IDEMPOTENCY_KEY
  user.create:
    command: ./ops/create-user --email {{.email}}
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

## 3. Taxonomy

| Class | Saga role | Retry on `UNCERTAIN` | Approval | Resource fence | Reconciliation | Compensation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `read_only` | none | **Free**: no durable run is created on proxies. On CLI the run may be re-dispatched once without a probe | Never forced | Not required | Not required (forbidden to declare a driver) | Forbidden |
| `idempotent` | retriable | **Same key, once**: the target dedupes on `Idempotency-Key` / `SEIGO_IDEMPOTENCY_KEY`, so a controlled re-dispatch is safe without a probe | Policy-driven | Optional | Optional | Not needed |
| `compensatable` | compensatable | **Only after a probe**: `CONFIRMED_ABSENT` allows one controlled retry; otherwise blocked | Policy-driven | Optional | **Required** (`reconcile` driver or `verify_cmd`) | **Required** for actions (`compensate_action`) |
| `pivot` | pivot | **Never automatic**: even `CONFIRMED_ABSENT` escalates to a human | **Always** | **Always** (defaults to the action/target name when no resource key is supplied) | **Required** | Not possible |
| *(unset)* | legacy | v0.5 behaviour: probe-gated retry | Policy-driven | Policy-driven | Optional | Optional |

### 3.1 Enforcement points

The effect class is resolved once, by `config.ResolveEffect` (actions) or
`config.TargetConfig.EffectFor(tool)` (targets and tools). It is then enforced
on every transport.

| Rule | CLI (`engine`) | HTTP proxy (`server`) | HTTP MCP (`server`) | stdio MCP (`proxy`) |
| :--- | :--- | :--- | :--- | :--- |
| `read_only` passthrough | n/a (run is cheap; probe-free retry) | Mutating methods forwarded without a run | `tools/call` forwarded raw | Tool treated as read-only |
| `pivot` forces approval | `RequireApproval ∨ pivot` | same | same | same |
| `pivot` forces fencing | `GuardPolicy.RequireFencing` + default resource | same | same | same |
| `pivot` blocks absent-retry | `CONFIRMED_ABSENT` keeps the run `UNCERTAIN` and escalates | same | same | same |
| `idempotent` same-key retry | `UNCERTAIN` re-dispatched once with the same key | same, with `Idempotency-Key` forwarded | same | same |
| config validation | `compensatable` needs reconcile/verify and `compensate_action`; `pivot` needs reconcile/verify; `read_only` forbids reconcile/compensate | `pivot`/`compensatable` targets need `reconcile` | same | same |

Every rule is expressed as a pure function, `config.RulesFor(class)`. Tests can
therefore assert the table above directly.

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
  sets lease TTL = timeout + 30 s (assumption A1). For targets reached only
  through the gateway, this provides at-most-once *dispatch* per generation.
  With RFC-003's zero-secret broker the agent cannot bypass the gateway,
  because it holds no credential to call the target directly.

### 4.2 Outside the boundary (the target or reconciliation must help)

- **Delivery versus dispatch.** Once bytes leave the gateway, a slow network or
  a target-side queue can apply a request *after* Seigo has given up on it.
  Seigo cannot fence that by itself. One of the following must hold:
  1. the target **dedupes on `Idempotency-Key`** (`idempotent` class). A late
     duplicate is a no-op. This is the strongest option;
  2. the target **checks `X-Seigo-Fence-Token`** monotonically and rejects
     tokens older than the highest it has seen. This is Kleppmann-style storage
     fencing;
  3. an **authoritative read-only probe** (`reconcile.*` drivers) establishes
     `CONFIRMED_COMMITTED` or `CONFIRMED_ABSENT` before any retry. The probe
     must read the same linearizable source of truth that the effect writes;
     a lagging replica can return a stale `CONFIRMED_ABSENT`.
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
UNCERTAIN ──► class = read_only ? ──yes──► re-dispatch (bounded, no probe)
     │no
     ├──► class = idempotent ? ──yes──► re-dispatch ONCE with SAME key (bounded)
     │no
     ├──► probe driver configured ?
     │        ├─ CONFIRMED_COMMITTED ─► RECONCILED(succeeded)
     │        ├─ CONFIRMED_ABSENT ────► class = pivot ? escalate : one controlled retry (gen+1)
     │        └─ INCONCLUSIVE ────────► stay UNCERTAIN, escalate
     └──► no driver ─► stay UNCERTAIN, blocked_blind_replay, escalate to human
```

Every retry path goes through `ClaimAbsentRetryLease` (bounded by
`retry_count`, fresh generation). Each path also re-checks the airlock, epoch,
lease and fence guards, so RFC-001's `NoPolicyBypass` and `BoundedRetry` still
hold.

## 5. Compatibility

An unset `effect` keeps v0.5 semantics exactly. Existing `seigo.yaml` files
validate unchanged. Unknown effect names fail config loading (fail-closed).

## 6. References

- M. Herlihy, J. Wing, "Linearizability: A Correctness Condition for Concurrent Objects", TOPLAS 1990.
- K. Kingsbury, Jepsen analyses, jepsen.io (2013–).
- M. Kleppmann, *Designing Data-Intensive Applications*, ch. 8 ("Fencing tokens").
- H. Garcia-Molina, K. Salem, "Sagas", SIGMOD 1987.
- C. Richardson, *Microservices Patterns*, ch. 4 (compensatable / pivot / retriable transactions).
- Stripe API, "Idempotent requests".
