# Seigo Provider Contracts & Reconciliation Boundaries

Seigo never claims to manufacture distributed ACID transactions across third-party APIs that do not support them. Instead, Seigo enforces **explicit per-provider effect contracts** defining what a downstream target guarantees, how long its deduplication window lasts, whether it enforces monotonic fencing tokens, and what authoritative read-only probe can resolve an `UNCERTAIN` run.

## Provider Contract Matrix

| Provider / Driver | Effect Class | Dedupe Key Mechanism | Dedupe Retention Window | Downstream Fencing Support | Authoritative Read-Only Probe | Blind Retry After `UNCERTAIN`? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Stripe (`stripe`)** | `idempotent` / `compensatable` | `Idempotency-Key` HTTP header (`sk_...` via `secret_refs`) | **24 hours** (Stripe API contract) | Gateway-enforced (Stripe does not validate monotonic fence tokens) | `GET /v1/<resource>`, every page since the run began, matched on `metadata[seigo_key]` or `metadata[seigo_run_id]`. Absence is only concluded for a call that `/proxy` stamped (`stamp_metadata: true`) | Only within `dedupe_retention` (`<= 24h`) using identical key; escalates to probe/human after expiry |
| **GitHub (`github`)** | `compensatable` / `pivot` | Client-supplied marker / branch ref | None (non-idempotent on POST unless marker checked) | Optimistic ref CAS (`force: false`) | `GET` release, tag, PR or comment by exact name or exact marker | **Never** without probe confirmation |
| **SQL / PostgreSQL (`sql`, `postgres`)** | `idempotent` / `compensatable` | Unique constraint on `idempotency_key` / `run_id` | Durable (table retention) | **Yes**, with downstream `WHERE fence_token < $token` | Read-only `SELECT` checking committed row, on the primary, after every open write has ended | Only if probe confirms absent (non-pivot) or target enforces unique key |
| **Git (`git`)** | `compensatable` | Commit OID / semantic intent lease (`internal/gitfence`) | Durable (repo history) | Hierarchical semantic intent leases + ref CAS | Read-only `git rev-parse` / ancestor check | **Never** without ref/OID verification |
| **Deploy (`deploy`: `k8s`, `vercel`, `fly`, `http`)** | `compensatable` / `pivot` | Run-bound `deployment_id` or `revision_id` template (`{{.field}}`) | Provider rollout history | K8s `metadata.generation` / `observedGeneration` | Read-only `GET` requiring run-bound identity + ready state | **Never** without probe; missing/pending is always `INCONCLUSIVE` |
| **Object Storage (`object`)** | `idempotent` / `compensatable` | Run-bound `expected_etag` or `x-amz-meta-*` template (`{{.field}}`) | Object lifecycle | Conditional `If-Match` / generation match | Read-only `HEAD` requiring run-bound ETag or metadata (never `content_length`-only) | **Never** without run-bound probe |

## Invariant Boundaries

1. **Dedupe Retention Cutoff:** If `now - run.CreatedAt >= dedupe_retention`, Seigo **refuses** probe-free same-key retry (`config.ProbeFreeRetryAllowed == false`) and requires either an authoritative read-only probe or human reconciliation.
2. **Fencing Token Boundary:** Seigo propagates monotonic fencing tokens (`X-Seigo-Fence-Token`, `X-Seigo-Fence-Version`). Downstream services that check `incoming_token > last_applied_token` achieve linearizable rejection of delayed-delivery writes from paused or partitioned owners. Targets that ignore fencing tokens rely on Seigo's gateway choke-point + delivery quiescence + external reconciliation.
3. **Fail-Closed Probing:** Any HTTP redirect, 4xx/5xx error, timeout, missing run-bound template variable, or static-only expectation resolves to `INCONCLUSIVE`, never `CONFIRMED_ABSENT` and never `CONFIRMED_COMMITTED`.

## What "absent" needs

An absent verdict can lead to another attempt, so each driver has to earn it.

**Stripe.** An object is only recognisable if the call carried the key. With

```yaml
targets:
  stripe:
    base_url: https://api.stripe.com
    policy: { default: require_approval }
    reconcile:
      driver: stripe
      resource: refunds        # or charges, payment_intents
      stamp_metadata: true
```

`/proxy/stripe/v1/refunds` adds `metadata[seigo_key]` and `metadata[seigo_run_id]` to a `POST /v1/refunds`, in a form or a JSON body. A retry sends the same bytes. No write to this target, over `/proxy` or MCP, may set or clear these two fields, in any `metadata` of the call and also without `stamp_metadata`: an update could erase the mark of a refund, which would then look absent. `metadata=` clears every field and is refused as well. A client with its own Stripe credentials can still do it. Calls to other paths are not stamped, because the probe lists one resource. Without the stamp, with an incomplete list, or for a CLI action, a probe that finds nothing answers `INCONCLUSIVE`. The probe asks the connected account (`Stripe-Account`) that the call named.

**GitHub.** A release or tag must have exactly the name. A PR matches by its branch or whole title, a comment by a whole line. A marker made from `{{.idempotency_key}}` or `{{.run_id}}` (12 characters or more) may also stand inside a text, as a word of its own. `v1.2` never matches `v1.20`. A near miss, a match from before the run, and a 404 from a repository that the token cannot see are `INCONCLUSIVE`. A **draft** release has no tag yet, so GitHub reports it as absent: do not use the `release` kind for drafts.

**PostgreSQL.** A standby can lag behind, so a row that is missing there is `INCONCLUSIVE`. On a primary the driver waits for every transaction that is writing, prepared ones included, and looks again. If one stays open for three quarters of the probe's timeout, the verdict is `INCONCLUSIVE`. Such transactions are counted for the whole server, because PostgreSQL does not show an ordinary role which database they write to. A transaction that starts to write after the probe looked is not covered; the wait after the dispatch timeout before an automatic retry is there for that. The `sql` driver with `sql_driver: pgx` does the same.

## Status codes of `/proxy`

| Answer of the target | Run |
| :--- | :--- |
| 2xx | `REPORTED_SUCCESS` |
| 3xx, 408, 409, 425, 429, 5xx, no answer | `UNCERTAIN`: an `idempotent` target gets the same call once more under the same key, any other needs a probe or a person |
| any other 4xx | `FAILED`, final |
