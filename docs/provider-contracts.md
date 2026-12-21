# Seigo Provider Contracts & Reconciliation Boundaries

Seigo never claims to manufacture distributed ACID transactions across third-party APIs that do not support them. Instead, Seigo enforces **explicit per-provider effect contracts** defining what a downstream target guarantees, how long its deduplication window lasts, whether it enforces monotonic fencing tokens, and what authoritative read-only probe can resolve an `UNCERTAIN` run.

## Provider Contract Matrix

| Provider / Driver | Effect Class | Dedupe Key Mechanism | Dedupe Retention Window | Downstream Fencing Support | Authoritative Read-Only Probe | Blind Retry After `UNCERTAIN`? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Stripe (`stripe`)** | `idempotent` / `compensatable` | `Idempotency-Key` HTTP header (`sk_...` via `secret_refs`) | **24 hours** (Stripe API contract) | Gateway-enforced (Stripe does not validate monotonic fence tokens) | `GET /v1/charges` / `PaymentIntent` lookup by run-bound ID/metadata | Only within `dedupe_retention` (`<= 24h`) using identical key; escalates to probe/human after expiry |
| **GitHub (`github`)** | `compensatable` / `pivot` | Client-supplied marker / branch ref | None (non-idempotent on POST unless marker checked) | Optimistic ref CAS (`force: false`) | `GET` issue/PR/commit/ref by run-bound marker | **Never** without probe confirmation |
| **SQL / PostgreSQL (`sql`, `postgres`)** | `idempotent` / `compensatable` | Unique constraint on `idempotency_key` / `run_id` | Durable (table retention) | **Yes** — downstream `WHERE fence_token < $token` | Read-only `SELECT` checking committed row | Only if probe confirms absent (non-pivot) or target enforces unique key |
| **Git (`git`)** | `compensatable` | Commit OID / semantic intent lease (`internal/gitfence`) | Durable (repo history) | Hierarchical semantic intent leases + ref CAS | Read-only `git rev-parse` / ancestor check | **Never** without ref/OID verification |
| **Deploy (`deploy`: `k8s`, `vercel`, `fly`, `http`)** | `compensatable` / `pivot` | Run-bound `deployment_id` or `revision_id` template (`{{.field}}`) | Provider rollout history | K8s `metadata.generation` / `observedGeneration` | Read-only `GET` requiring run-bound identity + ready state | **Never** without probe; missing/pending is always `INCONCLUSIVE` |
| **Object Storage (`object`)** | `idempotent` / `compensatable` | Run-bound `expected_etag` or `x-amz-meta-*` template (`{{.field}}`) | Object lifecycle | Conditional `If-Match` / generation match | Read-only `HEAD` requiring run-bound ETag or metadata (never `content_length`-only) | **Never** without run-bound probe |

## Invariant Boundaries

1. **Dedupe Retention Cutoff:** If `now - run.CreatedAt >= dedupe_retention`, Seigo **refuses** probe-free same-key retry (`config.ProbeFreeRetryAllowed == false`) and requires either an authoritative read-only probe or human reconciliation.
2. **Fencing Token Boundary:** Seigo propagates monotonic fencing tokens (`X-Seigo-Fence-Token`, `X-Seigo-Fence-Version`). Downstream services that check `incoming_token > last_applied_token` achieve linearizable rejection of delayed-delivery writes from paused or partitioned owners. Targets that ignore fencing tokens rely on Seigo's gateway choke-point + delivery quiescence + external reconciliation.
3. **Fail-Closed Probing:** Any HTTP redirect, 4xx/5xx error, timeout, missing run-bound template variable, or static-only expectation resolves to `INCONCLUSIVE` — never `CONFIRMED_ABSENT` and never `CONFIRMED_COMMITTED`.
