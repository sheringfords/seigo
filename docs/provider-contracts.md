# Seigo Provider Contracts & Reconciliation Boundaries

Seigo never claims to manufacture distributed ACID transactions across third-party APIs that do not support them. Instead, Seigo enforces **explicit per-provider effect contracts** defining what a downstream target guarantees, how long its deduplication window lasts, whether it enforces monotonic fencing tokens, and what authoritative read-only probe can resolve an `UNCERTAIN` run.

## Provider Contract Matrix

| Provider / Driver | Effect Class | Dedupe Key Mechanism | Dedupe Retention Window | Downstream Fencing Support | Authoritative Read-Only Probe | Blind Retry After `UNCERTAIN`? |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Stripe (`stripe`)** | `idempotent` / `compensatable` | `Idempotency-Key` HTTP header (`sk_...` via `secret_refs`) | **24 hours** (Stripe API contract) | Gateway-enforced (Stripe does not validate monotonic fence tokens) | `GET /v1/<resource>`, every page since the run began, matched on `metadata[seigo_key]` or `metadata[seigo_run_id]`. Absence is only concluded for a call that `/proxy` stamped (`stamp_metadata: true`) | Only within `dedupe_retention` (`<= 24h`) using identical key; escalates to probe/human after expiry |
| **GitHub (`github`)** | `compensatable` / `pivot` | Client-supplied marker / branch ref | None (non-idempotent on POST unless marker checked) | Optimistic ref CAS (`force: false`) | `GET` release, tag, PR or comment by exact name or exact marker | **Never** without probe confirmation |
| **SQL / PostgreSQL (`sql`, `postgres`)** | `idempotent` / `compensatable` | Unique constraint on `idempotency_key` / `run_id` | Durable (table retention) | **Yes**, with downstream `WHERE last_fence_epoch < $epoch` in the transaction of the write | Read-only `SELECT` checking committed row, on the primary, after every open write has ended | Only if the target enforces the unique key (`idempotent`), or after a probe that confirms absence and with `allow_timed_absent_retry` (non-pivot) |
| **Git (`git`)** | `compensatable` | Commit OID / semantic intent lease (`internal/gitfence`) | Durable (repo history) | Hierarchical semantic intent leases + ref CAS | Read-only `git rev-parse` / ancestor check | **Never** without ref/OID verification |
| **Deploy (`deploy`: `k8s`, `vercel`, `fly`, `http`)** | `compensatable` / `pivot` | Run-bound `deployment_id` or `revision_id` template (`{{.field}}`) | Provider rollout history | K8s `metadata.generation` / `observedGeneration` | Read-only `GET` requiring run-bound identity + ready state | **Never** without probe; missing/pending is always `INCONCLUSIVE` |
| **Object Storage (`object`)** | `idempotent` / `compensatable` | Run-bound `expected_etag` or `x-amz-meta-*` template (`{{.field}}`) | Object lifecycle | Conditional `If-Match` / generation match | Read-only `HEAD` requiring run-bound ETag or metadata (never `content_length`-only) | **Never** without run-bound probe |

An API without a driver of its own can have a [probe pack](probe-packs.md) (`pack`): a file that names one read-only request and
what proves that the write landed or did not. Seigo uses it only after `seigo probe verify` signed it.

## Invariant Boundaries

1. **Dedupe Retention Cutoff:** If `now - run.CreatedAt >= dedupe_retention`, Seigo **refuses** probe-free same-key retry (`config.ProbeFreeRetryAllowed == false`) and requires either an authoritative read-only probe or human reconciliation.
2. **Fencing Token Boundary:** With `fence_token_header: true` on the target, Seigo sends the monotonic fencing token of the call's lock (`X-Seigo-Fence-Token`). Without it no target gets a header with Seigo's name, because an API on the internet has no use for one. Downstream services that compare the epoch **in the transaction of the write** reject delayed-delivery writes from paused or partitioned owners. See [how a target checks the token](#how-a-target-checks-the-fence-token). Targets that ignore fencing tokens rely on Seigo's gateway choke-point + delivery quiescence + external reconciliation.
3. **Fail-Closed Probing:** Any HTTP redirect, 4xx/5xx error, timeout, missing run-bound template variable, or static-only expectation resolves to `INCONCLUSIVE`, never `CONFIRMED_ABSENT` and never `CONFIRMED_COMMITTED`.

4. **Absence and time:** A probe that finds no write does not show that the first request cannot arrive later. Two things make a second attempt safe: the target recognises the key (`idempotent`), or it refuses an older fence token. Without either, Seigo relies on time only, so the automatic retry is off until an operator sets `allow_timed_absent_retry: true`. See below.

## How a target checks the fence token

This is for a service of your own that Seigo sends writes to, with `fence_token_header: true`. A lock of Seigo's ends after a time. The write that held it can
still be on its way then, and arrive after the next one. The token of the next write has a higher epoch, so the target can refuse the late one.

| The epoch of the request | What the target does |
| :--- | :--- |
| higher than the last one | Applies the write and stores the epoch and the `Idempotency-Key` |
| equal, with the same `Idempotency-Key` | Changes nothing, and answers as it did the first time. This request arrived twice |
| equal, with another key or none | Refuses |
| lower | Refuses, whatever its key is |

**The comparison and the write must be one transaction.** If a target reads the last epoch first and writes later, a newer write can come in between, and the late
one overwrites it. Put the comparison into the statement that stores the epoch:

```sql
BEGIN;
UPDATE fences SET last_fence_epoch = $1, holder = $2
 WHERE resource = $3 AND last_fence_epoch < $1;
-- no row changed: ROLLBACK, and answer 409
UPDATE accounts SET limit_cents = $4 WHERE id = $5;
COMMIT;
```

The first write to a resource has no row yet. The helpers of the SDKs insert it in the same statement. They work with SQLite and PostgreSQL, need no other package,
and keep the epochs in a table that `FenceSchema` or `fence_schema` or `fenceSchema` describes:

```go
fences := seigo.SQLFences(db, "fences")
http.Handle("/limits", seigo.RequireFence(fences, resourceOf,
	func(w http.ResponseWriter, r *http.Request, tx *sql.Tx, f seigo.Fence, repeated bool) {
		// Write with tx only. If repeated is true, change nothing.
	}))
```

```python
app = FenceMiddleware(app, sql_fences(connect, "fences"), resource_of)   # WSGI
# In the app: environ["seigo.tx"] and environ["seigo.repeated"]
```

```ts
const handler = requireFence({ store, resource, write: async (request, { tx, repeated }) => { /* … */ } });
// In your store, inside the transaction: await advanceFence(run, "fences", fence)
```

For another database, write the store yourself: a function that opens the transaction, compares, and calls the write.

| Answer | When |
| :--- | :--- |
| 428 `fence_token_required` | The request has no token |
| 400 `fence_token_invalid` | The token cannot be read, has no epoch, or is for another resource |
| 409 `stale_fence_token` | A newer write was applied. The run is `UNCERTAIN` for Seigo, which asks the probe |
| 500 `fence_store_failed` | The transaction failed. The run is `UNCERTAIN` as well |

If your write answers with 400 or more, the transaction is rolled back and the epoch is not stored.

What the token does not do:

- **It does not replace the `Idempotency-Key`.** When Seigo sends a call again after a crash, it has the same key and a higher epoch. Look for the key too.
- **It is not signed.** Accept requests from Seigo only, for example by a credential that only Seigo has.
- **The resource is the target's own to name.** An agent chooses `X-Seigo-Resource-Key`, so the helper compares it with what the request writes to. In a tenant
  other than the default one, the name in the token begins with `tenant/<tenant>/`.
- **A new Seigo database starts at epoch 1 again.** The target then refuses all writes until you delete its rows. Do that only while no old write can still arrive.

## The timing assumption of a retry after "absent"

With `allow_timed_absent_retry: true` on an action or a target, one automatic retry may follow a
`CONFIRMED_ABSENT` probe of an effect that is neither `idempotent` nor `pivot`. Seigo
first waits until the timeout of the dispatch plus 5 seconds have passed since the run was
last changed, and only then begins the probe. An absent answer of a probe that began
earlier does not count, whenever it ended.

This is a bet on partial synchrony, not a proof. It assumes that:

- no request reaches the target, or takes effect there, later than its timeout plus 5 seconds. A
  proxy, a load balancer or a queue in front of the target can hold one for longer. So can TCP: RFC 6298 allows
  60 seconds or more between two attempts to send a lost segment;
- the clock of the Seigo host does not jump ahead by more than the window;
- the probe reads what the target has committed, not a replica that lags behind.

The timeout here is the `attempt_timeout`. A `heartbeat_timeout` never shortens the wait.

If one of the assumptions fails, the effect can happen twice. Set the option only if the
target checks `X-Seigo-Fence-Token`, if you know the longest delay on the way to it, or
if a second effect is acceptable. Seigo cannot check any of this, and it does not know
whether a target reads fence tokens. Without the option the run stays `UNCERTAIN` and a person
settles it with `seigo reconcile`. Settling a run as failed after such a probe
(`seigo reconcile --auto`) rests on the same assumption, but sends nothing.

| Effect class | Retry after `CONFIRMED_ABSENT` |
| :--- | :--- |
| `idempotent` | Inside the dedupe window, without a probe. After it, never |
| unspecified, `compensatable` | Only with `allow_timed_absent_retry: true`, once |
| `pivot` | Never. The option on a pivot is a configuration error |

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

**HTTP.** The `http` driver believes what you configure: a status in `absent_status` means absent. Without it no status does, and a 200 counts as
committed only with `json_field` and `json_equals`. If the API also answers 404 to a key that may not see the record, use a [probe pack](probe-packs.md), which never takes a 404 for absence. The driver answers `INCONCLUSIVE`
if a placeholder stands in the scheme or host of `url`, if an answer that it reads a field from has more than 64 KiB or data after the JSON value, and if
`json_absent_equals` matches on one page of several (`Link: rel="next"`, or a `has_more` that is not `false`).

## Status codes of `/proxy`

| Answer of the target | Run |
| :--- | :--- |
| 2xx | `REPORTED_SUCCESS` |
| 3xx, 408, 409, 425, 429, 5xx, no answer | `UNCERTAIN`: an `idempotent` target gets the same call once more under the same key, any other needs a probe or a person |
| any other 4xx | `UNCERTAIN` as above. With `atomic_errors: true` it is `FAILED`, final |

MCP errors count like this 4xx, with `isError: true` and as JSON-RPC errors. Declare `atomic_errors` only for a target that changes nothing when it answers with an error. An error to the
second attempt of an `idempotent` call leaves the run `UNCERTAIN` also then, because it says nothing about the first one.
