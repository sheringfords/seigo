# External-Effect Fault Lab

An independent, reproducible fault-injection harness for testing how configured applications handle uncertain external writes under real process crashes (`SIGKILL`), dropped TCP replies, and stale-lease races.

## Run it

Requires Node.js 20+ and PostgreSQL 14+ (either `postgres` / `initdb` in `PATH`, or `SEIGO_ONCE_PG_DSN` pointing to a running PostgreSQL database). No external npm packages are required.

```bash
node tools/fault-lab/run.mjs          # Markdown report
node tools/fault-lab/run.mjs --json   # JSON report with sanitized per-trial histories
node --test tools/fault-lab/lab.test.mjs
```

## Scenarios

Every trial runs real OS worker processes against an independent HTTP target ledger (`ledger.mjs`) that simulates a non-idempotent API returning `202 Accepted`:

1. **`crash-before-dispatch`:** worker records intent, then receives `SIGKILL` before sending to the target; a retry worker runs after the lease expires.
2. **`lost-reply-after-commit`:** target commits the write to its ledger and immediately destroys the TCP socket; a retry worker runs.
3. **`kill-after-response-before-save`:** target commits and replies `202`, and the worker receives `SIGKILL` before persisting the result locally; a retry worker runs after the lease expires.
4. **`stale-lease-concurrent-retry`:** worker 1 executes a slow write exceeding the lease; worker 2 concurrently attempts the same key after lease expiry while worker 1 finishes.

## Outcome classes

Ground truth is always the independent external ledger, never the system under test's own logs:

| Outcome | Meaning |
| :--- | :--- |
| **`completed`** | External ledger recorded exactly 1 write and the caller settled as succeeded. |
| **`safe-but-unresolved`** | External ledger recorded 0 or 1 write (no duplicate) and the caller held the action as unknown for recovery. Never scored as `completed`. |
| **`invariant-failure`** | External ledger recorded 2 or more writes for one intent key (duplicate external effect), or the caller reported succeeded with 0 external writes. |
| **`harness-error`** | The test runner or setup failed unexpectedly. |
| **`inconclusive`** | The worker timed out or the oracle could not determine the final state. |

## Targets tested

- **`naive-retry`:** plain HTTP call retried on error (demonstrates duplicate writes on lost replies, post-response crashes, and concurrent retries).
- **`naive-db-check`:** check-before-send PostgreSQL pattern (`SELECT` before send, `INSERT` after send; demonstrates that a hand-rolled table still double-sends under lost replies, post-response crashes, and stale leases).
- **`seigo-once-truthful`:** `seigo-once` with a truthful `find` probe against the external ledger. Note that `crash-before-dispatch` honestly ends as `safe-but-unresolved` because `seigo-once` cannot prove a crashed worker did not send before dying; an operator settles it.
- **`seigo-once-blind`:** `seigo-once` when the external API has no lookup endpoint or returns `503`. Holds every ambiguous case as `safe-but-unresolved` with zero duplicates.
- **`seigo-once-delayed`:** `seigo-once` when the external lookup endpoint lags behind writes (eventual consistency). Holds ambiguous cases as `safe-but-unresolved` during lag with zero duplicates.

## Limits

This lab tests a local HTTP ledger and real PostgreSQL commits on one host. It does not prove third-party vendor SLAs, power-loss disk durability, or multi-region failover behavior.
