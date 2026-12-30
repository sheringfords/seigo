# Effects that Seigo does not send

`/proxy` and `/mcp` send a write for you. Some writes are no HTTP call: a SQL statement, an RPC, a message
to a queue. For these, your own program is the worker. It asks Seigo for a claim, carries out the effect, and
reports the outcome.

Policy, approvals, locks, leases, rules, quarantine and evidence are the same as for `/proxy`, because the
same kernel decides.

**Seigo does not see what the worker does.** It cannot stop a program that writes without a claim. The
receipt says that the worker reported the outcome, and not that Seigo saw it.

## Configure a target

```yaml
version: 2
agents:
  billing: { targets: [ledger] }
operators:
  ops: {}
targets:
  ledger:
    designate: { worker: { actions: [transfer, refund] } }
    policy: { default: require_approval, auto_approve_if: ["amount <= 100"] }
```

In a version 1 file, write `worker: true` on the target, and name its actions in `allow_tools`.

- A worker target has no `base_url`, and `/proxy` and `/mcp` answer `404` for it.
- `effect`, `tool_effects`, `reconcile`, `allow_timed_absent_retry`, `total_deadline` and `policy` mean what they mean on other targets.
- An attempt takes at most 4 minutes and 30 seconds, because its lock lasts for 5 minutes.

## Use `Do`

`Do` makes all calls of the protocol. It needs no package besides the standard library. In Go:

```go
client, err := seigo.New("http://127.0.0.1:7700", token)
transfer := seigo.Effect{Client: client, Target: "ledger", Action: "transfer",
	Input: map[string]any{"amount": 40, "to": "acct_7"}, ResourceKey: "acct_7"}

res, err := transfer.Do(ctx, "invoice-42", func(ctx context.Context, c seigo.Claim) (any, error) {
	_, err := db.ExecContext(ctx, `INSERT INTO transfers (op, fence, amount) VALUES ($1, $2, 40)`, c.OperationKey, c.FenceToken)
	return nil, err
}, func(ctx context.Context, c seigo.Claim) (seigo.Finding, error) {
	var n int
	err := db.QueryRowContext(ctx, `SELECT count(*) FROM transfers WHERE op = $1`, c.OperationKey).Scan(&n)
	if n > 0 {
		return seigo.Finding{Verdict: seigo.Succeeded, Reason: "the row is there"}, err
	}
	return seigo.Finding{Verdict: seigo.Absent, Reason: "no such row"}, err
})
```

In Python (`sdk/python`):

```python
res = await client.do("invoice-42", insert_transfer, look_up_transfer,
                      target="ledger", action="transfer", input={"amount": 40}, resource_key="acct_7")
```

In TypeScript (`sdk/ts`):

```ts
const res = await client.do("invoice-42", insertTransfer, lookUpTransfer,
  { target: "ledger", action: "transfer", input: { amount: 40 }, resourceKey: "acct_7" });
```

The Go package is `github.com/sheringfords/seigo/sdk/go`.

### What the function has to do

1. **Store the operation key with the change**, in the same transaction. The probe finds the change by it.
2. **Compare the fence token** if the target can, in the transaction of the write ([how](provider-contracts.md#how-a-target-checks-the-fence-token)). It grows with each claim of the same `resource_key`. Without
   one it grows with each attempt of the run. A target that refuses a lower token is safe from a worker that comes back late.
3. **End with the claim.** Its context, or `signal` in TypeScript, ends at the timeout. In Python only a coroutine is ended.
4. **Return `NotApplied` only if nothing changed for certain**, for example after a rollback. Every other error means that
   the outcome is unknown.

### What the probe has to do

It only reads. It answers `succeeded`, `failed`, `confirmed_absent` or `inconclusive`, and says what it read. It must read
what the target has committed, and not a replica that lags behind. If it fails, the answer counts as `inconclusive`.
Without a probe, an unknown outcome waits for `seigo reconcile`, or for the `reconcile` probe of the target.

### What `Do` returns

| Go | Python and TypeScript | Meaning | Call `Do` again with the same key? |
| :--- | :--- | :--- | :--- |
| `*Result` | `EffectResult` | It succeeded, now or before. `Receipt` is the signed evidence | It returns the same outcome |
| `ErrApprovalRequired` | `ApprovalRequiredError` | An operator has to approve it | Yes, after the approval |
| `ErrInFlight` | `InFlightError` | Another caller holds the claim or the resource | Yes, later |
| `ErrUncertain` | `UncertainError` | It may have happened | Yes, after `RetryAfter`. `Do` asks the probe first |
| `ErrFailed` | `EffectFailedError` | It did not happen, and never will under this key | No. Use a new key |
| `ErrRefused` | `PolicyDeniedError` | A policy, a grant or another check refused it | No |
| `ErrRefused` | `RefusedError` | The call is not valid, or its key was used for another effect. `PolicyDeniedError` is a kind of it | No |

Each error has the `code` of the server, `outcome` (what is known about the effect) and `retryable` (whether the same call may come again). In Go they are fields of `*seigo.Error`.

### Redirects and timeouts

- `Do` follows no redirect. The requests hold the claim and the result, and those go to no other server. A redirect is an error.
- Each request has a timeout, which covers the whole answer. It is 30 seconds by default. Set `Client.Timeout` in Go, `timeout` in
  Python, or `effectTimeoutMs` in TypeScript.
- Keep the timeout above the `queue_timeout` and `queue_wait` of the server, because a claim may wait that long.
- `Do` sends a settlement up to four times, and waits at most 10 seconds for each answer. If none comes, the outcome is unknown.

`Receipt` is a text. Keep its bytes as they are: `seigo verify --key .seigo/signing.pub receipt.json` checks them offline.

## The four calls

All are `POST` with the token of the agent. An agent acts on its own effects only. An effect of another tenant is a `404`.

| Call | Body | Answer |
| :--- | :--- | :--- |
| `/v1/effects/prepare` | `idempotency_key`, `target`, `action`; optional `input`, `resource_key`, `search_attributes`, `callback_url` | `run_id`, `operation_key`, `state` and `decision`. It claims nothing |
| `/v1/effects/{id}/claim` | none | `dispatch_owner`, `dispatch_generation`, `fence_token`, `lease_expires_at`, `timeout_ms`. One caller gets it, once |
| `/v1/effects/{id}/settle` | `dispatch_owner`, `dispatch_generation`, `outcome` (`succeeded`, `failed`, `uncertain`); `reason` unless it succeeded; optional `result` | `state`, `outcome`, and `receipt` if the run is settled |
| `/v1/effects/{id}/reconcile` | `verdict`, `reason`, `observed_after`; optional `evidence` | `decision`, `state`, and `receipt` if the run is settled |

`decision` says what to do next:

| `decision` | Do this |
| :--- | :--- |
| `claim` | Claim it |
| `approval_required` (`202`) | Wait for the approval. Then prepare or claim again |
| `in_flight` | Wait: a claim is held |
| `uncertain` | Look at the target, and call `reconcile` |
| `settled` | Nothing. `outcome`, `result` and `receipt` are in the answer |

Every answer about an effect has `server_time`, and `effect_outcome` once it ended: `succeeded`, `failed`, `rolled_back` or `uncertain`. An error is
[a problem](rfcs/RFC-006-seigo-effect-wire-protocol.md#322-errors-are-problems), whose `outcome` is another list. These refusals have a code of their own:

| Code | Status | Meaning |
| :--- | :--- | :--- |
| `approval_required`, `operation_in_flight`, `already_settled`, `resource_conflict` | 409 | It cannot be claimed now |
| `blocked_blind_replay` | 409 | The outcome of the last attempt is unknown. Nobody gets a claim before `reconcile` |
| `lease_lost` | 409 | The owner or the generation does not hold the run now. The settlement changed nothing |
| `quiescence_pending` | 409 | The write may still arrive. Look again after `Retry-After` |
| `not_uncertain` | 409 | `reconcile` is only for an unknown outcome |
| `not_a_worker_target` | 400, 409 | The target has no `worker: true` |

A worker whose first settlement arrived, but whose answer was lost, sends the same settlement again. It gets the same outcome with `repeated: true`.

With a `heartbeat_timeout`, the worker sends `dispatch_owner` and `dispatch_generation` to `/v1/runs/{id}/heartbeat`. `Do` sends no
heartbeats, so do not set `heartbeat_timeout` on a target that you use with it.

## When the outcome is unknown

A worker that dies leaves its claim. When the claim ends, the run is UNCERTAIN, and nobody gets another claim blindly.

- **"It is there"** settles the run as succeeded at any time.
- **"It is not there" and "it failed"** count only if the look began after the timeout of the attempt plus 5 seconds. For that,
  send as `observed_after` the `server_time` of an answer that you had before you looked. Seigo compares its own clock only.
- **An absent effect may be claimed once more** if the target has `allow_timed_absent_retry: true`, or knows the key
  (`effect: idempotent` with `dedupe_retention`). Otherwise the run ends as failed, and the next attempt needs a new key. The
  [timing assumption](provider-contracts.md#the-timing-assumption-of-a-retry-after-absent) is the same as for a probe.
- **A `pivot`** that is absent or failed needs an operator.
- **If the target has a `reconcile` probe, Seigo asks it**, and the verdict of the caller does not count.

The verdict of a caller is recorded as `outcome_claimed`, signed, with the name of the agent. It is never recorded as a probe of Seigo.
The lock of an unknown outcome stays until it ends by itself, also after `reconcile`.

## Limits

- An agent that lies to its own worker, or a worker that lies to Seigo, gets a signed receipt of a lie. Use a `reconcile` probe on
  the target when the word of the agent is not enough.
- A child scope cannot claim effects, and `X-Seigo-Git-Intent` is refused.
- `prepare` makes every check, and `claim` makes them again. A budget is reserved at the claim.
