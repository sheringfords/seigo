# Workflow engines

**Experimental, tested with stubs only:** not run against a live Temporal or Restate.

A durable workflow engine remembers which steps finished. It cannot know whether
a step whose worker died had its effect. Its answer is to run the step again,
and that is how a customer pays twice. Seigo knows, because it records the
effect before sending it. So keep the workflow in the engine, and send its side
effects through Seigo.

## The contract

1. **One key per step.** The idempotency key comes from the engine, namespace,
   workflow ID and step ID. It never contains the attempt.
2. **Send the effect** to `/mcp/<target>` or `/proxy/<target>/<path>` with that
   key in `X-Seigo-Key`.
3. **Follow the directive:**

| Directive | In the engine |
|---|---|
| `complete` | Return the value. The step is finished |
| `retry` | Fail the attempt as retryable |
| `wait` | A person or a probe must act. Try the step again later, for example in 30 seconds, without using up the attempts |
| `fail` | Fail the step as *not* retryable. No attempt of it had an effect, so compensating earlier steps is right |

An uncertain effect is always `wait`, never `fail`. An engine that compensates
on `fail` would otherwise undo, or start over, while the effect may have
happened.

A **refusal** (`outcome` is `refused`) is `wait` too, except `policy_denied`.
Seigo applies a policy after it has looked for a run under the step's key, so
that answer covers earlier attempts. Other refusals do not:

- Some can come before the look: a token that no longer works (`401`), a
  quarantine, a label that may not leave, an unknown target, a lease. An earlier attempt
  may have had its effect and lost its answer.
- Some are about **another run** of the step: `idempotency_conflict` (the same
  step with other arguments, for example after a deployment),
  `idempotency_key_forbidden` (the key belongs to another caller),
  `business_intent_replanned` and `stored_request_corrupt`.

Waiting alone does not resolve a refusal, so alert on its `code`. Restore the
token, the lease or the arguments, and the step goes on where it was. To give a
step up, first look for a run under its key (`run_id`, if Seigo may name it),
then fail it by hand, or give the new work a new step ID.

The key is `"wf1_"` and the hex SHA-256 of `seigo-workflow-v1`, then for each of
the four parts its length in bytes as four big-endian bytes, then the part in
UTF-8. Answers are classified by status, `X-Seigo-State` and Seigo's `error`
code. [`protocol/vectors/adapters/workflow.json`](../../protocol/vectors/adapters/workflow.json)
has test cases for both, which the Go, Python and TypeScript helpers pass.

## Temporal (Python)

```python
from datetime import timedelta
from temporalio import activity
from temporalio.exceptions import ApplicationError
from seigo.workflow import run_step

@activity.defn
async def charge(order_id: str, amount: int) -> dict:
    info = activity.info()
    r = await run_step(SEIGO_URL, SEIGO_TOKEN, engine="temporal", namespace=info.workflow_namespace,
                       workflow_id=info.workflow_id, step_id="charge",   # a name, not the attempt
                       target="payments", tool="charge", arguments={"order": order_id, "amount": amount})
    if r["directive"] == "complete":
        return {"run_id": r["run_id"], "value": r["value"]}
    if r["directive"] == "fail":
        raise ApplicationError(f"refused: {r['code']}", non_retryable=True)
    raise ApplicationError(r["code"] or r["outcome"], type=r["directive"],
                           next_retry_delay=timedelta(seconds=30 if r["directive"] == "wait" else 2))
```

Give the activity a retry policy without a maximum number of attempts, or an
approval that takes a day will fail the workflow. If a workflow ID is used again
for a new piece of work, add something to `workflow_id` that tells them apart.

## Restate (TypeScript)

```ts
import { TerminalError } from "@restatedev/restate-sdk";
import { runStep } from "./sdk/ts/src/workflow.mjs";

const paid = await ctx.run("charge", async () => {
  const r = await runStep({ url, token }, { engine: "restate", namespace: "orders", workflowId: ctx.key, stepId: "charge" },
    { target: "payments", tool: "charge", arguments: { order, amount } });
  if (r.directive === "complete") return r;
  if (r.directive === "fail") throw new TerminalError(`refused: ${r.code}`);
  throw new Error(r.code || r.outcome); // Restate runs it again
});
```

These two snippets show where the calls go. They were not run against Temporal
or Restate.

## Evidence for the whole workflow

`internal/adapters/workflow` is the reference in Go. Besides steps it has a
`Saga` that records each finished step and its run with `/v1/tx`, so that the
workflow has one signed history, and `seigo tx repair` can undo a failed branch.
It needs an operator's token. Every call can be repeated. A step that comes back
with another run is refused, because one of the two effects is then a duplicate.

## Limits

- Tested with a model of an engine that loses answers, waits and loses its
  history, not with a real engine.
- Seigo does not run workflows, timers or retries, and offers no callback when an
  approval arrives. The engine asks again.
- **A misconfigured step waits.** A step that was never sent and never will be,
  because its target does not exist for example, waits like one that may have
  been. Only a person can tell them apart, so the alert on `refused` matters.
- `policy_denied` covers the attempts made by the same principal against the same
  target. A step that changes either has another key.
- The helpers send a bearer token and do not support `--require-dpop`.
