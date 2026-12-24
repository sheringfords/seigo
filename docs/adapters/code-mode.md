# Code mode

In code mode a model writes one program, and the program makes many tool calls.
A harness that gates "run this program" gates all of them with one decision.
`seigo codemode serve` gates each call: every one has its own key, policy
decision, lease and label check, approval and signed evidence.

```
sandbox (generated code) ──► seigo codemode serve ──► seigo serve ──► tools
   execution token              Seigo agent token        provider secrets
```

## Set it up

```bash
export SEIGO_TOKEN=<agent token of the Seigo server>
export SEIGO_CODEMODE_CONTROL_TOKEN=$(openssl rand -hex 32)   # for the harness
seigo codemode serve --server http://127.0.0.1:7700
```

For each program the harness registers an execution:

```bash
curl -s http://127.0.0.1:7790/v1/executions \
  -H "Authorization: Bearer $SEIGO_CODEMODE_CONTROL_TOKEN" -d '{
  "execution_id": "task-42",
  "code_sha256": "<sha256 of the program>",
  "allow": [{"target": "crm", "tool": "update_contact"},
            {"target": "billing", "method": "POST", "path_prefix": "/v1/refunds"}],
  "max_calls": 20,
  "ttl_seconds": 600,
  "authority": {"X-Seigo-Lease": "<lease>", "X-Seigo-IFC-Session": "<session>"}
}'
```

The answer holds a `token`. Start the sandbox with `SEIGO_CODEMODE_URL` and
`SEIGO_CODEMODE_TOKEN`, and let its network reach the gateway only. The program
imports a small client ([Python](../../examples/code-mode/seigo_codemode.py),
[JavaScript](../../examples/code-mode/seigo_codemode.mjs)):

```python
from seigo_codemode import tool, http

tool("crm", "update_contact", id=7, tier="gold")
http("billing", "POST", "/v1/refunds", {"invoice": 7})
```

Any other language can send `POST /v1/call` with `seq`, `target` and either
`tool` and `arguments`, or `method`, `path` and `body`. `seq` counts the calls
of the program from 1.

## When a call needs approval, or its answer is lost

The call raises `CallStopped` and the program should end. No later call runs
until that one settles. After the approval (or reconciliation) the harness
registers the same `execution_id` with the same code and runs the program again
from the start. The calls that already happened answer from Seigo's record.

This works only if the program does the same thing again. If call 3 is suddenly
another call, it is refused and the execution stops. Keep random values and the
clock out of the program, or pass them in.

## What the sandbox cannot do

It cannot choose the key, the principal, the lease or the labels, call a tool
that was not registered, make more calls, or register another execution. It
never sees a provider secret or a Seigo token. An operator stops a running
execution with `seigo quarantine`, using the `tx_id` from the registration, or
with `DELETE /v1/executions/<id>`.

## Limits

- The gateway keeps executions in memory. After a restart the harness registers
  them again. A call that was uncertain stays blocked in Seigo, but the gateway
  no longer knows that *later* calls should wait for it.
- After a restart, a changed call to the *same* target is still refused, by
  Seigo. One to another target is not recognized as a change.
- Seigo sees the calls that go through the gateway. Keeping the program from
  reaching a tool in another way is the sandbox's job.
- The gateway authenticates with a bearer token. A server with `--require-dpop`
  is not supported.
- All executions of a gateway act as one Seigo principal.
- Paths with percent-encoding are refused.
