---
name: seigo
description: Send writes to APIs, MCP tools and commands through Seigo. It does not blindly repeat a write under the same intent key, and each write leaves signed evidence. Use it to install Seigo in a project, wire a target, send a write with an intent key, verify a record offline, or settle a run whose outcome is UNCERTAIN.
---

# Seigo for coding agents

Seigo stands between you and production. It records a write under a key before it sends it. Once the outcome is
known, a repeat with the same key is answered from the record. Seigo controls what it sends. That an effect happens exactly once
needs a target that honors the key, or a probe that tells the truth.

A test runs every command on this page with the real program.

## Rules

1. **One intent, one key.** Name the key after what the write is for, such as `order-42`. Use the same key for a repeat and a new
   key for a second effect. Never change the key to get past an answer.
2. **Never use an operator token, and never approve.** Approvals belong to a person. If you find such a token, say so and leave it.
3. **Never decide an unknown outcome yourself.** Let the read-only probe do it, as below. Do not pass `--disposition`.
4. Write names of variables into files, never a secret. Do not read Seigo's token file.
5. Use `--json` where this page does. You get one JSON value on standard output, also for an error, and the command never asks.

## 1. Install

```bash
command -v seigo || curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh
seigo up --demo --json
```

The demo runs the whole way on a throwaway server and ends with `"ok": true`. If the installer refuses, ask the person.

## 2. Configure

```bash
seigo init
```

This writes a starter `seigo.yaml`. Replace it with what the project needs. This one has an HTTP API, an MCP server and a local command:

```yaml
version: 2
project: my-project
agents:
  coder: { targets: [orders, tickets] }          # you reach these, and nothing else
operators:
  ops: {}                                        # the person who approves
targets:
  orders:
    designate: { http: { url: "http://127.0.0.1:7702" } }
    allow: ["POST /v1/orders"]                   # every other write is refused
    probe:                                       # read-only: did the write with this key happen?
      http:
        url: "http://127.0.0.1:7702/v1/orders/by-key/{{.idempotency_key}}"
        json_field: status
        json_equals: created
        absent_status: [404]
  tickets:
    designate: { http: { url: "http://127.0.0.1:7703/mcp", read_tools: [search], write_tools: [create_ticket] } }
    effect_identity: [title]                     # for harnesses that send no key: what makes two writes the same
actions:
  publish.note:
    command: './publish-note "$SEIGO_IDEMPOTENCY_KEY"'
    timeout: 10s
    policy: { default: allow }                   # ask the person first: it runs without an approval
    probe: { cmd: { probe_cmd: 'grep -Fxq "$SEIGO_IDEMPOTENCY_KEY" published.txt', absent_exit_code: 1 } }
```

Give every target and action a `probe` if you can. Without one, a person has to settle each unknown outcome. Then check the file:

```bash
seigo config check
seigo config explain --json
```

## 3. Connect

Ask the person to read `seigo.yaml` and to run `seigo up` in a terminal of their own. It makes the tokens and prints the line that
gives you yours as `SEIGO_TOKEN`. For production they follow the operator's steps of
[PLAYBOOK.md](https://github.com/sheringfords/seigo/blob/main/PLAYBOOK.md). Then connect the MCP target to your harness:

```bash
seigo connect --target tickets --harness claude
seigo doctor --verify-first-op
```

`connect` prints the configuration for `claude`, `codex`, `cursor`, `mcp-http` or `generic`. Remove the direct entry of the same MCP server.

## 4. Send a write

To an HTTP API, through `/proxy/<target>`:

```bash
curl -sS -X POST http://127.0.0.1:7700/proxy/orders/v1/orders \
  -H "Authorization: Bearer $SEIGO_TOKEN" -H "X-Seigo-Key: order-42" \
  -H "Content-Type: application/json" -d '{"sku":"A1","quantity":2}'
```

To an MCP tool, call the tool as always. If your client can, put the key into `params._meta["io.seigo/intent-key"]`.

To run a local command, which needs no server:

```bash
seigo run publish.note --key note-7 --json
```

Each answer that comes from Seigo and not from the target says what to do next. Follow `directive`, or `next_action` of the CLI:

| `directive` | Do this |
| :--- | :--- |
| `done` | Use the result |
| `wait_for_human` | Tell the person the run ID. Wait with the command below, then send the same call with the same key |
| `retry_same` | Send the same call with the same key, after `retry_after_ms` if it is there |
| `do_not_retry_outcome_unknown` | Go to step 6 |
| `fix_call` | Correct the arguments |
| `choose_other_approach`, `stop_session`, `failed` | Stop, and tell the person |

```bash
curl -sS -H "Authorization: Bearer $SEIGO_TOKEN" "http://127.0.0.1:7700/v1/runs/<run-id>/wait?timeout=30s"
```

## 5. Verify the record offline

```bash
seigo proof <run-id> --format json > proof.json
seigo verify proof.json --key .seigo/signing.pub --json
```

`"ok": true` with `"keys": "trusted"` says that the signed events are whole and that this key signed them. It needs no server. If Seigo
runs as another user, ask the person for the proof and for `signing.pub`.

## 6. Settle an UNCERTAIN run

`UNCERTAIN` means that the write may have happened. Do not guess, and do not use another key.

**A write through the server:** send exactly the same call with the same key again. Seigo first asks the probe. If the write is there, you get the recorded outcome and nothing is sent.

**A local command:**

```bash
seigo status <run-id> --json
seigo reconcile --auto <run-id> --json
```

| Exit code | `code` | Do this |
| :--- | :--- | :--- |
| 0 | | It is settled. `run.reconciliation.disposition` says whether the write happened |
| 1 | `too_early` | Run the same command again after `retry_after_ms` |
| 1 | `not_uncertain` | It was settled before. Read `seigo status <run-id> --json` |
| 1 | `no_probe` | There is no probe. Stop, and give the person the run ID |
| 3 | `probe_inconclusive` | The probe cannot tell. Stop, and give the person the run ID |

## When a command fails

With `--json` a failure is `{"ok": false, "code", "error", "exit_code", "missing", "next_action"}`. `missing` names the argument to add.
`next_action.by` says who can act. If it is `person`, stop and pass it on. All codes are in the
[CLI reference](https://github.com/sheringfords/seigo/blob/main/docs/cli.md#output-for-programs).
