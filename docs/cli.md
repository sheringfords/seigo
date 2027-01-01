# CLI reference

`seigo help` shows six verbs, which follow a change from the setup to its evidence: `init`, `up`, `connect`,
`approve` (with `deny` and `changes`), `verify` and `shadow`. `seigo admin` lists every other command, and
`seigo help <command>` explains one.

Every command also works without `admin`: `seigo serve` and `seigo admin serve` are the
same. `seigo x <command>` of version 1.4 still works too. Scripts need no change. `seigo start` is `seigo up`.

## Everyday commands

```bash
seigo init [--harness <claude|codex|cursor|openclaw|t3code|rex|executor> [--server <url>] [--target <name>] [--write]] [--service <launchd|systemd>] [--state <dir>]
seigo up --demo [--keep] [--port <n>]
seigo up [--json] [--env-file <file>] [serve flags] | seigo up --init-tokens
seigo connect [--target <name>] [--harness claude|codex|cursor|mcp-http|generic] [--server <url>] [--stdio]
seigo changes [--all] [--json] [--limit 10]
seigo approve <id> [--actor <name>] [--json]
seigo deny <id> [--reason "..."] [--json]
seigo verify <file | run-id | session> [--key <signing.pub | key_id=base64> | --key-history <keys.json>] [--anchor <log> --anchor-proof <file> [--bundle <proof.json>]] [--require-terminal] [--json]
seigo shadow <create|changes|verify|evidence|replay|promote|settle|status|discard|traffic|disengage|rule|rules|rule-mode|rule-summary|catches|false-reject|retire-rule|check-receipt|refresh-template> [flags] [<session>]
```

### Start

`seigo init` writes a starter `seigo.yaml` in which the agent `agent` reaches the target `default` and nothing else. With `--harness
claude --write` it also writes `.mcp.json`.

`seigo up` checks `seigo.yaml`, reads the tokens from `~/.config/seigo/env` and runs `seigo serve`. If `seigo.yaml` names no agent and
no operator, as after `seigo init`, the first start makes a token for `agent` and one for `operator` in that file, with mode 0600. It
prints no token. It makes none if you pass tokens, or `--insecure-local-dev`. If `seigo.yaml` names principals, a missing
token is an error, and `seigo up --init-tokens` makes what is missing.

### Changes

A change is a call that an agent sent, a shadow session, or a transaction. The three keep
their own records and IDs, and what Seigo can promise about each differs, so `show` says what is
known instead of calling a change safe.

`changes`, `show` and `deny` ask the server in `--server` or `SEIGO_SERVER`, with an operator's
token in `SEIGO_TOKEN`. Without a server, or with `--state`, they use the local state directory of
`seigo proxy`.

| | A held call | A shadow session |
| :--- | :--- | :--- |
| `seigo approve <id>` | Sends it, once. For `seigo proxy` it asks you at a terminal, and the agent's next identical call sends it | Shows what was verified, asks you at a terminal and promotes exactly that, if you are a steward |
| `seigo deny <id>` | Ends it. The same call stays refused | Discards it |
| `seigo verify <id>` | Checks the signed record in the local state directory | Runs the session's checks on the server |

`seigo approve` looks in the local state directory first, and asks `SEIGO_SERVER` about a call that
is not held there. Transactions are listed and shown, and `seigo tx` decides about them.

A promotion names the verification that you looked at, by the signature of its witness. If the
session was verified again in the meantime, the server refuses (409 `session_changed`), and without
a name it starts nothing (428 `witness_required`). `seigo approve` sends the witness that it showed.
In a script, read `seigo show <session>` and pass the signature: `seigo approve <session> --witness
<signature>` or `seigo shadow promote --witness <signature> <session>`. A promotion that a crash
interrupted continues without it.

`seigo connect` writes the address in `--server`, or in `SEIGO_SERVER`, or else
`http://127.0.0.1:7700`, where `seigo serve` listens. **Up to version 1.2 the default was port 8787.** If
your server listens there, pass `--server http://127.0.0.1:8787`.

### Verify

`seigo verify <file>` looks into the file and runs the check for its kind:

| File | Needs | The same as |
| :--- | :--- | :--- |
| Proof bundle | nothing, but give `--key`: without it the key in the file is used | |
| [Execution Witness](witness-v1.md) | `--key`. The exit code is 3 if no given key signed it | `seigo witness verify` |
| Shadow receipt | one `--key` | `seigo shadow check-receipt` |
| Execution receipt | `--key` or `--key-history`. `--require-terminal` refuses a run that has not ended. It needs the receipt: with an ID, or with other evidence, the command ends with exit code 2 | `seigo receipt verify` |
| [Anchor log](keys-and-anchors.md) | `--key` or `--key-history` | `seigo anchor check` |
| [Epoch bundle](keys-and-anchors.md#move-old-runs-to-bundles) | `--key` or `--key-history`. With `--anchor` also that its epochs are those of the log | |
| [Probe pack](probe-packs.md) | nothing. `seigo probe verify --attest` also signs it | `seigo probe verify` |

What a file says it is decides only which check runs, and each check verifies the file by itself.

`seigo-inspect` is a separate program with a read-only view of runs, transactions and live events.

## One way to production

`seigo serve` is the one server that enforces the rules, and `seigo up` starts it. An agent reaches it in one of two ways:

- **MCP:** the harness runs `seigo connect --stdio`, which only passes messages on to `/mcp/<target>`.
- **HTTP:** the agent calls `/proxy/<target>/...` itself.

`seigo proxy` and `seigo wrap` are kept for older setups, and say so when they start. They gate one stdio MCP server without `seigo serve`, run as the user of the
agent, and know no grants. Use them only for a local server that has no HTTP. For new setups give the MCP server an HTTP address and
make it a target.

## Output for programs

`up` (also `start`), `run`, `status`, `list`, `changes`, `show`, `approve`, `deny`, `reconcile`, `verify`, `probe verify` and `target verify-idempotency`
take `--json`. Then the command prints one JSON value on standard output, also for an error and a wrong flag. Logs go to standard error.

**No command of this list asks a question with `--json`, or if standard input or output is no terminal.** What only a person can confirm is refused at once.

A command that ends with exit code 0 prints `"ok": true` and its result. Any other one prints:

```json
{
  "ok": false,
  "code": "missing_argument",
  "error": "seigo status needs <run-id>",
  "exit_code": 2,
  "missing": ["<run-id>"],
  "next_action": { "by": "agent", "command": "seigo list --json", "why": "It lists the runs and their IDs." }
}
```

`next_action` is there if something helps. `by` says who can do it: `agent` is the caller, and `person` is somebody with a terminal, a secret or the
right to decide. It has a `command`, an `endpoint` of the server, or both. Some problems also have `run`, `report` or `retry_after_ms`. New fields can be added.

| Exit code | Meaning |
| :--- | :--- |
| 0 | Done, or the evidence holds |
| 1 | Not done, or the evidence does not hold. `code` says why |
| 2 | The command line is wrong or not complete |
| 3 | The outcome is not known: `uncertain_outcome`, `probe_inconclusive`. For a witness: no given key signed it, `not_trusted` |
| 4 | `seigo run`: the run waits for a person or is running |
| 5 | `seigo run`: an equal call without a key was made before, and nothing was executed |

| `code` | Meaning |
| :--- | :--- |
| `usage`, `missing_argument` | The command line is wrong, or `missing` has to be added. The second one also has exit code 1, if `seigo.yaml` or the environment asks for it |
| `needs_person` | Only a person at a terminal can confirm this |
| `not_found`, `no_config`, `bad_config` | Nothing has this ID. There is no `seigo.yaml` here, or it is not valid |
| `unauthorized`, `server_refused`, `server_unreachable` | `SEIGO_TOKEN` is missing or has another role. The server said no. Nobody answers at the address |
| `uncertain_outcome` | The effect may have happened |
| `not_uncertain`, `no_probe`, `probe_inconclusive`, `too_early` | `seigo reconcile`: the run is settled or still runs. It has no probe. The probe cannot tell. The request can still arrive, so ask again after `retry_after_ms` |
| `approval_required`, `in_flight`, `duplicate_call`, `key_conflict` | `seigo run`: a person decides first. The run has not ended. An equal call was made before. The key belongs to another call |
| `not_verified`, `not_trusted`, `not_confirmed` | The evidence does not hold. No given key signed it. The target did not pass the check |
| `failed` | Anything else. `error` says what |

- `seigo up --json` prints its value when the server takes calls: `state`, `url`, `config` and `pid`. It then runs until it is stopped, and prints nothing more.
- `seigo verify --json` says in `keys` who vouches: `trusted` for a key that you gave, `own` for that of this installation, and `bundled` if the key came with the file. A
  `bundled` key proves only that the file is whole, not who signed it.
- An approval of a local call has no flag that skips the terminal. `seigo approve <id> --server <url>` and `seigo approve <session> --witness <signature>` need none, and need the token of an operator.

An agent starts with [SKILL.md](../SKILL.md).

## All other commands

```bash
seigo show <id> [--json]
seigo doctor [--state <dir>] [--remote --server <url>] [--verify-first-op]
seigo policy test [--json] <policy.yaml> <fixtures.json>
seigo config explain [--json | --yaml] [<file>] | seigo config check [<file>]
seigo target verify-idempotency <target> (--tool <name> | --path </path>) --allow-effects [--json] [--read-tool <name> | --read-path </path>] [-- <server command>]
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--tls-cert <pem> --tls-key <pem> [--mtls-client-ca <pem>]] [--trust-upstream-tls] [--insecure-local-dev] [--agent-uid <uid|name>] [--unsafe-allow-shared-state-dir] [--webhook <url>] [--allow-shell-actions] [--allow-local-shadow-verify] [--appa-default-budget-bits 64] [--authority-checkpoint <file>] [--unsafe-no-authority-checkpoint] [--rotate-incarnation] [--unsafe-allow-fsync-off] [--drain-timeout 15s] [--log-format text|json] [--anchor-file <log>] [--anchor-url <https://...>] [--anchor-interval 5m] [--min-free-disk-mib 1024]
seigo proxy [--scope <name>] [--state <dir>] [--policy-default deny|require_approval|allow] [--principal <name>] [--session-id <id> --epoch <n>] -- <mcp-cmd> [args...]
seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--policy-default deny|require_approval|allow] -- <mcp-cmd> [args...]
seigo verifier <keygen|serve|enroll|revoke|check-sandbox> [flags]
seigo tx <begin|step|attach|commit-step|commit|compensate|repair|resolve|status|list> [args...]
seigo run <action> [--key <key>] [--input k=v ...] [--approve] [--json]
seigo status <run-id> [--json] | seigo list [--json] [--limit N] | seigo watch [--osc7501 --server <url>]
seigo reconcile <run-id> [--auto | --disposition <succeeded|failed|rolled_back> --reason "..." [--generation <n>]] [--json]
seigo proof <run-id> | seigo receipt verify <receipt.json> --trusted-key <pub.pem>
seigo witness export --run <run-id> [--session <id>] [--format standalone|in-toto] [--out <file>] | seigo witness verify <file> --key <key_id>=<base64> [--mod-proof]
seigo key <show|history|rotate> [--state <dir>] | seigo key encrypt --passphrase-file <file> | seigo key compromised <key-id> --at <time> [--anchor <log>]
seigo anchor publish [--file <log>] [--url <https://...>] [--new-log] | seigo anchor prove <run-id> | seigo anchor check <log>... --key-history <keys.json>
seigo anchor export --file <log> --out <dir> [--older-than 720h] [--config <seigo.yaml>] [--state <dir>] [--dsn <dsn>]
seigo anchor prune <bundle>... --file <log> [--older-than 720h] [--dry-run] [--config <seigo.yaml>] [--state <dir>] [--dsn <dsn>]
seigo probe verify <pack.yaml> [--json] [--attest <file>] [--state <dir>]
seigo quarantine <agent-or-run-id> [--tx <tx-id>] [--reason "..."]
seigo codemode serve --server <url> [--listen <addr>]
seigo inference serve --engine <vllm|sglang|sglang-low-first> --upstream <url>
seigo evidence <keygen|sign> [flags]
```

- `seigo key` shows, encrypts and changes the signing key, and marks one that was stolen. `seigo anchor` keeps the signed roots of the
  log outside of the server. See [signing keys and anchors](keys-and-anchors.md).
- `seigo anchor export` copies runs that are over into signed bundles and deletes nothing. `seigo anchor prune` checks a bundle against the anchor log and
  then deletes its runs from the store. Both need the `seigo.yaml` of the servers. See [move old runs to bundles](operations.md#move-old-runs-to-bundles).
- `seigo serve --min-free-disk-mib` sets the free space that the disk of the state directory needs. 0 turns the check off. See [disk space](operations.md#disk-space).
- `seigo verify --merkle` and `--anchor` need `--key` or `--key-history`. The key inside a file proves nothing about who signed it.
- `seigo config check` also names the targets that take writes and declare no `effect_identity`. A call to them needs a key of its own.
  See [which write is which](config-v2.md#which-write-is-which).
- `seigo run` needs `--key`, or an action with `effect_identity`. Without both it ends with 1. It ends with 0 if the action succeeded, 1 if it did not, 2 for wrong usage, 3 if the outcome is
  unknown, 4 if it waits or is running, and 5 if an equal call without a key was made already. With 5 nothing ran: give a second effect a `--key`.
- `seigo target verify-idempotency` sends one write twice with the same key and once with another, straight to the target. **The writes are real**, up to
  three, so use a test account and say `--allow-effects`. With `--read-tool` or `--read-path` it compares the state of the target before and after, and without only
  the answers. `--key-place` says where an MCP tool gets the key while `seigo.yaml` does not. For a server on stdio, give its command after `--`. Exit code 0 means confirmed, 1 not
  confirmed, 2 wrong usage. It does not check how long the target remembers a key, or two calls at the same time.
- `seigo reconcile --generation <n>` settles the run only if it is still at the dispatch generation that `seigo status` printed. A run that was sent again since then is refused.
- `seigo probe verify` checks a [probe pack](probe-packs.md) and tries it on a lying server on this machine.
- `seigo witness verify --mod-proof` also requires the [mod proof](witness-v1.md#mod-proofs) in the witness, and prints it.
- `seigo status` also prints the [search attributes](config-v2.md#search-attributes) of the run.
- `seigo doctor` names the targets that every agent token can write to without a
  capability lease. This is a warning and does not change the exit status.
- `seigo serve` starts only with a token for an agent and another one for an operator:
  `SEIGO_AGENT_TOKEN` and `SEIGO_OPERATOR_TOKEN`, or the variables that `seigo.yaml` names. It
  refuses blank tokens, a token or a name that two of them share, and template placeholders. A client
  certificate does not replace the tokens. See [operations](operations.md#start-the-server).
- `seigo serve --insecure-local-dev` runs without tokens on a loopback IP address. Everybody who
  reaches it is an operator. The policy still decides about each call.
- `--allow-insecure-no-auth` was removed in version 1.5.
- `seigo proxy --policy-default` says what happens to a write for which `seigo.yaml` says nothing.
  Without it such a write is refused.
- `seigo serve --authority-checkpoint <file>` keeps a small file outside the database
  that shows when the database was restored from a backup. The server then refuses to
  start until it is given `--accept-restored-database <incarnation>`, once. See
  [operations](operations.md#restore). With the file, leases and approval tokens also outlast a clean
  restart. `--rotate-incarnation` ends them. See [restarts](operations.md#restarts-and-authority).
- `seigo serve --unsafe-allow-fsync-off` opens a PostgreSQL server that runs with `fsync=off`. It is for test databases only. See
  [operations](operations.md#postgresql).
- `seigo tx step --key <operation-key>` says which key the step's call has, and `seigo tx
  attach <tx-id> --step <step> --run <run-id>` names its run. With either, compensation and
  repair take the run into account before it is committed to the step.
- `seigo tx repair --accept-orphans` undoes a step although a step that depends on it is
  kept (`retain`).
- `seigo reconcile --disposition failed|rolled_back` is refused until the request can no
  longer arrive: the timeout of the call and 5 seconds. The message says how long to wait.
- `seigo shadow refresh-template --app <app>` makes the golden template for the copies of a
  PostgreSQL database. It runs locally with the DSNs of `seigo.yaml`, not on the server. See [golden
  template](shadow-databases.md#a-golden-template).
- `seigo shadow rule-mode`, `catches`, `false-reject` and `rule-summary` try a rule on live traffic and show how
  well it does. See [rules](shadow-rules.md).
- `seigo shadow settle` ends a promotion that cannot finish. See [database
  changes](shadow-databases.md#when-a-promotion-cannot-finish).
- `seigo verifier serve --sandbox-profile unshare` limits each command with a delegated
  cgroup. Without one it needs `--allow-no-limits`, and so does `--sandbox-profile seatbelt`
  on macOS. `--allow-files-exposed` and `--allow-sockets-exposed` have no effect any more. See
  [remote workers](remote-worker-profile.md).
