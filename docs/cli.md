# CLI reference

```bash
seigo init [--state <dir>] [--harness <claude|codex|cursor|openclaw|t3code|rex|executor> [--server <url>] [--target <name>] [--write]] [--service <launchd|systemd>]
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--allow-shell-actions] [--allow-local-shadow-verify] [--appa-default-budget-bits 64] [--authority-checkpoint <file>]
seigo doctor [--state <dir>] [--remote --server <url>] [--verify-first-op]
seigo connect --stdio --server <url> --target <name>
seigo proxy [--scope <name>] [--state <dir>] [--principal <name>] [--session-id <id> --epoch <n>] -- <mcp-cmd> [args...]
seigo wrap <claude|codex|cursor|generic> [--scope <name>] -- <mcp-cmd> [args...]
seigo shadow <create|changes|verify|evidence|replay|promote|settle|status|discard|traffic|disengage|rule|rules|retire-rule|check-receipt> [flags] [<session>]
seigo verifier <keygen|serve|enroll|revoke|check-sandbox> [flags]
seigo tx <begin|step|attach|commit-step|commit|compensate|repair|resolve|status|list> [args...]
seigo run <action> [--key <key>] [--input k=v ...] [--approve]
seigo approve <run-id> [--actor <name>] [--state <dir>] | seigo approve <run-id> --server <url>
seigo status <run-id> | seigo list [--limit N] | seigo watch [--osc7501 --server <url>]
seigo reconcile <run-id> [--auto | --disposition <succeeded|failed|rolled_back> --reason "..."]
seigo proof <run-id> | seigo verify <proof.json> [--key signing.pub] | seigo receipt verify <receipt.json> --trusted-key <pub.pem>
seigo witness export --run <run-id> [--session <id>] [--format standalone|in-toto] [--out <file>] | seigo witness verify <file> --key <key_id>=<base64>
seigo quarantine <agent-or-run-id> [--tx <tx-id>] [--reason "..."]
seigo codemode serve --server <url> [--listen <addr>]
seigo inference serve --engine <vllm|sglang|sglang-low-first> --upstream <url>
seigo evidence <keygen|sign> [flags]
seigo policy test [--json] <policy.yaml> <fixtures.json>
```

- `seigo doctor` names the targets that every agent token can write to without a
  capability lease. This is a warning and does not change the exit status.
- `seigo serve --authority-checkpoint <file>` keeps a small file outside the database
  that shows when the database was restored from a backup. The server then refuses to
  start until it is given `--accept-restored-database <incarnation>`, once. See
  [operations](operations.md#restore).
- `seigo tx step --key <operation-key>` says which key the step's call has, and `seigo tx
  attach <tx-id> --step <step> --run <run-id>` names its run. With either, compensation and
  repair take the run into account before it is committed to the step.
- `seigo tx repair --accept-orphans` undoes a step although a step that depends on it is
  kept (`retain`).
- `seigo reconcile --disposition failed|rolled_back` is refused until the request can no
  longer arrive: the timeout of the call and 5 seconds. The message says how long to wait.
- `seigo shadow settle` ends a promotion that cannot finish. See [database
  changes](shadow-databases.md#when-a-promotion-cannot-finish).
- `seigo verifier serve --sandbox-profile unshare` needs `--allow-sockets-exposed`
  below Landlock ABI 9, and `--allow-files-exposed` as well without Landlock. See
  [remote workers](remote-worker-profile.md).
