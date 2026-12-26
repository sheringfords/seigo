# CLI reference

```bash
seigo init [--state <dir>] [--harness <claude|codex|cursor|openclaw|t3code|rex|executor> [--server <url>] [--target <name>] [--write]] [--service <launchd|systemd>]
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--allow-shell-actions] [--allow-local-shadow-verify] [--appa-default-budget-bits 64]
seigo doctor [--state <dir>] [--remote --server <url>] [--verify-first-op]
seigo connect --stdio --server <url> --target <name>
seigo proxy [--scope <name>] [--state <dir>] [--principal <name>] [--session-id <id> --epoch <n>] -- <mcp-cmd> [args...]
seigo wrap <claude|codex|cursor|generic> [--scope <name>] -- <mcp-cmd> [args...]
seigo shadow <create|changes|verify|evidence|replay|promote|settle|status|discard|traffic|disengage|rule|rules|retire-rule|check-receipt> [flags] [<session>]
seigo verifier <keygen|serve|enroll|revoke|check-sandbox> [flags]
seigo tx <begin|step|commit-step|commit|compensate|repair|resolve|status|list> [args...]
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
- `seigo shadow settle` ends a promotion that cannot finish. See [database
  changes](shadow-databases.md#when-a-promotion-cannot-finish).
- `seigo verifier serve --sandbox-profile unshare` needs `--allow-sockets-exposed`
  below Landlock ABI 9, and `--allow-files-exposed` as well without Landlock. See
  [remote workers](remote-worker-profile.md).
