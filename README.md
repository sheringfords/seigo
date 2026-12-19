# Seigo

**Safe execution boundary for consequential coding-agent actions: Action → Run → Proof (and exceptional Reconciliation).**

Single static Go binary (`CGO_ENABLED=0`). Embedded SQLite (WAL mode). Ed25519-signed, hash-linked Proof bundles. Native stdio MCP server. Zero Docker, zero Postgres, zero signup.

---

## Why Seigo

Coding agents are great at proposing deploys, database migrations, and package releases — and dangerous when networks flake, commands time out, or retries happen blindly.

Seigo routes consequential operations through named, operator-configured **Actions** (`seigo.yaml`), tracks every attempt as a durable, idempotent **Run** (`.seigo/seigo.db`), blocks blind replay whenever an external effect is **UNCERTAIN** (including if `seigo` itself crashes mid-dispatch), and produces an offline-verifiable Ed25519-signed **Proof** + ready-to-paste **GitHub PR Proof Card**.

### Honest State Machine

```text
PENDING -> AWAITING_APPROVAL -> DISPATCHED -> VERIFIED | FAILED | UNCERTAIN -> RECONCILED
```

- **Idempotency (`--key`):** Concurrent or repeated submissions with the same business key deduplicate to the single Run; reusing a key with different action/inputs fails closed.
- **No blind replay:** If a dispatched command times out, is killed, crashes mid-dispatch, or fails independent `verify_cmd`, the Run enters `UNCERTAIN` and **refuses blind replay** until an operator explicitly runs `seigo reconcile`.
- **Shell-injection safe:** `--input k=v` values are bound strictly via environment variables (`SEIGO_INPUT_*`), never interpolated raw into the shell parser.
- **Honest Proof:** Ed25519 signatures and SHA-256 hash links prove integrity and provenance of Seigo-observed events. They never pretend to cryptographically prove external-world correctness or exactly-once external side effects.

---

## 60-Second Quick Start

```bash
# 1. Build the static single binary (bin/seigo)
make build

# 2. Run the 60-second ambiguous migration demo
#    (approval gate -> mid-flight timeout -> UNCERTAIN -> blocked blind retry ->
#     human reconciliation -> GitHub PR Proof Card -> offline verify + tamper rejection)
make demo
```

Or initialize in your own repo:

```bash
./bin/seigo init

./bin/seigo run deploy.staging \
  --key "deploy:api:v1.4.2" \
  --input service=api \
  --input version=v1.4.2

./bin/seigo list
./bin/seigo proof <run-id> --format markdown

# Offline cryptographic verification
./bin/seigo proof <run-id> --format json > proof.json
./bin/seigo verify proof.json
```

---

## Example GitHub PR Proof Card (`seigo proof <run-id> --format markdown`)

> ### [RECONCILED] Seigo Proof Card — `migrate.database`
>
> | Field | Value |
> | :--- | :--- |
> | **Run ID** | `run_738d419cd1f7caf5` |
> | **Action** | `migrate.database` |
> | **Idempotency Key** | `mig:prod:0042` |
> | **State** | **RECONCILED** |
> | **Signing Key** | `ed25519:919ad10f875eaa8d` |
> | **Chain Root Hash** | `004e5378e3eda8e343bfbfbbdafd8990fc133d56a0b44c96d97358885b31b580` |
> | **Reconciliation** | `succeeded` by `sre@example.com` — Confirmed idx_ledger_created is VALID in pg_index on prod_ledger primary |
>
> #### Claim Boundary
> - **Authorized:** Authorized action migrate.database (key=mig:prod:0042); Run approved by operator@example.com
> - **Dispatched:** Dispatched command with timeout 300ms
> - **Target Reported:** Command timed out after 300ms (external effect unknown)
> - **Independently Verified:** No independent verification check ran
> - **Uncertain:** External effect is uncertain; blind replay is blocked until human reconciliation
> - **Reconciled:** Human disposition="succeeded" by sre@example.com — Confirmed idx_ledger_created is VALID in pg_index on prod_ledger primary (operator assertion, not cryptographic proof of external state)
>
> **Integrity Notice:** Ed25519 signatures and hash links establish integrity and provenance of Seigo-observed events; they do not cryptographically prove external-world correctness or exactly-once side effects.

---

## Wire `seigo mcp` into Claude Code, Codex, or T3 Code

`seigo mcp` runs a stdio JSON-RPC 2.0 MCP server exposing `seigo_list_actions`, `seigo_run_action`, `seigo_get_run`, and `seigo_get_proof`.

- **Claude Code:**
  ```bash
  claude mcp add seigo -e SEIGO_WORKDIR="$PWD" -- "$PWD/bin/seigo" mcp
  ```
- **Codex (`~/.codex/config.toml`):**
  ```toml
  [mcp_servers.seigo]
  command = "/abs/path/to/bin/seigo"
  args = ["mcp"]
  env = { SEIGO_WORKDIR = "/abs/path/to/your/repo" }
  ```
- **T3 Code / generic MCP JSON:**
  ```json
  {
    "mcpServers": {
      "seigo": {
        "command": "/abs/path/to/bin/seigo",
        "args": ["mcp"],
        "env": {
          "SEIGO_WORKDIR": "/abs/path/to/your/repo"
        }
      }
    }
  }
  ```

---

## CLI Reference

```bash
seigo init
seigo run <action> --key <idempotency-key> [--input k=v ...] [--approve]
seigo status <run-id>
seigo list [--limit N]
seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]
seigo proof <run-id> [--format terminal|markdown|json]
seigo verify <proof.json>
seigo mcp
```

## Development

```bash
make build   # CGO_ENABLED=0 static binary -> bin/seigo
make test    # go vet + go test
make race    # go vet + go test -race
make demo    # 60-second ambiguous migration demo
```

---

## License

Seigo is dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
