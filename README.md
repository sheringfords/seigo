# Seigo

**Stop an agent from repeating a command when the first attempt may already have worked.**

Seigo is a local crash-safe execution, MCP effect proxy, and authoritative reconciliation kernel for autonomous agents.
For example, a backfill endpoint or downstream MCP tool accepts a write and then crashes or drops the connection.
Seigo derives a deterministic SHA-256 operation identity, refuses blind replay on uncertain outcomes, and either auto-reconciles via an authoritative read-only target driver (`http`, `sql`, `cmd`) or escalates to an operator.

## 10-Second Install (No Go Required)

```bash
curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh
```

The installer detects `darwin`/`linux` + `amd64`/`arm64`, verifies `SHA256SUMS`, and installs `seigo` to `~/.local/bin`. Or install with Go 1.26+:

```bash
go install github.com/sheringfords/seigo/cmd/seigo@v0.3.0
```

## 1-Line MCP Protection (`seigo proxy` & `seigo wrap`)

Wrap any stdio MCP server without changing the agent or the server:

```bash
# Print the exact copy-pasteable config for Claude Code, Codex, Cursor, or generic JSON:
seigo wrap claude -- npx -y @modelcontextprotocol/server-postgres

# Or run directly as a transparent stdio JSON-RPC 2.0 MCP proxy:
seigo proxy --scope postgres -- npx -y @modelcontextprotocol/server-postgres
```

- Passes `initialize`, `tools/list`, `resources/*`, `prompts/*`, server→client notifications, >100KB frames, and read-only tools (`annotations.readOnlyHint: true` or `--read-only-tools`) through transparently.
- Computes a canonical SHA-256 operation fingerprint (`op:<sha256>`) from `(server_scope, tool_name, canonical_sorted_json(arguments))` so retries across restarts, context compactions, or reordered JSON arguments map to the same operation.
- Persists every mutating `tools/call` to SQLite WAL + Ed25519 hash-chained events *before* forwarding. If the downstream MCP process crashes, drops stdout, or times out mid-call, the run transitions to `UNCERTAIN` and blind replay is blocked.

## Swarm Shared State, Live Watch & Webhooks

- **Automatic multi-worktree sharing:** Inside a git repository or `git worktree`, Seigo automatically resolves `git rev-parse --git-common-dir` so multiple swarm workers across separate worktrees share one SQLite WAL store (override with `--state <dir>` or `SEIGO_STATE_DIR`; falls back to `.seigo/` outside git).
- **Live event stream:** Tail signed events across all agents and swarm workers in real time:
  ```bash
  seigo watch --interval 500ms        # or --json for NDJSON
  ```
- **Webhook alerts:** Pass `--webhook <url>` or set `SEIGO_WEBHOOK_URL` to emit non-blocking, timeout-bounded JSON POST alerts whenever a run enters `UNCERTAIN` or blocks a blind replay.
- **Diagnostics:** Run `seigo doctor` to inspect shared state resolution, SQLite WAL health, and Ed25519 key permissions.
- **Control Plane, HTTP/MCP Proxy & Embedded UI:** Run `seigo serve --listen 127.0.0.1:7700` (or `seigo ui`) for a single-binary HTTP/REST effect proxy (`/proxy/<target>/*`), Streamable-HTTP MCP proxy (`/mcp/<target>`), Control Plane API + SSE (`/v1/*`), and an embedded Linear-style web UI (`http://127.0.0.1:7700/`).
- **Distributed PostgreSQL backend:** Pass `--dsn postgres://...` or set `SEIGO_DSN` to switch from local SQLite WAL to distributed PostgreSQL (`pgx/v5`) for multi-container swarms.
- **Parameter-aware policies & circuit breakers:** Configure `deny_if`, `require_approval_if`, `auto_approve_if`, `max_runs_per_window` + `window`, and `max_open_uncertain` directly in `seigo.yaml` (deterministic, fail-closed, zero arbitrary code eval).
- **Native async Python & TypeScript SDKs:** Zero-dependency HTTP clients with typed errors (`UncertainError`, `ApprovalRequiredError`, `PolicyDeniedError`, `CircuitBreakerOpenError`) and `@client.guard` / `seigoGuard(...)` live in [sdk/python/](sdk/python/) and [sdk/ts/](sdk/ts/).

## Quick CLI Trial

```bash
seigo init
seigo run example.record --key example:42
seigo run example.record --key example:42
wc -l .seigo/example.log   # one line
```

The starter action writes only a local receipt. For an existing workspace, `seigo init` preserves your configuration.

## Wrap a real command

Replace the example in `seigo.yaml` with a command you control. For example, if you already
have a backfill script and a read-only lookup script, use this configuration.

```yaml
version: 1
actions:
  backfill.start:
    command: './ops/start-backfill --job {{.job}}'
    verify_cmd: './ops/check-backfill-accepted --job {{.job}}'
    required_inputs: [job]
    require_approval: true
    timeout: 30s
    reconcile:
      driver: http               # http | sql | cmd
      url: 'http://127.0.0.1:8080/jobs/{{.job}}'
      json_field: status
      json_equals: committed
```

The scripts are yours to supply. Pass `SEIGO_IDEMPOTENCY_KEY` through to the target
when supported. Disable unsafe retries inside the script or HTTP client.

```bash
# Explicit --key override, or omit --key to auto-derive op:<sha256> from action + canonical inputs
seigo run backfill.start --key backfill:orders:42 --input job=orders-42
# After reviewing the command, scripts and target, an operator runs
seigo run backfill.start --key backfill:orders:42 --input job=orders-42 --approve
# On UNCERTAIN runs with a configured driver, probe the target authoritatively:
seigo reconcile --auto <run-id>
```

## Authoritative Target Reconciliation Drivers

Configure `reconcile:` per action with one of three read-only drivers:

- **`http`**: Read-only `GET` probe matching HTTP status codes (`committed_status`, `absent_status`) and optional nested `json_field` / `json_equals` assertions, plus `Idempotency-Key` header support.
- **`sql`**: Read-only parameterized `SELECT EXISTS(...)` / `WITH` query against a target SQLite/SQL database (`PRAGMA query_only=ON`).
- **`postgres`**: Read-only PostgreSQL transaction (`SET TRANSACTION READ ONLY`) running a parameterized `SELECT EXISTS(...)` probe via `pgx/v5`.
- **`stripe`**: Injects `Idempotency-Key` and probes Stripe-compatible REST endpoints (`/v1/refunds`, `/v1/charges`, `/v1/payment_intents`) by metadata/key.
- **`github`**: Probes GitHub REST API (`release`, `tag`, `pr`, `comment`) before permitting duplicate creation.
- **`cmd`**: Generalized read-only `probe_cmd` shell probe (exit `0` = committed, configured `absent_exit_code` = absent, any other exit/signal/timeout = inconclusive).

Every driver returns one of three honest verdicts:
- `CONFIRMED_COMMITTED` → atomically transitions `UNCERTAIN → RECONCILED` (actor `seigo-auto:<driver>`, signed probe evidence attached).
- `CONFIRMED_ABSENT` → records signed `probe_confirmed_absent` evidence and permits at most one controlled retry (or records an absent disposition via `seigo reconcile --auto`).
- `INCONCLUSIVE` → fails closed, remains `UNCERTAIN`, blocks blind replay, and escalates to human `seigo reconcile`.

## What the result means

- Exit 0 means the command reported success (`REPORTED_SUCCESS`), the configured check also passed (`VERIFIED`), or an operator recorded success (`RECONCILED`).
- Exit 4 means approval is pending or work is in progress. Inspect the run before continuing.
- Exit 3 means the outcome is uncertain. A timeout, nonzero exit, detected dispatch crash or failed check requires inspection. Wait for outstanding work to settle. Use `seigo reconcile` only after checking the target.
- Exit 1 covers errors and failed or rolled-back dispositions. Exit 2 indicates invalid usage.

A key stays consumed after reconciliation. A new key is a new operation.
Existing records keep their original state labels, including older `VERIFIED` records without a check.

## Trust and recovery limits

- Use one initialized, persistent workspace per operation scope. Different keys, copies of the workspace, deleted state and independent CI runners can cause duplicate writes. Back up the SQLite database and signing key together.
- MCP cannot grant approval. An agent with shell access, write access to scripts or configuration, or direct target credentials can bypass this control. Isolate those permissions. Actor names are labels.
- Use trusted commands. Inputs, command output and reasons can be stored or included in exports. Keep secrets out of them and review proofs before sharing.
- Offline verification checks the supplied event chain against its bundled key. Compare the key and chain tip with trusted records. Summary fields and claims are unsigned. A valid chain alone cannot establish completeness or external state.
- This alpha does not atomically commit every state change with its event. An abrupt crash can leave incomplete evidence or a pending run. Inspect the target before any new submission.

## Reproduce the failure tests & 1,000-schedule simulation

From a checkout:
- `make sim` runs 1,000 deterministic fault-injection schedules (pinned seed `20260301`) across the HTTP driver, SQL driver, and MCP proxy (crashing before write, crashing after write before ACK, dropped TCP/EOF, concurrent duplicate callers, missing/reordered keys, inconclusive probe timeouts, and 1-byte proof tampering), asserting `duplicate_writes == 0`, `silent_false_success == 0`, `unreconciled_blind_replay == 0`, and `tamper_escapes == 0`.
- `make build && python3 examples/stress.py` exercises the compiled CLI against a non-deduplicating loopback HTTP service with 16 concurrent workers, dropped replies, SIGKILLs after POST, concurrent reconciliations, and MCP approval checks.
- `make demo` illustrates a simulated migration and offline event verification.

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
seigo init [--state <dir>]
seigo run <action> [--key <idempotency-key>] [--input k=v ...] [--approve] [--state <dir>] [--webhook <url>]
seigo status <run-id> [--state <dir>]
seigo list [--limit N] [--state <dir>]
seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]
seigo reconcile --auto <run-id>
seigo proof <run-id> [--format terminal|markdown|json] [--state <dir>]
seigo verify <proof.json>
seigo mcp [--state <dir>]
seigo proxy [--scope <name>] [--state <dir>] [--read-only-tools t1,t2] [--mutating-tools t3,t4] [--timeout 60s] [--webhook <url>] -- <downstream-mcp-cmd> [args...]
seigo watch [--interval 500ms] [--json] [--from-start] [--state <dir>]
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>]
seigo ui [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...]
seigo doctor [--state <dir>]
seigo wrap <claude|codex|cursor|generic> [--scope <name>] [--state <dir>] -- <mcp-cmd> [args...]
```

## Development

```bash
make build   # CGO_ENABLED=0 binary -> bin/seigo
make test    # go vet + go test
make race    # go vet + go test -race
make sim     # 1,000-schedule deterministic crash & fault-injection simulation
make demo    # 60-second ambiguous migration demo
```

---

## License

Seigo is dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
