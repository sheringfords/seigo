# Seigo

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![TLC](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Dependencies](https://img.shields.io/badge/Direct%20Deps-3-10b981)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)

Seigo is a deterministic control plane in Go that sits between autonomous agents and real external systems (databases, Git repositories, payment APIs, and MCP servers).

Agents run without production credentials. Every write passes through a deterministic policy gate, durable idempotency ledger, information-flow check, and optional Shadow Production rehearsal before touching real state. Seigo contains no LLM inside its trusted computing base and has 3 direct Go dependencies (`modernc.org/sqlite`, `github.com/jackc/pgx/v5`, `gopkg.in/yaml.v3`).

![Seigo Control Plane and Shadow Production Flow](docs/architecture.svg)

---

## Problems Seigo Solves

| Failure Mode | What Seigo Enforces |
| :--- | :--- |
| **Crash or timeout ambiguity** (a write commits, then the connection drops or the worker dies and retries blindly) | Durable CAS ledger (SQLite WAL or PostgreSQL) records evidence before dispatch, holds ambiguous writes in `UNCERTAIN`, enforces delivery quiescence, and probes targets through read-only drivers (`http`, `sql`, `postgres`, `stripe`, `github`, `cmd`). |
| **Parallel agent races and stale retries** (multiple workers, resumed checkpoints, or cloned VMs overwrite each other) | Monotonic resource fencing (`X-Seigo-Fence-Token`), checkpoint epochs (`X-Seigo-Epoch`), semantic snapshot isolation, `gitfence` CAS, and 1:1 `run <-> saga step` binding with minimal-region repair (`seigo tx`). |
| **Raw production keys on agent machines** (a compromised container or prompt steals `.env`, DB passwords, or API tokens) | Agent hosts hold zero target keys. `seigo serve` injects `env`/`file`/`vault` secrets only after every gate passes, pinned to `(origin, path_prefix)`, scrubs responses, and checks Ed25519 workload-bound leases (`X-Seigo-Lease`, fail-closed `max_amount`). |
| **Prompt-injected exfiltration through valid tools** (untrusted input steers an agent to leak secrets via allowed calls) | Principal-bound Information Flow Control (`internal/ifc/`) tracks taint across REST, MCP, and memory, blocks tainted egress, and bounds child-scope exits with an exact `big.Int` cardinality check and a 64-bit cumulative APPA lifetime ledger. |
| **Unverified agent changes reaching production** (unit tests pass, but real data or traffic breaks) | **Shadow Production** clones Git, SQLite/PostgreSQL, and simulated APIs, runs tests and scrubbed production traffic replay (optionally on zero-secret remote verifiers in Docker, Podman, or Linux netns), and requires a signed witness before steward promotion. |
| **Unverifiable incident logs** (plain text logs cannot prove what was authorized or sent) | Ed25519 hash-chained event logs, RFC 6962 Merkle epoch roots, and offline-verifiable receipt bundles (`seigo receipt verify`) checked against caller-pinned public keys. |

---

## Try It in 60 Seconds

### Install

```bash
# Prebuilt static binary (darwin/linux, amd64/arm64, verifies SHA256SUMS):
curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh

# Or build from source with Go 1.26+:
go install github.com/sheringfords/seigo/cmd/seigo@latest
```

### 1. Run the zero-config smoke test

```bash
seigo doctor --verify-first-op
```

This starts a temporary server and local target, sends a forbidden call (refused), holds an approval-required call, approves and dispatches it once, replays the same key from the record, verifies the signed evidence offline, and cleans up.

### 2. Run the Shadow Production demo

Needs Go, Git, and Python 3 (no external accounts):

```bash
python3 examples/shadow-prod/demo.py
```

The script builds a small billing app and demonstrates four blocked failures with production untouched: a migration that deletes invoices, a duplicate refund, a clean merge that breaks combined code, and a renamed response field caught only by recorded traffic replay. It then fixes them, promotes with a signed receipt, and turns a steward disengagement into a permanent rule.

### 3. Start a local control plane (`seigo init`, `seigo serve`)

```bash
mkdir seigo-demo && cd seigo-demo
seigo init --state .seigo
seigo example-target &

export SEIGO_AGENT_TOKEN=$(openssl rand -hex 24) SEIGO_OPERATOR_TOKEN=$(openssl rand -hex 24)
seigo serve --listen 127.0.0.1:7700 --state .seigo &
sleep 2

# Policy in seigo.yaml allows amount=50 and holds amount=500 for approval.
pay() { curl -sS http://127.0.0.1:7700/proxy/default/pay -H "Authorization: Bearer $SEIGO_AGENT_TOKEN" \
          -H "X-Seigo-Key: $1" -H "Content-Type: application/json" -d "{\"amount\": $2}"; echo; }
pay order-1 50
pay order-1 50                     # answered from the record: target sees one call
pay order-2 500 | tee held.json    # held: "approval_required"

# Approve as an operator.
RUN=$(sed 's/.*"run_id":"\([^"]*\)".*/\1/' held.json)
curl -sS -X POST -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" http://127.0.0.1:7700/v1/runs/$RUN/approve; echo
```

Add your own HTTP API or MCP server under `targets:` in `seigo.yaml`. Pass `--dsn postgres://...` (or `SEIGO_DSN`) to use PostgreSQL instead of SQLite WAL. Use `seigo-inspect` for a loopback-only, read-only dashboard over runs, sagas, receipts, and live SSE events. See [docs/operations.md](docs/operations.md) for backup, restore, and key rotation.

### 4. Connect an agent harness

```bash
seigo init --state .seigo --harness claude --write
export SEIGO_TOKEN=$SEIGO_AGENT_TOKEN
```

Recipes exist for Claude Code, Codex, Cursor, OpenClaw, T3 Code, Rex, and Executor ([docs/adapters/harness-recipes.md](docs/adapters/harness-recipes.md)). Each connects over stdio to Seigo's HTTP server via `seigo connect --stdio --server <url> --target <name>` without storing raw tokens in config files.

For a local stdio MCP server without `seigo serve`:

```bash
seigo wrap claude -- npx -y @modelcontextprotocol/server-postgres
# or directly:
seigo proxy --scope postgres -- npx -y @modelcontextprotocol/server-postgres
```

### 5. Verify a signed receipt offline

```bash
curl -sS -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" \
  http://127.0.0.1:7700/v1/runs/$RUN/receipt > receipt.json
seigo receipt verify receipt.json --trusted-key .seigo/signing.pub --require-terminal
```

---

## Shadow Production

An agent opens a shadow session and gets an isolated copy of your Git repository, your SQLite or PostgreSQL database, and simulated external APIs, with zero production credentials. Every surface (code, database, API) is independently optional.

| Stage | Actor | Behavior |
| :--- | :--- | :--- |
| **create** | agent | Seigo clones the configured surfaces. |
| **work** | agent | Agent commits code/migrations and calls APIs at `/v1/shadow/sessions/<id>/api/<target>/<path>`. API writes are recorded and answered with simulated replies; nothing reaches real targets. |
| **verify** | operator (or agent when using a remote verifier) | Seigo merges the candidate with current `main`, applies migrations to a fresh DB copy, runs `verify_command`, checks SQL invariants, replays scrubbed production traffic, and signs a witness if every check passes. |
| **promote** | steward (never the session author) | Seigo re-checks the witness and live state, moves the Git ref, commits the migration, dispatches each recorded API call once, signs a promotion receipt, and removes the copies. |

With `git_remote: true`, agents on any machine can instead clone, commit, and `git push` to `/git/<app>.git` with their Seigo token. A push starts a shadow session and never moves a production branch: see [the Git remote](docs/git-remote.md). `seigo witness export` turns a finished run or promotion into a signed file that anyone can check offline: see [Execution Witness v1](docs/witness-v1.md).

Example `seigo.yaml` snippet ([full example](examples/shadow-prod/seigo.yaml)):

```yaml
shadow:
  apps:
    billing:
      stewards: [release-manager]
      repository: /srv/billing
      target_ref: refs/heads/main
      migrations_dir: migrations
      verify_command: ["python3", "-m", "unittest"]
      database:
        driver: postgres
        dsn_env: BILLING_DSN
        promotion_dsn_env: BILLING_APP_DSN
        invariants:
          - { name: no negative invoice, query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", equals: "0" }
      api:
        - { target: stripe, allow: ["POST /v1/refunds"], max_calls: 1, exclusive: true }
      replay:
        capture: [billing-api]
        serve_command: ["python3", "server.py"]
        ignore_json_paths: ["$..generated_at"]
        sensitive_fields: [email]
```

```bash
export SEIGO_TOKEN=<agent token>
seigo shadow create --app billing
SEIGO_TOKEN=<operator token> seigo shadow verify <session>
SEIGO_TOKEN=<steward token> seigo shadow promote <session> > receipt.json
seigo shadow check-receipt --public-key .seigo/signing.pub receipt.json
```

### Disengagement Rules

When a steward intervenes on a bad session, Seigo can turn that failure into a permanent rule (`sql`, `api`, or `replay`) that blocks future sessions automatically:

```bash
seigo shadow disengage --session <session> --reason deletes_invoices
seigo shadow rule --kind sql <disengagement>
seigo shadow rules --app billing
```

### Remote Verifiers (Off-Laptop Execution)

To run untrusted candidate tests and replays off the control-plane host, point an app at `seigo verifier serve` on a separate machine that holds zero Seigo keys and zero production credentials:

```yaml
      verifier_url: https://verifier.internal:7800
      verifier_worker_id: verifier-1
```

`seigo verifier serve` supports `--sandbox-profile docker`, `podman`, and Linux `unshare` (network namespace isolation with deny-all or loopback-only networking). Verifiers return Ed25519 hash-chained attestations (schema v2) so cloned verifiers sharing a key are detected on divergence. Check setup with `seigo doctor --remote` and `seigo verifier check-sandbox` ([docs/remote-worker-profile.md](docs/remote-worker-profile.md)).

---

## Ecosystem Adapters & Optional Guards

Keep your existing harness, workflow engine, or inference server ([docs/adapters/README.md](docs/adapters/README.md)):

- **Code mode (`seigo codemode serve`):** Gates each tool call emitted by a model-written program, not just the outer script ([guide](docs/adapters/code-mode.md)).
- **Workflow engines:** Zero-dependency Go, Python, and TypeScript helpers give each Temporal, Restate, or similar workflow step one derived key and safe refusal handling ([guide](docs/adapters/workflow-engines.md)).
- **External test evidence (`seigo evidence sign`):** Fuzzers, property testers, or static analyzers sign verdict bundles that Shadow promotion can require ([guide](docs/adapters/test-evidence.md)).
- **vLLM / SGLang priority proxy (`seigo inference serve`, opt-in):** Maps Seigo wait classes to inference request priorities ([guide](docs/adapters/inference.md)).
- **Tighten-only risk hook (opt-in):** Point `risk_classifier_url` at a local classifier. It can only tighten an `allow` into `approval_required` or `deny`, never loosen a policy denial, and its verdict is recorded for replay.
- **Terminal status (`seigo watch --osc7501`):** Streams run state via OSC 7501 to supporting terminals.
- **Computer-use example:** [examples/computer-use-mcp/README.md](examples/computer-use-mcp/README.md) blocks Terminal, Keychain, and System Settings while gating clicks with action budgets.

*(Adapter guides and tests use local stubs and models rather than live Temporal, Restate, vLLM, or SGLang clusters.)*

---

## Performance

Measured via `go test ./internal/server -run xxx -bench=BenchmarkDeterministicGate -benchmem -count=5` (medians of 5 runs on a 2017 dual-core Intel Core i5-7360U, 8 GB RAM, SQLite on local disk):

| Operation | Median Latency | Allocations |
| :--- | ---: | ---: |
| Policy decision alone (8 rules) | **1.6 us** | 0 allocs |
| Full refused HTTP request | 2.0 ms | 71 KB, 1,265 allocs |
| Full allowed write (durable signed record + local target) | 6.4 ms | 172 KB, 2,733 allocs |
| Direct call to local target without Seigo | 0.1 ms | 6.5 KB, 79 allocs |

---

## Formal Verification & Conformance

Seigo's core state machine, multi-agent concurrency invariants, and APPA bit ledger are model-checked in TLA+ (`scripts/check_tlc.sh` and `.github/workflows/tlc.yml`, 33 TLC checks in CI). Recorded bounded runs ([docs/conformance/evidence-v1.0.md](docs/conformance/evidence-v1.0.md)):

| Spec / Suite | Scope | Verified Result |
| :--- | :--- | :--- |
| [spec/SeigoKernel.tla](spec/SeigoKernel.tla) | Core run transitions, approvals, `StepRunInjective`, `CompensationsLeqEffects` | 5,886,996 distinct states, 0 violations |
| [spec/SeigoMultiAgent.tla](spec/SeigoMultiAgent.tla) | Multi-agent fencing, epochs, semantic snapshots, anomaly invariants | 2,113,164 distinct states, 0 violations |
| [spec/APPALedger.tla](spec/APPALedger.tla) | Cumulative APPA bit-budget conservation and monotonicity | 166,366 distinct states, 0 violations |
| Deterministic simulation (`make sim`) | 5,000-schedule crash & swarm fault-injection (seed `20260301`) | 0 invariant violations |
| Cross-language vectors (`protocol/vectors/`) | Go, Python (`sdk/python/`), and TypeScript (`sdk/ts/`) conformance | All suites verified in CI |
| Mutation suite (`internal/conformance/`) | Overlay fault-injection mutants across kernel, IFC, shadow, and adapters | 378/378 killed |

Reproduce locally:

```bash
make sim
go run ./cmd/seigo-sim --dst --seed 20260301 --steps 200
go vet ./... && go test -race -count=1 ./...
```

Protocol RFCs live in [docs/rfcs/](docs/rfcs/) (`RFC-001` through `RFC-011`). Security boundaries and the CALM monotonicity table are documented in [docs/security-model.md](docs/security-model.md).

---

## Security & Trust Limits

Seigo states its boundaries plainly:

- **Control plane as trust anchor:** `seigo serve`, its store, and its Ed25519 key are the trust boundary. If an agent holds raw target credentials or shell access to the Seigo host, it can bypass Seigo.
- **Fail-closed tenancy:** Map principals to tenants with `principal_tenants:` in `seigo.yaml`. Once `principal_tenants:` names any principal, every caller (including `global_operators:`) must appear in it or receive `403`.
- **Landlock and Unix sockets on `unshare`:** On Linux kernels with Landlock, `unshare` blocks candidate access to `worker.key` and `.chain`. Kernels below Landlock ABI 9 do not restrict Unix domain sockets (`check-sandbox` reports `partly confined`). Without Landlock, `seigo verifier serve --sandbox-profile unshare` refuses to start unless `--allow-files-exposed` is passed.
- **Local shadow verify and shell actions are off by default:** Both run as the server OS user and provide no credential isolation. They return `403` unless explicitly enabled (`--allow-local-shadow-verify`, `--allow-shell-actions`).
- **Shadow promotion across Code, DB, and API is not one atomic transaction:** Refusals before the first production change leave production untouched. After that, promotion is forward-only and resumable; partial API failures produce `complete: false` receipts that `check-receipt` rejects unless `--allow-partial` is passed.
- **Shadow DB clones hold real data:** Nothing is masked; traffic replay scrubs fields by name (`sensitive_fields` plus common auth/token/password names).
- **IFC covers the proxy boundary only:** Labels follow data through Seigo (requests, responses, memory, child scopes). Model-internal state and ungoverned egress paths are outside what Seigo can observe. Default APPA lifetime allowance is 64 bits per principal (`--appa-default-budget-bits`).
- **Offline Merkle roots are unanchored:** They detect tampering and gaps; detecting a truncated tail requires pinning a head out of band (`seigo verify --merkle-head`).
- **PostgreSQL shadow cloning requirements:** Requires `pg_dump`/`pg_restore`, a cloning role, and `REVOKE CONNECT ON DATABASE <name> FROM PUBLIC` on every database in the cluster.

---

## CLI Reference

```bash
seigo init [--state <dir>] [--harness <claude|codex|cursor|openclaw|t3code|rex|executor> [--server <url>] [--target <name>] [--write]] [--service <launchd|systemd>]
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--allow-shell-actions] [--allow-local-shadow-verify] [--appa-default-budget-bits 64]
seigo doctor [--state <dir>] [--remote --server <url>] [--verify-first-op]
seigo connect --stdio --server <url> --target <name>
seigo proxy [--scope <name>] [--state <dir>] [--principal <name>] [--session-id <id> --epoch <n>] -- <mcp-cmd> [args...]
seigo wrap <claude|codex|cursor|generic> [--scope <name>] -- <mcp-cmd> [args...]
seigo shadow <create|changes|verify|evidence|replay|promote|status|discard|traffic|disengage|rule|rules|retire-rule|check-receipt> [flags] [<session>]
seigo verifier <keygen|serve|enroll|revoke|check-sandbox> [flags]
seigo tx <begin|step|commit-step|commit|compensate|repair|resolve|status|list> [args...]
seigo run <action> [--key <key>] [--input k=v ...] [--approve]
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

---

## License

Dual-licensed under [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
