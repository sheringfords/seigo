# Seigo

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)
[![Release](https://img.shields.io/github/v/release/sheringfords/seigo?label=release)](https://github.com/sheringfords/seigo/releases/tag/v0.6.0)
[![Protocol](https://img.shields.io/badge/Protocol-Wire%20Protocol%20v1-6366f1)](docs/rfcs/RFC-006-seigo-effect-wire-protocol.md)
[![TLA+ TLC Verified](https://img.shields.io/badge/TLA%2B%20TLC-2.6M%20states%20%E2%9C%93-10b981)](spec/SeigoKernel.tla)

**Seigo makes it safe to let autonomous agents actually mutate the real world (payments, databases, Git/deploys, APIs) across crashes, retries, VM forks, and multi-machine swarms.**

> *Sandboxes and remote machines give agents compute. Harnesses give them brains. Seigo is the crash-safe, credential-less execution substrate between those agents and irreversible side effects.*

---

## Why Seigo Exists

No LLM, agent harness, or VM sandbox solves the five failure modes that happen the moment an autonomous agent mutates an external system:

| Real-World Failure | Seigo Boundary Guarantee |
| :--- | :--- |
| **1. Crash & timeout ambiguity** — A write lands at the target, then TCP drops, the process is `SIGKILL`ed, or the harness compacts context and retries blindly. | **Fail-closed `UNCERTAIN` state & authoritative reconciliation** — Durable CAS ledger (SQLite WAL / PostgreSQL) blocks blind replay, enforces delivery quiescence, and probes targets via read-only drivers (`http`, `sql`, `postgres`, `stripe`, `github`, `cmd`). |
| **2. Swarm & VM-fork collisions** — Parallel workers, resumed checkpoints, or cloned VM forks race on the same resource or replay stale approvals. | **Monotonic fencing, checkpoint epochs & DCC sagas** — Resource-keyed fencing tokens (`X-Seigo-Fence-Token`), checkpoint epoch continuity (`X-Seigo-Epoch`), and Dependency-Closed Compensation sagas (`seigo tx`) with pivot ordering. |
| **3. Raw secret exposure on agent machines** — Putting Stripe, GitHub, or DB credentials inside agent VMs means one compromised prompt or container steals every key. | **Zero-secret credential broker & attenuated capabilities** — Agent hosts hold zero target keys. `seigo serve` resolves `env`/`file`/`vault` `secret_refs` only after every gate passes, pinned to exact `(origin, path_prefix)`, scrubs responses, and enforces Ed25519 workload-bound leases (`X-Seigo-Lease`). |
| **4. Prompt-injected misuse of valid tools** — Untrusted web or tool output hijacks an agent into exfiltrating secrets through a syntactically valid API or MCP call. | **Information Flow Control (IFC) & Airlock quarantine** — Principal-bound monotonic taint tracking (`internal/ifc/`) blocks tainted flows to external sinks across REST and MCP, scans covert channels, and surgically quarantines offending subgraphs (`seigo quarantine`). |
| **5. Unverifiable overnight logs** — Plain text logs cannot prove what an autonomous fleet actually authorized, dispatched, or reconciled after an incident. | **Offline-verifiable signed Execution Receipt Bundles** — Every transition is recorded in an Ed25519 hash-chained log exportable as portable `seigo.receipt.v1` bundles verified offline against pinned trust anchors (`seigo receipt verify`). |

---

## How It Works

```mermaid
flowchart TD
    subgraph Hosts["Agent Hosts - Zero Raw Secrets"]
        A1["Laptop / CLI Agent"]
        A2["Mac Mini / Local Swarm"]
        A3["Cloud VM / Forked Sandbox"]
    end

    W1["Seigo Effect Wire Protocol v1 - seigo connect / MCP / HTTP / CLI"]

    subgraph Kernel["Seigo Kernel - seigo serve / proxy / run"]
        K1["1. Strict JSON, Policy, Rate Limit, Circuit Breaker"]
        K2["2. IFC Taint Guard and Airlock Quarantine"]
        K3["3. Resource Fencing, Checkpoint Epochs, Effect Class"]
        K4["4. Attenuated Capability Lease and Zero-Secret Broker"]
        K5["5. Transactional CAS Ledger - SQLite WAL / PostgreSQL"]
        K1 --> K2
        K2 --> K3
        K3 --> K4
        K4 --> K5
    end

    subgraph World["External World and Verification"]
        E1["External Targets - APIs, DBs, Git, MCP"]
        E2["Read-Only Probes - http, sql, postgres, stripe, github, cmd"]
        E3["Signed Execution Receipt Bundle - Ed25519"]
    end

    A1 --> W1
    A2 --> W1
    A3 --> W1
    W1 --> K1
    K5 -->|"Origin-Pinned Dispatch and Secret Injection"| E1
    E1 -.->|"UNCERTAIN triggers authoritative probe"| E2
    E2 -.-> K5
    K5 -->|"GET /v1/runs/:id/receipt"| E3
```

---

## Quickstart

### Install

```bash
# Prebuilt static binary (darwin/linux, amd64/arm64, verifies SHA256SUMS):
curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh

# Or install directly with Go 1.26+:
go install github.com/sheringfords/seigo/cmd/seigo@v0.6.0
```

### 1. Run the Headless Proxy & Control Plane (`seigo serve`)

```bash
SEIGO_AGENT_TOKEN=agent-secret SEIGO_OPERATOR_TOKEN=op-secret \
  seigo serve --listen 127.0.0.1:7700 --state .seigo
```

- **REST Effect Proxy:** `/proxy/<target>/*` (enforces policy, IFC, fencing, leases, zero-secret injection, and CAS durability).
- **Streamable-HTTP MCP Proxy:** `/mcp/<target>` (preserves `Mcp-Session-Id`, `MCP-Protocol-Version`, `Last-Event-ID`).
- **Control Plane API:** `/v1/runs`, `/v1/runs/{id}/approve`, `/v1/runs/{id}/probe`, `/v1/runs/{id}/receipt`, `/v1/tx/*`, `/v1/quarantine`, `/v1/leases`, `/v1/ifc/sessions`, `/v1/events` (SSE).
- **Distributed Backend:** Pass `--dsn postgres://...` (or `SEIGO_DSN`) to use PostgreSQL (`pgx/v5`) instead of local SQLite WAL.

### 2. Connect Any Remote Harness with Zero Local Secrets (`seigo connect`)

```bash
# Print token-free config snippet (references ${SEIGO_TOKEN}, never prints secrets):
seigo connect --harness claude --server https://seigo.internal:7700 --target billing
seigo connect --harness codex  --server https://seigo.internal:7700 --target billing
seigo connect --harness http   --server https://seigo.internal:7700 --target billing

# Or run the live stdio JSON-RPC <-> Streamable-HTTP bridge (handles JSON + SSE):
SEIGO_TOKEN=agent-secret seigo connect --stdio --server https://seigo.internal:7700 --target billing
```

For local stdio MCP servers without `seigo serve`, wrap in one line:

```bash
seigo wrap claude -- npx -y @modelcontextprotocol/server-postgres
# or directly:
seigo proxy --scope postgres -- npx -y @modelcontextprotocol/server-postgres
```

### 3. Verify Signed Execution Receipts Offline (`seigo receipt verify`)

```bash
curl -sS -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" \
  http://127.0.0.1:7700/v1/runs/<run-id>/receipt > receipt.json

seigo receipt verify receipt.json --trusted-key .seigo/seigo.pub.pem --require-terminal
```

### 4. Reproduce Formal Verification & Deterministic Simulation

```bash
# 5,000-schedule crash & swarm fault-injection simulation (seed 20260301, 0 violations):
make sim

# RFC-005 Deterministic Simulation Testing against the real compiled kernel (bit-for-bit reproducible TraceHash):
go run ./cmd/seigo-sim --dst --seed 20260301 --steps 200

# Full race-detector test suite across all packages:
go vet ./... && go test -race -count=1 ./...
```

---

## Formal Spec & Protocol RFCs

Seigo's kernel state machine is formally specified in TLA+ ([spec/SeigoKernel.tla](spec/SeigoKernel.tla)) and model-checked with TLC (**2,636,340 distinct states**, **0 errors**, **0 invariant violations**). Every protocol pillar is documented in dependency order:

| Document | Pillar | Status & Implementation |
| :--- | :--- | :--- |
| [spec/SeigoKernel.tla](spec/SeigoKernel.tla) | Formal TLA+ Kernel Spec | TLC-verified (2,636,340 states, 0 errors) |
| [RFC-001](docs/rfcs/RFC-001-formal-state-machine.md) | Formal State Machine & CAS Transitions | Implemented (`v0.6.0`) — `internal/store/statemachine.go`, `internal/tx/statemachine.go` |
| [RFC-002](docs/rfcs/RFC-002-fencing-and-effect-taxonomy.md) | Effect Taxonomy (`read_only`, `idempotent`, `compensatable`, `pivot`) & Quiescence | Implemented (`v0.6.0`) — `internal/config/effect.go`, `internal/guard/`, `internal/tx/saga.go` |
| [RFC-003](docs/rfcs/RFC-003-capabilities-and-zero-secret-broker.md) | Zero-Secret Credential Broker & Attenuated Workload-Bound Capabilities | Implemented (`v0.6.0`) — `internal/broker/`, `internal/lease/` |
| [RFC-004](docs/rfcs/RFC-004-ifc-and-airlock-taint-tracking.md) | Information Flow Control (IFC) & Airlock Taint Containment | Implemented (`v0.6.0`) — `internal/ifc/`, `internal/airlock/` |
| [RFC-005](docs/rfcs/RFC-005-deterministic-simulation-testing.md) | Deterministic Simulation Testing (DST) of the Real Kernel | Implemented (`v0.6.0`) — `internal/dst/`, `internal/sim/dst_harness.go` (`--dst`) |
| [RFC-006](docs/rfcs/RFC-006-seigo-effect-wire-protocol.md) | Seigo Effect Wire Protocol v1, Receipts & `seigo connect` | Implemented (`v0.6.0`) — `internal/protocol/`, `cmd/seigo/protocol_cmd.go` |

Native zero-dependency SDKs live in [sdk/python/](sdk/python/) and [sdk/ts/](sdk/ts/).

---

## Trust & Recovery Limits

Seigo is honest about what a gateway kernel can and cannot prove:

- **Trust boundary:** `seigo serve` (and its SQLite/PostgreSQL store + Ed25519 signing key) is the trust anchor. If an agent holds direct target credentials or shell access to the Seigo host, it can bypass the boundary. Keep raw target secrets exclusively in `seigo serve`'s `secret_refs`.
- **External state vs. receipts:** Ed25519 Execution Receipt Bundles cryptographically prove the integrity and provenance of every event Seigo observed; they do not cryptographically prove external-world state without an authoritative reconciliation probe.
- **Non-idempotent retries:** When a non-idempotent target enters `UNCERTAIN`, Seigo refuses automatic absence-based retry until the delivery quiescence window (`timeout + 5s`) elapses, or escalates `pivot` operations to human reconciliation (`seigo reconcile`).
- **Release binaries:** `darwin-amd64` is runtime-tested on macOS; `darwin-arm64`, `linux-amd64`, and `linux-arm64` are cross-compiled with `CGO_ENABLED=0` and verified via `SHA256SUMS`.

---

## CLI Reference

```bash
seigo init [--state <dir>]
seigo run <action> [--key <key>] [--input k=v ...] [--approve] [--state <dir>] [--webhook <url>]
seigo status <run-id> [--state <dir>]
seigo list [--limit N] [--state <dir>]
seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]
seigo reconcile --auto <run-id>
seigo proof <run-id> [--format terminal|markdown|json] [--state <dir>]
seigo receipt verify <receipt.json> --trusted-key <pub.pem> [--require-terminal]
seigo verify <proof.json>
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>]
seigo connect --harness <claude|codex|cursor|mcp|http> --server <url> --target <name>
seigo connect --stdio --server <url> --target <name>
seigo proxy [--scope <name>] [--state <dir>] -- <downstream-mcp-cmd> [args...]
seigo wrap <claude|codex|cursor|generic> [--scope <name>] -- <mcp-cmd> [args...]
seigo tx <begin|step|commit-step|compensate|status|list> [args...]
seigo quarantine <agent-or-run-id> [--tx <tx-id>] [--reason "..."] [--state <dir>]
seigo watch [--interval 500ms] [--json] [--from-start] [--state <dir>]
seigo doctor [--state <dir>]
```

---

## License

Seigo is dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
