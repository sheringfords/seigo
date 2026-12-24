# Seigo

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)
[![Release](https://img.shields.io/github/v/release/sheringfords/seigo?label=release)](https://github.com/sheringfords/seigo/releases/tag/v0.7.0)
[![Protocol](https://img.shields.io/badge/Protocol-Wire%20Protocol%20v1-6366f1)](docs/rfcs/RFC-006-seigo-effect-wire-protocol.md)
[![TLA+ TLC (recorded run)](https://img.shields.io/badge/TLA%2B%20TLC-recorded%20run%3A%20kernel%202.6M%20%2B%20multi--agent%202.1M%20states-10b981)](docs/conformance/evidence-v1.0.md#1-model-evidence)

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

![Seigo Execution Substrate Topology](docs/architecture.svg)

---

## Shadow Production

**Let an agent work on a copy of production, check the result, then apply exactly that to the real thing.**

An agent opens a *shadow session*. It gets a private clone of your Git repository, a copy of your real database (SQLite or PostgreSQL) and a stand-in for your external APIs. It never holds a production key or password.

| Step | Who | What happens |
| :--- | :--- | :--- |
| **create** | agent | Seigo makes the copies. |
| **work** | agent | It commits code and migrations, and calls APIs. API calls are recorded and answered with a simulated reply; nothing is sent. |
| **verify** | an operator (the agent itself, if this server runs no command) | Seigo merges the code with the latest `main`, applies the migrations to a fresh database copy, runs your tests on both together, and checks your rules (no lost rows, no duplicate or forbidden API calls). If everything passes, it signs the result. |
| **promote** | a person or service you name | Seigo re-checks the signature and production, moves the branch, commits the migration, sends each recorded API call once, and signs a receipt. Then it deletes the copies. |

Each part is optional. An agent that only touches a database and an API, with no code repository, uses the same steps.

**Try it** (needs Go, Git and Python 3; no accounts):

```bash
python3 examples/shadow-prod/demo.py
```

The demo builds a small billing system and shows a migration that deletes invoices, a duplicate refund, a clean merge that breaks the combined code, and a renamed field that only recorded traffic reveals. All are blocked with production untouched. It then fixes them and promotes, and shows how one steward intervention stops the next agent.

**Configure it** in `seigo.yaml` ([full example](examples/shadow-prod/seigo.yaml)):

```yaml
shadow:
  apps:
    billing:
      stewards: [release-manager]        # who may promote; never the session's own author
      repository: /srv/billing           # optional
      target_ref: refs/heads/main
      migrations_dir: migrations
      verify_command: ["python3", "-m", "unittest"]
      database:                          # optional
        driver: postgres
        dsn_env: BILLING_DSN             # the variable's name; only the server reads it
        promotion_dsn_env: BILLING_APP_DSN # optional: a weaker login for promotions
        invariants:
          - { name: no negative invoice, query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", equals: "0" }
      api:                               # optional
        - { target: stripe, allow: ["POST /v1/refunds"], max_calls: 1, exclusive: true }
```

```bash
export SEIGO_TOKEN=<agent token>
seigo shadow create --app billing        # prints the clone, the database URL and the session ID
SEIGO_TOKEN=<operator token> seigo shadow verify <session>
SEIGO_TOKEN=<steward token> seigo shadow promote <session> > receipt.json
seigo shadow check-receipt --public-key .seigo/signing.pub receipt.json
```

API calls go to `/v1/shadow/sessions/<session>/api/<target>/<path>`. Agents without migration files send SQL with `seigo shadow changes <session> change.sql`.

### Replay real traffic

Unit tests miss things. Let Seigo record what production answers, and check that the candidate still answers the same:

```yaml
      replay:                            # inside the app
        capture: [billing-api]           # targets that lead to this app's production
        serve_command: ["python3", "server.py"] # serves with $SEIGO_SHADOW_DATABASE; see below
        ignore_json_paths: ["$..generated_at"]  # may differ, but must exist
        sensitive_fields: [email]        # never stored
```

Read-only calls that pass through `/proxy/billing-api` or `/mcp/billing-api` are recorded: at most 200 per app, without credentials. `verify` starts the candidate, sends them and compares the answers. A `200` that became a `500`, a missing field or another value blocks promotion. A field that is new fails too, unless you set `allow_new_fields: true`. `seigo shadow replay <session>` runs only this check.

Your service must listen on `$SEIGO_SHADOW_ADDR`. That is `127.0.0.1:0`, which means any free port, so it must then write the address that it got, with a newline, to the file `$SEIGO_SHADOW_ADDR_FILE` ([example](examples/shadow-prod/app/server.py)). If it does not write the file, Seigo looks for its port with `lsof`.

Recording never delays a read. It happens in the background, and when too much is waiting, some reads are not recorded.

An agent without code can use it as well: `serve_command` then runs your own service, from the current `main`, against the agent's changed database copy. If `main` moves before the promotion, verify again.

### Turn a mistake into a rule

When a steward has to step in, they say so once:

```bash
seigo shadow disengage --session <session> --reason deletes_invoices     # also voids its verification
seigo shadow rule --kind sql <disengagement>                             # forbids what it did, from now on
seigo shadow rules --app billing
```

From then on Seigo refuses the same mistake from any agent, with nobody watching. Sessions that were already verified must verify again. The rule kinds are:

| Kind | Forbids | Example for `--spec <file>` |
| :--- | :--- | :--- |
| `sql` | an operation on a table, or a piece of SQL | `{"table": "invoices", "operations": ["DELETE"]}` |
| `api` | calls to a path, optionally by fields of the body or the query | `{"where": ["amount > 1000"]}` |
| `replay` | any other answer to one request | `{"method": "GET", "path": "/customers/9", "expect": {"status": 404}}` |

Without `--spec`, an `sql` or `api` rule is made from the one statement or call in the record. A rule that would not have stopped the recorded mistake is refused. `disengage --run <run> --app <app>` denies a call that waits for approval and records it. `retire-rule` ends a rule that was wrong.

### Run agents' code on another machine

Tests and replays run code that an agent wrote. Send them to a **verifier**, a separate machine that holds no Seigo key and no production credential:

```yaml
      verifier_url: https://verifier.internal:7800   # inside the app
      verifier_worker_id: verifier-1
```

The verifier (`seigo verifier serve`) signs what it saw. Seigo checks that signature, that the verifier is still enrolled, and that the answer is about exactly this candidate, before it signs anything itself. A forged, repeated or outdated answer counts for nothing. The agent may then start `verify` on its own.

[Unattended remote workers](docs/remote-worker-profile.md) explains the setup. `seigo doctor --remote` checks it.

**What it does not do:**

- **It is not a sandbox.** Without a verifier, `verify_command` and `serve_command` run the agent's code as the server's operating-system user. They are therefore off: the server refuses them with `403` unless started with `--allow-local-shadow-verify`, and then only an operator may start them. The commands get none of the server's environment variables, but they can still read files and processes that user can read. Use the flag only for agents you trust with that, or on a machine that holds nothing else. A verifier needs a sandbox too, and you must provide it.
- **The copy holds real data.** Nothing is masked.
- **Recorded traffic is compared with the past.** If production's data has changed since, record the request again or remove the sample. Fields are recognized as sensitive by name (your list, plus names like `token`, `password` or `auth`); personal data in other fields, URL paths or free text is stored.
- **Rules match text, not meaning.** They catch the same statement or call in other spellings, not a different statement with the same effect. Use an invariant for that.
- **The three parts are not one transaction.** Until the branch moves (or, without code, until the database commits or the first API call is sent), any refusal leaves production unchanged. After that Seigo only goes forward: if it stops, promote again and it resumes without repeating anything. It resumes only towards the same database and API addresses, under rules that still allow the calls, and for an author who is still enrolled; otherwise it waits for you. If an API finally refuses a call, the code and database stay promoted and the receipt says `complete: false`; `check-receipt` then fails unless you pass `--allow-partial`.
- **API replies are simulated**, so a rehearsal cannot show how the real API would answer.
- **PostgreSQL** needs `pg_dump` and `pg_restore` on the server, a login that may create databases and roles, and `REVOKE CONNECT ON DATABASE <name> FROM PUBLIC` for *every* database in the cluster, including `postgres` and `template1`. Seigo refuses to clone otherwise. The URL must name exactly one host. Set `promotion_dsn_env` to a second login that only owns the application's tables: promotions then run with that login's rights.
- **Only plain SQL is accepted:** `INSERT`, `UPDATE`, `DELETE`, and `CREATE`, `ALTER` or `DROP` of tables, indexes and views (on PostgreSQL also sequences and types). Creating functions or triggers and transaction control are refused. On PostgreSQL, calls are limited to a list of common built-in functions, without `nextval` and `setval`; use a `serial` or identity column instead.

---

## Quickstart

### Install

```bash
# Prebuilt static binary (darwin/linux, amd64/arm64, verifies SHA256SUMS):
curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh

# Or install directly with Go 1.26+:
go install github.com/sheringfords/seigo/cmd/seigo@v0.7.0
```

### 1. See the whole path (one command, nothing to set up)

```bash
seigo doctor --verify-first-op
```

It starts a server and a stand-in target of its own and sends operations through them: a forbidden one is refused, one that needs approval is held, approved and sent once, a repeat is answered from the record, and the signed evidence verifies. It leaves nothing behind.

### 2. Do it yourself (`seigo init`, `seigo serve`)

```bash
mkdir seigo-demo && cd seigo-demo
seigo init --state .seigo          # writes seigo.yaml with a target "default", a signing key and a store
seigo example-target &             # what "default" points to: it moves nothing and prints what reaches it

export SEIGO_AGENT_TOKEN=$(openssl rand -hex 24) SEIGO_OPERATOR_TOKEN=$(openssl rand -hex 24)
seigo serve --listen 127.0.0.1:7700 --state .seigo &
sleep 2

# As an agent. The policy in seigo.yaml lets 50 through, and wants a person for 500.
pay() { curl -sS http://127.0.0.1:7700/proxy/default/pay -H "Authorization: Bearer $SEIGO_AGENT_TOKEN" \
          -H "X-Seigo-Key: $1" -H "Content-Type: application/json" -d "{\"amount\": $2}"; echo; }
pay order-1 50                     # sent
pay order-1 50                     # answered from the record: the target sees one call
pay order-2 500 | tee held.json    # held: "approval_required"

# As an operator.
RUN=$(sed 's/.*"run_id":"\([^"]*\)".*/\1/' held.json)
curl -sS -X POST -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" http://127.0.0.1:7700/v1/runs/$RUN/approve; echo
```

Then put your own API or MCP server under `targets:` in `seigo.yaml` and start `seigo serve` again. `seigo init --service launchd` (or `systemd`) prints a service that keeps it running. [Backup, restore and key rotation](docs/operations.md).

What `seigo serve` offers:

- **REST Effect Proxy:** `/proxy/<target>/*` (enforces policy, IFC, fencing, leases, semantic Git intent, zero-secret injection, and CAS durability).
- **Streamable-HTTP MCP Proxy:** `/mcp/<target>` (preserves `Mcp-Session-Id`, `MCP-Protocol-Version`, `Last-Event-ID`, with epoch-scoped `read_only` speculative caching and `X-Seigo-Wait-Class` scheduling hints).
- **Zero-Trust Mesh & Control Plane API:** mTLS SPIFFE/DNS workload identity, DPoP device-bound tokens (`/v1/devices/bind`), signed approval webhooks (`/v1/webhooks/callback`), leader-elected recovery sweeps, verifiable rollback-safe agent memory (`/v1/memory/*`), semantic Git intent leases (`/v1/gitfence/*`), plus `/v1/runs`, `/v1/runs/{id}/approve`, `/v1/runs/{id}/probe`, `/v1/runs/{id}/receipt`, `/v1/tx/*`, `/v1/quarantine`, `/v1/leases`, `/v1/ifc/sessions`, `/v1/ifc/scopes`, `/v1/events` (SSE).
- **Read-Only Inspector:** `seigo-inspect` serves a loopback-only, token-authenticated dashboard for runs, sagas, receipts, and live SSE events without exposing credentials to the browser.
- **Distributed Backend:** Pass `--dsn postgres://...` (or `SEIGO_DSN`) to use PostgreSQL (`pgx/v5`) instead of local SQLite WAL.

### 3. Connect a harness, with no secret in its settings

```bash
seigo init --state .seigo --harness claude --write   # .mcp.json; it names the variable SEIGO_TOKEN, not its value
export SEIGO_TOKEN=$SEIGO_AGENT_TOKEN                # where the harness starts
```

There are [recipes](docs/adapters/harness-recipes.md) for Claude Code, Codex, Cursor, OpenClaw, T3 Code, Rex and Executor. For a server elsewhere, add `--server https://seigo.internal:7700 --target <name>`. What they all start is a bridge from stdio to Seigo's HTTP: `seigo connect --stdio --server <url> --target <name>`.

For local stdio MCP servers without `seigo serve`, wrap in one line:

```bash
seigo wrap claude -- npx -y @modelcontextprotocol/server-postgres
# or directly:
seigo proxy --scope postgres -- npx -y @modelcontextprotocol/server-postgres
```

### 4. Verify a signed receipt offline

```bash
curl -sS -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" http://127.0.0.1:7700/v1/runs/$RUN/receipt > receipt.json
seigo receipt verify receipt.json --trusted-key .seigo/signing.pub --require-terminal
```

### 5. Reproduce Formal Verification & Deterministic Simulation

```bash
# 5,000-schedule crash & swarm fault-injection simulation (seed 20260301, 0 violations):
make sim

# RFC-005 Deterministic Simulation Testing against the real compiled kernel (bit-for-bit reproducible TraceHash):
go run ./cmd/seigo-sim --dst --seed 20260301 --steps 200

# Full race-detector test suite across all packages:
go vet ./... && go test -race -count=1 ./...
```

---

## Adapters

Keep your harness, workflow engine or model server, and let Seigo gate the effects ([docs/adapters](docs/adapters/README.md)):

- **Code mode.** `seigo codemode serve` checks each tool call that a generated program makes, not just the program. [Guide](docs/adapters/code-mode.md).
- **Workflow engines.** Small Python, TypeScript and Go helpers give each step of a Temporal, Restate or similar workflow one key and one effect. [Guide](docs/adapters/workflow-engines.md).
- **Test engines.** A fuzzer or analyzer signs its result, and a shadow app can require it before promotion. [Guide](docs/adapters/test-evidence.md).
- **vLLM and SGLang (opt-in).** `seigo inference serve` turns Seigo's wait classes into request priorities. [Guide](docs/adapters/inference.md).

These were tested against models and stubs of those engines, not the engines themselves.

## More Guards

- **Ask a risk classifier (optional).** Set `risk_classifier_url` in `seigo.yaml` to a service on the same machine, which may use a model. Seigo shows it each call that your rules did not deny. Its answer can only make the result stricter: turn "allow" into "ask a person" or "deny". It can never let through what a rule stops. If it does not answer in time (`risk_classifier_timeout`, 300 ms by default), the call needs an approval, or is denied with `risk_classifier_fail_mode: deny`. Calls to tools and methods that only read are not sent to it. It is off by default, and Seigo itself contains no model.
- **Govern a computer-use agent.** [examples/computer-use-mcp](examples/computer-use-mcp/README.md) keeps an agent out of Terminal, Keychain and System Settings, asks a person before other clicks, limits the number of actions, and stops it with one command.
- **See agents in your terminal.** `seigo watch --osc7501 --server <url>` shows each run as working, blocked, done or failed in terminals that support the [Program Status Protocol](https://www.superlogical.com/rex/docs/build/program-status) (OSC 7501). It only reads, and nothing in Seigo depends on it.

## What the Gate Costs

Measured with `go test ./internal/server -run xxx -bench=BenchmarkDeterministicGate -benchmem -count=5`. The numbers are medians of five runs on a **2017 dual-core laptop** (Intel Core i5-7360U at 2.30 GHz, 8 GB memory, macOS 13, Go 1.27.1, SQLite on its internal disk):

| What | Time | Memory |
| :--- | ---: | ---: |
| The decision alone: 8 policy rules | **1.6 µs** | 0 allocations |
| A whole request that is refused | 2.0 ms | 71 KB, 1,265 allocations |
| A whole write that is let through, with its signed records on disk and its call to a local target | 6.4 ms | 172 KB, 2,733 allocations |
| That call to the target without Seigo | 0.1 ms | 6.5 KB, 79 allocations |

So the rules cost almost nothing, and the durable, signed records cost a few milliseconds per write. PostgreSQL, a network between the machines and a risk classifier would each add to that and were not measured.

---

## Formal Spec & Protocol RFCs

Seigo's kernel state machine is formally specified in TLA+ ([spec/SeigoKernel.tla](spec/SeigoKernel.tla)), with a companion multi-agent module ([spec/SeigoMultiAgent.tla](spec/SeigoMultiAgent.tla)). One TLC 2.19 run is recorded in [evidence §1](docs/conformance/evidence-v1.0.md#1-model-evidence): **5,886,996** distinct states for the kernel and **2,113,164** for the multi-agent module, no error, with spec digests, the bounded constants, negative controls that TLC rejects, and runtime traces of the real server checked against both specs. These are bounded model checks for the stated constants, not proofs. [`scripts/check_tlc.sh`](scripts/check_tlc.sh) reproduces the run; `.github/workflows/tlc.yml` runs it in CI. Every protocol pillar is documented in dependency order:

| Document | Pillar | Status & Implementation |
| :--- | :--- | :--- |
| [spec/SeigoKernel.tla](spec/SeigoKernel.tla) | Formal TLA+ Kernel Spec | TLC, recorded run (5,886,996 states, no error; bounded) |
| [spec/SeigoMultiAgent.tla](spec/SeigoMultiAgent.tla) | Multi-agent anomaly invariants | TLC, recorded run (2,113,164 states, no error; bounded); real DST traces validated against it |
| [spec/APPALedger.tla](spec/APPALedger.tla) | APPA bit ledger | TLC, recorded run (166,366 states, no error; bounded) |
| [RFC-001](docs/rfcs/RFC-001-formal-state-machine.md) | Formal State Machine & CAS Transitions | Implemented (`v0.6.0`) — `internal/store/statemachine.go`, `internal/tx/statemachine.go` |
| [RFC-002](docs/rfcs/RFC-002-fencing-and-effect-taxonomy.md) | Effect Taxonomy (`read_only`, `idempotent`, `compensatable`, `pivot`) & Quiescence | Implemented (`v0.6.0`) — `internal/config/effect.go`, `internal/guard/`, `internal/tx/saga.go` |
| [RFC-003](docs/rfcs/RFC-003-capabilities-and-zero-secret-broker.md) | Zero-Secret Credential Broker & Attenuated Workload-Bound Capabilities | Implemented (`v0.6.0`) — `internal/broker/`, `internal/lease/` |
| [RFC-004](docs/rfcs/RFC-004-ifc-and-airlock-taint-tracking.md) | Information Flow Control (IFC) & Airlock Taint Containment | Implemented (`v0.6.0`) — `internal/ifc/`, `internal/airlock/`. v0.8: signed labeled envelopes at the HTTP sink guard, disposable child scopes with shape-bounded exit (`/v1/ifc/scopes`), durable memory read taint |
| [RFC-005](docs/rfcs/RFC-005-deterministic-simulation-testing.md) | Deterministic Simulation Testing (DST) of the Real Kernel | Implemented (`v0.6.0`) — `internal/dst/`, `internal/sim/dst_harness.go` (`--dst`) |
| [RFC-006](docs/rfcs/RFC-006-seigo-effect-wire-protocol.md) | Seigo Effect Wire Protocol v1, Receipts & `seigo connect` | Implemented (`v0.6.0`) — `internal/protocol/`, `cmd/seigo/protocol_cmd.go` |
| [RFC-007](docs/rfcs/RFC-007-zero-trust-mesh.md) | Multi-Machine Zero-Trust Mesh (mTLS, DPoP, Webhooks, Leader) | Implemented (`v0.7.0`) — `internal/server/mtls.go`, `internal/lease/dpop.go`, `internal/notify/`, `internal/store/leader.go` |
| [RFC-008](docs/rfcs/RFC-008-verifiable-agent-memory.md) | Verifiable, Rollback-Safe Agent Memory | Implemented (`v0.7.0`) — `internal/memory/` (`/v1/memory/*`). Epoch/origin retrieval isolation is served at `/v1/memory/retrieve` and abandoned epochs are excluded on every read path (v0.8); see [evidence §2.6](docs/conformance/evidence-v1.0.md). |
| [RFC-009](docs/rfcs/RFC-009-inference-aware-speculation.md) | Inference-Aware Execution & Safe Speculation | Implemented (`v0.7.0`) — `internal/speculate/` (`X-Seigo-Wait-Class`) |
| [RFC-010](docs/rfcs/RFC-010-transactional-multi-agent-git.md) | Transactional Multi-Agent Git & Deploy/Object Probes | Implemented (`v0.7.0`) — `internal/gitfence/`, `internal/reconcile/git.go`, `internal/reconcile/deploy.go` |
| [RFC-011](docs/rfcs/RFC-011-conformance-and-inspector.md) | Cross-Language Wire Conformance & Read-Only Inspector | Implemented (`v0.7.0`) — `protocol/vectors/v1/`, `sdk/python/`, `sdk/ts/`, `cmd/seigo-inspect/` |

Native zero-dependency SDKs and `seigo.conformance.v1` cross-language vector suites live in [sdk/python/](sdk/python/), [sdk/ts/](sdk/ts/), and [protocol/vectors/v1/](protocol/vectors/v1/).

---

## Trust & Recovery Limits

Seigo is honest about what a gateway kernel can and cannot prove. [The security model](docs/security-model.md) says who is trusted with what, and which checks hold offline.

- **Trust boundary:** `seigo serve` (and its SQLite/PostgreSQL store + Ed25519 signing key) is the trust anchor. If an agent holds direct target credentials or shell access to the Seigo host, it can bypass the boundary. Keep raw target secrets exclusively in `seigo serve`'s `secret_refs`.
- **Tenancy comes from authentication, never from a header:** map principals (token labels or namespaced workload IDs) to tenants with `principal_tenants:` in `seigo.yaml`. `X-Seigo-Tenant-Id` is only checked: a value that differs from the bound tenant is refused with `403` (`tenant-mismatch`). Without authentication configured, every request is in the `default` tenant. Operators see and act on runs, epochs, sagas, leases, resource locks, git fences, quarantines and memory rollbacks of their own tenant only; list cross-tenant administrators under `global_operators:`. Once `principal_tenants:` names anyone, everyone has to be in it, these administrators included; others get `403` (`tenant-unbound`).
- **Shell actions are not sandboxed:** executing configured shell actions from HTTP (`/v1/runs/{id}/approve`, `/v1/runs/{id}/probe`, `/v1/tx/{id}/repair`, `/v1/tx/{id}/compensate`) is disabled unless `seigo serve --allow-shell-actions` is passed, and the server prints a loud warning when it is. A shell action runs as the server's OS user and can read anything that user can, including file-provider secrets: it provides **no credential isolation**.
- **Downstream MCP servers are untrusted:** `seigo proxy` treats every tool the operator has not classified as effectful. A downstream `readOnlyHint` annotation is honoured only with `--trust-tool-annotations`.
- **Only known MCP methods pass:** besides admitted `tools/call`, the proxies forward only `initialize`, `notifications/initialized`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`, `prompts/list` and `logging/setLevel` (exact, case-sensitive). `resources/read`, `prompts/get` and anything else must be opted in with `mcp_passthrough_methods:` on the target or `seigo proxy --passthrough-methods`. A client's answer to a server-initiated request is forwarded only if Seigo saw the request, and only once.
- **Approvals are one-shot:** every approval consumes an Ed25519-signed token bound to the run, its input hash, the server's signing key and the approver (`POST /v1/runs/{id}/approval-token`, then `approve` with `approval_token`; or `approve` alone, which mints and consumes one).
- **Epoch abandonment covers session-bound runs only:** runs admitted with `X-Seigo-Session-Id` record `_seigo_epoch` and are abandoned on rollback, as are calls of a `seigo proxy` started with `--session-id` and `--epoch`. The semantic snapshot learns tool definitions only from `tools/list` seen through `/mcp/<target>` or that proxy, so a silent change at the target is not detected until the next list. See [evidence §2.6, §2.8, §2.10 and §2.12](docs/conformance/evidence-v1.0.md).
- **IFC sees the proxy boundary only:** labels follow data through Seigo (requests, responses, memory, recorded observations, child scopes). Taint inside a model, and a harness that calls a sink without naming the session or child scope it acts for, are outside what Seigo can check. What a principal can learn through child scopes is bounded in bits, not in time ([RFC-004 §2.1](docs/rfcs/RFC-004-ifc-and-airlock-taint-tracking.md)). See [evidence §2.6 and §2.9](docs/conformance/evidence-v1.0.md).
- **Merkle epoch roots are offline and unanchored:** they detect tampering, omission and gaps in what a verifier holds; a truncated tail is detected only against a head the verifier pins out of band (`seigo verify --merkle-head`).
- **External state vs. receipts:** Ed25519 Execution Receipt Bundles cryptographically prove the integrity and provenance of every event Seigo observed; they do not cryptographically prove external-world state without an authoritative reconciliation probe.
- **Non-idempotent retries:** When a non-idempotent target enters `UNCERTAIN`, Seigo refuses automatic absence-based retry until the delivery quiescence window (`timeout + 5s`) elapses, or escalates `pivot` operations to human reconciliation (`seigo reconcile`).
- **Release binaries:** `darwin-amd64` is runtime-tested on macOS; `darwin-arm64`, `linux-amd64`, and `linux-arm64` are cross-compiled with `CGO_ENABLED=0` and verified via `SHA256SUMS`.

---

## CLI Reference

```bash
seigo init [--state <dir>] [--harness <claude|codex|cursor|openclaw|t3code|rex|executor> [--server <url>] [--target <name>] [--write]] [--service <launchd|systemd>]
seigo run <action> [--key <key>] [--input k=v ...] [--approve] [--state <dir>] [--webhook <url>]
seigo status <run-id> [--state <dir>]
seigo list [--limit N] [--state <dir>]
seigo reconcile <run-id> --disposition <succeeded|failed|rolled_back> --reason "..." [--actor "..."]
seigo reconcile --auto <run-id>
seigo proof <run-id> [--format terminal|markdown|json] [--state <dir>]
seigo receipt verify <receipt.json> --trusted-key <pub.pem> [--require-terminal]
seigo verify <proof.json> [--key signing.pub]
seigo serve [--listen 127.0.0.1:7700] [--state <dir>] [--dsn postgres://...] [--webhook <url>] [--allow-shell-actions] [--allow-local-shadow-verify] [--appa-default-budget-bits 64]
seigo example-target [--listen 127.0.0.1:7701]
seigo connect --harness <claude|codex|cursor|mcp|http> --server <url> --target <name>
seigo connect --stdio --server <url> --target <name>
seigo proxy [--scope <name>] [--state <dir>] [--principal <name>] [--session-id <id> --epoch <n>] [--trust-tool-annotations] [--passthrough-methods m1,m2] -- <downstream-mcp-cmd> [args...]
seigo policy test [--json] [--allow-blind-spots] <policy.yaml> <fixtures.json>
seigo shadow <create|changes|verify|evidence|replay|promote|status|discard|traffic|disengage|rule|rules|retire-rule|check-receipt> [--server <url>] [flags] [<session>]
seigo evidence <keygen|sign> [flags]
seigo codemode serve --server <url> [--listen <addr>]
seigo inference serve [--engine <vllm|sglang|sglang-low-first> --upstream <url>] [--server <url> --observational <target:tool>]...
seigo wrap <claude|codex|cursor|generic> [--scope <name>] -- <mcp-cmd> [args...]
seigo tx <begin|step|commit-step|commit|compensate|status|list> [args...]
seigo tx repair <tx-id> --step <failed-step> --reason "..." [--plan]
seigo tx resolve <tx-id> --step <held-step> --outcome <applied|not_applied> --reason "..."
seigo quarantine <agent-or-run-id> [--tx <tx-id>] [--reason "..."] [--state <dir>]
seigo verifier <keygen|serve|enroll|revoke|check-sandbox> [flags]
seigo watch [--interval 500ms] [--json] [--from-start] [--state <dir>]
seigo watch --osc7501 [--server <url>]
seigo doctor [--state <dir>]
seigo doctor --remote [--server <url>]
seigo doctor --verify-first-op [--server <url> --target <name> --tool <tool> --arguments <json> [--key <key>] [--authority-key <signing.pub>]]
```

---

## License

Seigo is dual-licensed under either of:

- **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE))
- **MIT License** ([LICENSE-MIT](LICENSE-MIT))

at your option.
