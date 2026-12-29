# Seigo

**A deterministic execution and authority runtime for AI agents.** Agents propose writes; Seigo enforces rules, fences concurrent callers, rehearses changes on Shadow copies, dispatches approved writes once, and emits offline-verifiable cryptographic proof.

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![TLC](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Dependencies](https://img.shields.io/badge/Direct%20Deps-3-10b981)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)

Agents retry blindly, race each other, and can be talked into things by the text they read. Seigo is one Go program that sits between them and your databases, Git repositories and APIs. The agents hold no production credentials, every decision follows fixed rules, and no language model takes part in it.

It works for coding agents and for agents that only call an API or a database.

<p align="center">
  <img src="docs/demo.svg" width="100%" alt="Animated demo of seigo up --demo: duplicate refund blocked, $50,000 refund denied in 1.6 microseconds, broken database migration caught in Shadow Production, and Ed25519 receipt verified offline.">
</p>

![Agents send every write through the Seigo runtime. Seigo refuses it, holds it for approval, dispatches it once, or rehearses it in Shadow Production before a steward promotes it.](docs/architecture.svg)

[Quickstart](#quickstart) · [Shadow Production](#shadow-production) · [Integrations](#integrations) · [Evidence](#evidence) · [Limits](#limits) · [CLI](docs/cli.md) · [Changelog](CHANGELOG.md)

## Why

Suppose an agent sends a payment and the connection drops before the answer arrives. Did it go through?

![Without Seigo, a blind retry pays twice. With Seigo, the write is recorded first, a read-only probe finds the payment, and the retry is answered from the record.](docs/lost-answer.svg)

A lost answer is one of six problems that Seigo handles:

| Problem | What Seigo does |
| :--- | :--- |
| **An answer is lost** or a worker crashes mid-write | Records the write before sending it. An unclear result stays `UNCERTAIN` until a read-only probe or an operator settles it. Tested for killed processes, not for power loss ([what that means](#what-crash-safe-means-here)). |
| **Agents race**, or an old copy of one wakes up | Fences resources, numbers checkpoints with epochs, and refuses stale writers. A failed saga step is repaired without undoing unrelated steps. |
| **Keys sit on agent machines** | Keeps them on the server and adds them to a call only after every check has passed. |
| **A prompt injection leaks data** through an allowed tool | Labels the answers of the targets that you name, keeps the labels on the agent that read them, and blocks its writes to places that must not get such data. |
| **A change passes its tests and breaks production** | Rehearses it on copies, with recorded traffic, before a steward promotes it. |
| **Nobody can prove what happened** | Signs a hash-chained log. Receipts can be checked offline, without access to the server. |

## Quickstart

```bash
curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh
```

Or build it with Go 1.26 or later: `go install github.com/sheringfords/seigo/cmd/seigo@latest`

The install script checks SHA-256 and, with the [GitHub CLI](https://cli.github.com) (`gh`, signed in), verifies that this repository's release workflow built the binary (it installs nothing if verification fails). Releases up to v1.4.0 predate attestation and require `sh -s -- --allow-unverified`; see [how to check a release](SECURITY.md#check-a-release).

### 1. See it work

```bash
seigo up --demo
```

This needs no account, no Docker and no other program, and takes a few seconds. An agent refunds $25 and retries. A refund of $50,000 is denied, and one of $800 waits for an operator. Then the agent changes a billing database on a copy, where Seigo catches a deleted invoice and an answer that differs from recorded traffic. A steward promotes the third try, and the signed evidence is checked offline. At the end everything is removed.

`seigo up --demo --keep` leaves two changes for you to decide with `seigo changes`, `seigo show` and `seigo approve`.

### 2. Let your coding agent set it up

Tell it: *Follow [PLAYBOOK.md](PLAYBOOK.md) of Seigo for this project.* It proposes a small [`seigo.yaml`](docs/config-v2.md) in which an agent reaches only what is listed. You run the server under another OS user, make the tokens there, and give the agent only its own. Secrets never go into the chat or Git.

Or do it by hand:

### 3. Start a local control plane (`seigo init`, `seigo serve`)

```bash
mkdir seigo-demo && cd seigo-demo
seigo init --state .seigo
seigo example-target &

export SEIGO_AGENT_TOKEN=$(openssl rand -hex 24) SEIGO_OPERATOR_TOKEN=$(openssl rand -hex 24)
seigo serve --listen 127.0.0.1:7700 --state .seigo &
sleep 2

# seigo serve needs both tokens, and warns that here agent and operator are one OS user.
# Policy in seigo.yaml allows amount=50 and holds amount=500 for approval.
# Without its "default: allow", a write that no rule matches is refused.
pay() { curl -sS http://127.0.0.1:7700/proxy/default/pay -H "Authorization: Bearer $SEIGO_AGENT_TOKEN" \
          -H "X-Seigo-Key: $1" -H "Content-Type: application/json" -d "{\"amount\": $2}"; echo; }
pay order-1 50
pay order-1 50                     # answered from the record: target sees one call
pay order-2 500 | tee held.json    # held: "approval_required"

# Approve as an operator.
RUN=$(sed 's/.*"run_id":"\([^"]*\)".*/\1/' held.json)
curl -sS -X POST -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" http://127.0.0.1:7700/v1/runs/$RUN/approve; echo
```

Next steps: add your own HTTP API or MCP server under `targets:` in `seigo.yaml`, pass `--dsn postgres://...` to use PostgreSQL instead of SQLite, or decide about held calls with [`seigo changes`](docs/cli.md#changes). To listen on another address than loopback, `seigo serve` needs `--tls-cert` and `--tls-key`; client certificates (`--mtls-client-ca`) are optional. [Operations](docs/operations.md) covers backup, restore and key rotation.

### 4. Connect an agent harness

```bash
seigo init --state .seigo --harness claude --write
export SEIGO_TOKEN=$SEIGO_AGENT_TOKEN
```

See the [harness recipes](docs/adapters/harness-recipes.md) for setup steps across Claude Code, Codex, Build, OpenCode, T3 Code, Devin, OpenClaw, Capy, Hermes, Grok Bot, Rex, and Executor. Config files hold no raw token.

For a local stdio MCP server without `seigo serve`. A tool that may write is refused unless `seigo.yaml` or `--policy-default` says otherwise:

```bash
seigo wrap claude --policy-default require_approval -- npx -y @modelcontextprotocol/server-postgres
# or directly:
seigo proxy --scope postgres --policy-default require_approval -- npx -y @modelcontextprotocol/server-postgres
# release a call that a policy holds: asks you at a terminal, and the agent's next identical call sends it
seigo approve <run-id>
```

### 5. Verify a signed receipt offline

```bash
curl -sS -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" \
  http://127.0.0.1:7700/v1/runs/$RUN/receipt > receipt.json
seigo receipt verify receipt.json --trusted-key .seigo/signing.pub --require-terminal
```

## Shadow Production

*Experimental, see [above](#what-is-hardened-and-what-is-experimental).* An agent works on copies of your code, your database and your APIs. Production changes only after the checks pass and a steward promotes the result. Each of the three surfaces is optional, so an app without a Git repository works too.

![A session goes from create to work, verify and promote. A failed check sends it back to work.](docs/shadow-session.svg)

- **Work.** The agent commits code and migrations, and calls APIs that answer with simulated replies. Nothing reaches a real target.
- **Verify.** Seigo merges the work with the current `main`, runs the migrations on a fresh copy, runs your tests and SQL invariants, and replays recorded traffic. If all of it passes, Seigo signs a witness.
- **Promote.** Seigo checks the witness and the live state again, runs the migration in one transaction, moves the branch, and sends each recorded API call once.

`python3 examples/shadow-prod/demo.py` shows all three surfaces with a real Git repository (it needs Go, Git and Python 3). A session for a billing app ([full example](examples/shadow-prod/seigo.yaml)):

```yaml
shadow:
  apps:
    billing:
      stewards: [release-manager]
      repository: /srv/billing
      target_ref: refs/heads/main
      migrations_dir: migrations
      verify_command: ["python3", "-m", "unittest"]
      verifier_test_paths: [tests/]
      verifier_absent_test_paths: [unittest.py]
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
SEIGO_TOKEN=<steward token> seigo show <session>          # what was verified, and its witness
SEIGO_TOKEN=<steward token> seigo shadow promote --witness <signature> <session> > receipt.json
seigo shadow check-receipt --public-key .seigo/signing.pub receipt.json
```

More that you can do with it:

- **Change a large table.** `CREATE INDEX CONCURRENTLY` runs after the commit, a lock that does not come within 2 seconds ends the attempt, and a dropped column does not pass because one of the same name comes back. See [database changes](docs/shadow-databases.md).
- **Copy a large database fast.** Copies come from `pg_dump`, from a golden template that PostgreSQL 18 can clone, or from a Neon branch. The report shows the locks, rewrites and rows of the migration. See [how the copies are made](docs/shadow-databases.md#how-the-copies-are-made).
- **Push with plain Git.** With `git_remote: true`, agents on any machine clone from Seigo and push back to it. A push starts a session and never moves a production branch. See [the Git remote](docs/git-remote.md).
- **Keep what a steward learned.** `seigo shadow disengage` records why a session or call was stopped, and `seigo shadow rule` turns that into a rule for later sessions and for live calls through `/proxy` and `/mcp`. Rules can watch before they refuse, and count what they catch; operators can also list rules, switch their mode and mark false rejects with `seigo shadow`. A steward writes each rule: Seigo infers none. See [rules](docs/shadow-rules.md).
- **Protect the tests.** With `verifier_test_paths`, a candidate that changes the tests that judge it is rejected. See [protected tests](docs/shadow-rules.md#tests-that-the-candidate-cannot-change).
- **Verify on another machine.** `seigo verifier serve` runs untrusted code in Docker, Podman or a Linux namespace, on a host without Seigo keys or production credentials. See [remote verifiers](docs/remote-worker-profile.md).
- **Hand over the proof.** `seigo witness export` writes a signed file about a run or a promotion that anyone can check offline. See [Execution Witness v1](docs/witness-v1.md).

## Integrations

Keep the tools that you have ([overview](docs/adapters/README.md)):

| You use | Seigo adds |
| :--- | :--- |
| Claude Code, Codex, Build, OpenCode, Devin and other harnesses | A stdio connection to the runtime ([recipes](docs/adapters/harness-recipes.md)) |
| Any HTTP API or MCP server | A target in `seigo.yaml`, or `seigo wrap` for a local MCP server |
| Temporal, Restate and similar engines | Go, Python and TypeScript helpers that give each step one key ([guide](docs/adapters/workflow-engines.md)) |
| Programs written by a model | Deterministic enforcement on each tool call, not only on the script ([guide](docs/adapters/code-mode.md)) |
| Fuzzers and static analyzers | Signed test evidence that a promotion can require ([guide](docs/adapters/test-evidence.md)) |
| vLLM or SGLang | Request priorities, opt-in ([guide](docs/adapters/inference.md)) |
| Computer use | An [example](examples/computer-use-mcp/README.md) with blocked apps, approved clicks and a call budget |

A risk classifier of your own can also be attached. It can make a decision stricter, never looser.

The adapters are **experimental and stub-tested**: their tests use local stubs, and they have not been run against live Temporal, Restate, vLLM or SGLang clusters.

## Evidence

<p align="center">
  <img src="docs/kernel-flow.svg" width="100%" alt="Seigo hourglass flow: chaotic agent traffic funneled through the deterministic kernel waist into four verified execution channels and signed outcomes.">
</p>

The state machine, the multi-agent rules and the data-flow budget are model-checked in TLA+, each for a small bounded model: 2 or 3 runs, 2 workers, a few epochs or scopes. That finds design errors within these bounds. It proves neither larger systems nor the Go code, which is tested on its own, also by breaking it on purpose. [The evidence file](docs/conformance/evidence-v1.0.md) lists every test, whether it ran against real code or a model, and what is not covered.

| Spec / Suite | Scope | Verified Result |
| :--- | :--- | :--- |
| [spec/SeigoKernel.tla](spec/SeigoKernel.tla) | Bounded model (2 runs, 2 workers, 2 saga steps): run transitions, approvals, probes, compensation. That every run ends, on smaller bounds | 11,374,825 distinct states, 0 violations |
| [spec/SeigoMultiAgent.tla](spec/SeigoMultiAgent.tla) | Bounded model (3 runs, 3 epochs): fencing, semantic snapshots, anomaly invariants | 10,418,694 distinct states, 0 violations |
| The same file, `FifoSpec` | Bounded model (4 calls, 3 locks): lines for locks, lock order, fence epochs | 463,654 distinct states, 0 violations |
| [spec/SeigoSaga.tla](spec/SeigoSaga.tla) | Bounded model (4 steps): undo and repair of a saga, pivots, retained steps, inverses that arrive late | 260,597 distinct states in two shapes, 0 violations |
| [spec/APPALedger.tla](spec/APPALedger.tla) | Bounded model (4 scopes): the bit budget adds up and never falls | 799,849 distinct states, 0 violations |
| Deterministic simulation (`make sim`) | 5,000-schedule fault-injection of process crashes (not power loss) and swarms (seed `20260301`) | 0 invariant violations |
| Cross-language vectors (`protocol/vectors/`) | Go, Python (`sdk/python/`), and TypeScript (`sdk/ts/`) conformance | All suites verified in CI |
| Mutation suite (`internal/conformance/`) | Overlay fault-injection mutants across kernel, IFC, shadow, permit, drain, and adapters | 739 mutants, 0 survived (733/733 runnable killed on macOS; 6 PG 15+ template mutants verified in CI) |

Reproduce locally:

```bash
make sim
go run ./cmd/seigo-sim --dst --seed 20260301 --steps 200
make race       # every test with the race detector, without the C code of SQLite
make race-full  # with it
```

### Speed

| Operation | Median Latency | Allocations |
| :--- | ---: | ---: |
| Policy decision alone (8 rules) | **1.6 us** | 0 allocs |
| Full refused HTTP request | 12.5 ms | 109 KB, 1,849 allocs |
| Full allowed write (durable signed record + local target) | 29.9 ms | 225 KB, 3,369 allocs |
| Direct call to local target without Seigo | 0.1 ms | 6.5 KB, 79 allocs |

Medians of 5 runs on a 2017 dual-core Intel Core i5-7360U with 8 GB of RAM and SQLite on a local disk, on macOS. Most of the time goes to commits that wait until the drive has written its cache (`F_FULLFSYNC`). Without that wait, which earlier versions did not have on macOS, the two requests take 2.3 ms and 5.6 ms. To repeat: `go test ./internal/server -run xxx -bench=BenchmarkDeterministicGate -benchmem -count=5`

Latency at a fixed rate of 10 requests per second, counted from the moment when each was due (1,000 requests each, same machine):

| Request | Database | p50 | p95 | p99 | p99.9 |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Write, target on loopback | SQLite | 30.6 ms | 38.9 ms | 49.4 ms | 78.4 ms |
| | PostgreSQL 14 | 13.6 ms | 15.9 ms | 19.1 ms | 52.6 ms |
| Write, target with TLS 10 ms away | SQLite | 63.1 ms | 71.5 ms | 81.1 ms | 97.7 ms |
| | PostgreSQL 14 | 46.6 ms | 50.3 ms | 53.7 ms | 76.6 ms |
| Read, target with TLS 10 ms away | SQLite | 34.6 ms | 35.9 ms | 38.0 ms | 43.5 ms |
| The same read in `keep_alive_reads` | SQLite | 11.9 ms | 12.8 ms | 13.1 ms | 15.5 ms |

PostgreSQL ran on the same machine with its default settings, which on macOS do not wait for the cache of the drive, so the two databases do not promise the same here. The distance is simulated. To repeat: `go test ./internal/server -run xxx -bench=BenchmarkGateLatency -benchtime=1000x`, with `-v` for histograms and `SEIGO_TEST_PG_DSN` for PostgreSQL

## Limits

### What is hardened, and what is experimental

| Surface | State |
| :--- | :--- |
| REST at `/proxy/<target>/...` and MCP over HTTP at `/mcp/<target>` of `seigo serve` | **Primary.** The tests that crash the server, corrupt its store or drop answers concentrate on these. Put production writes here. |
| The stdio proxy (`seigo proxy`, `seigo wrap`), shell actions (`seigo run`), sagas (`seigo tx`) | **Experimental.** They share the kernel. Single crashes are tested, not every point between two commits. |
| Shadow Production, the Git remote, remote verifiers, rules on live traffic | **Experimental.** Promotions are tested against real Git, SQLite and PostgreSQL, and one crash in the middle of one. |
| Information-flow labels, child scopes, memory lineage, quarantine, code mode | **Experimental** |
| Adapters for Temporal, Restate, vLLM and SGLang, and the Neon provider | **Experimental, tested with stubs only.** Never run against the real systems. |

A surface stays experimental until it has a test suite of its own that kills it between each two commits.

### What crash-safe means here

Seigo's claims about crashes are about a **process that dies**: tests end the real program with `SIGKILL`, also in the
middle of a commit, and start it again. They are not about **power loss** or a disk that says it has written what it
has not. No test covers those, and an acknowledged record could be lost, so that a repeated call would be
sent again. SQLite runs with `synchronous=FULL`, which asks the system for every commit to reach the disk, on macOS with `F_FULLFSYNC`. With PostgreSQL it depends on
your server: keep `fsync` and `synchronous_commit` on. [Operations](docs/operations.md#what-survives-a-crash) has the exact contract, and what happens when a sync fails.

Read these before you rely on Seigo. [The security model](docs/security-model.md) has the details.

- **Control plane as trust anchor:** `seigo serve`, its store, and its Ed25519 key are the trust boundary. The key can be [encrypted, or stay in a KMS](docs/keys-and-anchors.md). If an agent holds raw target credentials or shell access to the Seigo host, it can bypass Seigo.
- **Writes are refused by default, reads are not:** `policy.default` is about writes. A `GET` through `/proxy` and the discovery of MCP tools need a token and a grant, and no policy.
- **Seigo cannot see the OS user of an agent:** It warns at startup unless you name another user with `--agent-uid`. An agent that shares the server's user can read its tokens and its key.
- **Grants are for `seigo serve`:** With a version 2 file, or `agent_targets:` in version 1, an agent reaches only what is granted. Without them every agent token reaches every target. `seigo proxy` and `seigo wrap` know no agents.
- **The demo runs as you:** `seigo up --demo` shows the rules on one machine under one user, which is not a boundary against an agent with a shell there.
- **Fail-closed tenancy:** Map principals to tenants with `principal_tenants:` in `seigo.yaml`. Once `principal_tenants:` names any principal, every caller (including `global_operators:`) must appear in it or receive `403`.
- **Sandbox limits need a delegated cgroup:** The `unshare` profile gives each command a root directory of its own and limits its processors, memory and processes. The limits need cgroup v2, delegated to the user of the worker. Without it, and always with `seatbelt` on macOS, `seigo verifier serve` starts only with `--allow-no-limits`. No profile is a virtual machine: a bug in the kernel is a way out.
- **Local shadow verify and shell actions are off by default:** Both run as the server OS user and provide no credential isolation. They return `403` unless explicitly enabled (`--allow-local-shadow-verify`, `--allow-shell-actions`).
- **Shadow promotion across Code, DB, and API is not one atomic transaction:** Refusals before the first production change leave production untouched. After that, promotion is forward-only and resumable; partial API failures produce `complete: false` receipts that `check-receipt` rejects unless `--allow-partial` is passed. A steward can end a promotion that cannot finish with `seigo shadow settle`.
- **Shadow DB clones hold real data:** Nothing is masked; traffic replay scrubs fields by name (`sensitive_fields` plus common auth/token/password names).
- **IFC covers the proxy boundary only:** Labels follow data through Seigo (requests, responses, memory, child scopes). Model-internal state and ungoverned egress paths are outside what Seigo can observe. The stdio `seigo proxy` does not track them.
- **The APPA budget bounds one channel, the outcome of a child scope:** 64 bits per principal for life by default (`--appa-default-budget-bits`), so a secret shorter than that is not protected. Response times, limits, locks and what the child sends to targets are not counted. Seigo cannot check that a harness really keeps the context of the child apart.
- **A restart ends leases and approval tokens:** Every start of `seigo serve`, and every takeover by another server, begins a new authority incarnation, so that a restored database cannot revive spent ones. Issue leases again after it. Other records of a restored database are as old as the backup; `--authority-checkpoint` makes the server notice that ([operations](docs/operations.md#restore)).
- **A stolen key can rewrite history unless you anchor the log:** With `--anchor-file` or `--anchor-url` the server keeps its signed Merkle roots outside, and `seigo verify --anchor` finds a rewritten run. It is off by default. The anchor does not show a missing end of the log, events of the last interval, or shadow sessions ([keys and anchors](docs/keys-and-anchors.md#what-anchors-do-not-show)). For shadow sessions an external verifier keeps the last head and signs it. It guards only the sessions that it verified, and only while it is not in league with the server.
- **PostgreSQL shadow cloning requirements:** By default it needs `pg_dump`/`pg_restore`, a cloning role, and `REVOKE CONNECT ON DATABASE <name> FROM PUBLIC` on every database in the cluster. The `pg_template` provider needs the same on the server of the copies, and PostgreSQL 18 there, or 15 with full copies. The `neon` provider is experimental: it was tested against a local stand-in for the API, not against Neon.

## Roadmap

<p align="center">
  <img src="docs/roadmap.svg" width="88%" alt="Seigo roadmap: Phase 1 Kernel shipped, Phase 2 Scale and Queueing, Phase 3 Craft and Awakeables, Phase 4 Trust and Post-Quantum KMS.">
</p>

| Phase | Focus | Issues |
| :--- | :--- | :--- |
| **01 Kernel (Shipped)** | Unified `effectkernel`, pure policy layers, single-use permits, TLA+ and trace refinement | `#34`, `#33`, `#28`, `#14` |
| **02 Scale (In Progress)** | `ByteBudget` bulkheads, indexed shadow, APPA ledger, search attributes, split timeouts, FIFO queuing | [#23](https://github.com/sheringfords/seigo/issues/23), [#39](https://github.com/sheringfords/seigo/issues/39), [#40](https://github.com/sheringfords/seigo/issues/40), [#41](https://github.com/sheringfords/seigo/issues/41) |
| **03 Craft & DX** | Durable awakeables, `seigo witness card`, `seigo exec`, SDK 1.0 | [#38](https://github.com/sheringfords/seigo/issues/38), [#43](https://github.com/sheringfords/seigo/issues/43), [#44](https://github.com/sheringfords/seigo/issues/44), [#21](https://github.com/sheringfords/seigo/issues/21) |
| **04 Enterprise Trust** | Pluggable KMS/HSM & ML-DSA witness agility, Shadow DB masking, `seigo probe verify` | [#30](https://github.com/sheringfords/seigo/issues/30), [#31](https://github.com/sheringfords/seigo/issues/31), [#48](https://github.com/sheringfords/seigo/issues/48) |

## Documentation

| | |
| :--- | :--- |
| [Playbook](PLAYBOOK.md) | Steps for a coding agent and its operator to set up Seigo |
| [Security policy](SECURITY.md) | How to report a vulnerability and check a release |
| [seigo.yaml version 2](docs/config-v2.md) | Agents, targets, probes and secrets |
| [CLI reference](docs/cli.md) | Every command and its main flags |
| [Operations](docs/operations.md) | Backup, restore, key rotation |
| [Signing keys and anchors](docs/keys-and-anchors.md) | Encrypt, change and revoke the signing key, and keep the log roots elsewhere |
| [Database changes](docs/shadow-databases.md) | Migrations, index builds and stuck promotions in a shadow session |
| [Security model](docs/security-model.md) | Trust boundaries, and which checks need the store |
| [Pinned manifests and memory lineage](docs/pinned-manifests-memory-lineage.md) | Approve MCP definitions, revoke memory sources, and inspect affected sessions |
| [Provider contracts](docs/provider-contracts.md) | What Seigo expects of a target |
| [Probe packs](docs/probe-packs.md) | Ask an API without a driver what happened to a run |
| [RFCs](docs/rfcs/) | The protocol, RFC-001 to RFC-011 |

## License

[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
