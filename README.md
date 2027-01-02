# Seigo

**Stop AI agents and background jobs from sending the same email, payment, or API write twice** after a timeout, crash, or restart.

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![TLC](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

When an agent sends a write and the connection drops before the reply arrives, a blind retry can execute the write a second time. Seigo prevents blind retries in two ways:

1. **[`seigo-once`](#seigo-once-nodejs-library):** a lightweight Node.js/TypeScript library backed by one table in your existing PostgreSQL database.
2. **[`seigo serve`](#seigo-serve-go-gateway):** a standalone Go gateway for untrusted agents, adding credential isolation, policy rules, human approvals, and signed audit receipts.

```js
import pg from "pg";
import { ensureSchema, once } from "seigo-once";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
await ensureSchema(pool); // creates the table seigo_once if it is not there

const mail = await once(pool, {
  key: "invoice-42-reminder",
  do: () => sendMail({ to, subject, body }),
  find: async () => {
    const mail = await findInSentItems("invoice-42-reminder");
    return mail ? { found: true, result: { id: mail.id } } : { found: false };
  },
});
```

Before calling `do`, `once` commits a row for `key` in PostgreSQL. On a repeat, it returns the saved result. After a crash or lost reply, `once` calls `find` instead of sending again. If `find` cannot confirm the write, Seigo holds it as unknown for a human to settle, because a delayed request may still land.

> `seigo-once` is not published on npm yet. See [below](#seigo-once-nodejs-library) to install it from this repository.

## Choose a mode

Each mode works on its own. Start with `seigo-once` if your own code calls the API directly. Use `seigo serve` when you want a policy and credential boundary in front of an agent.

| | [`seigo-once`](#seigo-once-nodejs-library) | [`seigo serve`](#seigo-serve-go-gateway) |
| :--- | :--- | :--- |
| What it is | Node.js/TypeScript library | Standalone Go proxy for REST and MCP |
| Best for | Your own app or agent code | Sandboxed or untrusted agents (Claude Code, Codex, Cursor) |
| Infrastructure | One table in your existing PostgreSQL | One Go binary (SQLite or PostgreSQL) |
| Capabilities | Safe retries and unknown-write tracking | Safe retries, secret isolation, policy rules, approvals, and signed receipts |

## seigo-once (Node.js library)

Under 600 lines of ESM JavaScript and TypeScript declarations with zero runtime dependencies. It requires Node.js 20+ and PostgreSQL 14+, and works with `pg`, `postgres.js`, Drizzle, and Prisma.

Until `seigo-once` is published to npm, install it from a local clone and run the lost-reply demo:

```bash
git clone --depth 1 https://github.com/sheringfords/seigo
mkdir lost-reply && cd lost-reply && npm init -y
npm install ../seigo/packages/once pg
cp ../seigo/examples/seigo-once-demo.mjs .
DATABASE_URL=postgres://... node seigo-once-demo.mjs
```

The demo calls a local mock mail API with no idempotency keys and drops the first reply after the server accepts the mail:

```text
Without seigo-once
  first try: TypeError, the answer is lost
  retry: 202
  mails delivered: 2

With seigo-once
  first try: UncertainError, the answer is lost
  retry: 202
  mails delivered: 1
```

See [packages/once/README.md](packages/once/README.md) for all options, error types, database adapters, and limits.

## seigo serve (Go gateway)

Use `seigo serve` when an agent should never see your API credentials. The gateway holds the secrets, checks every write against your policy rules, pauses high-risk writes for human approval, and signs every event into an auditable receipt.

```bash
go install github.com/sheringfords/seigo/cmd/seigo@latest
```

- **Prebuilt binaries:** download macOS and Linux binaries with checksums and build attestations from [GitHub Releases](https://github.com/sheringfords/seigo/releases) ([verification steps](SECURITY.md#check-a-release)).
- **Docker:** run `docker build -t seigo .` from a clone, or use [docker-compose.yml](docker-compose.yml). No container image is published yet.

Try the interactive demo, or wire Seigo into Claude Code in your project:

```bash
seigo up --demo                                    # no account, no Docker, nothing left behind
seigo init --harness claude --write && seigo up    # in your project
```

`seigo init` writes `seigo.yaml` and `.mcp.json`. On first run, `seigo up` creates separate tokens for the agent and the operator, and prints the export command for the agent token. Add your API or MCP server under `targets:` in `seigo.yaml`, or run `seigo example-target` for a local test target. Agents can reach only targets granted in `seigo.yaml`.

Review pending approvals and verify the signed receipt as an operator:

```bash
export SEIGO_SERVER=http://127.0.0.1:7700 SEIGO_TOKEN=<operator token>
seigo changes
seigo approve <id>
seigo verify <id>
```

- **Other coding agents:** see [harness recipes](docs/adapters/harness-recipes.md) for Codex, Cursor, T3 Code, Devin, and others.
- **Agent-driven setup:** tell your agent: `"Read https://raw.githubusercontent.com/sheringfords/seigo/main/SKILL.md and set up Seigo in this project."` For production rollouts, follow [PLAYBOOK.md](PLAYBOOK.md).
- **Production:** run Seigo under a separate OS user from the agent ([operations guide](docs/operations.md)).

## What Seigo guarantees

**Seigo controls what gets sent, not what the remote target does.** Achieving an exactly-once effect also requires either a target that honors idempotency keys or a `find` check / probe that accurately reports prior writes.

| Path | What Seigo enforces | What the target or caller must provide |
| :--- | :--- | :--- |
| `seigo-once` library | Runs `do` at most once per key in the table, unless `do` reports that nothing was sent | An accurate `find` function and durable PostgreSQL commits |
| Go gateway (REST proxy) | Sends a call at most once per key in the store. Retries under the same key happen only if the target is marked idempotent or if a probe confirms absence and timed-absent retry is enabled | A target that honors `Idempotency-Key` within its retention window, or an accurate probe driver |
| Go gateway (MCP proxy) | Same at-most-once rule (stdio MCP servers do not receive HTTP headers) | For idempotent tools, the tool must accept the key in its arguments and declare `mcp_idempotency: {supported: true}` |
| [Effects API](docs/effects-api.md) and SDKs | Grants one lease at a time and records the outcome reported by the worker | Seigo cannot block direct calls if the worker holds the target credential |

## Verification

- **`seigo-once`:** tested against real PostgreSQL with `SIGKILL` crashes mid-request and 20 concurrent callers ([evidence](docs/conformance/evidence-v1.0.md#246-seigo-once-one-table-in-the-applications-postgresql-issue-76)).
- **Go gateway:** verified with TLA+ model checking, deterministic crash simulation, and mutation testing:

| Method | Scope and result | Assumptions and limits |
| :--- | :--- | :--- |
| TLA+ model checking | 11,374,825 states explored, 0 invariant violations | Models 2 runs, 2 workers, 1 retry, crashes, and lost or delayed replies. Assumes atomic store commits and truthful probes. TLC has not yet re-run on the [latest changes](docs/conformance/evidence-v1.0.md#242-intent-keys-errors-of-targets-and-decisions-about-what-was-seen) |
| Crash simulation | 5,000 schedules, 0 violations | Simulates crashes at SQLite commits, packet drops, delays, and concurrent workers. Assumes durable disk flushes. [Additional suites](docs/conformance/evidence-v1.0.md#243-pruning-alerts-and-targets-that-fail) test failing targets and false probes |
| Mutation testing | 1,556 injected bugs, all caught by tests | Measures test sensitivity to these specific mutations, not formal completeness |

Models do not prove larger topologies or the Go implementation itself. See [evidence-v1.0.md](docs/conformance/evidence-v1.0.md) for full test coverage and known gaps.

```bash
make sim    # run deterministic crash simulation
make race   # run full Go test suite with -race
```

## Gateway security boundaries

- **Trust boundary:** the gateway process, its database, and its signing key. An agent with shell access on the gateway host or its own API credentials can bypass Seigo.
- **Scope:** Seigo governs only traffic routed through `seigo serve`. Writes are denied by default; reads require a valid token and target grant.
- **Durability and audit:** crash safety is tested against abrupt process termination (`SIGKILL`), not power loss or disk corruption. A stolen signing key can forge history unless you [anchor the log](docs/keys-and-anchors.md).

See the [security model](docs/security-model.md) for details, including [what is hardened and what is experimental](docs/security-model.md#what-is-hardened-and-what-is-experimental).

## Documentation

| Guide | Covers |
| :--- | :--- |
| [seigo-once](packages/once/README.md) | Library options, error types, database clients, and settling unknown writes |
| [CLI](docs/cli.md) · [seigo.yaml](docs/config-v2.md) · [Agent skill](SKILL.md) · [Playbook](PLAYBOOK.md) | Gateway commands, configuration reference, and setup steps for agents and operators |
| [Operations](docs/operations.md) · [Keys and anchors](docs/keys-and-anchors.md) | Deployment, backups, multi-server setups, and signing keys |
| [Advanced features](docs/advanced.md) | Shadow production rehearsals, offline witness verification, adapters, and RFCs |
| [Security policy](SECURITY.md) · [Roadmap](docs/roadmap.md) · [Changelog](CHANGELOG.md) | Vulnerability reporting, roadmap, and release history |

## License

Dual-licensed under [Apache-2.0](LICENSE) or [MIT](docs/LICENSE-MIT), at your option.
