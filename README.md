# Seigo

**Stop your agent from sending the same email, payment or other write twice** after a timeout, a crash or a restart. It uses the PostgreSQL that you already have.

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![TLC](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

An agent sends an email, and the connection drops before the answer arrives. Did it go out? A blind retry can send it twice.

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

`once` commits a row to your database before it sends. A repeat gets the saved result. After a lost answer or a crash, `once` asks `find` and does not send again.
If `find` does not see the email, the write is held for a person, because a request can arrive late.

## Two ways to use it

| | [`seigo-once`](#seigo-once-a-library) | [`seigo serve`](#seigo-serve-a-gateway) |
| :--- | :--- | :--- |
| What it is | A library for Node.js | A server between your agents and your APIs |
| Use it if | Your own code sends the write | You do not trust the agent with the credential |
| Needs | One table in your PostgreSQL | One Go program. It keeps its records in a file, or in PostgreSQL |
| Gives you | No blind repeats | That, and also policy, approvals, credentials that agents never see, and signed records |

Start with the library. The two do not need each other.

## seigo-once, a library

It has one table, no server and no dependencies, in under 600 lines of code. It works with `pg`, `postgres.js`, Drizzle and Prisma. See the lost answer on your machine, with Node.js 20 and any PostgreSQL 14 or newer:

```bash
git clone --depth 1 https://github.com/sheringfords/seigo
mkdir lost-reply && cd lost-reply && npm init -y
npm install ../seigo/packages/once pg
cp ../seigo/examples/seigo-once-demo.mjs .
DATABASE_URL=postgres://... node seigo-once-demo.mjs
```

The demo sends to a mail API on your machine that has no idempotency keys, and loses its first answer:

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

The package is not on npm yet, so install it from a clone as above. [Its README](packages/once/README.md) has every option and error, and says what it does not do.

## seigo serve, a gateway

Use it for agents that you do not trust, such as ones in a sandbox. The gateway holds the credentials, and each write passes your policy. A large one waits for a person, and every step is signed.

```bash
go install github.com/sheringfords/seigo/cmd/seigo@latest
```

- **Without Go:** each [release](https://github.com/sheringfords/seigo/releases) has binaries for macOS and Linux with checksums and build attestations. [Check what you download](SECURITY.md#check-a-release).
- **In a container:** `docker build -t seigo .` in a clone, or use [docker-compose.yml](docker-compose.yml). No image is published yet.

Look at it, then connect Claude Code in your project:

```bash
seigo up --demo                                    # no account, no Docker, nothing left behind
seigo init --harness claude --write && seigo up    # in your project
```

`seigo init` writes `seigo.yaml` and `.mcp.json`. The first `seigo up` makes one token for the agent and one for you, and prints the line that gives the agent its own.
Put your API or MCP server into `seigo.yaml` under `targets:`, or run `seigo example-target` for a harmless one. An agent reaches only the targets that `seigo.yaml` grants to it.

Decide about what waits, and check the record:

```bash
export SEIGO_SERVER=http://127.0.0.1:7700 SEIGO_TOKEN=<operator token>
seigo changes
seigo approve <id>
seigo verify <id>
```

- **Another harness:** [recipes](docs/adapters/harness-recipes.md) for Codex, Cursor, T3 Code, Devin and others.
- **Let your agent set it up:** tell it "Read https://raw.githubusercontent.com/sheringfords/seigo/main/SKILL.md and set up Seigo in this project." For production it follows [PLAYBOOK.md](PLAYBOOK.md).
- **Production:** run Seigo as another OS user than the agent ([operations](docs/operations.md)).

## What Seigo guarantees

**Seigo controls what it sends, not what the target does.** That an effect happens exactly once also needs a target that honors the key, or a `find` or probe that tells the truth.

| Path | What Seigo does | What it needs from you or the target |
| :--- | :--- | :--- |
| `once` in `seigo-once` | Runs `do` at most once for each key in one table, unless `do` says that nothing was sent | A `find` that tells the truth, and a database that keeps what it committed |
| Gateway, REST: `/proxy/<target>/...` | Sends a call at most once for each key in one store. Only two settings allow another send under the same key: `effect: idempotent`, and `allow_timed_absent_retry` after a probe found nothing | That the effect happens exactly once needs a target that honors `Idempotency-Key`, within the time that it remembers keys, or a probe driver that tells the truth |
| Gateway, MCP: `/mcp/<target>` | The same. A server on stdio sees no header | For `effect: idempotent` the tool takes the key as part of the call, and you declare that with `mcp_idempotency: {supported: true}` |
| [Effects API](docs/effects-api.md) and `Do` in the SDKs | Gives one claim at a time and records what the worker reports | Seigo enforces nothing here while the worker holds the credential of the target |

## How it is verified

These are about the gateway. `seigo-once` has [its own tests](docs/conformance/evidence-v1.0.md#246-seigo-once-one-table-in-the-applications-postgresql-issue-76) on a real PostgreSQL, with processes that are killed in the middle of a send.

| Method | Result | What is modeled, and what is assumed |
| :--- | :--- | :--- |
| TLA+ model checking | 11,374,825 states of the kernel model, 0 violations | Modeled: 2 runs, 2 workers, 1 retry, crashes, lost and late answers. Assumed: the store commits all or nothing, and probes and declared targets keep their word. TLC has not run on the [latest changes](docs/conformance/evidence-v1.0.md#242-intent-keys-errors-of-targets-and-decisions-about-what-was-seen) |
| Crash simulation | 5,000 schedules, 0 violations | Modeled: stops at commits of SQLite, a network that loses and delays, swarms. Assumed: the disk keeps what it confirmed. [Other runs](docs/conformance/evidence-v1.0.md#243-pruning-alerts-and-targets-that-fail) have failing targets and false probes |
| Mutation tests | 1,556 deliberate bugs, each caught by a test | It shows that the tests notice these bugs, and no others |

The models prove neither larger systems nor the Go code. [The evidence file](docs/conformance/evidence-v1.0.md) names every test and what it does not cover.

```bash
make sim    # the crash simulation
make race   # every test, with the race detector
```

## Boundaries of the gateway

- **Trust:** the server, its store and its key are the trust boundary. An agent with a shell on that host, or with a credential of its own, goes around Seigo.
- **Scope:** Seigo governs what passes through `seigo serve`. Writes are refused by default. Reads need a token and a grant, and no policy.
- **Proof:** crash safety is tested for killed processes, not for power loss. A stolen key can rewrite history unless you [anchor the log](docs/keys-and-anchors.md).

[The security model](docs/security-model.md) has the details, and says [what is hardened and what is experimental](docs/security-model.md#what-is-hardened-and-what-is-experimental).

## Documentation

| | |
| :--- | :--- |
| [seigo-once](packages/once/README.md) | The library: options, errors, other database clients, writes that nobody can settle |
| [CLI](docs/cli.md) · [seigo.yaml](docs/config-v2.md) · [Agent skill](SKILL.md) · [Playbook](PLAYBOOK.md) | The gateway: every command, the configuration, and the setup steps for an agent and its operator |
| [Operations](docs/operations.md) · [Keys and anchors](docs/keys-and-anchors.md) | Start, stop, backup, restore, several servers, signing keys |
| [Advanced features](docs/advanced.md) | Rehearsals on copies of production, files that prove what happened, adapters, RFCs |
| [Security policy](SECURITY.md) · [Roadmap](docs/roadmap.md) · [Changelog](CHANGELOG.md) | Reports, plans and changes |

## License

[Apache-2.0](LICENSE). You can use Seigo under the [MIT license](docs/LICENSE-MIT) instead, if you prefer.
