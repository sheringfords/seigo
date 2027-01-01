# Seigo

**A deterministic transaction, rehearsal and proof engine for autonomous agents:** each write is decided by fixed rules, tried on copies of production, sent under one key, and signed so that anybody can check it offline.

[![CI](https://github.com/sheringfords/seigo/actions/workflows/ci.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/ci.yml)
[![TLC](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml/badge.svg)](https://github.com/sheringfords/seigo/actions/workflows/tlc.yml)
[![Go Version](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Dependencies](https://img.shields.io/badge/Direct%20Deps-3-10b981)](go.mod)
[![License](https://img.shields.io/badge/License-Apache--2.0%20OR%20MIT-blue.svg)](LICENSE-APACHE)

<p align="center">
  <img src="docs/demo.svg" width="100%" alt="Animated demo of seigo up --demo: duplicate refund blocked, $50,000 refund denied in 1.6 microseconds, broken database migration caught in Shadow Production, and Ed25519 receipt verified offline.">
</p>

Agents retry blindly, race each other, and follow instructions in the text that they read. Seigo is one Go program between them and your APIs, databases and Git repositories. No language model takes part in its decisions.

![Agents send every write through the Seigo runtime. Seigo refuses it, holds it for approval, dispatches it under one claim, or rehearses it in Shadow Production before a steward promotes it.](docs/architecture.svg)

An agent sends a payment, and the connection drops before the answer arrives. Did it go through?

![Without Seigo, a blind retry pays twice. With Seigo, the write is recorded first, a read-only probe finds the payment, and the retry is answered from the record.](docs/lost-answer.svg)

[Quickstart](#quickstart) · [Guarantees](#what-seigo-guarantees) · [Verification](#how-it-is-verified) · [Boundaries](#boundaries) · [Documentation](#documentation)

## Quickstart

```bash
curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh
seigo up --demo                                    # see it work: no account, no Docker, nothing left behind
seigo init --harness claude --write && seigo up    # in your project: connect Claude Code and start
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
- **Build it yourself:** `go install github.com/sheringfords/seigo/cmd/seigo@latest`. The install script [checks each release](SECURITY.md#check-a-release).

## What Seigo guarantees

| Guarantee | How |
| :--- | :--- |
| **No blind repeats** | Seigo records a write under its key before it sends it. A caller gives the key, or you name [the parameters that identify a write](docs/config-v2.md#which-write-is-which). A repeat gets the recorded answer, or is told that it is a duplicate. If the answer was lost, a read-only probe or an operator settles the run first. |
| **No secrets on agents** | Credentials stay on the server. Seigo adds them to a call after every check has passed. |
| **Rehearse before production** | An agent works on copies of your code, database and APIs. A steward promotes exactly what was verified ([Shadow Production](docs/shadow-production.md), experimental). |
| **Offline-verifiable proof** | Each step is in a signed hash chain. `seigo verify` needs the file and a public key, and no server. |

What this means for the number of writes depends on the path:

| Path | What Seigo does | What it needs from you or the target |
| :--- | :--- | :--- |
| REST, `/proxy/<target>/...` | Sends a call at most once for each key in one store. Only two settings allow another send under the same key: `effect: idempotent`, and `allow_timed_absent_retry` after a probe found nothing | That the effect happens exactly once needs a target that honors `Idempotency-Key`, within the time that it remembers keys, or a probe driver that tells the truth |
| MCP, `/mcp/<target>` | The same. A server on stdio sees no header | For `effect: idempotent` the tool takes the key as part of the call, and you declare that with `mcp_idempotency: {supported: true}` |
| [Effects API](docs/effects-api.md) and `Do` in the SDKs | Gives one claim at a time and records what the worker reports | Seigo enforces nothing here while the worker holds the credential of the target |
| [Shadow promotion](docs/shadow-production.md) | Goes forward only, and can be resumed | It is not atomic across code, database and APIs. A receipt can say `complete: false` |

The number of sends is not the number of effects. A target can apply one request twice, or none that it confirmed. Seigo sees only its answers and probes.

## How it is verified

| Method | Result | What is modeled, and what is assumed |
| :--- | :--- | :--- |
| TLA+ model checking | 11,374,825 states of the kernel model, 0 violations | Modeled: 2 runs, 2 workers, 1 retry, crashes, lost and late answers. Assumed: the store commits all or nothing, and probes and declared targets keep their word. TLC has not run on the [latest changes](docs/conformance/evidence-v1.0.md#242-intent-keys-errors-of-targets-and-decisions-about-what-was-seen) |
| Crash simulation | 5,000 schedules, 0 violations | Modeled: stops at commits of SQLite, a network that loses and delays, swarms. Assumed: the disk keeps what it confirmed. [Other runs](docs/conformance/evidence-v1.0.md#243-pruning-alerts-and-targets-that-fail) have failing targets and false probes |
| Mutation tests | 1,556 deliberate bugs, each caught by a test | It shows that the tests notice these bugs, and no others |
| Policy decision | 1.6 us for 8 rules, without an allocation ([benchmarks](docs/benchmarks.md)) | One machine |

The models prove neither larger systems nor the Go code. [The evidence file](docs/conformance/evidence-v1.0.md) names every test and what it does not cover.

```bash
make sim    # the crash simulation
make race   # every test, with the race detector
```

## Boundaries

- **Trust:** the server, its store and its key are the trust boundary. An agent with a shell on that host, or with a credential of its own, goes around Seigo.
- **Scope:** Seigo governs what passes through `seigo serve`. Writes are refused by default. Reads need a token and a grant, and no policy.
- **Isolation:** no sandbox profile is a virtual machine, and copies of a database hold real data.
- **Proof:** crash safety is tested for killed processes, not for power loss. A stolen key can rewrite history unless you [anchor the log](docs/keys-and-anchors.md).

[The security model](docs/security-model.md) has the details, and says [what is hardened and what is experimental](docs/security-model.md#what-is-hardened-and-what-is-experimental).

## Documentation

| | |
| :--- | :--- |
| [CLI](docs/cli.md) · [seigo.yaml](docs/config-v2.md) · [Agent skill](SKILL.md) · [Playbook](PLAYBOOK.md) | Every command, the configuration, and the setup steps for an agent and its operator |
| [Operations](docs/operations.md) · [Keys and anchors](docs/keys-and-anchors.md) | Start, stop, backup, restore, several servers, signing keys |
| [Shadow Production](docs/shadow-production.md) · [Databases](docs/shadow-databases.md) · [Rules](docs/shadow-rules.md) · [Git](docs/git-remote.md) · [Verifiers](docs/remote-worker-profile.md) | Rehearse and promote changes |
| [Effects API](docs/effects-api.md) · [Provider contracts](docs/provider-contracts.md) · [Probe packs](docs/probe-packs.md) · [Pinned manifests](docs/pinned-manifests-memory-lineage.md) | What Seigo expects of a target |
| [seigo-once](packages/once/README.md) | A Node.js package without a server: one table in your own PostgreSQL keeps a write from going out twice |
| [Adapters](docs/adapters/README.md) | Harnesses, workflow engines, code mode, inference |
| [Execution Witness](docs/witness-v1.md) · [RFCs](docs/rfcs/) | File formats and the protocol |
| [Security policy](SECURITY.md) · [Roadmap](docs/roadmap.md) · [Changelog](CHANGELOG.md) | Reports, plans and changes |

## License

[Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option.
