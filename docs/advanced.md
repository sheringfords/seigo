# Advanced features

You need none of this to start. [The README](../README.md) has the two ways to use Seigo: the library `seigo-once` and the gateway `seigo serve`.
This page is about the gateway.

<p align="center">
  <img src="demo.svg" width="100%" alt="Animated demo of seigo up --demo: duplicate refund blocked, $50,000 refund denied in 1.6 microseconds, broken database migration caught in Shadow Production, and Ed25519 receipt verified offline.">
</p>

![Agents send every write through the Seigo runtime. Seigo refuses it, holds it for approval, dispatches it under one claim, or rehearses it in Shadow Production before a steward promotes it.](architecture.svg)

## Rehearse a change before production

[Shadow Production](shadow-production.md) gives an agent copies of your code, database and APIs. A steward promotes exactly what was verified. It is experimental, and it is the only part of Seigo that copies a database.
A promotion goes forward only and can be resumed. It is not atomic across code, database and APIs, and a receipt can say `complete: false`.
Copies of a database hold real data unless you mask it, and no sandbox profile is a virtual machine.

- [Databases](shadow-databases.md): SQLite and PostgreSQL copies, masking, cloud services
- [Rules](shadow-rules.md): what a steward learned from an intervention
- [Git](git-remote.md): a remote that takes only verified commits
- [Verifiers](remote-worker-profile.md): run checks on another machine or in a sandbox

## Prove what happened

- [Execution Witness](witness-v1.md): a signed file that others can check offline
- [Keys and anchors](keys-and-anchors.md): encrypted keys, a KMS, key rotation, and Merkle roots of the log outside of the server
- [Evidence](conformance/evidence-v1.0.md): every claim of Seigo, its test, and what the test does not cover

## Connect other systems

- [Adapters](adapters/README.md): harnesses and workflow engines. All are experimental
- [Code mode](adapters/code-mode.md): for models that write programs which call tools
- [Inference](adapters/inference.md): vLLM and SGLang
- [Effects API](effects-api.md): your own program sends, and Seigo records
- [Probe packs](probe-packs.md): tell Seigo in YAML how to ask an API about a write
- [Provider contracts](provider-contracts.md): what Seigo expects of a target
- [Pinned manifests, memory and lineage](pinned-manifests-memory-lineage.md)

## How it is built

- [RFCs](rfcs/README.md): the state machine, fencing, the wire protocol and more
- [Benchmarks](benchmarks.md)
- [Roadmap](roadmap.md)
