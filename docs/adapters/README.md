# Adapters

An adapter lets another system hand its side effects to Seigo. None of them is
part of the kernel: each is an ordinary caller with an ordinary token, or a
check that promotion makes. Policy, leases, labels, approvals and evidence stay
in `seigo serve`.

**All of them are experimental.** The tests of Temporal, Restate, vLLM and SGLang use local stubs: none has run
against the real system.

| You have | Use |
|---|---|
| Claude Code, Codex, T3 Code, Rex or Executor | [Harness recipes](harness-recipes.md): `seigo init --harness` |
| A model that writes programs which call tools (code mode, programmatic tool calling) | [Code mode](code-mode.md): `seigo codemode serve` |
| Temporal, Restate or another durable workflow engine | [Workflow engines](workflow-engines.md): Python, TypeScript and Go helpers |
| A fuzzer, property tests, a static analyzer, an agent that tests | [Test evidence](test-evidence.md): `seigo evidence`, `evidence:` in a shadow app |
| Any HTTP API or MCP server over HTTP | No adapter: a target in [`seigo.yaml`](../config-v2.md) |
| An agent that uses a computer | An [example](../../examples/computer-use-mcp/README.md) with blocked apps, approved clicks and a call budget |
| A risk classifier of your own | `risk_classifier_url` in `seigo.yaml`. It can make a decision stricter, never looser |
| vLLM or SGLang behind your agents | [Inference](inference.md): `seigo inference serve`, opt-in |

## What a caller must do with each outcome

All adapters use the same six words.

| Outcome | What is known | What to do |
|---|---|---|
| `done` | The effect happened, or a read was answered | Go on |
| `awaiting_approval` | Nothing was sent | Send the same call with the same key after a person approved it |
| `retry` | Nothing: Seigo is busy or could not be reached | Send the same call with the same key |
| `uncertain` | It was sent and may have happened | Never use a new key, never compensate. Send the same call with the same key, and Seigo probes the target; otherwise a person reconciles it |
| `failed` | The run ended without the effect | This key is used up |
| `refused` | Seigo did not admit the call | Repeating it does not help until the rules or your authority change |
