# Inference

**Experimental, tested with stubs only:** not run against a live vLLM or SGLang.

`seigo inference serve` is optional and off by default. It has two parts, and you
can use either one alone.

## Priorities for vLLM and SGLang

When an agent's workflow continues after a tool call, how urgent is its next
turn? After a fast call the prompt's prefix is probably still in the cache, and
somebody is waiting. After an approval that took hours, one more second is
nothing. Seigo already classifies the wait (`X-Seigo-Wait-Class`). This adapter
sits in front of the engine and turns it into the engine's `priority`.

```bash
seigo inference serve --engine vllm --upstream http://127.0.0.1:8000
```

**Going ahead of others needs a token.** Every client can write a header, so
`fast_fenced` counts only from a harness that shows the token. For everybody else it is
the engine's default, 0. A class that makes the turn wait longer needs no token.

```bash
export SEIGO_PRIORITY_TOKEN=$(openssl rand -hex 32)   # for the adapter and the harness, not for agents
```

Without `SEIGO_PRIORITY_TOKEN` nobody goes ahead. The token never reaches the engine.

Point the harness at `http://127.0.0.1:7795/v1` and copy the wait class of the
last answer from Seigo to the next completion:

```
Seigo-Hint-Version: 1
Seigo-Wait-Class: fast_fenced
X-Seigo-Priority-Token: <SEIGO_PRIORITY_TOKEN>
```

| Wait class | vLLM, `sglang-low-first` | `sglang` |
|---|---|---|
| `fast_fenced` with the token | -10 | 10 |
| `fast_fenced` without it | 0 | 0 |
| `reconciling` | 0 | 0 |
| `human_approval_long`, or unknown | 10 | -10 |
| no hint | not sent | not sent |

vLLM serves low values first and must run with priority scheduling; otherwise it
answers any other value than 0 with an error. SGLang serves high values first
with `--enable-priority-scheduling`; use `--engine sglang-low-first` if it also
has `--schedule-low-priority-values-first`. A priority that a caller sets itself
is removed, in the body and in `X-Vllm-Priority`. Only chat completions,
completions and the list of models are forwarded.

## Drafted reads

A model that is about to look something up can have the answer waiting. The
harness sends its guess to `/v1/drafts`. Seigo runs it as an ordinary read and
keeps the answer in its cache for that caller, session and epoch. The final call
goes to `/v1/reads`.

```bash
export SEIGO_TOKEN=<agent token>  SEIGO_INFERENCE_TOKEN=$(openssl rand -hex 32)
seigo inference serve --server http://127.0.0.1:7700 \
  --observational crm:lookup --observational docs:/articles --read-budget 20
```

```bash
curl -s http://127.0.0.1:7795/v1/drafts -H "Authorization: Bearer $SEIGO_INFERENCE_TOKEN" -d '{
  "target": "crm", "tool": "lookup", "arguments": {"id": 7}, "observation_version": "etag-1",
  "authority": {"X-Seigo-Session-Id": "s1", "X-Seigo-Epoch": "1", "X-Seigo-Branch-Id": "main"}}'
```

List only reads that you have checked: no side effect, no one-time link, nothing
that costs. An effect cannot be drafted even if you list one by mistake: the call
is sent so that Seigo refuses anything that its own configuration does not call
read-only. The final call is authorized again in full, and only an identical call
gets the cached answer.

## Limits

- No speed-up is claimed. Nothing was measured, and neither engine was run: the
  tests use a stub that records what it receives.
- The token says who may go ahead, not whether a wait was fast. A harness that has
  it is believed. A lie changes the order of requests, not what is allowed. A
  request without a hint keeps the engine's default, like a turn after `reconciling`.
- Do not offer the port to untrusted clients: it does not ask who they are.
- Neither engine has a way to keep or drop the cached state of one request, so
  the adapter does not try.
- A drafted read is a read: the provider sees it, and it taints an IFC session as
  the final call would.
