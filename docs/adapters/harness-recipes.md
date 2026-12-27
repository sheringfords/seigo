# Harness recipes

`seigo init --harness <name>` prints what connects a harness to a target of a
running server, and the steps that are left. No recipe holds a token.

```bash
seigo init --harness claude --server https://seigo.internal:7700 --target billing
seigo init --harness claude --server https://seigo.internal:7700 --target billing --write
```

`--write` creates the files of a recipe that belongs in the project. It never
changes a file that exists, and never your own settings.

| Harness | What it gives | `--write` |
|---|---|---|
| `claude` | MCP server that runs `seigo connect --stdio` | `.mcp.json` |
| `codex` | The same, for `~/.codex/config.toml` | None |
| `t3code` | The same, for T3 Code's settings: all of its agents get it | None |
| `executor` | A small Executor app that imports the target's tools through `/mcp/<target>` | `seigo-executor/` |
| `rex` | A script that opens a Rex window with `seigo watch --osc7501`: its status shows what waits for approval | `seigo-rex.sh` |
| `cursor`, `openclaw` | MCP configuration | None |

- **Rex** runs terminals and connects no tools, so the agent inside is wired with
  its own recipe. The window needs an operator token, which the script reads
  from a file (`~/.config/seigo/env`, or `SEIGO_ENV_FILE`) inside the window:
  Rex stores what it is given with `--env`. Do not give that file to the agent.
- **Executor** keeps the agent's token as a connected account. Its programs call
  many tools, and Seigo decides on each.
- An agent that also has the harness's own shell, or another tool with
  credentials, can go around Seigo. A recipe connects; it does not confine.

## The same call twice

Two calls of a tool with the same arguments are one operation to Seigo, and the
second gets the recorded answer. That is what stops a retry from paying twice.

A harness that knows better, because its user asked for the same thing again, says
so by numbering the calls:

```json
{"method": "tools/call", "params": {"name": "add_credit", "arguments": {"amount": 5},
  "_meta": {"io.seigo/occurrence": 2}}}
```

Occurrence 2 is sent once occurrence 1 is settled. While that one is running, held
or uncertain, the answer is about it and nothing is sent. The number belongs to
the harness: a model that may choose it can repeat any call that has ended. On
`/proxy/`, use an operation key of your own instead.

## A held call

The agent is told to stop and to send the same call again once a person has
approved it. Where the approval is given depends on who holds the call:

```bash
seigo approve <run-id>                                     # seigo proxy, seigo wrap
SEIGO_TOKEN=<operator token> seigo approve <run-id> --server <url>   # a server
```

The first shows the call, asks you to type its run ID at a terminal, records a
signed approval in the state directory and sends nothing: the agent's next
identical call does, after every other check, a refusal of the policy of that moment included.
It has no expiry.

**The terminal is a safeguard and no boundary.** The agent runs as your user. A
plain `seigo approve` from its shell is refused, but a program can open a terminal
of its own, or write the state directory and use its key. If the agent has a shell
and must not approve its own calls, use the second form with `seigo serve` under
another user. It needs another principal than the one that asked, and sends the
call at once.

## Check the way there

```bash
seigo doctor --verify-first-op
```

It starts a server and `seigo connect` of its own with a stand-in target, and
sends operations through them: a forbidden one is refused, one that needs
approval is held, approved and sent once, a repeat gets the recorded answer, and
the signed evidence verifies while a changed copy does not. Nothing real is
touched and nothing is left behind.

For a server that is running, choose the operation. **It is real:**

```bash
SEIGO_TOKEN=<agent token> seigo doctor --verify-first-op \
  --server https://seigo.internal:7700 --target billing \
  --tool create_note --arguments '{"text":"first operation"}' \
  --authority-key signing.pub
```

If it needs approval, the doctor says which run to approve and with which `--key`
to continue. Exit codes: 0 ready, 1 a check failed, 2 wrong usage.

## What was tested

The generated JSON is parsed, the Rex script is run with stand-ins for `rex` and
`seigo`, and the doctor is run as the real program. **No recipe was run in T3
Code, Rex, Executor, Claude Code or Codex.** The T3 Code, Rex and Executor
recipes follow their documentation of December 2026; the Executor app was not
compiled.
