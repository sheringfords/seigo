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
| `codex` | The same, for `~/.codex/config.toml` | – |
| `t3code` | The same, for T3 Code's settings: all of its agents get it | – |
| `executor` | A small Executor app that imports the target's tools through `/mcp/<target>` | `seigo-executor/` |
| `rex` | A script that opens a Rex window with `seigo watch --osc7501`: its status shows what waits for approval | `seigo-rex.sh` |
| `cursor`, `openclaw` | MCP configuration | – |

- **Rex** runs terminals and connects no tools, so the agent inside is wired with
  its own recipe. The window needs an operator token, which the script reads
  from a file (`~/.config/seigo/env`, or `SEIGO_ENV_FILE`) inside the window:
  Rex stores what it is given with `--env`. Do not give that file to the agent.
- **Executor** keeps the agent's token as a connected account. Its programs call
  many tools, and Seigo decides on each. Two calls of a tool with the same
  arguments are one operation to Seigo: the second gets the recorded answer.
- An agent that also has the harness's own shell, or another tool with
  credentials, can go around Seigo. A recipe connects; it does not confine.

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
