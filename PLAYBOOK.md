# Playbook: put Seigo in front of a project

This file is for a coding agent that sets up Seigo for a person. Work through the
steps in order. Each has a command and the result that lets you go on. If you are the
person, tell your agent: "Follow PLAYBOOK.md of Seigo for this project."

## Rules

1. Never print, read back or repeat a secret. Work with the **names** of environment
   variables. Do not open `~/.config/seigo/env` and do not run `env`, `printenv` or `cat`
   on a `.env` file.
2. Never write a secret into `seigo.yaml`, a harness configuration, Git or this chat.
3. Grant the least. If you are not sure that an agent needs a target, leave it out: what is
   not listed is refused.
4. Never add `auto_approve_if`, raise `approve_above` or set `require_approval: false`
   unless the person asks for exactly that.
5. Never approve, promote or settle anything. That is for the person.
6. Stop and ask where a step says **ask**.

## 1. Install and see it work

```bash
command -v seigo || curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh
seigo up --demo
```

Go on when the last lines say `All steps passed`. It needs no account and removes what it made.

## 2. Look at the project

Collect names and addresses only:

| Look for | In | Becomes |
| :--- | :--- | :--- |
| MCP servers | `.mcp.json`, `.cursor/mcp.json`, `~/.codex/config.toml`, `~/.t3/userdata/settings.json` | a `postgres` or `http` target |
| Payment and Git providers | names such as `STRIPE_API_KEY`, `GITHUB_TOKEN` in the code and in `.env.example` | a `stripe` or `github` target |
| Other HTTP APIs that the agent writes to | base URLs in the code | an `http` target |
| Migrations | `migrations/`, `db/migrate/`, `prisma/`, `alembic/` | later, a `shadow` app |

To list variable names without values: `sed -n 's/^\(export \)\{0,1\}\([A-Z_][A-Z0-9_]*\)=.*/\2/p' .env`

**Ask** the person which targets the agent needs, the most that one payment may move, and
who approves.

## 3. Write `seigo.yaml`

Start from this and delete what does not apply. All keys are in
[docs/config-v2.md](docs/config-v2.md).

```yaml
version: 2
project: my-project

agents:
  coder:
    targets: [payments, repo, database]   # it reaches these and nothing else

operators:
  ops: {}                                 # the person who approves

targets:
  payments:
    designate:
      stripe:
        resource: refunds
        max_amount: 10000                 # cents; more is refused
        key: env:STRIPE_API_KEY           # a name, never the key itself
  repo:
    designate:
      github:
        repo: my-org/my-project
        operations: [comment, pr]
        token: env:GITHUB_TOKEN
  database:
    designate:
      postgres:
        url: http://127.0.0.1:8080/mcp    # the MCP server in front of the database
        read_tools: [query]
        write_tools: [execute]
```

Every write waits for `ops`, unless the file says otherwise.

## 4. Check what it means

```bash
seigo config check
seigo config explain
```

Go on when `check` prints `OK`. **Ask** the person to read `explain`: who reaches what,
which writes are allowed, and what the defaults are. `seigo config explain --json` has the
same for you.

## 5. Put the secrets where only the server reads them

Tokens for the agents and operators. Seigo makes them and prints only their names:

```bash
seigo up --init-tokens
```

Credentials of the targets go into the same file, `~/.config/seigo/env`, with mode 600. The
person runs this in a terminal of their own, once for each name that `explain` shows as `missing`:

```bash
( umask 077; mkdir -p ~/.config/seigo; printf 'Value of STRIPE_API_KEY: '; stty -echo; read -r V; stty echo; echo
  printf 'STRIPE_API_KEY=%s\n' "$V" >> ~/.config/seigo/env )
```

Then the credential has to leave the places where the agent can use it: the project's
`.env`, the shell profile, and the `env` blocks of MCP configurations. **Ask** the person to
delete it there, and to make a new one if it was ever in Git.

Mode 600 keeps other users out. It does not stop an agent that runs as the same user. For work
without supervision run `seigo up` as another user or on another host.

## 6. Start it and connect the harness

```bash
seigo up                                          # in a terminal that stays open
seigo connect --target payments --harness claude  # prints the configuration; also codex, cursor, mcp, http
```

The harness gets the agent's own token as `SEIGO_TOKEN`, and no other line of the file. The
person starts it like this:

```bash
SEIGO_TOKEN="$(sed -n 's/^SEIGO_AGENT_TOKEN_CODER=//p' ~/.config/seigo/env)" claude
```

Remove the direct entries of the same MCP servers from the harness, or the agent goes around Seigo.

## 7. Verify the first operation

```bash
seigo doctor
seigo doctor --verify-first-op
```

Go on when both end without a failure. The second uses a server and a target of its own, so
nothing real happens. To test a real target, **ask** first and choose a harmless tool:

```bash
SEIGO_TOKEN=... seigo doctor --verify-first-op --server http://127.0.0.1:7700 --target database --tool <tool>
```

It is held for approval. The person decides in the browser, and you run the command again with
the `--key` that it printed:

```bash
seigo studio --env-file ~/.config/seigo/env --token-env SEIGO_OPERATOR_TOKEN_OPS
```

## 8. Report

Tell the person: the targets and what each allows, what needs approval, the names of the
variables in `~/.config/seigo/env`, where you removed direct access, and what you left out
and why. Commit `seigo.yaml` if they agree. It holds no secret.
