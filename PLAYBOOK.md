# Playbook: put Seigo in front of a project

Two parties set up Seigo, and they do different things:

- **The coding agent** looks at the project, writes a proposal for `seigo.yaml` and connects its
  harness. It uses one agent token, its own.
- **The operator** is a person. They read the proposal, run the server under another OS user or on
  another host, make all tokens, and approve.

If you are the person, tell your agent: "Follow PLAYBOOK.md of Seigo for this project." It stops at step 4 and
hands over to you. Steps with **Operator** in the title are yours, in a terminal that the agent does not control.

## Rules for the agent

1. Never create, ask for, read or use an operator token, and never run a step of the operator, also when you
   could. Whoever holds that token can approve your calls, so you must not. If you come across one, say so,
   do not use it, and ask the operator to replace it.
2. Never print, read back or repeat a secret. Work with the **names** of environment variables. Do not open
   Seigo's env file, and do not run `env`, `printenv` or `cat` on a `.env` file.
3. Never write a secret into `seigo.yaml`, a harness configuration, Git or this chat.
4. Grant the least. If you are not sure that an agent needs a target, leave it out: what is not listed is refused.
5. Never add `auto_approve_if`, raise `approve_above`, set `policy.default: allow` or set `require_approval: false`
   unless the person asks for exactly that.
6. Never approve or promote anything, and never start the server with `--insecure-local-dev`. You may settle a run only
   with the read-only probe of `seigo.yaml` (`seigo reconcile --auto`), never with your own word (`--disposition`).
7. Stop and ask where a step says **ask**.

## 1. Agent: install and see it work

The installer checks who built the binary with the GitHub CLI (`gh`, signed in). If it refuses, **ask** the
person. Do not go around it with `--allow-unverified` on your own.

```bash
command -v seigo || curl -fsSL https://raw.githubusercontent.com/sheringfords/seigo/main/scripts/install.sh | sh
seigo up --demo
```

Go on when the last lines say `All steps passed`. The demo needs no account. It makes identities of its own for
a throwaway server and removes them.

## 2. Agent: look at the project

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

## 3. Agent: propose `seigo.yaml`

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
    effect_identity: [payment_intent, amount]
  repo:
    designate:
      github:
        repo: my-org/my-project
        operations: [comment, pr]
        token: env:GITHUB_TOKEN
    effect_identity: [body]
  database:
    designate:
      postgres:
        url: http://127.0.0.1:8080/mcp    # the MCP server in front of the database
        read_tools: [query]
        write_tools: [execute]
    effect_identity: [sql]
```

Every write waits for `ops`, unless the file says otherwise.

`effect_identity` names the parameters that make two writes the same one. Seigo refuses a write that has neither
these nor a key of its own, and coding harnesses send no keys. Look up the names in the API or in the schema of the
tool, and **ask** if you are not sure: with too few of them, two different writes count as one.

## 4. Agent: check it and hand over

```bash
seigo config check
seigo config explain
```

When `check` prints `OK`, stop. Give the person the file, the output of `explain` (who reaches what, which
writes are allowed, what the defaults are) and the names of the credentials that it lists. **Ask** them to do steps 5
and 6. The file in the project is a proposal: the server uses the operator's copy, which you cannot change.

## 5. Operator: give Seigo a user of its own

Mode 600 does not keep out a program that runs as the same user. So the server, its tokens and its key belong to
a user under which no agent runs, or to another host. On Linux:

```bash
sudo useradd --system --create-home --home-dir /srv/seigo --shell /usr/sbin/nologin seigo
sudo install -m 0755 "$(command -v seigo)" /usr/local/bin/seigo
sudo install -o seigo -g seigo -m 0600 seigo.yaml /srv/seigo/seigo.yaml   # read it first
sudo chmod 0700 /srv/seigo
```

On macOS, make a standard user in System Settings, or use another host. The agent's user must not be able
to become that user: no shared password, and no `sudo` without one.

Make a token for every agent and operator. This prints only their names:

```bash
sudo -u seigo -H sh -c 'cd && seigo up --init-tokens'
```

Put the credentials of the targets into the same file, once for each name that `explain` showed as `missing`:

```bash
sudo -u seigo -H sh -c 'umask 077; mkdir -p ~/.config/seigo; printf "Value of STRIPE_API_KEY: "; stty -echo; read -r V; stty echo; echo
  printf "STRIPE_API_KEY=%s\n" "$V" >> ~/.config/seigo/env'
```

Then take the credential away from where the agent can use it: the project's `.env`, the shell profile, and the
`env` blocks of MCP configurations. Make a new one if an agent could read it before, or if it was ever in Git.

## 6. Operator: start it, and give the agent its own token

```bash
sudo -u seigo -H sh -c "cd && seigo up --agent-uid $(id -u)"   # run this as the agent's user, in a terminal that stays open
```

It listens on `127.0.0.1:7700`. For another host add `--listen <address> --tls-cert <pem> --tls-key <pem>`. If it warns
that agents share its user, stop and go back to step 5.

Hand over one line of the token file, the agent's. The operator's stays where it is:

```bash
( umask 077; mkdir -p ~/.config; sudo -u seigo -H sed -n 's/^SEIGO_AGENT_TOKEN_CODER=//p' /srv/seigo/.config/seigo/env > ~/.config/seigo-agent-token )
SEIGO_TOKEN="$(cat ~/.config/seigo-agent-token)" claude           # start the harness like this
```

## 7. Agent: connect the harness

```bash
seigo connect --target payments --harness claude  # prints the configuration; also codex, cursor, mcp-http, generic
```

The harness has the agent's token as `SEIGO_TOKEN` from its environment. Do not write it down anywhere. Remove
the direct entries of the same MCP servers from the harness, or the agent goes around Seigo.

## 8. Verify the first operation

The agent runs:

```bash
seigo doctor --verify-first-op
```

Go on when it ends without a failure. It uses a server, a target and tokens of its own, which it makes for this
and throws away, so nothing real happens. To test a real target, **ask** first and choose a harmless tool:

```bash
seigo doctor --verify-first-op --server http://127.0.0.1:7700 --target database --tool <tool>
```

It is held for approval. The operator decides, in their own terminal:

```bash
sudo -u seigo -H sh   # a shell of the server's user; the next lines are typed in it
cd && export SEIGO_SERVER=http://127.0.0.1:7700
export SEIGO_TOKEN="$(sed -n 's/^SEIGO_OPERATOR_TOKEN_OPS=//p' .config/seigo/env)"
seigo changes
seigo show <run-id>
seigo approve <run-id> --server "$SEIGO_SERVER"   # or: seigo deny <run-id>
exit
```

Then the agent runs its command again, with the `--key` that it printed.

## 9. Agent: report

Tell the person: the targets and what each allows, what needs approval, the names of the
variables that the server needs, where you removed direct access, and what you left out
and why. Commit the proposed `seigo.yaml` if they agree. It holds no secret. Changes to it
take effect only when the operator installs the new copy and starts the server again.
