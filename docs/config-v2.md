# seigo.yaml version 2

Version 2 says who may reach what, and describes each target by a template. Seigo
compiles it to a version 1 configuration, which is what the kernel enforces. Version 1
files work as before, and the two can be used side by side in different directories.

`seigo config explain` shows the result: who reaches what, every default that was filled
in, and where secrets are expected. `--json` is for programs, `--yaml` prints the compiled
version 1 file. None of them prints the value of a secret field, or the user, password, query values
and fragment of a URL. A secret in free text, such as a URL path or a command, is not recognized.

```yaml
version: 2
agents:
  coder: { targets: [payments, repo] }
  support: { targets: [payments], apps: [billing] }
operators:
  ops: {}
targets:
  payments:
    designate: { stripe: { max_amount: 10000, approve_above: 2000 } }
  repo:
    designate: { github: { repo: my-org/my-project, operations: [comment, pr] } }
    probe: { github: { repo: my-org/my-project, kind: pr, token_env: GITHUB_TOKEN } }
shadow:
  apps:
    billing:
      stewards: [ops]
      database:
        driver: postgres
        dsn_env: BILLING_DSN
        promotion_dsn_env: BILLING_APP_DSN
        invariants:
          - { name: no negative invoice, query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", equals: "0" }
```

`shadow` has the same fields as in version 1. `database.branch` selects how the copies of a PostgreSQL
database are made (`dump`, `pg_template` or `neon`), see
[database changes](shadow-databases.md#how-the-copies-are-made). `verifier_test_paths` lists the tests
that no candidate may change, and `verifier_absent_test_paths` those that none may add, see [protected tests](shadow-rules.md#tests-that-the-candidate-cannot-change).

## Agents and operators

| Key | Meaning | Default |
| :--- | :--- | :--- |
| `agents.<name>.targets` | The targets that this agent reaches | none |
| `agents.<name>.apps` | The shadow apps for which it opens sessions | none |
| `<name>.token` | `env:NAME`, or `none` for a workload with a client certificate | `env:SEIGO_AGENT_TOKEN_<NAME>` or `env:SEIGO_OPERATOR_TOKEN_<NAME>` |
| `<name>.tenant` | The tenant. If one principal has it, all need it | one tenant for all |
| `operators.<name>.all_tenants` | The operator decides for every tenant | `false` |

An agent that is not listed reaches nothing. That holds for reads, for calls that wait for
approval, and for shadow sessions, and it is checked again before each dispatch. An
operator decides and does not send. `seigo serve` does not start while a token is missing.
On a server without authentication everybody is refused.

Two things are outside the grants. `seigo proxy` and `seigo wrap` gate one local MCP server
for the user who starts them, and know no agents: they apply `read_tools`, `write_tools` and
the policy. And an agent that holds a credential itself does not need Seigo to use it.

## Targets

`designate` names exactly one template.

| Template | Fields | Writes that it allows |
| :--- | :--- | :--- |
| `stripe` | `max_amount` (required), `approve_above`, `resource` (`refunds`, `charges`, `payment_intents`), `key`, `reads`, `url` | Creating objects of that one kind, up to `max_amount` |
| `github` | `repo` (required), `operations` (`comment`, `issue`, `pr`, `release`, `merge`), `token`, `reads`, `url` | Those operations in that one repository |
| `postgres` | `url` of the MCP server in front of the database (required), `read_tools`, `write_tools`, `credential` | The listed tools, by MCP only |
| `http` | `url` (required), `read_tools`, `write_tools`, `credential`, `reads` | The listed tools, and the routes under `allow` |

Unless the file says otherwise:

- every write waits for an operator (`require_approval: false` ends that, and
  `approve_above` for Stripe);
- a route or tool that is not listed is refused. `allow: ["POST /v1/orders/*"]` adds routes:
  `*` stands for one segment, and at the end for everything below;
- the credential is not added to reads (`reads: true` adds it);
- the target pauses while 3 outcomes are unknown.

`max_amount` and `approve_above` count in the currency's smallest unit. A call that names no
amount is refused.

A credential is `env:NAME`, `file:/path` or `vault:path#field`. A literal one is an error, and
so are unknown keys. `policy`, `timeout`, `headers`, `ifc`, `guards`, `effect`, `tool_effects`,
`read_only_routes`, `dedupe_retention`, `mcp_passthrough_methods` and `agent_feedback` mean
what they do in version 1.

## Probes

A probe finds out what happened to a call whose answer was lost. `probe` holds one driver and
its fields. Two drivers, or a field of another driver, are an error.

```yaml
probe:
  http:
    url: https://api.example.com/orders/{{idempotency_key}}
    committed_status: 200
    absent_status: 404
```

The drivers are `http`, `sql`, `postgres`, `stripe`, `github`, `git`, `deploy`, `object` and
`cmd`. Only the `stripe` template brings one: Seigo puts its key into the object's metadata
and looks for it there. `github` has none, because a wrong "not there" would send a call
twice. Without a probe an operator settles what is unknown.

## Secrets

`seigo up` reads `~/.config/seigo/env` (or `--env-file`), one `NAME=value` per line. It refuses
a file that others may read, does not replace what is set already, and hands nothing of it to
child processes. `seigo up --init-tokens` adds a random token for each agent and operator that
has none.

Mode 600 keeps other users out, not programs of the same user. Run Seigo as another user or on
another host if agents work there without supervision.
