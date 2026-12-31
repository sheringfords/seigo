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
        sensitive_tables: [customers]
        masking:
          key_env: SHADOW_MASKING_KEY
          transforms: { customers.id: keep, customers.name: redact, customers.email: email }
        invariants:
          - { name: no negative invoice, query: "SELECT count(*) FROM invoices WHERE amount_cents < 0", equals: "0" }
```

`shadow` has the same fields as in version 1. `database.branch` selects how the copies of a PostgreSQL
database are made (`dump`, `pg_template` or `neon`), see
[database changes](shadow-databases.md#how-the-copies-are-made). `driver: surface` takes [a database of another kind](shadow-databases.md#a-database-of-another-kind).
`masking` changes columns of each copy, and `sensitive: true` or `sensitive_tables` refuse a copy without it, see
[hide sensitive columns](shadow-databases.md#hide-sensitive-columns). `isolation_mode: managed_postgres` is for
[RDS and Azure](shadow-databases.md#a-managed-postgresql-server). `verifier_test_paths` lists the tests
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
operator decides and does not send. `seigo serve` does not start while a token is missing, or
without at least one agent and one operator that have one. That holds with client certificates too: `none`
is for further workloads. With `--insecure-local-dev` nobody has a name, so everybody is refused.

**Version 1 files.** `agent_targets:` and `agent_apps:` grant the same, with the lists of names per agent. If a file has one of the two, what neither
names is refused. A file with neither still opens every target to every agent token, as before, and `seigo serve` names the open
targets in a warning.

Two things are outside the grants. `seigo proxy` and `seigo wrap` gate one local MCP server
for the user who starts them, and know no agents: they apply `read_tools`, `write_tools` and
the policy. And an agent that holds a credential itself does not need Seigo to use it.

## Targets

`designate` names exactly one template.

| Template | Fields | Writes that it allows |
| :--- | :--- | :--- |
| `stripe` | `max_amount` (required), `approve_above`, `currency`, `resource` (`refunds`, `charges`, `payment_intents`), `key`, `reads`, `url` | Creating objects of that one kind, up to `max_amount` |
| `github` | `repo` (required), `operations` (`comment`, `issue`, `pr`, `release`, `merge`), `token`, `reads`, `url` | Those operations in that one repository |
| `postgres` | `url` of the MCP server in front of the database (required), `read_tools`, `write_tools`, `credential` | The listed tools, by MCP only |
| `http` | `url` (required), `read_tools`, `write_tools`, `credential`, `reads` | The listed tools, and the routes under `allow` |
| `worker` | `actions` (required) | The listed actions, which a program of yours carries out under a claim. Seigo sends nothing there. See [the effects API](effects-api.md) |

Unless the file says otherwise:

- every write waits for an operator, except up to `approve_above` for Stripe. `policy.default` says
  something else about writes that no rule matches: `deny`, `require_approval` or `allow`.
  `require_approval: false` alone is an error, because it does not say which;
- a route or tool that is not listed is refused. `allow: ["POST /v1/orders/*"]` adds routes:
  `*` stands for one segment, and at the end for everything below;
- the credential is not added to reads (`reads: true` adds it);
- brokered credentials require `https://` or a loopback IP address; plaintext `http://` to a non-loopback host is refused;
- approval holds expire after 24 hours by default when `total_deadline` is unset;
- `read_only_routes` accepts `GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`, and `DELETE`; reads not in `read_only_routes` follow `allow_routes`, policy, and approval;
- shadow databases in production mode fail closed unless sensitive tables and `masking` are configured or `allow_unmasked: true` is set;
- the target pauses while 3 outcomes are unknown.

`max_amount` and `approve_above` count in the currency's smallest unit. A call that names no
amount is refused. Without `currency` they hold for each currency alike, so 10000 is 100 dollars or 10000 yen. With
`currency: USD` a call in another one, or that names none, is refused.

A credential is `env:NAME`, `file:/path` or `vault:path#field`. A literal one is an error, and
so are unknown keys. `policy`, `timeout`, `attempt_timeout`, `heartbeat_timeout`, `total_deadline`, `headers`, `ifc`, `guards`, `effect`, `tool_effects`, `effect_identity`, `effect_identity_window`, `tool_effect_identity`, `route_effect_identity`, `atomic_errors`, `tool_atomic_errors`, `mcp_idempotency`,
`read_only_routes`, `keep_alive_reads`, `dedupe_retention`, `allow_timed_absent_retry`, `fence_token_header`, `trace_context`, `mcp_passthrough_methods` and `agent_feedback` mean
what they do in version 1. So do `overload`, `concurrency_mode`, `concurrency_queue`,
`search_attributes` and `callback_allowlist` at the top level.

## Search attributes

A search attribute is a value that a call puts on its run, so that you can [find the run](operations.md#find-runs) by it later.
Declare the names and types at the top level, in version 1 as well:

```yaml
search_attributes:
  customer_id: string
  amount: int
  rush: bool
  due: timestamp
```

A call sets them with headers. A hyphen stands for an underscore, and capitals do not matter:

```
X-Seigo-Attr-Customer-Id: c-42
X-Seigo-Attr-Due: 2026-01-31T12:00:00Z
```

| Type | Value |
| :--- | :--- |
| `string` | UTF-8 without control characters |
| `int` | a decimal integer of 64 bits, without a plus sign or leading zeros |
| `bool` | `true` or `false` |
| `timestamp` | an RFC 3339 time with at most microseconds |

- A file can declare 16 names. A name has lowercase letters, digits and underscores, starts with a letter, and has at most 63 characters.
- A name that Seigo takes for a secret, such as `api_key`, is an error. Attributes are stored and listed as plain text. Do not put secrets into values.
- A value has at most 128 bytes and is not empty.
- A call with a name that is not declared, a bad value, or a header that is there twice gets `400 invalid_search_attribute`. There is no run then, and
  nothing was sent. The error does not repeat the value.
- The first call with a key sets the attributes of the run. When the same call comes again, its attributes are checked but not stored.
- A call that gets no run, such as a read, ignores the headers. The target never gets them.
- Attributes are not part of the input hash, the signed events, the receipt or the proof. Do not use them as evidence.
- `seigo run`, `seigo proxy` and `seigo connect` cannot set attributes.

If you remove a name from the file, its values stay in the database and on the runs, but you cannot filter by it. If you change a type, a filter finds only runs that
have the new type.

## Callbacks

A call can name a URL that Seigo [calls when its run goes on](operations.md#wait-for-a-run). List what may be named, in version 1 as well:

```yaml
callback_allowlist:
  - https://engine.example.com/seigo/       # everything below it
  - https://hooks.example.com/approvals     # this URL only
```

- Without the list Seigo refuses the header.
- An entry begins with `https://` and has a host and a path. It has no user, query, fragment or wildcard. A file can have 64 entries.
- An entry that ends with a slash allows every URL below it, with or without a query. The host and the port must be equal.
- A call whose URL is not allowed gets `400 invalid_callback_url`. There is no run then, and nothing was sent. The error does not repeat the URL.
- Seigo looks at the list again before it sends. A callback whose URL is not in it any more is given up.
- Seigo connects to public addresses only. It looks at the address right before it connects, so a name that points to `127.0.0.1`, `169.254.169.254`
  or `10.0.0.0/8` is refused. It follows no redirect and uses no proxy. There is no setting for a receiver in your own network: use `/wait` there.
- A call that gets no run, such as a read, ignores the header. The target never gets it.
- `seigo run`, `seigo proxy` and `seigo connect` cannot name a URL.

**The caller chooses what comes after an entry with a slash.** An agent can put data into that part of the URL. Allow a whole prefix only on hosts that you
trust with what the agent knows.

## Writes that no rule matches

Rules are asked in this order: `deny_if`, `require_approval_if`, `auto_approve_if`. If none matches,
`policy.default` decides, in version 1 as well:

| `policy.default` | A write that no rule matches |
| :--- | :--- |
| `deny` | is refused |
| `require_approval` | waits for an operator |
| `allow` | is sent |
| not set | is refused, or waits if `require_approval: true` is set |

`allow` overrides nothing: grants, allowlists, `deny_if`, limits, leases and quarantine still refuse, `require_approval:
true` still holds, and a `pivot` always needs an operator. The effect class of a target asks for more and never
for less: a `pivot` whose policy allows nothing is refused, and not held. An approval answers a question of
the policy, so a call that the policy refuses by the time of the approval is not sent.

`default` is about writes. Reads by `GET` and the discovery of MCP tools need a token and a grant. In a `circuit_breaker`
block it is an error, because that block only limits. `seigo serve` names every target and action of a version 1 file
that does not say what its default is.

## Money

Seigo compares amounts as exact decimals, never as floating-point numbers. That holds for policies, rules and leases, for numbers in YAML and JSON, and for
texts such as `"19.99"`. A number with more than 500 digits on one side of the point is refused.
A JSON number from 2^53 on that a double does not hold exactly is refused in a call. Send it as a text.

Seigo does not convert currencies or units. Write a threshold in the unit that the parameter has. To say which currency a rule means:

```yaml
policy:
  currency: EUR              # ISO 4217
  currency_field: currency   # the parameter that has it, this one if you leave it out
  deny_if: ["amount > 500"]
  default: require_approval
```

A write that states another currency, no currency, or two different ones is refused. Capitals do not matter.

`guards` has two names for [leases](rfcs/RFC-003-capabilities-and-zero-secret-broker.md#47-totals-and-currency): `currency_field` (`currency` by default) for a lease with a
currency, and `token_field` (`max_tokens` by default) for one with `max_total_tokens`.

## Which write is which

Two equal calls can be one write that was sent twice, or two writes. Nothing in the call says which, so somebody has to:

- **The caller**, with a key for each intent. It sends the same key again when it asks again, and a new key for a new write. The key goes into `X-Seigo-Key` or
  `Idempotency-Key`, for MCP also into `params._meta["io.seigo/intent-key"]`, or `seigo run --key`.
- **You**, with `effect_identity`: the parameters that say what a write does. Seigo then derives the key from the whole call, for clients that send none.

A write with neither is refused with `428` and `intent_key_required`. Reads need no key. In version 1 as well:

```yaml
targets:
  payments:
    designate: { http: { url: "https://payments.internal", write_tools: [refund, note] } }
    effect_identity: [customer_id, invoice_id]
    effect_identity_window: 72h                          # 24h if you leave it out
    tool_effect_identity: { note: [] }                   # this tool has none, so each call needs a key
    route_effect_identity: { "POST /v1/payouts": [payout.reference] }
```

| The same call again | It gets |
| :--- | :--- |
| with the same key | the answer of its run, whenever it comes |
| without a key, while the run is open | the state of that run |
| without a key, within the window after the run ended | `409 duplicate_call` with `duplicate_of` and the first answer. Nothing is sent |
| without a key, after the window | a run of its own. It is sent |

A caller that was told to wait or that the outcome is unknown, and asks again without a key, gets the answer and no `409`.

If you change `effect_identity` or take it away, a run that is still open is found all the same.

### The same effect under another key

An agent that goes back to a checkpoint does not remember what it sent. It makes a new key and often slightly different arguments, so to Seigo and to the target it is a new
call. With `effect_identity` such a write waits for an operator if another run of the same tenant and operation has the same values. That holds even if the policy allows the write.

| The other run | The new call waits |
| :--- | :--- |
| is being sent, or its outcome is unknown | always |
| waits for an approval | always, if it came first |
| succeeded, or is not sent yet and came first | within the window |
| failed, was denied or was rolled back | no |

- The policy decides first. What it refuses stays refused.
- A call that does not state one of the fields, or has an empty text, a list or an object there, waits too.
- `42`, `42.0` and `"42"` are the same value. Spaces around a text do not count, and capitals do.
- `payout.reference` is a field inside an object. The path of a route is part of the operation, and its query is not.
- `seigo show <run>` names the other run, in the signed event `near_duplicate`. The answer to the agent only says that there is one.
- The same call with the same key is no near-duplicate. It gets the answer of its run, as always.
- A call that `io.seigo/occurrence` numbers 2 or higher has the values of the one before it, so it waits too.
- Actions of `seigo run` take `effect_identity` and `effect_identity_window`. The answer of the person who starts them counts as the approval.

This finds calls that say they are the same. It does not find a call whose fields the agent also changed.

## Errors and keys of a target

```yaml
targets:
  tickets:
    designate: { http: { url: "https://tickets.internal/mcp", write_tools: [create, close] } }
    atomic_errors: true                       # an error means that nothing changed
    tool_atomic_errors: { close: false }      # but not for this tool
    tool_effects: { create: idempotent }
    dedupe_retention: 24h
    mcp_idempotency:
      key: arguments.request_id               # or _meta.<name>
      tools: { close: _meta.request-id }      # another place for one tool
      supported: true                         # the server applies a key only once
```

- **`atomic_errors`**: a target that answers with an error may have done a part of the work before. So `isError`, a JSON-RPC error and a `4xx` leave the run `UNCERTAIN`. Set this only
  if the target promises that an error changed nothing. The run is `FAILED` then, and the caller may try something else. `408`, `409`, `425`, `429`, `3xx` and `5xx` stay `UNCERTAIN` in any case.
- **`mcp_idempotency`**: an MCP server does not see HTTP headers, and one on stdio gets none. `effect: idempotent` for MCP tools therefore needs the place in the call where the server
  looks for a key. Seigo writes the key of the run there, for every attempt. A key that the caller writes there names its intent.
- Before you write `supported: true`, run [`seigo target verify-idempotency`](cli.md#all-other-commands) against a test account. The server does not check this itself.
- A target that is a plain HTTP API and `idempotent` says `allow_tools: []`. It gets the key in the `Idempotency-Key` header.

## Probes

A probe finds out what happened to a call whose answer was lost. `probe` holds one driver and
its fields. Two drivers, or a field of another driver, are an error.

```yaml
probe:
  http:
    url: https://api.example.com/orders/{{idempotency_key}}
    json_field: status
    json_equals: paid
    absent_status: [404]
```

An `http` probe says that a write was made only if the answer has the value `json_equals` in `json_field`. Both are required, because a `200` alone can come from a
page that says nothing about this write. It says that the write is absent only for a status in `absent_status`, or for the value `json_absent_equals`. Everything
else is `INCONCLUSIVE`, and the run stays `UNCERTAIN`.

The drivers are `http`, `sql`, `postgres`, `stripe`, `github`, `git`, `deploy`, `object`,
`cmd` and `pack`. A [probe pack](probe-packs.md) is a file for an API that has no driver. The scheme and the host of an
`http` probe must be literal. Only the `stripe` template brings one: Seigo puts its key into the object's metadata
and looks for it there. `github` has none, because a wrong "not there" would send a call
twice. Without a probe an operator settles what is unknown.

## Secrets

`seigo up` reads `~/.config/seigo/env` (or `--env-file`), one `NAME=value` per line. It refuses
a file that others may read, does not replace what is set already, and hands nothing of it to
child processes. `seigo up --init-tokens` adds a random token for each agent and operator that
has none.

Mode 600 keeps other users out, not programs of the same user. Run Seigo as another user or on
another host if agents work there without supervision.
