# Operations

Two runbooks and one check: [backup and restore](#backup-and-restore), and
[changing the signing key](#change-the-signing-key). `cmd/seigo` runs both as
tests with the real program (`TestBackupAndRestore`, `TestKeyChange`, `TestKeyRotationAndAnchors`), and
`internal/store` restores a real `pg_dump` (`TestPostgresBackupAndRestore`).

## Start the server

`seigo serve` checks these before it opens its port, makes a key or touches the store, and
ends with exit code 2 if one fails:

- **Tokens.** At least one agent and one operator have a token, and no two of them have the same token or name. Put tokens into the
  environment, or into a file with mode 0600 that `seigo up --env-file` reads. On the command line every user of the
  machine can see them, so the server warns and names the flag.
- **Transport.** An address that is not a loopback IP address needs one of these:

  | | Flags |
  | :--- | :--- |
  | TLS 1.3, callers show their token | `--tls-cert`, `--tls-key` |
  | The same, and every caller also needs a certificate | the same and `--mtls-client-ca` |
  | Plain HTTP behind a proxy that ends TLS | `--trust-upstream-tls` |

  A client that offers the hybrid key exchange `X25519MLKEM768` gets it, so a recording of the connection stays secret
  from a later quantum computer. A client of Go 1.24 or later offers it by itself. Other TLS 1.3 clients connect with X25519.

  With the last one you promise that nothing but the proxy reaches the address. Seigo cannot check it. It ignores
  `X-Forwarded-*` headers in every mode: they change neither who a caller is nor what is trusted. The name
  `localhost` does not count as a loopback address, because it can resolve to something else. Write `127.0.0.1`.

**Give the server an OS user of its own.** A request does not say which user sent it, so Seigo cannot verify this. It
warns at every start, unless `--agent-uid <uid or name>` names the agents' user and that is another one. The
[playbook](../PLAYBOOK.md) has the commands.

`docker compose up` publishes the server and `seigo-inspect` on `127.0.0.1` of the host only.

### PostgreSQL

Seigo writes the record of a call before it sends the call. That helps only if PostgreSQL keeps what it has committed:

- **`fsync` must be on.** Seigo asks at the start (`SHOW fsync`), and does not open a server that runs with `fsync=off`: a crash of its machine can
  lose the record of a call that was sent, and the call would be sent again. For a test database only, there is `seigo serve --unsafe-allow-fsync-off`,
  or `SEIGO_UNSAFE_ALLOW_FSYNC_OFF=1` for every command. The server warns each time that the flag is on.
- **`synchronous_commit` is on for each connection of Seigo**, whatever the server, the database or the role say. `remote_apply` stays as it is, because it
  promises more.
- **Failover to an asynchronous replica breaks the write guarantee.** Such a replica can lack the last commits. A call whose record is among them was sent,
  and Seigo does not know it any more: the same key would send it again. Use a synchronous standby (`synchronous_standby_names`), and fail over only
  to that one. After a failover to another one do what the steps for a [restore](#restore) say, and start every server with `--rotate-incarnation`.
- **A pooler that gives a connection to another client after each transaction** (PgBouncer with `pool_mode=transaction`) can lose the settings of a session. Seigo
  refuses to start if it sees that. It looks only once. Use session pooling, or set them for the role:
  `ALTER ROLE seigo SET synchronous_commit = on`.

**Connections.** A server opens up to 36 connections for agents and for its own work, and 12 more that only operators use: approvals, refusals,
reconciliation, lists, health checks, and the short lookup of the token of each request. So an operator gets an answer also while agents hold all of theirs. Calls under
`/proxy`, `/mcp`, `/v1/effects` and `/v1/shadow` use the connections of agents, whoever makes them. The numbers are `overload.data_slots` and `overload.control_slots`, each plus 4. `max_connections` of PostgreSQL has to be enough for all servers
together. `pool_max_conns` in the DSN sets the first number.

**Time limits.** Opening a connection may take 5 seconds, a statement 30, and the wait for a lock in the database 10. A value that the DSN
(`connect_timeout`), the role or the database sets is kept. A migration has no such limits.

## Stop the server

`seigo serve` stops on SIGTERM or SIGINT (Ctrl-C), in this order:

1. It takes no new connections. A request on an open one gets `503` with `Retry-After`, and event streams end.
2. Calls that are at a target have `--drain-timeout` (15 seconds by default, at most 10 minutes) to end by themselves.
   Their outcomes are recorded as always, also when the caller has gone.
3. What is left is cut off and recorded as UNCERTAIN, because the target may have done it. The next server probes it
   as after a lost answer.
4. The queues of captures and rule counts are written, and the leader's role is given up.
5. With `--authority-checkpoint` the clean stop is recorded, so leases and approval tokens stay good. See
   [restarts and authority](#restarts-and-authority).

Steps 3 to 5 have fixed limits too. A server ends at most 15 seconds after its
`--drain-timeout`, even if a target or a caller hangs. Give the supervisor more time than that before it kills the process:
35 seconds with the default (`docker-compose.yml` says so; for systemd it is `TimeoutStopSec`). Choose a
`--drain-timeout` above the longest `timeout` of your targets if no call should be cut off.

A second signal ends the process at once. That is safe, as a crash is: a run in flight becomes UNCERTAIN when its lease ends.

A promotion of a shadow session is not cut off. It continues where it was after the next start.

## Restarts and authority

Each lease, approval token and callback registration belongs to an **authority incarnation**, and ends with it. That stops a restored
database from giving back what was spent since. The server says at each start whether the incarnation goes on or is new, and why.

| What happened | Incarnation |
| :--- | :--- |
| Clean stop and start, with `--authority-checkpoint` | goes on |
| Rolling restart of several servers, each with a checkpoint file | goes on |
| Crash, `SIGKILL`, or a stop that did not end in time | new |
| A leader takes over from one that crashed | new |
| The database is not the one that was stopped, or was restored | new, after you [accept it](#restore) |
| `--rotate-incarnation` | new |
| Any start without `--authority-checkpoint` | new |

A stop writes one random word into the database and into the checkpoint file. The next start needs both, and uses the word up. A copy of
the database that was made while the server was stopped has an old word, so it does not pass. Without the file outside of the database Seigo cannot tell
the two apart, so it does not try.

- **Several servers:** restart one, wait until it answers, then restart the next. A server that comes back waits up to 15 seconds for the
  leader to admit it. If all servers stop, start the one that stopped last first. Another order begins a new incarnation.
- **Between a stop and the next start** no command can use a lease or an approval token.
- **Do not put the file into a snapshot of the whole machine.** If the database and the file go back together, the start looks like one after a clean stop, and
  spent leases can work again. Keep the file on another disk or volume. After such a restore, start once with `--rotate-incarnation`.
- **After a failover of the database**, restart every server with `--rotate-incarnation`.
- **While you upgrade from a version without this**, the old servers are not on the list of servers. Replace all of them, and do not run both for long.

## Health

`GET /v1/health` is for load balancers. It needs no token, asks the store one
small question, and answers `status` and `backend`, or `503`.

`GET /v1/health?deep=1` is for people. It needs an operator
token. It says which version runs, counts runs and events, checks the integrity of SQLite, and says whether
each configured secret can be read. It reads the whole database, so do not poll it.

`audit_gaps` counts signed events that could not be written, with the run and type of the last
one. These are records such as the reason of a refusal, which no state change depends on. The
refusal stood, but the signed log lacks its reason. The [log of the server](#logs) has a warning
`audit gap: ...` for each one. More than 0 means that the store refused writes: look at the disk and
at the database. An event that has to precede a dispatch is not among them, because the dispatch does
not happen without it.

`oldest_uncertain_seconds` is the age of the oldest run whose outcome is unknown.

### Disk space

A full disk stops every write, because Seigo sends nothing that it cannot record. So health looks at the free space of the disk that holds the state directory:

| Free space | `/v1/health` |
| :--- | :--- |
| less than `--min-free-disk-mib` (1024 by default) | `200` with `"status":"degraded"` and `"reason":"low_disk_space"` |
| less than an eighth of that, with SQLite | `503` with `"status":"unhealthy"` and the same reason |

- The answer without a token has no numbers. The deep one has `state_disk` with the free and the wanted bytes.
- The server logs each change, and sends the alert `disk_low` to `--webhook` when it gets worse.
- With PostgreSQL the check sees the disk of the state directory, and not that of the database server. Watch that one yourself.
- Quotas are not seen. If the system does not say how much is free, health stays as it is and the log says so once.
- `--min-free-disk-mib 0` turns the check off.

What to do: move files off that disk, or [move old runs to bundles](#move-old-runs-to-bundles). Do that before the disk is full, because pruning writes too.

### Load

`load` says for each limit of the [overload](#overload) section how much is in use, how many wait, and how many requests were
turned away since the start. `resource_queue` says the same of the calls that [wait for a lock](#waiting-for-a-lock). `store_wait_ms` is how long a transaction waits for its turn at the database.

## Logs

`seigo serve` writes its log to standard error, one record per line. `--log-format json` makes each line a JSON object:

```json
{"time":"2026-12-30T09:00:00Z","level":"WARN","msg":"the outcome of a run is unknown","run_id":"run_9f2","action":"POST /v1/pay"}
```

| `level` | What it has |
| :--- | :--- |
| `INFO` | The start and the stop, and with `msg` `gate` each call that Seigo refused or that waits for an approval, with `result`, `run_id`, `action`, `code` and `took_ms` |
| `WARN` | An outcome that nobody knows, a lock or a lease that could not be settled, an audit gap, and settings that you should look at |
| `ERROR` | A request that Seigo could not decide or answer because something inside failed, and an [alert](#alerts-that-do-not-arrive) that was not delivered |

The calls that were sent are not in the log. They are in the signed events (`GET /v1/events`), and [metrics](#metrics) count them.

A filter goes over each record. It removes the tokens and secrets that the server was started with, the value of each field with a name such as `password` or
`token`, bearer tokens, and the password in a URL. It cannot know a secret of another form, so do not put secrets into names of actions or resources.

If a start fails because of its settings, the reason is one line of plain text that begins with `error:`, also with `--log-format json`.

## Metrics

`GET /metrics` answers in OpenMetrics 1.0. It needs a token at all times, also with `--insecure-local-dev`:

- the token in the environment variable `SEIGO_METRICS_TOKEN`, which can read `/metrics` and nothing else. Give this one to your scraper. The server refuses to start if an
  agent or operator has the same;
- or the token of an operator. If the server has tenants, it must be a global operator, because the numbers are about all tenants.

With `--require-dpop`, the token for metrics does not work, because each request needs a DPoP proof there.

```yaml
scrape_configs:
  - job_name: seigo
    scheme: https
    authorization: { credentials_file: /etc/prometheus/seigo-metrics-token }
    static_configs: [{ targets: ["seigo.internal:7700"] }]
```

| Metric | Labels | What it counts |
| :--- | :--- | :--- |
| `seigo_gate_latency_seconds` (histogram) | `result`: `sent`, `held`, `refused`, `repeated`, `failed` | The time from a request to Seigo's decision. The time of the target is not in it |
| `seigo_runs_total` | `state`: `reported`, `verified`, `failed`, `uncertain`, `reconciled` | Runs that came to a state with an outcome. A run that was uncertain and then settled counts in both |
| `seigo_open_uncertain_runs` | | Runs whose outcome is unknown now |
| `seigo_audit_gaps_total` | | [Audit gaps](#health) |
| `seigo_resource_queue_depth` | | Calls that [wait for a lock](#waiting-for-a-lock) in this server |
| `seigo_dispatch_lease_expirations_total` | | Calls that this server found without their sender, for example after a crash |
| `seigo_reconcile_probes_total` | `verdict`: `committed`, `absent`, `inconclusive` | Answers of targets to the question what became of a run |
| `seigo_oldest_uncertain_age_seconds` | | The age of the oldest run whose outcome is unknown now. 0 if there is none |
| `seigo_alert_failures_total` | `channel`: `webhook`, `notification`, `callback`, `anchor` | Attempts to deliver an alert, a callback or an epoch that failed |
| `seigo_alerts_dropped_total` | the same | Those that Seigo gave up. Nobody gets them any more |
| `seigo_state_disk_free_bytes`, `seigo_state_disk_size_bytes` | | [The disk of the state directory](#disk-space). Missing if the system does not say |
| `seigo_store_up` | | 1 if the database answered this scrape |

- Open uncertain runs, the age of the oldest one and audit gaps come from the database, so all servers that share it say the same. Do not add them up. The other numbers are of one server, and
  begin at 0 when it starts.
- If the database does not answer, those three are missing and `seigo_store_up` is 0. They are not 0 then, because nobody knows them.
- No label has a value that a caller can choose, so the number of series is fixed.

Alert on these:

- `seigo_oldest_uncertain_age_seconds > 900`, or whatever is longer than your probes take. A write is stuck, and somebody has to [settle it](#settle-a-run-by-hand);
- `increase(seigo_audit_gaps_total[1h]) > 0`;
- `increase(seigo_alert_failures_total[1h]) > 0` and `increase(seigo_alerts_dropped_total[1h]) > 0`;
- `seigo_state_disk_free_bytes < 2e9`;
- `seigo_store_up == 0`.

### Alerts that do not arrive

Each attempt that fails writes a record of the level `ERROR` and counts in `seigo_alert_failures_total`. The record names the event, the reason and the run, and never the URL,
because a URL can hold a password. What counts as failed: no connection, no answer in time, a status that is not `2xx`, and a redirect, because the
body would be lost on the way.

- An alert to `--webhook` has one attempt. If it fails, it is dropped. When a process ends, it waits up to 2 seconds for its alerts, and counts the others as dropped.
- Notifications and callbacks are tried again. A row counts as dropped when its attempts or its time are used up.
- An epoch that did not reach the anchor is sent again later. It is never dropped.

Do not send the alerts about Seigo through Seigo alone. Let your monitoring read `/metrics`.

## Traces

Seigo makes no spans. It reads the [W3C Trace Context](https://www.w3.org/TR/trace-context/) of a request, `traceparent` and `tracestate`:

- The signed events `admitted` and `dispatched` have the ID of the trace in `trace_id`, so you can go from a trace to the evidence and back. A run keeps the trace of
  its first call. The caller chooses the ID: it proves nothing and decides nothing.
- A target gets both headers unchanged if it has `trace_context: true`. Without it they end at Seigo, because they tell a provider on the internet which of its requests belong
  together.
- A `traceparent` that is not valid counts as absent, and so does a second one. A `tracestate` that is not valid is left out. Neither stops the call.
  The rules are those of Level 1, the Recommendation. Its keys begin with a letter, or have the form `tenant@system`. The draft of Level 2 allows others.

## Overload

`seigo serve` takes only as much work as it can finish. A request that finds no place gets `503 seigo_overloaded` with
`Retry-After: 1`, before there is a run and before anything is sent. The same call can be sent again.

**Bodies.** The bodies of requests and answers have 64 MiB in memory together, and 8 MiB for one tenant and for one agent. The
size of a request counts before its first byte is read. Without a `Content-Length` it counts as the largest that is allowed (4 MiB),
until it is there. An answer counts as it arrives. A read whose answer finds no room gets the 503. The answer to a call that
may have changed something is always read, because its outcome has to be recorded: the budget is then overdrawn, and takes no
new request until enough is given back. In the worst case that is one answer of 4 MiB for each slot. Requests of up to 64 KiB
to the control API and Git transfers have limits of their own. A stored call takes more memory than its body, because its record has a copy.

**Slots.** Each kind of work has its own, so that none can take the place of another:

| Slots | Default | For |
| :--- | ---: | :--- |
| data | 32 | Calls of agents at `/proxy/` and `/mcp/`, from the moment their body is there until they are answered, and what agents ask at `/v1/` |
| control | 8 | Operators at `/v1/`: quarantine, revocation, reconciliation, refusals, leases, lists |
| approval | 8 | Approvals, repairs, compensations and promotions. They send calls, so a target that hangs can fill them |
| callback | 8 | Approvals by webhook |
| probe | 8 | `POST /v1/runs/{id}/probe` |
| wait | 256 | `GET /v1/runs/{id}/wait`. A request holds its slot while it waits |
| shadow | 32 | Steps that copy, change, verify, replay or discard a shadow session. Live sessions are limited as well |

`/healthz`, `/v1/health`, event streams and the exit of a child scope need no slot. One caller gets at most three quarters of the data,
approval, shadow and wait slots. Whoever finds none waits up to 2 seconds (20 for approvals, probes and shadow steps) in a line that is
eight times as long as there are slots.

```yaml
overload:
  data_slots: 32
  control_slots: 8          # and as many for approvals and for callbacks
  shadow_slots: 32
  probe_slots: 8
  wait_slots: 256
  queue_wait: 2s
  body_bytes: 67108864
  body_bytes_per_caller: 8388608
```

A slot is held while the target works. If your targets take long, as tools that call a model do, raise `data_slots`: with 32 slots and
calls of 10 seconds a server takes 3 new calls per second. More slots make the wait for the one writer of SQLite longer, for operators too. At 5 ms
for a commit, the last of 32 waits about 150 ms for each of its transactions. The limits hold for one server, not for all that share a database.

## Waiting for a lock

A call with an `X-Seigo-Resource-Key` holds the lock of that resource until it is answered. A `pivot` also holds the lock of its operation.
By default (`concurrency_mode: fail_fast`) another call for the resource gets `409 resource_conflict` at once, and its run can be sent again. If
many agents write to one resource, let them wait in line:

```yaml
concurrency_mode: fifo
concurrency_queue:
  max_queue_depth: 32       # calls that wait for one resource
  max_tenant_queued: 24     # calls of one tenant that wait, over all resources
  queue_timeout: 5s         # the longest wait of one call, at most 20s
  codel_target: 5ms         # a wait that is always fine
  codel_interval: 100ms     # how long waits may be longer than that
```

These are the defaults. Without tenants, `max_tenant_queued` counts for each agent. The first call in line gets the lock when it is given back or when it ends.
A call whose client disconnects leaves the line at once.

A call that finds no place, or no turn in time, gets `503 seigo_overloaded` with `Retry-After: 1`. It has no run then, and the same call can be sent
again. A call that already has a run, such as one that was approved, keeps its run and the state of it. The one-time token of an approval is used up.

**Set `codel_target` for your target.** CoDel tells a burst from a line that no longer gets shorter. If every call waited longer than `codel_target` for a whole
`codel_interval`, it turns calls away at their turn, first one and then more often. The last call in line always gets its turn. Everybody waits for at least one call before them. So with a
target that takes 200 ms, every wait is longer than 5 ms, and lines are cut after 100 ms. Set `codel_target` to a few times the usual duration of a call, and `codel_interval` to
several times that. Neither adapts by itself.

In this mode CoDel also cuts the line for the data slots, for each caller by itself. The lines of operators are never cut.

What to know before you turn it on:

- **A call that waits keeps its data slot.** With 32 slots and 24 calls in line, 8 slots are left for everything else. Raise `overload.data_slots` with the
  limits of the line.
- **The order holds for one server.** Servers that share a database each have their own line, and the first of each line compete for the lock. On PostgreSQL
  a server tells the others when it gives a lock back. They also look four times a second, as do processes that share a SQLite file.
- On PostgreSQL a server uses one more connection while somebody waits.
- `seigo proxy` and `seigo run` wait in the same way.

## Find runs

`GET /v1/runs` lists runs, the newest first. It needs the token of an operator. An operator of a tenant sees the runs of that tenant only.

```bash
curl -sS -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" \
  "http://127.0.0.1:7700/v1/runs?state=UNCERTAIN&attr.customer_id=c-42&attr.amount.min=1000&limit=50"
```

| Parameter | Finds |
| :--- | :--- |
| `state` | runs in this state |
| `action` | the action with this name. A `*` at the end stands for any rest |
| `principal` | runs of this agent |
| `target` | calls of this target, over HTTP and MCP |
| `attr.<name>` | runs whose [attribute](config-v2.md#search-attributes) has this value |
| `attr.<name>.min`, `attr.<name>.max` | an `int` or `timestamp` from or up to this value, both included |
| `limit` | at most so many runs, 1 to 100. The default is 100 |
| `cursor` | the page after the one that had this `next_cursor` |

A run must match all filters. A parameter that Seigo does not know is a 400.

If there are more runs, the answer has a `next_cursor`. Send it as `cursor` with the same filters. With other filters, or as an operator of another
tenant, it is a 400. A cursor is not signed. It only says where a page starts, and the tenant always comes from the token.

**What the pages promise.** A run that was there before the first page, and that matches all the time, is on exactly one page. Runs made since
may be missing: read the first page again for them. A run whose state changes while you read can enter or leave a list that filters by `state`.

What a page costs, measured in SQLite on a laptop with 200,000 runs of one tenant:

| Filter | Time |
| :--- | :--- |
| none | 2 ms |
| the value of an attribute | 4 ms |
| a range that half of the runs match | 33 ms |
| a state that few runs have | 248 ms |
| a principal | 267 ms |
| an action that no run has | 421 ms |

Attributes have an index. `state`, `action`, `principal` and `target` have none: Seigo reads the runs of the tenant from the newest on until the page is full. Add an
attribute filter to make such a search fast. The indexes start with the tenant, so an operator of all tenants does not have their help: the search by a value
took 98 ms.

## Wait for a run

A run that waits for a person, or whose outcome is unknown, settles later. A caller can ask for the run and stay, or let Seigo call.

### Ask and stay

```bash
curl -sS -H "Authorization: Bearer $SEIGO_AGENT_TOKEN" "http://127.0.0.1:7700/v1/runs/$RUN_ID/wait?timeout=30s"
```

The answer is that of `GET /v1/runs/{id}` with `settled`. It comes when the run has settled, and at the end of the `timeout` at the latest. Read `settled`:
if it is `false`, ask again. A server that stops also answers with `false`.

- `timeout` is a duration from `0s` to `55s`. The default is `30s`. Let the client, and a proxy in front of Seigo, wait longer than that.
- An agent can wait for its own runs, and an operator for those of the tenant. The refusals are the same as without `/wait`.
- A run in `RETRYABLE_CONFLICT` is answered at once. It goes on only when its caller sends the call again.
- Waiting changes nothing about the run, and never sends it.

On PostgreSQL the database tells all servers when a run changes for which somebody waits. In a test with two servers on one machine, the
answer came 1 to 4 ms after the change. If the connection for this breaks, the server reads the runs four times a second until it has another. A
server uses one more connection while somebody waits. A pooler in transaction mode does not pass notifications on. On SQLite the server
reads the runs 20 times a second while somebody waits.

### Let Seigo call

List in `seigo.yaml` where callbacks may go. See [callbacks](config-v2.md#callbacks). A call then names a URL:

```
X-Seigo-Callback-URL: https://engine.example.com/seigo/step-7
```

The header is not forwarded to the target. Seigo sends a `POST` there when the run leaves `AWAITING_APPROVAL` or `UNCERTAIN`, and at each later change:

```json
{"id": "cb:run_1f:1767225600000001:1", "kind": "run.changed", "run_id": "run_1f", "tenant_id": "acme", "state": "FAILED",
 "previous_state": "AWAITING_APPROVAL", "settled": true, "authority_incarnation": 1767225600000001, "at": "2026-01-01T00:00:00.000000Z"}
```

What the answer to the call itself said is not repeated: a call that succeeds at once has no callback. If the call is sent again with the header, its URL
replaces the one before.

**A callback says that something changed, and no more.** Read the run with your own token for the result. A callback never sends the guarded call again.

What the receiver has to do:

1. Check `X-Seigo-Callback-Signature`, which is `t=<Unix seconds>,kid=<key ID>,ed25519=<base64>`. The signature is over the bytes `seigo.callback.v1`,
   a zero byte, the value of `t`, a dot, and the body as it arrived. The key is `signing.pub` of the server. Refuse a `t` that is older than a few minutes.
2. Look up `X-Seigo-Idempotency-Key`, which is the `id` in the body. The same callback can arrive more than once, always with the same key and the same body.
3. Answer with a 2xx status within 5 seconds. Any other answer, a redirect too, counts as a failure.

Seigo commits the callback together with the change of the run, so a crash loses neither. The leader sends what is due with each sweep, every 5 seconds.
It tries a callback up to 20 times within a day, with pauses that grow from 2 seconds to 5 minutes. Callbacks can arrive in another order than the
changes. `at` has the time of the change.

**After a new authority incarnation, register again.** A crash, a restore and some changes of the leader begin one, and so does each start without
`--authority-checkpoint`. A [clean restart](#restarts-and-authority) does not. The callbacks that were
registered before end then. Every caller with a run that was still open gets one callback of the kind `awakeable.stale`, with the state that the run
has now. If `settled` is `false`, send the same call again with the same key and the header, or use `/wait`. Callbacks for changes from before the start are still sent.

A caller in a child scope cannot name a URL.

**Restored copies send too.** A server on a copy of the database sends the callbacks that were pending in it. For a drill, take `callback_allowlist` out
of the file first. Those callbacks are then given up.

## Connections to targets

Every request to a target has a connection of its own. When a connection that was used before turns out to be closed, Go's HTTP client may send
the request again by itself, and Seigo would not know. For reads that is harmless, and a new connection costs two or three round trips. So a target can
list reads that share connections:

```yaml
targets:
  billing:
    keep_alive_reads: ["GET /v1/customers", "GET /v1/invoices"]
```

An entry is a method and a path with everything below it. List only what changes nothing at the target: many older APIs start work on a `GET`.
A `POST` is accepted only if `read_only_routes` has it too. All other requests keep their own connection, every write among them.

### What a target sees

A target gets the method, path, body and content type of the call, the headers that MCP needs, an `Idempotency-Key`, your `headers:` and the
credential. Seigo removes every `X-Seigo-*`, `X-Forwarded-*`, `Forwarded` and `Via` header, so an API on the internet does not learn how your
network is built. Three settings add headers back, for services of your own:

| Setting of the target | Headers |
| :--- | :--- |
| `fence_token_header: true` | `X-Seigo-Fence-Token`, with a call that holds a lock. The SDKs have [a handler that checks it](provider-contracts.md#how-a-target-checks-the-fence-token) |
| `heartbeat_timeout` | `X-Seigo-Run-Id`, `X-Seigo-Dispatch-Owner` and `X-Seigo-Dispatch-Generation`, for [heartbeats](#heartbeats) |
| `trace_context: true` | `traceparent` and `tracestate` of the caller, for [traces](#traces) |

### A target that asks for a pause

If a target answers `429` or `503` with `Retry-After`, Seigo records the pause with the run. Whether the write took effect is not known, so the run
is `UNCERTAIN`. Until the pause is over Seigo sends nothing for this run: no repeated call and no probe.

- If the same call can lead further afterwards, because the target is `idempotent` or has a probe, the agent gets `429` with `Retry-After`, the code
  `upstream_rate_limited` and the time in `retry_after_ms`. After the pause the same call is sent once more, or the target is asked.
- If not, the agent gets the usual answer for an unknown outcome, without `Retry-After`. An operator settles the run.

Seigo waits at most 24 hours. The pause is about one run: other calls to the target still go out. Limit them with a rate limit in the policy. An operator's
`seigo reconcile --auto` asks at once.

## Timeouts, heartbeats and deadlines

A target and an action have three limits:

```yaml
targets:
  render:
    base_url: https://render.example.com
    attempt_timeout: 5m
    heartbeat_timeout: 20s
    total_deadline: 24h
```

| Key | Question | Default | At the end |
| :--- | :--- | :--- | :--- |
| `attempt_timeout` | How long does one attempt wait for its answer? | 30s for a target, 60s for an action | The run is `UNCERTAIN` |
| `heartbeat_timeout` | How long may the worker be silent? | none, no heartbeat is expected | The run is `UNCERTAIN`, and the claim is lost |
| `total_deadline` | How long after its admission may a run still be sent? | none | A run that waits for an approval is `FAILED` |

`timeout` is the older name of `attempt_timeout`. If both are set, they must be equal. A target allows at most 10 minutes for an attempt.
`heartbeat_timeout` is at least 1 second and shorter than the attempt timeout. `total_deadline` is not shorter than the attempt timeout.

**A call does not outlive its claim.** The process that sends it renews the claim in the database, from the claim until the outcome is recorded. If no renewal
works before the last one runs out, by a clock that nobody can set back, the process cuts the call off, and the run is `UNCERTAIN`. The
database checks the claim once more right before the call is sent. A process that sleeps between that check and the first byte can still send late, and nothing on the side of Seigo
excludes that. A target that checks `X-Seigo-Fence-Token` or the `Idempotency-Key` does.

**No limit proves that a request had no effect.** An `UNCERTAIN` run is not sent again because a limit passed. The quiescence window is the attempt
timeout plus 5 seconds. It begins when the run becomes `UNCERTAIN`, and a short `heartbeat_timeout` does not shorten it.

### Heartbeats

Set `heartbeat_timeout` only if the worker behind the target sends heartbeats. Without them every call that takes longer ends as `UNCERTAIN`.

1. Seigo sends `X-Seigo-Run-Id`, `X-Seigo-Dispatch-Owner` and `X-Seigo-Dispatch-Generation` with the call. A command of an action has them
   as `SEIGO_RUN_ID`, `SEIGO_DISPATCH_OWNER` and `SEIGO_DISPATCH_GENERATION`.
2. The worker calls `POST /v1/runs/{id}/heartbeat` with the token of the agent that made the run, or of an operator:

   ```json
   {"dispatch_owner": "srv-1", "dispatch_generation": 1}
   ```

3. The answer has `lease_expires_at` and `attempt_deadline_at`. No heartbeat extends the lease beyond the second one, which is the attempt
   timeout, plus the time for the check, plus 30 seconds.
4. The answer `409 lease_lost` means that the claim ended. The worker must stop: its result is not recorded any more.

Send three heartbeats in each `heartbeat_timeout`. The process that sends the call does not send heartbeats for the worker. `seigo proxy` for
MCP over stdio has only its `--timeout`, and knows neither heartbeats nor a total deadline.

### The total deadline

The sweep ends an overdue run that waits for an approval. An approval that comes later is refused with `total_deadline_passed`. An attempt that began
before the deadline may finish. An `UNCERTAIN` run stays `UNCERTAIN` after the deadline and is not sent again: a probe or a person settles it.

### Wi-Fi, 5G and late requests

TCP repeats a lost segment after a time that doubles. RFC 6298 allows a limit of 60 seconds or more for that time, and Linux gives up only after about 15
minutes. So a request can arrive long after its attempt timeout, and also after the quiescence window. **The window is a time on a clock, not
a bound on delivery.** Only the target can make a second attempt safe: it recognises the `Idempotency-Key`, or it refuses an older
`X-Seigo-Fence-Token`, which it gets with `fence_token_header: true`. Leave `allow_timed_absent_retry` off for a target that does neither. See [provider contracts](provider-contracts.md).

A client that loses its connection to Seigo leaves one of two states:

- Before the claim nothing is sent, and the run is `RETRYABLE_CONFLICT`. The same key works at once.
- From the claim on Seigo sends the call and records its outcome. The same key gives the answer.

Writes never share a connection with another request, because Go repeats a request with an `Idempotency-Key` by itself when a shared connection breaks.

### TLS early data

A request in TLS 1.3 early data (0-RTT) can be recorded and sent again by somebody else. Seigo itself accepts no early data. If a proxy in front
of it does, the proxy must add `Early-Data: 1` (RFC 8470). Seigo then answers a write with `425 Too Early` before it reads a credential or changes
the store, and the proxy or the client sends it again after the handshake. `GET`, `HEAD` and `OPTIONS` go on, and a read through `/proxy/` carries
the header to the target. An MCP call is a `POST`, so it always gets the 425.

## What there is to keep

| What | Where | Without it |
| :--- | :--- | :--- |
| Signing key | `<state>/signing.key`, secret | Nothing new can be signed under that key, and tokens, leases and grants made with it end |
| Passphrase of the key, if it has one | The file in `SEIGO_KEY_PASSPHRASE_FILE`. Keep it apart from the key | The key is lost |
| Key history | `<state>/keys.json` | Nobody knows which old keys count, and from when a stolen one does not |
| Anchor log, if you have one | `--anchor-file` or `--anchor-url`, outside of `<state>` | A rewritten history cannot be told from the true one |
| Public key | `<state>/signing.pub` | Nobody can verify the old records. Keep a copy elsewhere, with every earlier one |
| Runs, approvals, budgets, revocations | `<state>/seigo.db`, or PostgreSQL | **Seigo forgets which effects happened, and would send them again** |
| Rules | `seigo.yaml` | Seigo has no targets |
| A verifier's key and chain | `worker.key`, `worker.key.chain` on the verifier | Enroll it again. Do not restore them: see [remote workers](remote-worker-profile.md) |

`<state>` is what `seigo init` printed, or `--state`.

### Move old runs to bundles

The store grows with each run. Runs that are over, and whose events are in [anchored epochs](keys-and-anchors.md#anchor-the-log), can move to signed files.
The server can go on running.

```bash
seigo anchor export --file /mnt/worm/seigo-anchor.log --out /mnt/archive
seigo verify /mnt/archive/epochs-1-12-3fa9c1d07b2e.json --key-history .seigo/keys.json --anchor /mnt/worm/seigo-anchor.log
seigo anchor prune /mnt/archive/epochs-1-12-3fa9c1d07b2e.json --file /mnt/worm/seigo-anchor.log --dry-run
seigo anchor prune /mnt/archive/epochs-1-12-3fa9c1d07b2e.json --file /mnt/worm/seigo-anchor.log
```

1. Take the anchor log from the anchor. If yours is a URL, fetch the log to a file first.
2. `export` writes bundles of up to 1,000 runs and deletes nothing.
3. Copy the bundles to storage that you back up. After `prune` they are the only place with the events of these runs.
4. `prune` reads each file again, checks it against the log, and deletes in steps of 50 runs. If it stops in the middle, start it again.

A run moves when it has been over for `--older-than` (30 days by default). That cannot be shorter than 24 hours, or than the longest window in `seigo.yaml`:
`effect_identity_window`, `dedupe_retention` and the windows of rate limits and of the circuit breaker. Give the `seigo.yaml` of the servers in `--config`.

**These runs stay,** and both commands print how many, with the reason:

- a run that is not over, such as `UNCERTAIN` or `AWAITING_APPROVAL`, or that has a lease;
- a step of a saga that is not finished;
- a run that somebody waits for;
- a run that began after a shadow session of the same tenant that is still open, because the session reads the runs of its own calls. Older runs can go;
- a run with an event that is in no anchored epoch, or that is not the same in the bundle and the store;
- a run whose key a saga or a call uses at that moment. Start `prune` again later;
- a run with events that an audit sink has not got yet. A sink that nobody uses any more holds back all pruning.

**What stays of a pruned run** is one small row with its key, its action, a digest of its input, how it ended, and the digest of the bundle. It stays for good:

| Afterwards | Answer |
| :--- | :--- |
| A call under the same key | `409 run_pruned` with the state in which the run ended. Nothing is sent, and the answer of the target is not repeated |
| `GET /v1/runs/{id}` | `410 run_pruned`, for whoever could read the run |
| `seigo anchor prove <id>` | An error. The bundle has the proof |
| A new memory entry that rests on the run | It is not accepted |

- The bundle has what a [proof](keys-and-anchors.md#check-a-run-against-the-anchor) has. Redacted inputs and the full answers of targets are gone after `prune`.
- With SQLite the file does not get smaller, but new runs use the space again. To shrink it, stop the server and run `sqlite3 .seigo/seigo.db VACUUM`. That needs as much free space as the database has.
- Do not restore a backup from before a `prune` only to read old runs: read the bundle.

### An answer that could not be recorded

If a target reports success and the database does not take the outcome, Seigo tries again for up to 15 seconds. If another process has marked the run
`UNCERTAIN` in the meantime, the late answer settles it: the run becomes `RECONCILED` as succeeded, if nobody sent it a second time since.

If nothing of that works, the caller still gets the answer of the target, with its status and

```http
X-Seigo-Settlement-Warning: not_recorded
```

**The effect took place.** Do not send it again under another key. The same key is not sent again: the run stays open, becomes `UNCERTAIN` when its claim ends, and is
then settled by a probe or a person. `seigo run` prints a warning. `seigo proxy` for MCP over stdio has only a line in its log. An answer that is no success
is still a `409 dispatch_lease_lost` after the claim was lost.

Answers can have any bytes: text is stored as text, and everything else in base64. The API and `seigo show` give an answer that is no text as base64 and say so in
`target_output_encoding`. A repeated call gets such an answer with the content type of the target, or as `application/octet-stream` if the run is from a version that did not store it.

### Writes that are refused for want of a key

A write with neither a key nor a declared `effect_identity` gets `428 intent_key_required`, and nothing was sent. `seigo config check` names the targets where this
can happen. Before an upgrade from a version that made the key itself:

1. Run the new `seigo config check` on `seigo.yaml`. It also refuses an `idempotent` MCP target without `mcp_idempotency`, and an `http` probe without `json_field`
   and `json_equals`.
2. For each target that it names, decide who says [which write is which](config-v2.md#which-write-is-which): the harness with a key, or you with `effect_identity`.
3. For each MCP tool that is `idempotent`, run `seigo target verify-idempotency` against a test account, and write down where the key goes.
4. Set `atomic_errors` where an error of the target means that nothing changed. Elsewhere expect more runs that are `UNCERTAIN` after an error, and
   have a [probe](config-v2.md#probes) for them.

The number of the scope of a derived key is in `kv_state` under `intent_scopes`. An older server on the same database does not read it, and takes a later write
for a repeat of the first one.

### Settle a run by hand

```bash
seigo status <run-id>      # prints the generation, on the machine of the server
seigo reconcile <run-id> --disposition succeeded --reason "found re_123 in the dashboard" --generation 2
```

Over HTTP, send `dispatch_generation` and `updated_at` of the run that you read with the decision to `POST /v1/runs/{id}/reconcile`. If the run was sent again or has changed since
then, the answer is `409 run_changed` and nothing is settled. Look at the target again, because what you saw was about an earlier attempt.

### What survives a crash

A process that ends after it claimed a call and before it sent it leaves a run that is `FAILED` as soon as somebody finds it, because the database knows that
the claim was not used. Nothing was sent. Send the call again under a new key. If an earlier attempt of the run was sent, it is `UNCERTAIN`. A claim that was used
is always `UNCERTAIN`. A call with the same key finds this at once. Without one the sweep does, which starts up to 30 seconds after the crash, when the
lease of the dead leader is over.

| | Process killed | Kernel crash or power loss |
| :--- | :--- | :--- |
| SQLite on Linux | Every acknowledged commit. Tested with `SIGKILL` | Every acknowledged commit, if the drive obeys a flush. SQLite syncs the log at each commit (`synchronous=FULL`: `fsync` or `fdatasync`) and the database before it reuses the log. Not tested |
| SQLite on macOS | The same | The same. `fsync` alone leaves data in the cache of the drive there, so Seigo sets `fullfsync=ON`, and SQLite calls `F_FULLFSYNC`. On a file system that does not know that call, SQLite falls back to `fsync` without a word: use a local APFS volume. Not tested |
| PostgreSQL | Every acknowledged commit | What its drive promises. Seigo refuses `fsync=off` and sets `synchronous_commit` itself. A failover is [another matter](#postgresql). Not tested |
| `signing.key`, `signing.pub`, a verifier's chain | Whole or not there | The file is synced before it gets its name, and its directory (and the one above a new state directory) before the key signs anything |

A commit costs about 5 ms on the SSD of a MacBook with `F_FULLFSYNC`, and 0.5 ms without. A new call has four commits.

"Not tested" means that no test cuts the power. A drive that reports a flush that it did not make can lose
acknowledged records, and then a repeated call would be sent again. After a power loss compare the targets with the last runs, as after
a [restore](#restore).

**A failed sync ends the server.** When SQLite reports that a sync failed, the kernel may have dropped the pages
that it could not write, and the next sync can succeed without them. So Seigo does not try again: the commit fails, all
later reads and writes of that process are refused, `/v1/health` answers 503, and `seigo serve` stops with exit code 1. Check the disk
and start it again. It then reads what is really on the disk. Calls that were in flight become UNCERTAIN. PostgreSQL
does the same by itself since version 12. SQLite reports no error for the checkpoint that it runs after a commit; that is safe,
because the log is kept, and copied again as a whole, until a checkpoint succeeds.

## Schema version

This version has schema version 25:

- 16 moves shadow sessions from `kv_state` into the tables `shadow_sessions` and `shadow_session_events`, in one
  transaction. Every signed event keeps its bytes.
- 17 gives each event on PostgreSQL the number of its transaction.
- 18 counts the runs of each scope in rows of their own, and moves the calls of the rate limits to the table
  `rate_reservations`. On PostgreSQL it waits for the writers of runs.
- 19 gives the authority incarnation its random part. All leases and approval tokens from before end with the
  next start, as with every start.
- 20 adds the limits of a run to the table `runs`: `attempt_deadline_at`, `total_deadline_at`, `heartbeat_timeout_ms` and
  `last_heartbeat_at`. Runs from before have none of them and go on as they were.
- 21 adds the table `run_attributes`, and replaces two indexes of `runs` with two that also order runs of the same time. It builds them while
  Seigo starts, which takes longer the more runs there are. Runs from before have no attributes.
- 22 adds the table `run_awakeables`, and a trigger on `runs` that writes callbacks into `webhook_outbox`. PostgreSQL holds back writers of
  `runs` for a moment while it makes the trigger.
- 23 adds what each lease has spent to `capability_leases`, and the table `run_effect_identities`. Runs from before have no `effect_identity`, so a call
  that repeats one of them is not noticed.
- 24 adds `target_output_encoding` and `dispatch_host` to `runs`. The first is `base64` for an answer that is no text, such as a PDF. Decode
  `target_output` yourself then if you read the table directly. The second says on which machine, or in which container, the sender of a call runs.
- 25 adds the table `pruned_runs`, which keeps the key and the outcome of each run that was moved to a bundle.

Do not run an older server on the same database at the same time.

Seigo migrates its database when it opens it. A program refuses a database that a
later version has migrated, with `the database was migrated by a later version of
Seigo`, and changes nothing in it. To go back to an earlier version, restore a
backup from before the upgrade.

## Backup and restore

### Back up

With SQLite, while the server runs. Do not copy `seigo.db` alone: recent runs
are in `seigo.db-wal`.

```bash
umask 077; mkdir -p backup
sqlite3 .seigo/seigo.db "VACUUM INTO 'backup/seigo.db'"
cp .seigo/signing.key .seigo/signing.pub seigo.yaml backup/
```

Without the `sqlite3` program, stop the server first, and copy the whole state
directory. With PostgreSQL:

```bash
umask 077; mkdir -p backup
pg_dump --format=custom --file=backup/seigo.dump "$SEIGO_DSN"
cp .seigo/signing.key .seigo/signing.pub seigo.yaml backup/
```

The backup holds the signing key and what agents sent. Encrypt it, and keep it
where no agent can read it. Copy `.seigo/keys.json` as well if it is there. When you restore, keep the newest
`keys.json` that you have: an older one does not know that a key was stolen since. If you have an anchor, a restore needs
a [new anchor file](keys-and-anchors.md#anchor-the-log).

### Restore

**A backup does not know what happened after it.** An effect from that time has
no run in it, so if an agent repeats the call, Seigo sends it again. Revocations,
quarantines and spent APPA budgets from that time are gone too. A backup
is a last resort; a PostgreSQL replica loses less.

Capability leases and approval tokens do not come back to life. Each belongs to an
**authority incarnation**, and `seigo serve` begins a new one unless it can show that the database is as a
[clean stop](#restarts-and-authority) left it. A failed maintenance sweep does not begin one. What an earlier incarnation issued is then refused (`another authority incarnation`): issue leases again, and ask for a new
approval token.

**Let the server notice a restore.** On any non-loopback listener without `--insecure-local-dev`, `seigo serve` requires `--authority-checkpoint <file>` (unless `--unsafe-no-authority-checkpoint` is passed). Put the file on another disk or volume than the database, and leave it out of backups:

```bash
seigo serve --state /var/lib/seigo --authority-checkpoint /var/lib/seigo-anchor/checkpoint.json
```

**State directory boundaries.** By default Seigo places its state directory in `$XDG_STATE_HOME/seigo` or `$HOME/.local/state/seigo`, never inside `.git` or the agent workspace. `seigo serve` refuses state directories inside `.git`, group- or world-writable directories, or directories writable by `--agent-uid` unless `--unsafe-allow-shared-state-dir` or `--insecure-local-dev` is set. It follows symbolic links, and checks every directory above the state directory and above each link the same way. A directory with the sticky bit, such as `/tmp`, may be writable for all. If the start is refused because of a directory above, run `chmod go-w` on it.

**Non-blocking PostgreSQL migrations.** New and upgraded PostgreSQL indexes on existing tables run with `CREATE INDEX CONCURRENTLY` outside the migration transaction, and backfills commit in batches of 1,000 rows so live writes stay unblocked. If a crash leaves an `INVALID` index behind, the next start drops and rebuilds it concurrently.

**Resource bounds and timeouts.** `seigo serve` enforces a bounded 60-second `WriteTimeout` and uses `http.ResponseController` to adjust per-request deadlines for `/v1/events` SSE streams, `/v1/runs/{id}/wait` long-polls, and targets with long attempt timeouts. Concurrent `/v1/events` subscribers are capped at 64 (returning `429 too_many_event_streams`), and concurrent webhook alert goroutines are capped at 64 (logging and counting excess drops).

**Managed PostgreSQL shadow limits.** Shadow cloning with `isolation_mode: managed_postgres` requires a role that can create databases and roles (`CREATEDB` and `CREATEROLE`), so keep that role scoped to a dedicated shadow instance and never share it with unrelated tenant databases. Temporary raw `pg_dump` archives are deleted immediately after restore and masking. Each session then keeps one more database, `seigo_base_<session>`, until it is promoted or discarded. It takes as much room as a copy. Shadow promotion is forward-only and not atomic across code, database, and APIs.

**Reproducible builds.** `make build` uses `-trimpath -buildvcs=false`, and `make repro-check` builds two binaries and verifies identical bytes. All CI actions and container base images are pinned by full commit SHA or `@sha256:` digest.

The file holds the last incarnation and a mark that the leader raises about once a
minute. If the database is behind it, `seigo serve` does not start and says so. Servers
that share a PostgreSQL each have a file of their own. Only the leader renews its file, so
that of another server finds only a restore to before its own start. A server that is
added later has no file yet; the first start then asks for the accept flag, too.

If the leader cannot write its file (a full or read-only disk), it says so in its log and
refuses leases and approval tokens, because a restore would not show what was spent
since. They work again as soon as the file can be written; none is lost.

**An anchor log shows lost commits as well.** With `--anchor-file <log>`, the server compares its database with the last checkpoint in that file
before it opens its port. If the run or the event that the checkpoint ends with is missing or different, the database lost commits, and `seigo
serve` ends with exit code 1. Follow the steps below. After a restore that you want, begin a new file with `seigo anchor publish --file <new file> --new-log`
and start with that one. An anchor behind `--anchor-url` cannot be read back, so it shows nothing at the start.

What a checkpoint cannot do:

- A backup that is less than about a minute old can pass as current. Its leases and
  approval tokens end all the same.
- If the database goes back under a running server, as when a standby without the last
  transactions is promoted, only the checkpoint shows it, at the next mark. Without one,
  or if the standby lacks less than that, spent leases and approval tokens can work again.
  Restart every `seigo serve` with `--rotate-incarnation` after a failover of the database.
- Whoever can change the file and the database can hide a restore.
- Without the file, a restore goes unnoticed. The leases and approval tokens from before it end all the same: each
  incarnation has 64 random bits, so a number that a slow clock gives twice is still another incarnation.

1. Stop every `seigo serve`, and keep the damaged state for the investigation.
2. Put the files back into an empty state directory, for the server's user only:

   ```bash
   mv .seigo damaged; umask 077; mkdir .seigo
   cp backup/seigo.db backup/signing.key backup/signing.pub .seigo/
   # or: createdb seigo && pg_restore --exit-on-error --no-owner --dbname="$NEW_DSN" backup/seigo.dump
   ```

3. Start the server with **new agent tokens**, so that no agent can repeat a call
   yet. Check the record: `seigo list`, and `seigo proof <run> --format json >
   p.json && seigo verify p.json --key backup/signing.pub`.
   With a checkpoint, the server refuses to start and names an incarnation. Do steps 4
   and 5 first if agents could reach it, then start it once with
   `--accept-restored-database <incarnation>`. Remove the flag afterwards: a later
   restore needs a new answer.
4. Compare the targets with the last runs. For each effect that a target has and
   Seigo does not, make sure that no agent will ask for it again.
5. Repeat the revocations and quarantines, issue new leases, then hand out the agents'
   tokens.
6. If the damage was an intrusion, change the signing key as well.

Runs that were open in the backup are `UNCERTAIN` or wait for approval after the
restore. Resolve them as usual, with `seigo reconcile`.

## Several servers

**Clocks.** The servers that share a PostgreSQL use its clock for the claims of calls, locks, fences and rate limits, so a server whose clock is wrong
cannot take the call of another one for dead. How long a request may still arrive is counted by the clock of each server, with 5 seconds to spare: keep
the clocks closer together than that, with NTP. A server whose clock is behind the last change of a run
sends no retry of that run. A capability lease and a DPoP proof carry a time that the server's own clock judges. For those, five minutes are enough: a server
remembers each used proof for that much longer than the proof is valid.

**Leadership.** One server sweeps. Each of its writes checks in the same transaction that it still leads. A server that
was stopped or cut off, and wakes up after another one took over, changes nothing more. Two things it may still record: the outcome of a call that it
had sent already, and the return of a lock.

**Event streams.** On PostgreSQL an event shows only when no older transaction with writes is open any more, so that none is
skipped. A transaction that has written and stays open for minutes, in any database of the same PostgreSQL, holds back
`/v1/events` for as long. Set `idle_in_transaction_session_timeout`, and look for old transactions in
`pg_stat_activity`. The runs and their records do not wait.

## Change the signing key

Do this on a schedule, when somebody leaves who could read the key, or at once
after an intrusion. There is no overlap in which two keys sign.

**What ends with the old key:** leases, approval tokens that were not used yet,
shadow verdicts that were not promoted yet, and IFC budget grants, so principals
fall back to the default budget with what they have spent still counted. Memory
entries that rest on old runs are no longer accepted as verified. Runs, their keys and
the results of past calls stay: a repeated call is still answered from the
record.

1. Let open work finish. `seigo list` should show nothing `DISPATCHED` or
   `AWAITING_APPROVAL`, and shadow sessions should be promoted or discarded.
2. Save what others may ask you to prove, because the server signs receipts only
   for runs whose events have its current key:

   ```bash
   curl -sS -H "Authorization: Bearer $SEIGO_OPERATOR_TOKEN" \
     http://127.0.0.1:7700/v1/runs/<run>/receipt > <run>.receipt.json
   ```

3. Make a [backup](#back-up). Stop every server.
4. Change the key. The command adds the new key to the history, `keys.json`:

   ```bash
   cp .seigo/signing.pub signing-until-$(date +%Y-%m-%d).pub
   seigo key rotate
   ```

   The old private key is in `signing.v<N>.key` afterwards. Destroy it once the backup is checked.
   Several servers on one PostgreSQL need the same key: copy `signing.key`, `signing.pub` and
   `keys.json` to the others before they start.
5. Start the server. Give the new `signing.pub` to verifiers (`--authority-key`, then restart them) and to
   scripts that use `--trusted-key`. Give `keys.json` to everyone who uses `--key-history`.
6. Issue leases and budget grants again.

Old records verify with the old public key, for good, unless you mark the key as stolen:

```bash
seigo verify p.json --key-history .seigo/keys.json
```

The history also covers a run that was open during the change. Single public keys work as well. Name each one:

```bash
seigo receipt verify old.receipt.json --trusted-key signing-until-2026-12-24.pub
seigo verify p.json --key .seigo/signing.pub --key signing-until-2026-12-24.pub
```

If you move `signing.key` and `signing.pub` away by hand, the next start makes a new key too (`TestKeyChange`). Keep the old
public key then. The old key is in `keys.json` only if a command had written it there before.

If the old key was **stolen**, its signatures prove nothing about the time after
the theft. Mark it, as [signing keys and anchors](keys-and-anchors.md#if-a-key-was-stolen) says. With an anchor log, records from before the
theft still count. Without one, trust only what you saved elsewhere before.
