# Changelog

## Unreleased

**Check these before you upgrade:**

1. **The database gets schema version 26.** Upgrade all servers that share a database together. An older program refuses
   the database afterwards, so make a backup first. On PostgreSQL, index creation in migrations v11, v20, and v21 uses
   `CREATE INDEX CONCURRENTLY` outside a transaction, and the v15 backfill runs in committed batches of 1,000 rows so
   live writes stay unblocked.
2. **Safe-by-default startup boundaries.**
   - Default state directories now resolve to `$XDG_STATE_HOME/seigo` or `$HOME/.local/state/seigo` instead of inside
     `.git` or the workspace. `seigo serve` refuses state directories inside `.git`, group- or world-writable directories,
     or directories writable by `--agent-uid` unless `--unsafe-allow-shared-state-dir` or `--insecure-local-dev` is set.
     The same holds for every directory above it, and for the links that lead to it.
   - Listening on a non-loopback address without `--insecure-local-dev` now requires `--authority-checkpoint` unless
     `--unsafe-no-authority-checkpoint` is passed.
   - Approval holds now receive a finite 24-hour default deadline when `total_deadline` is unset.
   - Brokered secrets refuse plaintext `http://` targets on non-loopback hosts at config load and at dispatch.
3. **Response handling, read allowlists, bounds, and signed fence tokens.**
   - A 2xx REST response that exceeds 4 MiB or fails mid-stream now settles as `REPORTED_SUCCESS` with `truncated: true`
     and `X-Seigo-Truncated: true` instead of `UNCERTAIN`. Replays preserve the upstream `Content-Type` header.
   - Proxy `GET`, `HEAD`, and `OPTIONS` requests honor `read_only_routes` and no longer bypass policy or approval
     unconditionally. If a target has `read_only_routes` already, a policy that denies, or one that asks for approval,
     list its reads too, for example `read_only_routes: ["GET /customers"]`. Otherwise they no longer go through on
     their own.
   - `/v1/events` caps concurrent subscribers (default 64, returning 429 when full), webhook alerts cap concurrent
     delivery goroutines (default 64, logging and counting excess drops), and `seigo serve` sets a bounded 60s
     `WriteTimeout` with per-request deadlines via `http.ResponseController`.
   - Effects API and proxy fence tokens are now Ed25519-signed (`ft2.`) with the server key and verified across Go,
     Python, and TypeScript SDKs so a spoofed epoch cannot lock out a resource.
   - Shadow sessions delete temporary raw `pg_dump` files immediately after restore and masking. All copies of a session
     are made of one closed, masked database on the same server, `seigo_base_<session>`, which is removed with the
     session. It needs the room of one more copy. Strict production
     mode refuses unlabelled shadow databases unless `allow_unmasked: true` is configured.
   - Merkle CLI output writes through `atomicfile`. GitHub Actions workflows and container images are pinned by full
     commit SHA and `@sha256:` digest, and `make repro-check` verifies deterministic builds.
4. **`seigo inference serve` no longer believes `fast_fenced` from everybody.** Set `SEIGO_PRIORITY_TOKEN` (at least 32
   characters) and let the harness send it in `X-Seigo-Priority-Token`. Without it, such a turn gets the default
   priority. `human_approval_long`, which makes a turn wait longer, needs no token.
3. **A server that is told to stop takes up to 30 seconds**, where it took 3. Calls in flight have `--drain-timeout`
   (15 seconds by default), and the records have at most 15 more. Give the supervisor 35 seconds before it kills the process. See [operations](docs/operations.md#stop-the-server).

4. **All ways to send a call share one implementation now, and answer alike.** What changes for a client:
   - HTTP: a call whose server crashed is UNCERTAIN as soon as its key is sent again after the lease ended, and no longer only
     after the next sweep.
   - HTTP: the refusal of a run by a rule is `application/problem+json`.
   - MCP over HTTP: a call with arguments that are not valid gets its 400 without leaving a failed run.
   - `seigo run`: while the circuit breaker is open, the call leaves a run that may try again. A policy that refuses an action
     at its approval ends the run as FAILED, as it did for the proxies. It kept waiting before.
   - A retry of an UNCERTAIN run that is refused right before it is sent keeps the lock, because the first call may still arrive.

5. **A server turns work away when it has too much.** It answers `503 seigo_overloaded` with `Retry-After`, before there is a run. By default
   32 calls of agents are at work at once, 24 of one agent, and each waits up to 2 seconds for a slot. If your targets take long, set `overload.data_slots`.
   The limits are in [operations](docs/operations.md#overload).
6. **Forks of child scopes cost a little more.** A yes/no fork takes 2.322 of the 64 bits instead of 2. An answer that depends on the limit of 64 open
   scopes costs one bit. Each secret label has a budget of its own, as large as the allowance: a grant raises it only if its `labels` name the secret.
7. **On macOS a commit in SQLite takes about 5 ms where it took 0.5 ms**, and an allowed write about 30 ms where it took 5 ms. `fsync` alone leaves
   data in the cache of the drive there. Linux is as before.

8. **`--sandbox-profile unshare` needs a delegated cgroup**, or `--allow-no-limits`. With systemd, add `Delegate=cpu memory pids` to the
   unit of the verifier. It needs Linux 5.12, and no `unshare` program any more. An AppArmor profile must name `seigo` now. See
   [remote workers](docs/remote-worker-profile.md).
9. **Verify shadow sessions again** that an external verifier verified before the upgrade and that are not promoted yet. The verifier has not
   signed their history.
10. **A rate limit counts each call once.** The circuit breaker and the target shared one list, so a call that both
    limited counted twice. On PostgreSQL the window follows the clock of the database.
11. **A write with an `Early-Data` header gets `425 Too Early`.** If a proxy in front of Seigo accepts TLS early data (0-RTT), let it
    send that header, and let it send the write again after a 425. See [operations](docs/operations.md#tls-early-data).
12. **The lease of a run ends with its attempt.** The process renews it up to the attempt timeout plus the time for the check and 30 seconds,
    and no longer for as long as it lives.
13. **`GET /v1/runs` refuses a parameter that it does not know**, an empty one, one that is there twice, and a `limit` outside of 1 to 100, with a 400.
    It ignored them before, and a filter with a typing error would return every run.
14. **`seigo studio` is gone**, with its page. Decide with `seigo changes`, `seigo show`, `seigo approve` and `seigo deny`. Set `SEIGO_SERVER`,
    and an operator's token in `SEIGO_TOKEN`. The routes under `/v1` that Studio used have not changed. `seigo up --demo --keep` prints
    these commands with the address and the operator token of the demo.
15. **An `http` probe says less when its answer is not whole.** It answers `INCONCLUSIVE` if a placeholder stands in the scheme or host of its `url`, if
    the answer that it reads a field from has more than 64 KiB or data after the JSON value, and if `json_absent_equals` matches on one page of several.
    The run stays UNCERTAIN then. Write the host into `url`, and see [what "absent" needs](docs/provider-contracts.md#what-absent-needs).
16. **`seigo serve` accepts TLS 1.3 only.** It took TLS 1.2 without `--mtls-client-ca` before. A client that knows only 1.2 needs a proxy in front.
17. **`seigo verify --merkle` needs `--key` or `--key-history`**, and ends with exit code 2 without them. It believed the key inside the file before,
    so anybody could make a proof that passed.
18. **A run whose events go back to an older key does not verify.** With `--key-history`, the events of one run can only go from an old key to a newer one.
19. **A target no longer gets `X-Seigo-Fence-Token` by itself.** If yours checks it, set `fence_token_header: true` on that target **before** the upgrade.
    Seigo removes all other `X-Seigo-*` headers too, and `X-Forwarded-*`, `Forwarded` and `Via`. The headers for heartbeats go only to a target
    with a `heartbeat_timeout`. See [operations](docs/operations.md#what-a-target-sees).
20. **Grants in a version 1 file close what they do not name.** A file with `agent_targets` and no `agent_apps` opens no shadow app to agents now, and one with
    `agent_apps` alone opens no target. Add the missing list. A file with neither still lets every agent reach every target, and `seigo serve` warns
    about it. In a version 2 file nothing changes. The file that `seigo init` writes grants its target to `agent` only.
21. **A clean restart keeps leases, approval tokens and callbacks**, if the server has `--authority-checkpoint`. If you restarted Seigo to end them, use
    `seigo serve --rotate-incarnation`. Use it also after you put back a snapshot that has the database and the checkpoint file together, and after a
    failover of the database. When all servers stop, start the one that stopped last first. See
    [restarts and authority](docs/operations.md#restarts-and-authority).
22. **A target that answers `429` or `503` with `Retry-After` is left alone for that long.** The run is UNCERTAIN as before, but a repeated call within
    the pause gets `429` with `Retry-After` and the code `upstream_rate_limited`, and no probe is sent.
23. **New leases have version 4, and their amounts are texts in JSON.** `POST /v1/leases` takes `max_amount` as a number or a text, and answers `"50"` where it
    answered `50`. Older leases stay valid, and older servers refuse the new ones. A program that verifies leases offline needs this version.
24. **A lease is compared with its parent at each use.** A child that allows more than its parent, or a row in the database that differs from the signed lease,
    is refused, whoever signed it.
25. **Every error answer of the HTTP API is a problem (RFC 9457).** Its content type is `application/problem+json`, also on the routes under `/v1` that sent
    `application/json`. `error` and the other members stay as they were. New are `type`, `title`, `status`, `detail`, `code`, `outcome` and `retryable`. Read `code` and
    `outcome` in new programs. A `405` and a `404` of `/v1` have a body now. The reports of `/v1/health` stay plain JSON.
    See [RFC-006](docs/rfcs/RFC-006-seigo-effect-wire-protocol.md#322-errors-are-problems).
26. **In an error of `/v1/effects`, `outcome` is one of the six values of a problem.** How the effect ended (`succeeded`, `failed`, `rolled_back` or `uncertain`) is in
    `effect_outcome`, in every answer. An answer that is no error still has it in `outcome` too. Upgrade the SDKs with the server. An older SDK whose claim finds that another worker
    has finished in the meantime can raise its general error, and gets the outcome with the next call.
27. **The SDKs read the answer, and not the status alone.** `call` in Python and TypeScript raised `UncertainError` for each `409`, and `CircuitBreakerOpenError` for each `503`. Now a stale epoch, a key that was
    used for another call and a call that is not valid raise the new `RefusedError`, and a call that is still running raises `InFlightError`. `PolicyDeniedError` is a kind of `RefusedError`. An error that the target itself answered with, such as a `403`, is a plain `SeigoError`.
    The headers decide who answered, and never the body: Seigo marks each answer of a target on `/proxy/` and `/mcp/` with the new `X-Seigo-Answered-By: target`. Such an error has `from_target` (`fromTarget`), and its `code`,
    `outcome` and `retryable` are empty. Upgrade the server with the SDKs: an older server does not mark its own error about a run that has failed, and that becomes a plain `SeigoError` too.
28. **The log of `seigo serve` has another form.** Each record is one line with `time`, `level` and `msg`, or JSON with `--log-format json`. A program that reads
    lines with `seigo: ` needs a change. See [logs](docs/operations.md#logs).
29. **More failures of the store stop an operation** that went on before: the move of leases, quarantines and memory from an old version, the record of where a run came
    from, and `sagas.json` if it cannot be read. `/v1/health?deep=1`, `/v1/runs` and `/v1/quarantine` answer with an error where they said 0 or nothing.
30. **A fence token of the old form with a resource that is not UTF-8 is refused.** The present form cannot write such a name.
31. **A PostgreSQL server that runs with `fsync=off` is refused.** For a test database there is `seigo serve --unsafe-allow-fsync-off`, or
    `SEIGO_UNSAFE_ALLOW_FSYNC_OFF=1` for every command. Failover to an asynchronous replica still breaks the write guarantee. See
    [PostgreSQL](docs/operations.md#postgresql).
32. **A server opens up to 48 connections to PostgreSQL**, 12 of them for operators only. It opened 4, or as many as the machine has processors. Check `max_connections`.
    `pool_max_conns` in the DSN still sets the first number. A statement may take 30 seconds and wait 10 for a lock, unless the role or the database says something else.
33. **A success that Seigo could not record reaches the caller.** It was a `500` or a `409`. Now it is the answer of the target with `X-Seigo-Settlement-Warning:
    not_recorded`. The effect took place, so do not send it under another key.
34. **A call whose server crashed before it was sent ends as `FAILED`**, and no longer as `UNCERTAIN`. Send it again under a new key.
35. **`seigo serve --anchor-file` does not start if the database is behind the anchor log.** After a restore that you want, begin a new file with
    `seigo anchor publish --new-log`. See [restore](docs/operations.md#restore).
36. **An answer that is no text is base64 in the API**, and `target_output_encoding` says so.
37. **A write needs a key of its own, or a declared `effect_identity`.** Without either it is refused with `428` and the code `intent_key_required`, and nothing
    is sent. Seigo made the key from the call before, so a second refund that was meant looked like a repeat of the first. The key is in `X-Seigo-Key` or
    `Idempotency-Key`, for MCP also in `_meta["io.seigo/intent-key"]`, and in `seigo run --key`. For harnesses that send no key, name the parameters in
    `effect_identity`. `seigo config check` and `seigo serve` name the targets where neither is set up. Runs that an older version left open are still found.
    See [which write is which](docs/config-v2.md#which-write-is-which).
38. **An equal call without a key gets `409 duplicate_call`**, with `duplicate_of`, and no longer the old answer with a `200`. This lasts for the
    `effect_identity_window`, 24 hours by default. After it an equal call is a new intent and is sent. `seigo run` ends with exit code 5 for a duplicate.
    A call with the same key gets the old answer as before, now with `X-Seigo-Duplicate-Of`, or `_meta["io.seigo/duplicate_of"]` for MCP.
    `io.seigo/occurrence` needs an `effect_identity` now, and occurrence 2 waits for an operator. A harness that repeats on purpose sends a new key instead.
39. **An error of a target leaves the run `UNCERTAIN`** and not `FAILED`: `isError`, a JSON-RPC error, and every `4xx`. A server that failed halfway answers
    the same way. If yours changes nothing when it answers with an error, set `atomic_errors: true` on the target, or `tool_atomic_errors` for single tools.
40. **`effect: idempotent` on an MCP target needs `mcp_idempotency`**, and `seigo.yaml` is refused without it. An MCP server does not see the
    `Idempotency-Key` header, so Seigo puts the key into the call, where `key` says. Check the server with `seigo target verify-idempotency` first.
    A target that is a plain HTTP API and no MCP server says `allow_tools: []`.
41. **An `http` probe needs `json_field` and `json_equals`**, and `seigo.yaml` is refused without them. A `200` alone proves nothing. A `404` means absent
    only if `absent_status` names it.
42. **`seigo reconcile` and `POST /v1/runs/{id}/reconcile` do not settle a run that has changed** since it was read. The route answers `409 run_changed`.
    With `--generation`, or `dispatch_generation` and `updated_at` in the body, the decision is about the attempt that you looked at.
43. **`/v1/health` says `degraded` when the disk of the state directory has less than 1 GiB free**, still with a `200`. With SQLite and less than 128 MiB it is
    a `503`. A load balancer then takes the server away before writes fail. Set another limit with `seigo serve --min-free-disk-mib`, or 0 for none. See
    [operations](docs/operations.md#disk-space).
44. **`seigo reconcile` without `--disposition` or `--reason` ends with exit code 2**, as other wrong usage does, and no longer with 1. `status`, `list`, `changes` and `reconcile`
    refuse arguments that they do not take. They ignored them before.
45. **A seed of `make sim` gives other schedules than before.** Each schedule has random numbers of its own now, so that one can run without the others.

### Fixed

- An alert to `--webhook` that was not delivered left no trace. Each failure is logged and counted now, as are those of notifications, callbacks and the
  anchor. A redirect counts as a failure, because the body would be lost.
- A decision of an operator could settle a newer attempt than the one that they had looked at.
- The policy cut `\v`, `\f` and Unicode spaces around a body, which JSON does not allow and a target does not cut. Such a JSON body is refused now, and in a form
  the rules see the character.
- An error to the second attempt of an `idempotent` call ended the run as `FAILED`, although the first attempt may have taken effect. It stays `UNCERTAIN` now.
- An `idempotent` tool was called again on MCP although its server never got the key, so the effect could happen twice.
- On PostgreSQL, an answer with a NUL byte or with bytes that are not UTF-8, such as a PDF, could not be stored. The effect had taken place, and the caller got an
  error. Such answers are stored in base64 now, on both databases, and a repeated call gets the same bytes.
- The outcome of a call was written with one try of 5 seconds. There are more tries now, for up to 15 seconds.
- A success that arrived after the claim was lost was thrown away. It settles the run now, if nobody sent the call again.
- Claims ended by the clock of each server. A server whose clock was fast could take the call of another one for dead. On PostgreSQL only the clock
  of the database counts now.
- An error while a claim was renewed was ignored, so a call could go on after its claim had ended. It is cut off now when the last expiry
  passes without a renewal. The claim is also renewed between the claim and the call, and checked in the transaction right before the call is sent.
- With SQLite, a process in another container was taken for dead, because its process number was not known here. Only the end of its claim counts now.
- A clock that went back could make a key look younger than it is, and allow a retry after the target had forgotten the key. Such a retry is refused.
- Calls of agents could use all connections to PostgreSQL, and an operator could not stop them. Operators have connections of their own.
- With SQLite, a write waited for the one before it without any limit. It ends with its request now.
- `synchronous_commit` could be off through a setting of the role or the database. Each connection sets it to on.
- An answer `409` of a worker effect said "settled without this worker" when it was only the claim that had ended.
- A revocation or a call count of a lease could be lost in the move from version 0.7, if the database failed in the middle. A quarantine that was lifted could
  come back in the same way.
- A call could be sent although its place in the quarantine graph was not stored. A later quarantine of its parent then missed it.
- Locks, lease charges and epoch records that could not be written after a call left no trace. The log names the run now.
- Amounts in policies, rules and leases were compared as `float64`. `0.1 + 0.2` was more than `0.3`, and above 2^53 two different amounts could be equal.
  They are exact decimals now, also in the thresholds of `mcp_tool` rules. A rule from before keeps the threshold that was stored: if it had more than about
  16 digits, make it again. A bare number from 2^53 on that a `float64` does not hold is still refused in a call by canonical JSON. Send it as a text.
- The policy judged the input of a worker effect after its fractions were rounded to a `float64`.
- The jitter of the simulated clock overflowed for a spread above 2^62 ns.
- `GET /v1/runs/{id}/proof?merkle=…&verify=true` and `seigo verify --merkle` checked the Merkle roots with the key inside the proof. They use the
  keys of the server and of the caller now. A run with events of two keys verifies there as well.
- On PostgreSQL, two calls that brought the same new key at the same moment could get a `500` for one of them. Both get the one run now. Nothing was sent
  twice before.
- A client that lost its connection right when its run was claimed could leave the run UNCERTAIN although nothing was sent. Before the claim the
  run goes to `RETRYABLE_CONFLICT` now, and from the claim on the call is sent and recorded.
- `/v1/events` on PostgreSQL skipped events of a transaction that got its numbers early and committed late.
- A leader that was stopped for longer than its lease could go on with its sweep when it woke up, beside its successor.
- A server with a fast clock forgot a used DPoP proof while another server still accepted it.
- After a restore, a clock that was behind could give an authority incarnation the number of a forgotten one. Its spent leases then worked again.
- A verifier passed files that it was started with, such as those of a supervisor, on to candidates.
- On macOS an acknowledged commit could be lost with the power, because SQLite did not ask the drive to write its cache.
- SQLite settings such as `synchronous` and `foreign_keys` were set on the first connection only. If the driver opened another one, that had the defaults.
- After a failed sync of the database, Seigo went on. The next sync can succeed without the pages that were lost. The store refuses all work now,
  and `seigo serve` stops with exit code 1.
- The entry of a new state directory was not synced, so a power loss right after the first start could take the signing key with it.
- A step of a shadow session wrote its whole history again, and a list read the sessions of all tenants. With 10,000 events a step took 95 ms
  in SQLite, and takes 5 ms now however long the history is.
- A call of a saga step could be sent while the saga was being undone: the check of the open runs and the change of the saga
  were two transactions. A claim refuses such a call now (`saga_undone`).
- A crash between the reservation of a lease and the claim cost the lease a call. A retry of the same dispatch pays once.
- `seigo proxy` did not renew the lock of a call that took long. It does now, and is cut off when it loses the lock.
- `seigo proxy` and `seigo run` reported a call that succeeded as an error when its lock could not be committed. The success
  is reported now, and the run gets the event `fencing_warning`. `seigo run` prints a warning.
- The error for a key that belongs to somebody else named that run. Keys name their principal, so only a run from an old version
  could be named.
- A second `seigo proxy` on the same store took a call that the first had in flight for crashed, and marked it UNCERTAIN. It
  waits for the end of the lease now, unless the owner's process is dead on the same machine.
- A server that stopped closed its store after 3 seconds, although calls were in flight. Their outcomes were lost,
  and an event stream always used up the 3 seconds.
- A downstream MCP server that did not read its input held the session of `seigo proxy` for ever, and so did an idle client
  after a signal.
- A command that had left a process behind with its output open was not ended by its timeout.
- **The help and the documents name the harnesses that `seigo connect` takes**: `mcp-http` and `generic`. They named `mcp` and `http`, which it refuses.
- **The file `LICENSE` has the official text of Apache-2.0.** `LICENSE-APACHE` had reworded clauses, so GitHub named no license. Seigo is still under Apache-2.0 or MIT, at your option. The MIT
  license is in `docs/LICENSE-MIT`.

### Changed

- Canonical JSON has one implementation, `internal/canonjson`. Not a byte of its output changed. Signed events, receipts and leases keep the form from before RFC 8785,
  because their signatures cover it. No other package may use that form.
- `seigo --help` shows six commands: `init`, `up`, `connect`, `approve` (with `deny` and `changes`), `verify` and `shadow`. The others are in
  `seigo admin --help`. Every command from before still works under its old name.
- `seigo proxy` and `seigo wrap` are kept for older setups, and say so on stderr. `seigo connect --stdio` with `seigo serve` is the way to connect
  an agent that speaks stdio.
- The README and the security model say for each path how often a write can reach its target, and what each check models and assumes.
- The README is shorter. Its details are in [Shadow Production](docs/shadow-production.md), [benchmarks](docs/benchmarks.md),
  [the roadmap](docs/roadmap.md), [the security model](docs/security-model.md) and [operations](docs/operations.md).
- Counts of runs and rate limits read no list and no `COUNT(*)`. The circuit breaker takes a lock for each scope that it limits, in
  one order, in place of one lock for all tenants. A call over its rate limit is refused without a lock.
- All event streams of a server share one reader of the database.
- Locks and fences on PostgreSQL end by the clock of the database. In memory they use the monotonic clock.
- The `unshare` profile starts its namespaces itself and gives each command a root directory of its own (`pivot_root`), a filter for
  system calls and a cgroup. `--allow-files-exposed` and `--allow-sockets-exposed` have no effect any more.

### Added

- **[seigo-once](packages/once/README.md), a package for Node.js without a server.** `once(db, { key, do, find })` commits the intent to one table in your own PostgreSQL, sends the
  write, and gives each repeat the saved result. After a crash or a lost answer it asks `find` and does not send again. `listUnknown` and `settleUnknown` are for what `find` cannot tell.
  It is not on npm yet. A [demo](examples/seigo-once-demo.mjs) loses the answer of a mail API, and shows two mails without the package and one with it.
- **[An index of the advanced features](docs/advanced.md)**, such as Shadow Production, witnesses and adapters. The README starts with `seigo-once` and has the gateway second.
- **[SKILL.md](SKILL.md) for coding agents.** It has the commands to install Seigo, describe a target, send a write with a key, verify its record offline and settle an unknown
  outcome with a probe. A test runs every block of it with the real program.
- **`--json` on every everyday command.** The answer is one JSON value, also for an error, with a stable `code` and often a `next_action`. No command asks a question with `--json` or without a
  terminal. See [output for programs](docs/cli.md#output-for-programs).
- **A failure of the simulation comes with the smallest schedule that still fails.** `seigo-sim` takes out steps and faults, and prints one command that replays the rest. Failing tests of
  `internal/sim` print the same. New flags are `--replay`, `--schedule`, `--mutant`, `--multi-agent` and `--heal`.
- **`make check-fast`** runs `gofmt`, a build, and `go vet` and the fast tests of the packages that you changed. `make race` stays the gate for a merge.
- **Old runs can leave the store.** `seigo anchor export` writes runs that are over into signed epoch bundles, which `seigo verify` checks offline, and
  `seigo anchor prune` deletes them after it has checked the bundle against the anchor log. Open runs, leases and every window of `seigo.yaml` are respected, and the key of a
  pruned run stays used for good: `409 run_pruned`. See [move old runs to bundles](docs/operations.md#move-old-runs-to-bundles).
- Metrics for the age of the oldest unknown outcome, for alerts that failed or were dropped, and for the free disk space.
- The simulation has targets that apply a write and then fail in eleven ways, and probes that say the opposite of the truth. A test kills the real program in
  the middle of a call, on both databases. See evidence §2.43.
- **`GET /metrics`** in OpenMetrics 1.0: latency of the gate, runs by outcome, open unknown outcomes, audit gaps, calls that wait for a lock, lost dispatch leases and
  probes. It always needs a token, of an operator or the one in `SEIGO_METRICS_TOKEN`, which opens nothing else. See [metrics](docs/operations.md#metrics).
- **Structured logs** (`seigo serve --log-format json`). A filter takes tokens, passwords and the secrets of the server out of each record.
- **W3C Trace Context.** The trace ID of a caller is in the signed events of the admission and the dispatch. A target gets `traceparent` and `tracestate` if it has
  `trace_context: true`. See [traces](docs/operations.md#traces).
- `code`, `outcome` and `retryable` on the errors of the Python and TypeScript SDKs, and `Outcome` and `Retryable` in Go. `protocol/vectors/problems.json` has answers of
  a server with what a client has to make of them.
- A fuzz target for each parser of input that Seigo wrote itself (`make fuzz`), and a workflow for a run of all mutants, which is started by hand.
- **Handlers for targets that check `X-Seigo-Fence-Token`**, in Go (`seigo.RequireFence`), Python (`FenceMiddleware`) and TypeScript (`requireFence`), without
  dependencies. They refuse a write that arrives after a newer one, in the transaction of the write. See
  [how a target checks the token](docs/provider-contracts.md#how-a-target-checks-the-fence-token).
- **`effect_identity`** on targets, tools, routes and actions names the parameters that say what a call does, such as `customer_id` and `invoice_id`. A call with a new
  key and the same values as a recent one waits for an operator. See [the same effect under another key](docs/config-v2.md#the-same-effect-under-another-key).
- **`currency` in a policy** (ISO 4217), and in the `stripe` template. A call in another currency, or that names none, is refused.
- **Totals on leases**: `max_total_amount` with a `currency`, and `max_total_tokens`. All calls of a lease and of its children share them, on all servers.
  See [RFC-003](docs/rfcs/RFC-003-capabilities-and-zero-secret-broker.md#47-totals-and-currency).
- **Effects that Seigo does not send** (`/v1/effects/prepare`, `claim`, `settle` and `reconcile`): a program of yours carries out a SQL statement, an RPC or
  another write under a claim that is good once. A target needs `worker: true`, or `designate: { worker: … }`. See [the effects API](docs/effects-api.md).
- **`Do(key, fn, probe)`** in Go (`sdk/go`), Python and TypeScript makes these calls. After a crash it asks the probe, and does not repeat the write blindly.
- **Custom shadow surfaces**: a build of your own can register a database that is neither PostgreSQL nor SQLite, with `driver: surface`. See
  [a database of another kind](docs/shadow-databases.md#a-database-of-another-kind).
- **Masking of shadow copies**: `masking` replaces columns with `null`, `redact`, `hash`, `email` or a constant in each SQLite or PostgreSQL copy, before the
  agent or a verification gets it. If that fails, there is no copy. With `sensitive: true` or `sensitive_tables`, Seigo refuses to make a copy until each
  column of what is labeled has an entry. The witness lists what was masked. See [hide sensitive columns](docs/shadow-databases.md#hide-sensitive-columns).
- **`isolation_mode: managed_postgres`** for shadow copies on Amazon RDS and Azure Database for PostgreSQL, where you cannot close every database to `PUBLIC`.
  The boundary is weaker, and Seigo never chooses it itself. See [what it checks](docs/shadow-databases.md#a-managed-postgresql-server).
- The signed event `outcome_claimed` records what a caller saw at a target. Seigo's own probes have other events.
- `seigo serve --rotate-incarnation` ends all leases, approval tokens and callback registrations at this start.
- `fence_token_header` on a target.
- `Retry-After` of a target reaches the agent, over HTTP and MCP, with `retry_after_ms` in the body.
- `seigo start` is another name of `seigo up`. The first `seigo up` makes a token for the agent and one for the operator, if `seigo.yaml` names nobody. They are
  in a file that only you can read, and are not printed.
- `seigo verify` checks execution receipts, anchor logs and probe packs too.
- **The signing key can be encrypted** (`seigo key encrypt`, `SEIGO_KEY_PASSPHRASE_FILE`), or stay in a KMS behind a program of yours
  (`SEIGO_SIGNER_COMMAND`). See [signing keys and anchors](docs/keys-and-anchors.md).
- **`seigo key rotate` changes the key**, and `keys.json` has the history of all keys by version. `seigo verify --key-history` takes it. A crash in the middle
  of a change can be completed.
- **`seigo key compromised` marks a stolen key.** What it signed counts only if it is older than the theft and in an anchored epoch from before it.
- **The signed Merkle roots of the log can be kept outside of the server**: `seigo serve --anchor-file` and `--anchor-url`, and `seigo anchor
  publish`, `prove` and `check`. `seigo verify --anchor` finds a run or a witness that was rewritten with the server's own key, without a server.
- **TLS connections have the hybrid key exchange `X25519MLKEM768`** if the client offers it.
- Interfaces for a build of your own: `proof.Signer`, `proof.Verifier`, `server.Authenticator`, `store.AuditSink`, `store.Replicator` and
  `notify.Anchor`. With Go 1.27, `proof` also has the composite signature `ed25519+ml-dsa-65` of RFC 10073. `seigo serve` does not sign with it.
- **Probe packs** (`seigo.probe-pack.v0`): a YAML file without code that tells Seigo how to ask an API about a run, and what proves that the write landed or
  did not. `seigo probe verify` tries the pack on a server on this machine that lies in twelve ways, and signs it only if no lie settles a run. The driver `pack`
  takes only signed packs. See [probe packs](docs/probe-packs.md).
- **Mod proofs** (`seigo.mod-proof.v1`): the witness of a promotion names the patch, what it added to production, and the tests that the candidate could not
  change. The format of the witness is as before. `seigo witness verify --mod-proof` checks it offline. See [mod proofs](docs/witness-v1.md#mod-proofs).
- The simulation can spoil the answers to probes in twelve ways. See evidence §2.34.
- **Callers hear when a run goes on.** `GET /v1/runs/{id}/wait` answers as soon as the run has settled, at most 55 seconds later. On PostgreSQL every
  server hears of a change at once, whichever server made it. See [operations](docs/operations.md#wait-for-a-run).
- **Signed callbacks.** A call names a URL in `X-Seigo-Callback-URL`, and Seigo calls it when the run leaves an approval or an unknown outcome. The
  operator lists the URLs in `callback_allowlist`; without it the header is refused. The callback commits together with the change of the run, has the same
  `X-Seigo-Idempotency-Key` each time, and goes to public addresses only. After a new authority incarnation, callers register again.
- `overload.wait_slots`, how many requests may wait at once.
- `CallbackNeverMutatesEffect` in `spec/SeigoKernel.tla`: a callback changes no run and sends no call, however often it is repeated.
- **Runs can be found by attributes that you declare.** `search_attributes` in `seigo.yaml` names up to 16 of them with a type, and a call sets
  them with `X-Seigo-Attr-<name>`. A name that is not declared, or a bad value, gets a 400 before there is a run. The run and its attributes commit together.
  See [seigo.yaml version 2](docs/config-v2.md#search-attributes).
- `GET /v1/runs` filters by state, action, principal, target and attributes, and has pages: `next_cursor` and `cursor`. New runs do not
  move the pages. See [operations](docs/operations.md#find-runs).
- `search_attributes` in the answers of `GET /v1/runs` and `GET /v1/runs/{id}`, and in `seigo status`.
- **Calls for a locked resource can wait in line.** `concurrency_mode: fifo` serves them in the order in which they came. Without it
  nothing changes: such a call gets its `409` at once. A line has limits for its length, for one tenant and for the wait, and CoDel (RFC 8289)
  cuts it when it no longer gets shorter. Whoever is turned away gets `503 seigo_overloaded` with `Retry-After`, before there is a run.
  See [operations](docs/operations.md#waiting-for-a-lock).
- A call that needs two locks takes them in the order of their keys, in both modes. Two such calls cannot wait for each other.
- `resource_queue` in `/v1/health?deep=1`: how many calls wait for a lock, and how many were turned away.
- `FifoSpec` in `SeigoMultiAgent.tla`: lines, two locks for each call, and locks that end. See evidence §2.31.
- **Three limits in place of one timeout**, on targets and actions: `attempt_timeout` (the new name of `timeout`), `heartbeat_timeout` and
  `total_deadline`. Without the last two nothing changes. None of them allows a second call. See
  [operations](docs/operations.md#timeouts-heartbeats-and-deadlines).
- `POST /v1/runs/{id}/heartbeat`, for a worker that has a `heartbeat_timeout`. A stale generation gets `409 lease_lost`.
- `ApprovalDeadlineExpire`, `LeaseRunsOut`, `ClaimUnused` and `LateSuccess` in `SeigoKernel.tla`. A lease can end at any time, which stands for clocks that differ and
  processes that pause. The safety invariants no longer need the assumption that a lease outlives its request.
- The simulation has a wireless network, whose late deliveries have a heavy tail. See evidence §2.30.
- **An external verifier signs the history of each shadow session** that it verifies, and refuses one that does not extend what it saw
  before. See [remote workers](docs/remote-worker-profile.md#one-history-of-a-session).
- `proof.MerkleTree`, `proof.ConsistencyProof` and `proof.EpochHead`: a root that grows with its log, and proofs that a longer log only adds (RFC 6962).
- `--sandbox-profile seatbelt` for macOS, and `verifier check-sandbox` names the barriers that a machine has.
- **A dispatch claim can be used once.** Whoever claims a run gets a claim that only the store's transaction can make. It is
  used up in memory and in the database, right before the call is sent, and holds for one operation, input, owner,
  generation and incarnation. A call without a good claim is not sent: `dispatch_claim_refused`.
  An approval is such a permit as well.
- `seigo serve --drain-timeout`. While a server stops, new requests get a 503 with `Retry-After`. A second signal ends it at once.
- A test holds the layers of the packages. `policy` and `rules` link no network, processes, store or configuration.
- `internal/effectkernel`, the one way from a request to its effect. Each state of a run commits together with its signed event.
- `spec/SeigoSaga.tla`, and liveness: every run ends if somebody looks at the ones that no probe can settle. `SeigoKernel.tla` has
  late compensation, probes that see an effect too late or say nothing, and targets that forget a key.
- Tests compare every change of a run in the database with a step of the TLA+ model, also for several servers on PostgreSQL and for a
  connection that ends right after a commit. See evidence §2.27.
- `overload` in the configuration: a budget for the bodies in memory and slots for each kind of work, with separate ones for operators.
  `/v1/health?deep=1` shows them as `load`, and `store_wait_ms`.
- `keep_alive_reads` on a target: the reads that may share connections. All other requests keep a connection of their own.
- `appa_label_budget_bits`, `appa_exit_quantum`, and `labels` in a budget grant. See [RFC-004](docs/rfcs/RFC-004-ifc-and-airlock-taint-tracking.md).
- Benchmarks of latency at a fixed rate, of allocations and of long shadow histories, on both databases.
- 976 mutants at that point. See evidence §2.26 to §2.33 for tests and gaps.

## 1.5.1

**Check these before you upgrade:**

1. **An absent write is not sent again on its own.** After a probe that finds no write, Seigo used to repeat it once. For an
   effect that is unspecified or `compensatable` only time says that the first request cannot still arrive, so the
   run now stays UNCERTAIN for a person. Set `allow_timed_absent_retry: true` on the action or target to have the
   retry back. Nothing changes for `idempotent` and `pivot`. See [provider contracts](docs/provider-contracts.md).
2. **There is no way back without a backup.** This version, and those after it, refuse a database that a later version has migrated.
3. **Upgrade all servers that share a database together.** New leases have version 3, which older servers refuse. Leases
   and revocation lists that older versions signed stay valid.
4. **A pivot always holds the lock of its operation**, also when the caller names a resource key, which is a second
   lock then. The fence token that the target gets names the operation, as `effect:<operation>`. Callers cannot use keys
   that begin with `effect:`.
5. **A number from 2^53 on must be exact in every spelling.** `9007199254740993.0` and `9007199254740993e0` are refused, like
   `9007199254740993` before.
6. **`X-Seigo-Protocol` is checked.** Another version than `seigo.wire.v1` gets `400 unsupported_protocol`.
7. **An answer with status 500 has a reference instead of the reason**, and is `application/problem+json`. The
   `error` is `seigo_internal_error`, unless it had a code of its own. The server's log has the reason under that reference.
8. **The server does not start beside a `signing.pub` of another key**, or beside one whose private key is missing.

### Fixed

- A probe that began before the first request had run out of time counted as proof that the write is absent.
- Two callers with different resource keys could send the same pivot at the same time.
- A session could read an answer from its cache that was older than its own write.
- `VerifyEventInclusion` accepted the epoch root of another run. It takes the run now.
- A lease whose ancestor is missing from the store was charged without the budget and the revocation of that ancestor.
- 21 places dropped the error of a signed event that could not be written. Such a gap is now reported on standard error
  and counted as `audit_gaps` in `/v1/health?deep=1`.
- A crash could leave a key, checkpoint or state file half written.
- All the output of a shell action or a command probe was kept in memory.
- A probe on demand answered 409 with the text of an internal error. That is a 500 now, without the text.
- A lease that was refused for a missing ancestor left a row in the store.

### Added

- 15 more mutants (710 in total), and the fuzz target `FuzzNumbersDoNotCollide`. See evidence §2.25 for tests and gaps.

## 1.5.0

**Before you upgrade:** rules of the kind `api` that stewards made so far held in shadow sessions only. They now also
refuse live calls of the tenant through `/proxy` and `/mcp`. List them with `seigo shadow rules --app <app>`. To
try one on live traffic first, set `seigo shadow rule-mode --mode observe <rule>` right after the upgrade, or
retire it before. In the mode `observe` a rule does not stop shadow sessions either.

**Seigo now refuses where it used to assume.** Check these before you upgrade:

1. **A write that no policy rule matches is refused.** Before, it was sent. Set `policy.default` to `deny`,
   `require_approval` or `allow` for each target and action. `require_approval: true` stays as it is and needs no default.
   `seigo serve` names what does not say. In a version 2 file, `require_approval: false` now needs `policy.default` beside it. This
   also holds for calls of shadow promotions, for actions of `seigo run`, and for `seigo proxy` and
   `seigo wrap`, which take `--policy-default` for what `seigo.yaml` does not say.
2. **`seigo serve` needs an agent token and an operator token**, also with client certificates, and refuses two that are the
   same, a name with both roles, and blank ones. `--allow-insecure-no-auth` was removed: use tokens, or
   `--insecure-local-dev` on a loopback IP address.
3. **An address that is not a loopback IP address needs TLS**, or `--trust-upstream-tls` behind a proxy that ends it.
   `localhost` does not count: write `127.0.0.1`.
4. **`VAULT_ADDR` must be `https://`.** For a dev server on a loopback IP address set `SEIGO_VAULT_LOOPBACK_HTTP=1`.
5. **`scripts/install.sh` needs the GitHub CLI**, or `--allow-unverified`. Older releases have no attestation.

### Added

- **`policy.default`** in version 1 and 2 files. An approval no longer sends what the policy refuses by then, and a refused call uses
  no rate limit. See [the table](docs/config-v2.md#writes-that-no-rule-matches).
- **TLS without client certificates**: `--tls-cert` and `--tls-key` alone.
- Startup warnings: secrets in flags (by name), agents that may share the server's OS user (`--agent-uid`), plain
  HTTP behind a proxy, and missing defaults.
- **Build attestations** for the binaries and `SHA256SUMS`, checked by `scripts/install.sh`, and [SECURITY.md](SECURITY.md).
- The Python and TypeScript clients take a `token`.
- Fuzz targets for canonical JSON, policy decisions and the witness verifier, and 25 more mutants. See evidence §2.24.
- **Rules hold on live traffic.** What a steward learned from an intervention is asked for each call to `/proxy`
  and `/mcp` and in the stdio proxy: on arrival, at approval and right before dispatch. A rule can only
  refuse, and holds until a steward retires it, also when its app leaves `seigo.yaml`. A promotion obeys the call rules of
  every app of the tenant. See [docs/shadow-rules.md](docs/shadow-rules.md).
- **`observe` and `enforce`.** A rule can first count what it would refuse. Only stewards change the mode.
- **Rules for MCP tools.** The kind `mcp_tool` looks at target, tool and arguments. Arguments that are missing or cannot be
  read count as forbidden.
- **How well rules do.** Each rule has its origin and counts what it blocked, what it observed and what a steward
  called wrong. `seigo shadow rule-summary` adds the interventions per 100 promotions.
- **`verifier_test_paths`.** A candidate that changes, deletes or links the tests that judge it is rejected, and the
  files are read-only while the verification command runs, also on an external verifier. An external
  verifier needs this version, or it refuses the order. A path that names nothing in the target branch fails the
  verification. List files that are meant to be missing, such as `unittest.py`, under `verifier_absent_test_paths`.
- `seigo config explain` shows the shadow apps and their protected tests.
- Error codes `rule_denied`, `rules_unavailable` and `rules_unavailable_at_dispatch`.
- 39 more mutants (670 at that point). See evidence §2.23 for tests and gaps.

### Fixed

- A retry could rewrite from which run and agent a run came, and so escape a later quarantine. The first record stays.
- An airlock state file that cannot be read is an error. It was ignored, and its quarantines with it.
- A failing random source in shadow sessions is an error, not a panic.
- `seigo-inspect` in `docker compose` could not be reached. It is now, on `127.0.0.1` of the host only.

### Changed

- [PLAYBOOK.md](PLAYBOOK.md) keeps the operator's token away from the agent. The operator runs the server under another OS user.
- The README says which surfaces are hardened and which are experimental, and that crash safety is not about power loss.
- Every call through `/proxy`, `/mcp` and the stdio proxy reads the rules of its tenant from the store. If that fails, the
  call is refused with `rules_unavailable`, reads included.
- Migration v14 adds the mode and the counters of rules. Existing rules keep refusing. Upgrade all servers
  that share a database together: an older one does not ask the rules on live calls, and enforces observed ones.

## 1.4.0

### Added

- **Copy-on-write copies of PostgreSQL in shadow sessions.** `database.branch.provider` selects `dump`
  (the default, as before), `pg_template` or `neon`. `pg_template` copies a golden template with
  `STRATEGY FILE_COPY` by cloning files, which needs PostgreSQL 18 (or `file_copy_method: copy`). `neon` makes a branch with Neon's
  API for each copy. See [how the copies are made](docs/shadow-databases.md#how-the-copies-are-made).
- `seigo shadow refresh-template --app <app>` makes the golden template from production.
- `database.skip_unchanged: true` makes no copy for a candidate without any sign of database work.
  Report, witness and event say so.
- **What a migration did.** Verifications on PostgreSQL record locks, table rewrites and row counts. `seigo show`
  and Studio show them. They decide nothing.
- 39 more mutants (631 in total). See evidence §2.22 for tests and gaps.

### Changed

- A session that starts with a `git push` gets its first copy of the database when it is verified, not
  when it is pushed. Nobody could use that copy before.
- Cleaning up checks that the copies are really gone.

## 1.3.0

### Added

- **`seigo up --demo`** shows the whole way in a few seconds, without an account, Docker or
  another program: a retry that is not sent twice, a denial, an approval, a rehearsal that
  catches two bad database changes, a promotion and evidence checked offline. `--keep` leaves
  two changes to decide.
- **One set of commands for changes.** `seigo changes`, `show`, `approve`, `deny` and `verify` work
  on held calls and on shadow sessions. Help has three tiers: the commands that most people
  need, `seigo admin` and `seigo x`. Every earlier command works as before without a tier.
- **`seigo.yaml` version 2** with default-deny grants for agents, templates for Stripe, GitHub,
  databases behind MCP and HTTP APIs, and probes with exactly one driver. It holds no secret. It
  is compiled to version 1, and `seigo config explain` shows the result and every default. See
  [docs/config-v2.md](docs/config-v2.md).
- **`seigo studio`**, a local page to look at changes and decide about them.
- **[PLAYBOOK.md](PLAYBOOK.md)**, steps for a coding agent that sets up Seigo for a project.
- `seigo up` reads tokens and credentials from `~/.config/seigo/env`, which only its owner may read.
  `--init-tokens` makes the tokens.
- Version 1 files may set `agent_targets`, `agent_apps`, `agent_token_env`, `operator_token_env`,
  and `allow_routes` and `allow_tools` on targets. Without them nothing changes.
- `GET /v1/changes`, `GET /v1/changes/{id}` and `POST /v1/runs/{id}/deny`, for operators.
- `seigo approve <session>` shows what was verified and asks at a terminal. `--witness <signature>`
  names the verification instead, here and in `seigo shadow promote`.
- `dsn_env` for the `sql` probe.
- 18 more mutants (592 in total). See evidence §2.21 for tests and gaps.

### Changed

- **Breaking: a promotion must name the verification that the steward looked at.** Send the signature of
  the session's witness in `X-Seigo-Seen-Witness`. Without it the server answers 428
  `witness_required`, and 409 `session_changed` if the session was verified again since. Before,
  a steward could promote a candidate that they had not seen. Scripts that run `seigo shadow
  promote <session>` have to add `--witness`. Continuing a promotion that has started, or asking
  again after it ended, needs no header.
- **Breaking: the default server of `seigo connect` is `http://127.0.0.1:7700`**, where `seigo serve`
  listens. It was `http://127.0.0.1:8787`. If your server listens on 8787, pass `--server
  http://127.0.0.1:8787` or set `SEIGO_SERVER`. `seigo connect` did not read that variable before.
  Configurations that it wrote earlier keep their address.
- `seigo connect` without `--target` takes the only target of `./seigo.yaml`.
- `seigo --help` lists the everyday commands. `seigo help --all` has the others.
- `seigo approve <run-id>` asks the server in `SEIGO_SERVER` about a call that is not held locally.

## 1.2.0

### Added

- **Child scopes have a credential of their own.** `POST /v1/ifc/scopes` returns a
  `child_token`, once. With it a child can call targets, and taint and exit its own scope,
  and nothing else. Its keys, runs and labels are kept apart from its parent's, and it may
  not name a resource, session, saga, lease or intent that the two would share. See
  RFC-004 §2.1.
- **A label ceiling.** `ceiling` in the fork says which labels the child may still
  collect. The parent sees the ceiling and not what the child saw.
- **`ifc_labels`** in `seigo.yaml` registers labels that callers may use.
- **Authority incarnation.** Leases and approval tokens belong to the incarnation that
  issued them, and `seigo serve` begins a new one when it starts and when it takes over
  the leadership from another server. A database that is restored from a backup no longer
  revives spent ones.
- **`seigo serve --authority-checkpoint <file>`** keeps a file outside the database that
  shows when the database was restored. The server then refuses to start without
  `--accept-restored-database`. While the file cannot be written, leases and approval
  tokens are refused. See [operations](docs/operations.md#restore).
- **Sagas see the runs of steps that nobody reported.** A step names its run by
  `operation_key` (`seigo tx step --key`), or by `POST /v1/tx/{id}/steps/{step}/run`
  (`seigo tx attach`). Compensation and repair report `unlinked_steps`, about which Seigo
  knows nothing.
- `accept_orphans` (`--accept-orphans`) allows a repair that undoes what a retained step
  was built on.
- The [security model](docs/security-model.md#the-extension-law) says how extensions
  may act on a decision: they only tighten, a name that a caller chooses never grants
  anything, and `auto_approve_if` is the one rule that loosens.
- 88 more mutants (574 in total). See evidence §2.20 for tests and gaps.

### Changed

- **A restart ends all leases and unused approval tokens.** Issue leases again after each
  start of `seigo serve` and after a failover. Leases from before the upgrade are
  refused.
- **A child scope keeps to its ceiling**, which is its parent's labels and its own
  `labels` unless the fork names more. A harness that reports other labels later has to
  declare them as `ceiling`; without that the report is `403 ifc_label_ceiling` and the
  child is retired. The exit leaves the labels of the ceiling on the parent, also those
  that the child did not meet.
- **Unregistered labels are refused** with `400`. Add your own to `ifc_labels`.
- **Recorded calls carry the target's `output_labels`**, like reads that pass through,
  also when a repeated call or a look at the run shows the answer again. The
  labels stay on the principal for good, and later writes may be blocked. Read what is
  labelled in a child scope if that is a problem.
- **`failed` and `rolled_back` have to wait.** A run is settled as not applied, by an
  operator or a probe, only when its request can no longer arrive: 5 seconds after its
  timeout. Before that the answer is a refusal with `Retry-After`. The same time passes
  before an inverse gets a new key.
- **The order around a `pivot` is enforced.** Steps with an effect before it need a
  `compensate_action`, or `POST /v1/tx/{id}/step` refuses the pivot. The dependencies
  that follow from the order are added to the DAG.
- **A pivot whose run may have had an effect counts as committed**, for compensation and
  for repair, and an open run of any step that would be undone holds both.
- **An unknown error of an inverse leaves the step `COMPENSATION_UNCERTAIN`.** Only an
  error that says that nothing was applied allows another attempt.
- `seigo witness export` refuses a run whose signed events do not show its state. Rows of
  earlier versions can lack the event.
- The error of a resource conflict no longer names the holder, its epoch or the current
  version.
- `GET /v1/memory/retrieve` no longer says how many entries were left out because of
  their labels.

### Fixed

- A state change and its signed event were two writes, so a crash could leave one
  without the other. They are one transaction now.
- One row that could not be read stopped the recovery of everything after it. It is
  skipped and logged once.
- A resolution of a held step that was interrupted left the run settled and the saga
  not. The same request now finishes it, and no other can come between.
- `seigo serve` had two guard kernels, so limits that are kept in memory counted apart.
- The speculation cache took two large integers for one if they are the same as a
  floating-point number.
- `seigo proxy` read the clock of the machine in some places where a test had set
  another one.
- The shrinker of the simulator stopped before a schedule was minimal.

## 1.1.0

The first release after 0.7.1. It has all that is listed here and under 0.9 and 0.8,
which had no release of their own.

### Added

- **Minimal-region saga repair.** `POST /v1/tx/{id}/repair` and `seigo tx
  repair` undo a failed step and its dependents and keep independent branches.
  The plan is signed and stored first; calling it again continues it. Over HTTP
  it needs an operator, and `--allow-shell-actions` if an inverse has to run.
  `plan_only` (`--plan`) shows the plan.
- **Resolving a held step.** `POST /v1/tx/{id}/steps/{step}/resolve` and `seigo
  tx resolve` record whether an inverse with unknown outcome was applied, with a
  reason, as a signed event. The engine run behind it is reconciled with it.
- **`seigo proxy` has the guarantees of the HTTP-MCP route.** The same derived
  keys, a pinned policy and tool definition that are checked before every
  dispatch, and epochs with abandonment and resource frontiers. New flags:
  `--principal`, `--session-id`, `--epoch`, `--branch-id`, `--resource-key`.
- **Sandbox profiles for the verifier.** `seigo verifier serve
  --sandbox-profile docker|podman --sandbox-image <image>` or `unshare`. They
  have no network. A replay, and one PostgreSQL copy, go through a relay of
  the verifier.
  `unshare` (Linux) checks the network namespace from inside before every
  command, and offers `--sandbox-network loopback`. `seigo verifier
  check-sandbox` says what a machine can do.
- **Copies of a verifier are noticed.** Every attestation has a number and names
  the chain before it. Once a verifier and a copy of it have both answered, Seigo
  refuses that incarnation and what it verified.
- **`seigo doctor --verify-first-op`** sends a first operation the whole way
  through a server of its own, or through yours, and checks gate, retry and
  evidence.
- **[Harness recipes](docs/adapters/harness-recipes.md)** for T3 Code, Rex and
  Executor beside Claude Code and Codex: `seigo init --harness <name>
  [--write]`.
- [The security model](docs/security-model.md): who is trusted with what, and
  which checks need the store.
- CI runs the PostgreSQL shadow tests, and the Docker and `unshare` profiles for
  real.
- **A bit ledger for child scopes.** Every `POST /v1/ifc/scopes` is charged to
  its principal, for good. The allowance is `appa_budget_bits` (default 64;
  `seigo serve --appa-default-budget-bits` overrides it).
  Operators add to it, or allow named labels to be declassified, with `POST
  /v1/ifc/budget-grants`. `GET /v1/ifc/budget` shows it. See RFC-004 §2.1.
- A risk classifier's answer is kept as a signed `risk_classified` event.
- `spec/APPALedger.tla`, and saga steps in `spec/SeigoKernel.tla`.
- **Adapters** ([docs/adapters](docs/adapters/README.md)), all outside the
  kernel and without new dependencies:
  - `seigo codemode serve` gates each tool call of a program that a model wrote,
    instead of the program as a whole;
  - workflow engines: step keys and outcome directives for Python
    (`seigo.workflow`), TypeScript (`sdk/ts/src/workflow.mjs`) and Go, with shared
    vectors;
  - `seigo evidence` signs the result of an external test engine, and `evidence:`
    in a shadow app makes promotion require it
    (`POST /v1/shadow/sessions/{id}/evidence`);
  - `seigo inference serve`, opt-in: request priorities for vLLM and SGLang, and
    drafted reads.
- **`seigo example-target`**, a stand-in API and MCP server that moves nothing.
  The `seigo.yaml` that `seigo init` writes points at it, and the README's
  Quickstart runs as it is written.
- **`seigo verify --key <signing.pub>`** (repeatable) checks a proof against keys
  that you trust, also when the signing key changed during the run.
- **Landlock in the `unshare` profile.** Candidates can open only the job's files
  and the system's programs, and not the verifier's key. `--sandbox-read <dir>`
  adds a directory with tools. **Below Landlock ABI 9, which is most kernels, Unix
  sockets stay open**, and one that the worker's user can open can be a way out;
  `seigo verifier check-sandbox` says which ABI there is.
- **[Operations](docs/operations.md):** backup and restore, and changing the
  signing key. Both are run as tests.
- **[A Git remote for agents](docs/git-remote.md).** With `git_remote: true` in a
  shadow app, `seigo serve` offers `/git/<app>.git`. Agents clone, fetch and push with
  their Seigo token and ordinary `git`. A push becomes the candidate of a shadow
  session and moves no branch of production. `seigo shadow create --git-remote` starts
  such a session first.
- **[Execution Witness v1](docs/witness-v1.md)**, a portable signed file about one run
  or promotion. `seigo witness export`, `verify` and `key`; standalone or as an in-toto
  attestation. `tools/execution-witness-verify.mjs` verifies it with nothing but Node.
- **`shadow.limits`**: `max_live_sessions` (128), `max_live_sessions_per_principal` (32)
  and `max_live_sessions_per_tenant`. A session over a limit gets 429 `session_quota`.
- **`seigo approve <run-id>`** approves a call that `seigo proxy` or `seigo wrap`
  holds; the agent's next identical call sends it, once. With `--server <url>` it
  approves on a server. Held stdio calls could not be approved at all. The local
  form asks a person to type the run ID at a terminal, and no flag skips that.
- **Agent feedback.** Every refusal tells the agent one `directive` in a fixed
  sentence. `targets.<name>.agent_feedback.disclosure` (`none`, `class`,
  `rule_id`, `rule_text`) decides what it learns about the rule. Commands for a
  person are in `_meta["io.seigo/operator_hint"]` of an MCP answer and in no REST
  body. See RFC-006 §3.2.1.
- **Occurrences.** `_meta["io.seigo/occurrence"]` in a `tools/call` marks an
  identical call as a new intent, once the one before it is settled.
- **`/proxy` reads forms and query strings.** `application/x-www-form-urlencoded`
  bodies (Stripe v1) are judged by policy and are part of the derived key. A
  parameter with different values in the body and the query string is refused.
  `Stripe-Account` is forwarded and is part of the key.
- **`reconcile.stamp_metadata`** writes the operation key into the metadata of
  the Stripe objects that `/proxy` creates, so that a probe can recognise them.
  No write to a target with the Stripe probe may set or clear these fields.
- **`seigo shadow settle`** (`POST /v1/shadow/sessions/{id}/settle`), for stewards,
  ends a promotion that can neither finish nor be discarded. It changes nothing in
  production, and the signed receipt names what is missing.
- **`CREATE INDEX CONCURRENTLY` and `DROP INDEX CONCURRENTLY`** in shadow changes.
  They run after the transaction without a time limit, and an interrupted build is
  repeated.
- **Prisma, goose, dbmate and sql-migrate files** in `migrations_dir`. See
  [database changes](docs/shadow-databases.md).
- **`lease_resource`** in `guards:` names what a call touches from its own
  parameters, for leases with a `resource_prefix`. See RFC-003 §4.1.
- `{{shadow_id}}` in a `simulate_body` becomes a new ID for each call.
- `seigo doctor` names the targets that every agent token can write to without a
  lease.
- 265 mutants cover the above (486 overlay mutants in total). See evidence §2.12
  to §2.19 for tests and gaps.

### Changed

- **A lease's `resource_prefix` is checked against what the call touches**, not
  against `X-Seigo-Resource-Key`, which the caller chooses. It ends at a boundary:
  `acct/12` no longer holds `acct/123`. A lease whose prefix is a customer or an
  account needs `lease_resource`, or its calls are refused.
- **A promotion changes the database first, then the code**, so new code never runs
  before its columns exist. A lock that does not come within 2 seconds is `409
  database_busy`, and the verdict stays valid.
- **A column or table that is dropped and made again under its name is
  destructive**, and so is a detached partition. Both passed before.
- **An unknown layout of `migrations_dir` fails the verification**: Seigo passed
  over what it did not know. So does a directory that does not exist; add
  `.gitkeep` to an empty one.
- **IDs of simulated calls are refused** in later calls and in SQL.
- **`GET /v1/health` answers `status` and `backend` only.** The version, the counts,
  the integrity check and the secret references are at `?deep=1`, for operators.
  In the SDKs: `health(deep=True)`, `health({ deep: true })`.
- **`--sandbox-profile unshare` refuses to start below Landlock ABI 9**, which is
  most kernels, because candidates can then connect to Unix sockets. Accept it with
  `--allow-sockets-exposed`. It only warned before.
- **Two conflicting witnesses give `CONFLICTING_EVIDENCE`**, a verdict of its own that
  nothing overrides. It was `INCONCLUSIVE` with that reason.
- Schema v12 stores times in one width and adds claims to the webhook outbox. Stop
  every server of an earlier version before the upgrade: it would write the old
  form.
- **Seigo's own answers on `/mcp/<target>` are JSON-RPC.** They were flat JSON,
  which MCP clients dropped. A held call gets `200`, other refusals `200` if the
  client accepts `text/event-stream`; `X-Seigo-Status` has the former status. A
  client that read the flat body has to read `structuredContent.seigo`. `GET` and
  `DELETE` get `405`.
- **A policy refusal no longer tells the rule** (`matched_rule`, `detail`), unless
  the target's disclosure is `rule_text`. The run's record has it.
- **3xx, 408, 409, 425 and 429 from a target are `UNCERTAIN`**, not `FAILED`.
- **`==`, `!=` and `in` do not decide on a list, an object or null.** Such a value
  is refused by a deny rule, held by an approval rule and never approved by itself.
  `{"app": ["Terminal"]}` passed `deny_if: app in [Terminal]`.
- **A target's `timeout` is at most 10 minutes.** `seigo serve` refuses a longer
  one: a caller that hangs up no longer ends the write.
- **A circuit or rate refusal does not end the operation.** The same call can be
  sent again under its key; it was `FAILED` before.
- **Probes say "absent" less often.** Stripe needs the stamp and a complete list,
  GitHub an exact marker in a visible repository, PostgreSQL a primary without an
  older open write. See [provider contracts](docs/provider-contracts.md).
- **Shadow sessions are created and verified in parallel.** They held a lease on their
  scopes from creation on, so sessions of one app waited for each other. Now only
  promotion takes it. An app was limited to 32 sessions; `shadow.limits` replaces that.
- **Digests of shadow records have no fallback.** A value without a canonical JSON form
  is refused; it used to be digested in another encoding. The digest of a database state
  has a new version, so database sessions that were verified before the upgrade
  have to be verified again. Upgrade the server and external verifiers together.
- **A server with tenants refuses principals that have none.** Once
  `principal_tenants` names anyone, every principal has to be in it, operators
  and `global_operators` too. Others get `403 tenant_unbound`; before, they
  were in `default`. `seigo serve` names them when it starts. A server without
  `principal_tenants` works as before.
- **Events have a new schema (`"2"`)**, whose digest starts with a domain, so
  that its signature fits nothing else. Old events still verify. Verifiers and SDKs of
  earlier versions refuse the new ones, so update them together with the server.
- **`max_open_uncertain` counts calls in flight as well**, and holds for calls
  that arrive together. With a limit of 1, calls run one at a time. A call that
  finds no room gets `503 circuit_breaker_open` with `Retry-After`, costs its lease
  no call, and may be sent again under its key. An approved run is not limited.
- **A workflow step fails only when the policy denied it** or its effect failed.
  After any other refusal, such as an expired token or a revoked lease, it waits,
  because an earlier attempt may have had the effect. Alert on the code: waiting
  alone does not end it.
- **`--sandbox-profile unshare` needs Landlock.** On a kernel without it, `seigo
  verifier serve` starts only with `--allow-files-exposed`. With it, tests no
  longer see `/tmp`, `/opt`, `/dev/shm` or most of `/etc`.
- **`seigo serve` refuses the placeholder tokens** of old service templates. The
  templates hold no token now: they read a file that only you can read.
- `VerifyBundleWithKeys` makes every check that `VerifyBundle` makes, and the
  other way round. Both refuse a bundle without a run ID and signatures that are
  not canonical base64.
- **Removed: the authority incarnation fence** (`MinAuthorityIncarnation`,
  `proof.KeyRing`, `VerifyBundleWithKeyRing`). Nothing ever set an incarnation,
  so it protected nothing. A new signing key is what ends old leases, tokens
  and witnesses. (1.2.0 has an incarnation that the server does set.)
- Schema v11 adds indexes. It is applied at the first start, which can take a
  while on a large `runs` table and blocks writes to it.
- **`POST /v1/tx/{id}/compensate` needs `--allow-shell-actions`** when it has an
  inverse to run, like repair. Otherwise it answers `403
  shell_actions_disabled`, changes nothing and names the inverses. `seigo tx
  compensate` on the host works as before.
- **Update Seigo and its verifiers together, and give the verifier a place to
  write.** Attestations have a new schema (v2). A verifier keeps its chain in
  `<key file>.chain` (`--chain-file`); one that lost it has to be enrolled again.
- **Capability leases, resource locks and git fences belong to a tenant**, like
  epochs and sagas. Nothing changes for the `default` tenant. For every other
  tenant, when upgrading:
  - leases issued before can no longer be spent or revoked by it: issue them
    again (a global operator or `default` can still revoke the old ones);
  - versions of its resources start again at 0;
  - git leases it holds during the upgrade cannot be released, and end by
    themselves within five minutes;
  - the target sees the key with its tenant inside `X-Seigo-Fence-Token`.
- **A child scope no longer declassifies.** If the child saw `secret`,
  `secret:*` or `domain:*` data, those labels follow its outcome (a value, a
  refusal, or the end of its time without an exit) into the parent,
  whose egress may then be blocked. To avoid that, fork under a grant that
  names the labels.
- Every refused exit of a child scope is `403 appa_exit_refused` without
  detail. It replaces `appa_exit_nonconforming`, `appa_exit_shape_changed` and,
  on this route, `ifc_scope_inactive`.
- **A lease with `max_amount` refuses calls that state no amount**, or that also
  name it in the query string.
- **A run can back one saga step only**, over all sagas.
- `lease.VerifyOfflineWithRevocations` is removed.
- `X-Seigo-Resource-Key` and the stdio proxy refuse keys that begin with
  `gitfence/` or `server/checkpoint/`: Seigo's own locks.
- `seigo proxy` withholds a `tools/list` answer that it cannot read or record.
- `seigo proxy` stores new runs under the v1 key. Runs under the old key are
  still found.

### Fixed

- Two servers on one PostgreSQL could send a webhook twice. Each row now belongs to
  one sweeper. Delivery is still at least once.
- An expiry within the same second could be compared the wrong way round, because
  times were compared as text of different lengths.
- The maintenance sweep read every run ever made. It reads the open ones, a page
  at a time.
- The clone of a session held the objects of other sessions.
- The password of a database copy was in the log of PostgreSQL.
- `seigo connect --stdio` answers every request with its `id`, also for a refusal, a
  bad token, an unknown target or a server that is gone.
- A recorded event stream was replayed on `/mcp/` with the `id` of the first call.
- A repeated refused call was called "failed", and a repeated held stdio call "in
  flight". Both get the first answer again.
- A caller that disconnects no longer cancels a write that was already sent.
- **Migrations** commit together with their version, and several processes can
  open a new or old database at the same time. A crash could leave one half
  applied, and SQLite ignored every error with "duplicate column" in it.
- `GET /v1/runs` looks for the tenant's own runs. A busy tenant could push those
  of others out of the list.
- SQLite reads no longer wait for the writer.
- A run from before v0.8 under another principal's key no longer blocks a caller
  that happens to send the same call. One from a server without authentication
  still does, because it may be the caller's.
- Retries and approved runs are checked against the resource that the call was
  admitted with. They used the action name, so a lease with a `resource_prefix`
  refused them, and a `pivot` effect took another fence.
- `/v1/events` keeps no list of the runs it has seen, and reads on without a
  pause while it is behind.
- `seigo receipt verify <file> --trusted-key <pem>` works with the flags after
  the file, as documented.
- **`-0` in a child scope's exit** passed as a second spelling of `0` and
  bypassed the 64-bit cap. The cap is now also exact at 2^64.
- Rate windows compared times as text, so a call near the edge of a window
  could be counted wrongly.
- Shadow sessions failed on PostgreSQL 16 with `operator is not unique: text ||
  "char"` as soon as the schema was read.

## 0.9 (released in 1.1.0)

### Added

- **Shadow Production.** An agent rehearses a change on copies of a Git
  repository, a SQLite or PostgreSQL database and external APIs. Seigo verifies
  the combined result and signs a witness; a named steward promotes exactly
  that and gets a signed receipt. Each part is optional, so agents without a
  repository are supported. New: `shadow:` in `seigo.yaml`, `/v1/shadow/*`,
  `seigo shadow`, and a runnable example in `examples/shadow-prod/`. Limits are
  listed in the README and in evidence §2.11.
- `reconcile.Promote` is now reachable from the server, through shadow
  promotions only. Steward authority comes from authentication and `stewards:`;
  promotion requests accept no fields.
- `exclusive: true` on a shadow API target refuses direct writes through
  `/proxy`, `/mcp` (every HTTP method) and the stdio `seigo proxy`. MCP
  discovery and tools declared `read_only` stay available.
- `verify_command` runs an agent's code as the server's user, so it needs
  `seigo serve --allow-local-shadow-verify` and an operator's token. Without
  the flag the server answers `403 local_verify_disabled`.
- `promotion_dsn_env` runs PostgreSQL promotions with a weaker login. A
  shadow app's PostgreSQL URL must name exactly one host.
- `seigo shadow check-receipt` checks that a receipt belongs to the session
  around it and fails for a partial promotion unless `--allow-partial` is given.
- **Replay of recorded traffic.** `replay:` on a shadow app records scrubbed
  read-only HTTP and MCP calls that pass through Seigo, and replays them to the
  candidate during verification. A changed status, a missing field or another
  value blocks promotion. The witness carries `replay_digest`. New:
  `/v1/shadow/traffic`, `/v1/shadow/sessions/{id}/replay`, `seigo shadow
  replay|traffic`.
- **Disengagements and rules.** A steward records why they stepped in and turns
  the record into a rule: an SQL guard, an API guard or a replay fixture. Every
  verification checks all active rules, and the witness carries `rules_digest`,
  so a new rule also stops sessions that were already verified. New:
  `/v1/shadow/disengagements`, `/v1/shadow/rules`, `seigo shadow
  disengage|rule|rules|retire-rule`.
- Migration v10 adds `shadow_traffic`, `shadow_disengagements` and
  `shadow_rules` on SQLite and PostgreSQL.
- **External verifier.** `verifier_url` and `verifier_worker_id` on a shadow app
  send its commands and replays to `seigo verifier serve` on another machine,
  which holds no key or credential of the server. It returns a signed
  attestation bound to its enrollment, the session, the candidate and the
  command. The server signs a witness only if all of that is current, and checks
  the enrollment again at promotion. With a verifier, the server never runs the
  candidate itself, and the author may start `verify`. A job's files are closed
  to other users of the verifier. Workload IDs that begin with `verifier:` are
  reserved. New: `seigo verifier
  keygen|serve|enroll|revoke`.
- **Remote profile.** `seigo doctor --remote` asks a running server
  (`GET /v1/remote-profile`, operators only) whether it is set up for agents that
  nobody watches. See `docs/remote-worker-profile.md`.
- **Risk classifier hook.** `risk_classifier_url` (off by default, loopback only)
  asks a local service about each call that the policy did not deny, in the
  server, the stdio proxy and `seigo run`. It can only make a decision stricter.
  No usable answer means approval, or a denial with
  `risk_classifier_fail_mode: deny`.
- `seigo watch --osc7501` reports the state of runs to the terminal (OSC 7501).
- `examples/computer-use-mcp/`: a computer-use MCP server behind Seigo.
- `BenchmarkDeterministicGate`, with results in the README.
- 128 mutants cover the verification, promotion, steward, replay, rule,
  verifier and classifier checks (221 overlay mutants in total).

### Changed

- A session without code whose app has a replay is verified against the commit
  that `target_ref` names. The witness records it, and promotion answers
  `409 base_moved` if the branch has moved.
- `serve_command` gets `SEIGO_SHADOW_ADDR=127.0.0.1:0` and should write the
  address it got to `SEIGO_SHADOW_ADDR_FILE`. Seigo no longer picks a port that
  another process could take first. A program that does not write the file is
  found with `lsof`; one that cannot use port 0 no longer works.
- A verification command's process group is killed when the command ends, also
  when it succeeds.
- Traffic is recorded in the background, through a bounded queue, and the
  server empties it on shutdown.
- API rules compare paths without regard to ASCII case, percent-encoding and
  `;matrix` parameters, and read predicates from the query as well as the body.
- HTTP-MCP `tools/call` without a tool name is refused with 400.
- `reconcile.Promote` compares declared scopes with the change that lands (base
  to merged tree) instead of base to candidate branch. A candidate that is
  behind its base is no longer blamed for the base's newer commits.
- A Go file's scope is reported when anything outside its tracked symbols
  changed (`init`, build tags, the file mode, `iota` groups, initialization order, a new or
  deleted file), even if a symbol changed too. Declared scopes that name only
  symbols may now be refused. A Git object that cannot be read is an error.

## 0.8 (released in 1.1.0)

### Behaviour changes (may require configuration)

- **Tenancy is bound to authentication.** The tenant is no longer read from
  `X-Seigo-Tenant-Id`. Map principals (token labels or namespaced mTLS/DPoP
  workload IDs) to tenants with `principal_tenants:` in `seigo.yaml`;
  unlisted principals are in `default`. The header is now only an assertion:
  if present and different from the bound tenant, or repeated, the request is
  refused with `403` and problem type
  `https://seigo.dev/problems/tenant-mismatch`. With no authentication
  configured (local development) every request is in `default` and a
  non-default header is refused. Previously a caller could pick another
  tenant per request, which gave a fresh idempotency and business-intent
  scope for the same operation.
- **Shell actions over HTTP are off by default.** `POST /v1/runs/{id}/approve`
  and `POST /v1/runs/{id}/probe` on a configured shell (CLI) action now return
  `403` (`https://seigo.dev/problems/shell-actions-disabled`) unless
  `seigo serve --allow-shell-actions` is passed. When it is, the server prints
  a loud startup warning. Shell actions are **not sandboxed**: they run as the
  server's OS user, can read anything that user can (including file-provider
  secrets) and give no credential isolation. Local `seigo run --approve` is
  unchanged.
- **`seigo proxy` no longer trusts downstream `readOnlyHint`.** Tools the
  operator has not classified (`--read-only-tools`, `--mutating-tools`,
  `tool_effects`/`effect` in `seigo.yaml`) are treated as effectful, as on the
  HTTP-MCP route. Pass `--trust-tool-annotations` to restore the old
  behaviour. Previously a hostile or compromised MCP server could mark a tool
  such as `refund` read-only and skip approval.
- **Wire profile `seigo.profile.v1` is enforced on admission.** REST effect
  bodies, HTTP-MCP and stdio JSON-RPC envelopes must be strict I-JSON:
  - object keys that differ only by ASCII case (or by U+212A / U+017F folding)
    are rejected, as are exact duplicate keys. Previously Go's
    case-insensitive field matching let an envelope such as
    `{"params":{"name":"refund","NAME":"read_balance"}}` be classified as one
    tool while the downstream server executed another;
  - integer literals of magnitude ≥ 2^53 that an IEEE-754 double cannot
    represent exactly (for example `9007199254740993`) are rejected,
    including JSON-RPC `id` values (REST: `400`; MCP: JSON-RPC `-32700`).
    They would otherwise collide with a neighbouring integer across
    languages. Clients that use large numeric ids should switch to string ids
    or integers within ±(2^53 − 1);
  - lone surrogates and invalid UTF-8 are rejected.
  Read-only REST passthrough bodies are not profile-checked yet.
- **stdio proxy:** a `tools/call` without an `id` (a notification) is refused
  with `-32600` instead of being forwarded unrecorded.
- **Stored request integrity.** Approve and retry recompute the admission
  descriptor hash from the stored request. A row that no longer matches
  (storage corruption or tampering) is refused with `409` and never
  dispatched. Rows written by v0.7 (inputs-map hash) still verify.
- **Business intent.** `Seigo-Business-Intent` binds a business action to its
  first operation key; re-planning it under a fresh key returns `409`
  (`business-intent-replanned`).
- **MCP method allowlist.** `/mcp/<target>` and `seigo proxy` forward only
  `tools/call` (admitted) and an exact, case-sensitive allowlist:
  `initialize`, `notifications/initialized`, `ping`, `tools/list`,
  `resources/list`, `resources/templates/list`, `prompts/list`,
  `logging/setLevel`. Every other method fails closed, including
  `resources/read`, `prompts/get`, `completion/complete`, vendor methods and
  case variants such as `Tools/call`. HTTP returns `403` with JSON-RPC
  `-32601`; stdio returns `-32601`; unlisted notifications are dropped.
  Opt in per target with `mcp_passthrough_methods:` or with
  `seigo proxy --passthrough-methods`. `tools/call` cannot be listed.
  JSON-RPC members Seigo classifies on (`jsonrpc`, `id`, `method`, `params`,
  `result`, `error`, `params.name`, `params.arguments`) must be spelled
  exactly; `"Method"` is refused with `-32700`, as is a
  message with both `method` and `result` or `error`. A client's response to a
  server request (no method, with `result` or `error`) is forwarded only if
  Seigo saw the server ask, and only once. Unsolicited answers get `403` on
  HTTP (`-32600`) and are dropped on stdio.
- **An ambiguous MCP response leaves the run `UNCERTAIN`.** A reply to an
  admitted `tools/call` with a misspelled or repeated JSON-RPC member, or with
  two of `method`, `result` and `error` (even `"error": null` beside a
  result), is neither success nor failure. HTTP answers `502` with
  `X-Seigo-MCP-Warning`. Seigo never sends such a run again by itself, not even
  to a target that deduplicates: reconcile it.
- **Operators are scoped to their tenant.** Run list, get, approve,
  approval-token, reconcile, probe, proof, receipt, webhook approval and the
  `/v1/events` stream only show runs of the operator's bound tenant
  (`principal_tenants`); other tenants' runs answer `404`. List
  `global_operators:` in `seigo.yaml` for cross-tenant administrators.
  Deployments that bound agents to tenants but kept a single unbound
  operator must add that operator to `global_operators` or bind it.
  Epochs, `/v1/tx`, `/v1/quarantine`, memory rollback and principal
  revocation are scoped the same way: the session and saga IDs a caller
  sends are resolved inside its own tenant. A global operator names another
  tenant's session or saga as `tenant/<tenant>/<id>`; anyone else gets
  `403` or `404`. A quarantine stops at the tenant boundary, `*` needs a
  global operator (also without authentication, so it is refused there), and `X-Seigo-Parent-Run-Id` may not name another tenant's
  run (`400`). Leases, concurrency keys and git fencing remain global to
  operators.
- **Approvals use signed one-shot tokens.** `POST /v1/runs/{id}/approval-token`
  returns an Ed25519-signed token bound to the run, its input hash, the
  authority incarnation and the approver. `POST /v1/runs/{id}/approve`
  accepts it as `approval_token`; without one the server mints and consumes
  a token itself, so every approval is recorded once with a signed
  `approval_token_consumed` event. Another run, another approver, a changed
  input hash, a rotated incarnation or expiry return `403
  approval-token-invalid`; reuse returns `409 approval-token-reused`.
- **Derived idempotency keys are `protocol.CanonicalKey`.** Without an explicit
  key, REST and HTTP-MCP runs are keyed `sk1_…` as the SDKs compute it
  (RFC-006 §2.1). Runs admitted by earlier versions under the legacy key are
  still found and reused; a key lookup error fails closed with `500`.

- **Semantic snapshot isolation.** Proxy runs pin
  `(policy_rev, tool_schema_hash, memory_epoch_watermark)` at admission.
  Approval, resume and every dispatch re-check it. If the target's policy or
  the tool contract changed meanwhile (base URL, secret refs, dedupe
  settings, or the MCP tool definition last seen in a `tools/list` through
  `/mcp/<target>`, including the tool vanishing), the request is refused with
  `409` (`https://seigo.dev/problems/semantic-snapshot-drift`) and a signed
  `semantic_snapshot_drift` event, and nothing is sent. A refused approval
  does not consume its token. Runs stored before v0.8 carry no snapshot and
  are not checked. A `tools/list` response (JSON or SSE) reaches the client
  only after its definitions are stored; one that Seigo cannot read, or that
  another parser could read differently (repeated or case-variant keys), is
  `502`.
- **Rollback abandons the active epoch (T12).** Runs admitted with
  `X-Seigo-Session-Id` record `_seigo_epoch`/`_seigo_epoch_branch` and
  register an intent. `POST /v1/epochs/rollback` now abandons the session's
  active epoch first: runs still waiting in it are failed with a signed
  `epoch_abandoned` event, and the pre-dispatch gate refuses any that remain
  (`409 epoch-abandoned`). The maintenance sweep finishes an interrupted
  rollback.
- **Quarantine covers the run itself.** A run quarantined by its own ID is
  refused at approval and before dispatch (`403 quarantined`). The principal
  name `*` is reserved: `seigo serve` refuses to start with it, and
  `X-Seigo-Agent-Id: *` is `400` on every route. Run and saga quarantines are
  separate: equal IDs do not fence each other.
- **Stored runs without a path are not dispatched.** A REST run stored without
  `_http_path` is refused with `409` unless its whole-input hash verifies.
- **Per-resource frontiers.** A run with `X-Seigo-Resource-Key` claims the
  resource's frontier at its epoch just before dispatch. A run planned in an
  older epoch than an effect already dispatched on that resource is refused
  with `409` (`https://seigo.dev/problems/stale-resource-frontier`).
  Frontiers are kept per checkpoint session: writes to one resource from two
  sessions are not ordered against each other.
- **Memory.** `GET /v1/memory/retrieve` serves `memory.Retrieve` (tenant,
  reader, epoch, origin and derivation filtering).
  - `/v1/memory/query` and `/v1/memory/retrieve` exclude entries written in
    an epoch that a rollback superseded.
  - `/v1/memory/query` returns only entries of the caller's bound tenant.
  - Memory writes are stamped with the caller's bound tenant; asserting
    another tenant is refused with `403`.
- A gateway refusal raised while dispatching an approved run is now returned
  to the approver as the same RFC 9457 problem. Previously the approver
  received `200` and the run showed the failure.

### Information flow control (Phase C)

- **Labeled envelopes at the HTTP sink guard (T10).** A request may carry
  `X-Seigo-IFC-Envelope` (base64 of a signed `ifc` envelope). The guard
  verifies it against the server identity key and `Options.IFCEnvelopeKeys`,
  requires its payload to equal the forwarded body, enforces per-target
  `ifc.sensitive_fields` (pointers such as `/to` that must be trusted) and
  `ifc.require_envelope`, and accepts declassification/endorsement
  exceptions in `X-Seigo-IFC-Exceptions` only when signed by a registered
  authority other than the caller (`Options.IFCExceptions`). The ordinary
  session-taint check still runs: an envelope never relaxes it. Failures are
  `403` (`ifc_envelope_required`, `ifc_envelope_invalid`,
  `ifc_envelope_body_mismatch`, `ifc_exception_invalid`,
  `ifc_exfiltration_blocked`).
- **Behaviour change:** if the taint lookup itself fails (for example a
  storage error), the sink guard now runs and refuses, even for a target
  with no `ifc:` block. It used to skip the guard.
- **Disposable child scopes (APPA-style).** `POST /v1/ifc/scopes` forks a
  child of an IFC session with initial labels and a declared exit shape
  (`enum`, `bool`, bounded `int`, or an `object` of those; there is no
  string kind; at most 64 bits per exit). `POST /v1/ifc/scopes/{id}/taint`
  raises only the child. `POST /v1/ifc/scopes/{id}/exit` returns a
  conforming value with the parent's labels and a server-signed envelope,
  and retires the child; a nonconforming value is `403
  appa_exit_nonconforming` and also retires it. Egress with
  `X-Seigo-IFC-Scope` is judged with the child's labels; a retired scope is
  `403 ifc_scope_inactive`.
- **Cross-session memory taint.** `GET /v1/memory/retrieve?taint_session=true`
  (with `X-Seigo-IFC-Session`) returns entries above the session's label and
  first records their labels on the session and principal in durable
  storage, so the taint survives restarts and reaches later sessions.
- **Active child scopes restrict their principal.** While a tainted child
  scope is active, every egress and memory write of the principal carries the
  child's labels, even when `X-Seigo-IFC-Scope` is omitted. The exit shape is
  fixed at fork; an exit that presents another shape is `403
  appa_exit_shape_changed` and retires the child. A principal can hold at
  most 64 active scopes.
- **IFC clearance is checked again at approval and before dispatch.** A run
  whose child scope was retired or expired, or whose submitter was tainted
  since admission, is refused with `403`
  (`https://seigo.dev/problems/ifc-clearance-stale`) and nothing is sent.
- Taint inside a model (neural or causal taint the proxy cannot see) remains
  out of scope; see evidence §2.6.

### Proofs (Phase C)

- **Merkle epoch roots** (`internal/proof/merkle.go`): RFC 6962 SHA-256
  trees, O(log N) inclusion proofs, Ed25519-signed epoch roots chained by the
  previous root's digest, verified offline. No external anchoring.
  `GET /v1/runs/{id}/proof?merkle=<batch>[&inclusion_seq=<n>]` returns the
  bundle with a `MerkleAttestation`; `seigo proof <run> --merkle-batch N
  --merkle-out FILE` writes one; `seigo verify <bundle> --merkle FILE
  [--merkle-head HEX]` checks it. The proof bundle format is unchanged.
  `--merkle-head` without `--merkle` is a usage error, and
  `?merkle=<batch>&verify=true` verifies the attestation it returns.

### Storage and recovery

- **Migration v8** (SQLite and PostgreSQL) adds `runs.semantic_snapshot`
  (empty for existing rows) and the `resource_frontiers` table, keyed by
  (tenant_id, resource_key).

- **Migration v9** (SQLite and PostgreSQL) adds `tenant_id` to
  `memory_entries` (copied from the entry metadata) and `memory_fences`. A
  memory rollback touches only its own tenant's rows. Fences written before
  v9 keep covering every tenant.
- The run's `input_hash` now also covers the IFC context it was admitted
  under, so a stored run whose context was removed or altered is refused with
  `409`.

- Migration v7 adds `meta_json` to memory entries and fixes the run
  tenant/principal round trip on both SQLite and PostgreSQL.
- The maintenance sweep deadline is derived from the leader lease and the
  injected clock rather than the wall clock.
- **Evidence before effect is atomic.** The `runs` row and its first signed
  `admitted` event commit in one transaction on SQLite and PostgreSQL
  (`store.Backend.CreateRunWithEventIfNotExists`), for REST, HTTP-MCP, stdio
  proxy and engine admissions. A run can no longer exist without its signed
  admission record.

### Reconciliation and tooling

- **Witness probes.** `reconcile.witnesses:` adds independent probes. A
  CONFIRMED_COMMITTED / CONFIRMED_ABSENT disagreement leaves the run
  UNCERTAIN with reason `CONFLICTING_EVIDENCE`; absence needs every probe to
  confirm it.
- **`seigo policy test <policy.yaml> <fixtures.json>`** checks fixture
  decisions, reports rules no fixture reaches, and searches adversarial
  variants (key case, number as string, missing field, padded or re-cased
  strings, literal dotted keys) for blind spots. Exit codes: 1 mismatch,
  2 usage, 3 blind spots.

### Sagas

- **Minimal-region repair (`tx.RepairStep`, library API).** A failed step is
  first retried forward under its `policy` (`retry`, `timeout_ms`). If it
  stays failed, only its region (the step and the steps that transitively
  depend on it) is repaired:
  - committed steps in the region are compensated in reverse topological
    order;
  - region steps that never ran are closed;
  - steps with `compensate: retain` keep their effect;
  - every other step keeps its state, so the saga can still commit.

  The plan is a pure function of the DAG, and it is signed and persisted
  before any inverse runs. A restarted coordinator resumes the plan under a
  repair lease. The HTTP and CLI compensate commands still use whole-saga
  compensation.

- **Uncertain inverses are not repeated.** Repair and whole-saga compensation
  hold a step whose earlier inverse has no known outcome as
  `COMPENSATION_UNCERTAIN`, unless the caller passes
  `tx.WithIdempotentCompensate()` (or `RepairOptions.IdempotentCompensate`).
  A late outcome of a superseded attempt is refused
  (`tx.ErrStaleCompletion`), and only a `PENDING` step can commit.

### Tests and evidence

- Mutation suite (`SEIGO_MUTATION=1 go test ./internal/conformance`) gains
  mutants for the three fixes above; see `docs/conformance/evidence-v1.0.md`.
- `TestBackendContractPostgres` uses random keys and is now repeatable against
  a reused database.
- The v0.7.1 security regression tests run on this branch unchanged.
- Nine more mutants cover the allowlist, atomic admission, approval tokens,
  tenant RBAC and witness escalation. The mutation harness now reports a
  mutant that fails to compile as such instead of as a survivor.
- **Multi-agent anomalies.** The classes are named after arXiv:2606.17182.
  The definitions are Seigo's own; the paper was not consulted. The four
  classes are stale-generation, phantom-tool, causal-cascade and tool-effect
  reordering. Coverage:
  - a coupled history checker with negative controls (`internal/linearize`);
  - real-store histories: 0 anomalies with the gates, anomalies without them;
  - frontier claims checked for linearizability;
  - `spec/SeigoMultiAgent.tla`, with an exhaustive Go mirror (528,600
    states, one gate-removal control per invariant). TLC was not run;
  - a seeded multi-agent DST through the real server (`internal/sim`):
    0 anomalies, reproducible per seed.
- Twelve more mutants cover the snapshot, epoch, frontier, memory and repair
  guards.
- **TLC run recorded (Phase C).** `scripts/check_tlc.sh` (also
  `.github/workflows/tlc.yml`, not yet run on GitHub) runs TLC 2.19 over
  `SeigoKernel` (2,636,340 states) and `SeigoMultiAgent` (2,113,164 states),
  over runtime traces of the real server and over four negative controls that
  must fail. The README badge now reflects this recorded run.
- **Trace validation.** `internal/conformance` checks run-state traces of the
  real kernel under the fault DST against `SeigoKernel.tla`, and multi-agent
  DST schedules against `SeigoMultiAgent.tla`. This found four places where
  the multi-agent spec did not describe the server; the spec now models them
  (`ToolRuns`, `policy`, `Rollback(from)`, `TargetFail`, `RefuseRetain`,
  `StrictEpochGuard`). Finding: the guard kernel's exact-epoch check means a
  run admitted before `POST /v1/epochs/advance` can never be approved.
- Twelve more mutants cover envelopes, child scopes, memory read taint,
  Merkle roots and trace validation.
- **Independent-review fixes.** An independent review of the Phase C head
  found cross-tenant rollback, dispatch under stale IFC clearance and nine
  smaller defects. A second review narrowed the rest to eight, a third to
  five, a fourth to four, a fifth to three and a sixth to three. All are fixed with regression
  tests, and 48 more mutants cover them (93 overlay mutants in total). See evidence §2.10, including the
  tool snapshot freshness contract.

### Documented scope limits for 1.0

- Memory epoch/origin isolation is wired (above). The stdio proxy registers
  no intents and pins no snapshot.
- Minimal-region saga repair is library-level only.
- The Speculator is not wired into HTTP routes. IFC envelopes are (above);
  envelopes carry no expiry or nonce and must cover the exact forwarded body.

See `docs/conformance/evidence-v1.0.md` §2.6.

## 0.7.1

Security fixes:

- **`seigo proxy` no longer lets the downstream MCP server classify its own
  tools.** Tools the operator has not classified (`--read-only-tools`,
  `--mutating-tools`, or `tool_effects` / `effect` in `seigo.yaml`) are now
  treated as effectful, as on the HTTP-MCP route. The downstream
  `readOnlyHint` annotation is honoured only with the new
  `--trust-tool-annotations` flag.
- **Ambiguous JSON-RPC envelopes are rejected.** On `/mcp/<target>` and in
  `seigo proxy`, a message containing an object with a duplicate key, or with
  keys that differ only in letter case, is rejected as a parse error (HTTP
  `400` / JSON-RPC `-32700`) before it is classified or forwarded.
- **`seigo proxy` refuses a `tools/call` sent without a request id.** Such a
  message is answered with JSON-RPC `-32600` and is not forwarded, because it
  would reach the tool without admission or a durable record. Other
  notifications pass through unchanged.

Upgrade note: a client that relied on the old behaviour must classify its
read-only tools explicitly, send messages with unique keys, and give every
`tools/call` an id.
