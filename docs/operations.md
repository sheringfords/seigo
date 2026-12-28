# Operations

Two runbooks and one check: [backup and restore](#backup-and-restore), and
[changing the signing key](#change-the-signing-key). `cmd/seigo` runs both as
tests with the real program (`TestBackupAndRestore`, `TestKeyChange`), and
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
  | TLS (1.2 or later), callers show their token | `--tls-cert`, `--tls-key` |
  | TLS 1.3, and every caller also needs a certificate | the same and `--mtls-client-ca` |
  | Plain HTTP behind a proxy that ends TLS | `--trust-upstream-tls` |

  With the last one you promise that nothing but the proxy reaches the address. Seigo cannot check it. It ignores
  `X-Forwarded-*` headers in every mode: they change neither who a caller is nor what is trusted. The name
  `localhost` does not count as a loopback address, because it can resolve to something else. Write `127.0.0.1`.

**Give the server an OS user of its own.** A request does not say which user sent it, so Seigo cannot verify this. It
warns at every start, unless `--agent-uid <uid or name>` names the agents' user and that is another one. The
[playbook](../PLAYBOOK.md) has the commands.

`docker compose up` publishes the server and `seigo-inspect` on `127.0.0.1` of the host only.

## Stop the server

`seigo serve` stops on SIGTERM or SIGINT (Ctrl-C), in this order:

1. It takes no new connections. A request on an open one gets `503` with `Retry-After`, and event streams end.
2. Calls that are at a target have `--drain-timeout` (15 seconds by default, at most 10 minutes) to end by themselves.
   Their outcomes are recorded as always, also when the caller has gone.
3. What is left is cut off and recorded as UNCERTAIN, because the target may have done it. The next server probes it
   as after a lost answer.
4. The queues of captures and rule counts are written, and the leader's role is given up.

Steps 3 and 4 have fixed limits too. A server ends at most 15 seconds after its
`--drain-timeout`, even if a target or a caller hangs. Give the supervisor more time than that before it kills the process:
35 seconds with the default (`docker-compose.yml` says so; for systemd it is `TimeoutStopSec`). Choose a
`--drain-timeout` above the longest `timeout` of your targets if no call should be cut off.

A second signal ends the process at once. That is safe, as a crash is: a run in flight becomes UNCERTAIN when its lease ends.

A promotion of a shadow session is not cut off. It continues where it was after the next start.

## Health

`GET /v1/health` is for load balancers. It needs no token, asks the store one
small question, and answers `status` and `backend`, or `503`.

`GET /v1/health?deep=1` is for people. It needs an operator
token. It says which version runs, counts runs and events, checks the integrity of SQLite, and says whether
each configured secret can be read. It reads the whole database, so do not poll it.

`audit_gaps` counts signed events that could not be written, with the run and type of the last
one. These are records such as the reason of a refusal, which no state change depends on. The
refusal stood, but the log lacks its reason. Each one is also reported on standard error as
`seigo: audit gap: ...`. More than 0 means that the store refused writes: look at the disk and
at the database. An event that has to precede a dispatch is not among them, because the dispatch does
not happen without it.

`load` says for each limit of the next section how much is in use, how many wait, and how many requests were
turned away since the start. `store_wait_ms` is how long a transaction waits for its turn at the database.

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
| shadow | 32 | Steps that copy, change, verify, replay or discard a shadow session. Live sessions are limited as well |

`/healthz`, `/v1/health`, event streams and the exit of a child scope need no slot. One caller gets at most three quarters of the data,
approval and shadow slots. Whoever finds none waits up to 2 seconds (20 for approvals, probes and shadow steps) in a line that is
eight times as long as there are slots.

```yaml
overload:
  data_slots: 32
  control_slots: 8          # and as many for approvals and for callbacks
  shadow_slots: 32
  probe_slots: 8
  queue_wait: 2s
  body_bytes: 67108864
  body_bytes_per_caller: 8388608
```

A slot is held while the target works. If your targets take long, as tools that call a model do, raise `data_slots`: with 32 slots and
calls of 10 seconds a server takes 3 new calls per second. More slots make the wait for the one writer of SQLite longer, for operators too. At 5 ms
for a commit, the last of 32 waits about 150 ms for each of its transactions. The limits hold for one server, not for all that share a database.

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

## What there is to keep

| What | Where | Without it |
| :--- | :--- | :--- |
| Signing key | `<state>/signing.key`, secret | Nothing new can be signed under that key, and tokens, leases and grants made with it end |
| Public key | `<state>/signing.pub` | Nobody can verify the old records. Keep a copy elsewhere, with every earlier one |
| Runs, approvals, budgets, revocations | `<state>/seigo.db`, or PostgreSQL | **Seigo forgets which effects happened, and would send them again** |
| Rules | `seigo.yaml` | Seigo has no targets |
| A verifier's key and chain | `worker.key`, `worker.key.chain` on the verifier | Enroll it again. Do not restore them: see [remote workers](remote-worker-profile.md) |

`<state>` is what `seigo init` printed, or `--state`.

### What survives a crash

| | Process killed | Kernel crash or power loss |
| :--- | :--- | :--- |
| SQLite on Linux | Every acknowledged commit. Tested with `SIGKILL` | Every acknowledged commit, if the drive obeys a flush. SQLite syncs the log at each commit (`synchronous=FULL`: `fsync` or `fdatasync`) and the database before it reuses the log. Not tested |
| SQLite on macOS | The same | The same. `fsync` alone leaves data in the cache of the drive there, so Seigo sets `fullfsync=ON`, and SQLite calls `F_FULLFSYNC`. On a file system that does not know that call, SQLite falls back to `fsync` without a word: use a local APFS volume. Not tested |
| PostgreSQL | Every acknowledged commit | What your server promises: keep `fsync` and `synchronous_commit` on |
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

This version has schema version 19:

- 16 moves shadow sessions from `kv_state` into the tables `shadow_sessions` and `shadow_session_events`, in one
  transaction. Every signed event keeps its bytes.
- 17 gives each event on PostgreSQL the number of its transaction.
- 18 counts the runs of each scope in rows of their own, and moves the calls of the rate limits to the table
  `rate_reservations`. On PostgreSQL it waits for the writers of runs.
- 19 gives the authority incarnation its random part. All leases and approval tokens from before end with the
  next start, as with every start.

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
where no agent can read it.

### Restore

**A backup does not know what happened after it.** An effect from that time has
no run in it, so if an agent repeats the call, Seigo sends it again. Revocations,
quarantines and spent APPA budgets from that time are gone too. A backup
is a last resort; a PostgreSQL replica loses less.

Capability leases and approval tokens do not come back to life. Each belongs to an
**authority incarnation**, and `seigo serve` begins a new one at every start, and when it
leads a shared store after another server did. A failed maintenance sweep does not begin
one. What an earlier incarnation issued is then refused (`another authority incarnation`): issue leases again, and ask for a new
approval token.

**Let the server notice a restore.** Start it with `--authority-checkpoint <file>`, on
another disk or volume than the database, and leave the file out of the backups:

```bash
seigo serve --state .seigo --authority-checkpoint /var/lib/seigo-anchor/checkpoint.json
```

The file holds the last incarnation and a mark that the leader raises about once a
minute. If the database is behind it, `seigo serve` does not start and says so. Servers
that share a PostgreSQL each have a file of their own. Only the leader renews its file, so
that of another server finds only a restore to before its own start. A server that is
added later has no file yet; the first start then asks for the accept flag, too.

If the leader cannot write its file (a full or read-only disk), it says so in its log and
refuses leases and approval tokens, because a restore would not show what was spent
since. They work again as soon as the file can be written; none is lost.

What a checkpoint cannot do:

- A backup that is less than about a minute old can pass as current. Its leases and
  approval tokens end all the same.
- If the database goes back under a running server, as when a standby without the last
  transactions is promoted, only the checkpoint shows it, at the next mark. Without one,
  or if the standby lacks less than that, spent leases and approval tokens can work again.
  Restart every `seigo serve` after a failover of the database.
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

**Clocks.** The servers that share a PostgreSQL use its clock for locks, fences and rate limits. A lease and a
DPoP proof carry a time that the server's own clock judges. Keep the clocks within five minutes of each other: a server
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
4. Move the old key away. The next start makes a new one:

   ```bash
   mv .seigo/signing.pub signing-until-$(date +%Y-%m-%d).pub
   mv .seigo/signing.key retired-signing.key      # destroy it once the backup is checked
   ```

   Several servers on one PostgreSQL need the same key: start one, and copy its
   `signing.key` and `signing.pub` to the others before they start.
5. Start the server, and give the new `signing.pub` to everyone who verifies:
   verifiers (`--authority-key`, then restart them), and scripts that use
   `--trusted-key` or `--key`.
6. Issue leases and budget grants again.

Old records verify with the old public key, for good:

```bash
seigo receipt verify old.receipt.json --trusted-key signing-until-2026-12-24.pub
```

A bundle that the server exports now names the new key, also for an old run. Give
both keys. This also covers a run that was open during the change:

```bash
seigo proof <run> --format json > p.json
seigo verify p.json --key .seigo/signing.pub --key signing-until-2026-12-24.pub
```

If the old key was **stolen**, its signatures prove nothing about the time after
the theft. Trust only records that you saved elsewhere before.
