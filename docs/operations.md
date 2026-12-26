# Operations

Two runbooks and one check: [backup and restore](#backup-and-restore), and
[changing the signing key](#change-the-signing-key). `cmd/seigo` runs both as
tests with the real program (`TestBackupAndRestore`, `TestKeyChange`), and
`internal/store` restores a real `pg_dump` (`TestPostgresBackupAndRestore`).

## Health

`GET /v1/health` is for load balancers. It needs no token, asks the store one
small question, and answers `status` and `backend`, or `503`.

`GET /v1/health?deep=1` is for people. With authentication on it needs an operator
token. It says which version runs, counts runs and events, checks the integrity of SQLite, and says whether
each configured secret can be read. It reads the whole database, so do not poll it.

## What there is to keep

| What | Where | Without it |
| :--- | :--- | :--- |
| Signing key | `<state>/signing.key`, secret | Nothing new can be signed under that key, and tokens, leases and grants made with it end |
| Public key | `<state>/signing.pub` | Nobody can verify the old records. Keep a copy elsewhere, with every earlier one |
| Runs, approvals, budgets, revocations | `<state>/seigo.db`, or PostgreSQL | **Seigo forgets which effects happened, and would send them again** |
| Rules | `seigo.yaml` | Seigo has no targets |
| A verifier's key and chain | `worker.key`, `worker.key.chain` on the verifier | Enroll it again. Do not restore them: see [remote workers](remote-worker-profile.md) |

`<state>` is what `seigo init` printed, or `--state`.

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
- Without the file, only the clock keeps a new incarnation above the forgotten ones, so
  it must not go back.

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
