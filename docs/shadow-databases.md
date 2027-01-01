# Database changes in a shadow session

What Seigo does with the migrations and SQL of a session, from the file in Git
to the commit in production, and how to get out when a promotion cannot finish.

## Which migrations run

`migrations_dir` is read from the merged code. Seigo runs the files that the
target branch does not have yet, in the order of their names. It knows two
layouts:

```
migrations/001_init.sql                          flat files
migrations/20260102030405_init/migration.sql     one directory each (Prisma)
```

A file for goose, dbmate or sql-migrate keeps both directions. Seigo runs the Up
part only.

**Anything else in the directory fails the verification**, so that no migration
is left out without a word: another file type, a deeper directory, both layouts
together, a symbolic link, a `.down.sql`, or a directory that does not exist.
`.gitkeep`, `.gitignore`, `README.md`, `atlas.sum` and `migration_lock.toml` are
allowed. A new app without migrations needs `migrations/.gitkeep`. A migration
that the target branch has cannot be changed or removed, and a new one must sort
after it.

Seigo runs the SQL itself and does not run your migration tool. It does not write
to the tool's own table (`_prisma_migrations`, `goose_db_version`,
`schema_migrations`). If you also use the tool on production, tell it that these
migrations are applied, for example with `prisma migrate resolve --applied`.

## What counts as destructive

A change that can lose data fails, unless `allow_destructive` names the table:

- rows are deleted, or fewer rows are left;
- a table or a column is dropped, **also when one of the same name is added
  again**. In PostgreSQL the number of the column in the catalog tells them
  apart, in SQLite the statements do;
- a column has fewer values than before after its type changed or its table was
  rebuilt;
- a partition is dropped or detached.

The shadow counts rows and values. In production, PostgreSQL counts neither:
its statistics of the transaction tell how many rows went. An `UPDATE` that
overwrites values is reported as a changed table and does not fail. Write an
invariant for that.

## How a promotion changes the database

1. Seigo merges the code and writes the commit, but does not move the branch yet.
2. The changes run in **one transaction**, together with the checks on
   production's own rows and a marker row that names the session.
3. Indexes are built or dropped, if the changes say `CONCURRENTLY`.
4. The branch moves. New code never runs before its columns exist, but **the old
   code runs with the new schema** for a moment, or for longer if step 4 fails.
   Write migrations that the old code can live with.
5. The API calls are sent.

A statement in step 2 waits at most 2 seconds for a lock, because every later
query on the table waits behind it. Then the promotion is refused with `409
database_busy`, nothing has changed, and you can promote again without another
verification. Nothing else happens inside that transaction: no Git, no write to
Seigo's store, and in PostgreSQL no scan of a table except those that your SQL
and your invariants make. Keep invariants fast.

**Large tables.** `CREATE INDEX` stops all writes to its table until it is done.
Write `CREATE INDEX CONCURRENTLY name ON ...` and Seigo runs it after the commit.
Such statements come last in a change set, and each index needs a name. If a build
is interrupted, promoting again removes the invalid index and repeats it. An
index build has no time limit; everything else in a promotion has 15 minutes. To
stop a build, use `pg_cancel_backend` in PostgreSQL.

While a promotion works, it holds an advisory lock in your database. Until
it ends, another promotion of the session, and `settle`, get `409
promotion_incomplete`, also when the server that started it is gone. The same
answer comes while somebody builds one of its indexes by hand. For this, `dsn_env`
must lead to PostgreSQL directly, not through a proxy that shares connections
between transactions.

With SQLite, the whole change runs in one write transaction, which also counts
the rows.

## When a promotion cannot finish

After the first change to production, a promotion only goes forward. It stays
`PROMOTING`, and `seigo shadow promote` continues where it stopped. Some causes
do not go away: somebody moved the branch after the database committed, or a
unique index finds duplicates.

```bash
SEIGO_TOKEN=<steward token> seigo shadow settle <session>
```

This changes nothing in production. It reads what is there:

- nothing landed: the session is open again;
- something landed: the session ends with a signed receipt. `settled` is true and
  `not_applied` names what is missing. `check-receipt` refuses a partial one unless
  you pass `--allow-partial`.

If the database or the repository cannot be read, or its address in `seigo.yaml`
is another one now, nothing is settled. Nor while an earlier attempt still builds an
index.

## IDs of simulated calls

In a session, an API call gets a made-up answer with an ID such as
`shadow_1f2e3d4c5b6a7988_1`. No real API knows that ID, and Seigo does not replace
it later. So a later call or an SQL text that uses it is refused. The same holds
for a fixed text of 6 or more characters under `id` in your `simulate_body`. Write
`{{shadow_id}}` there to get a new ID for each call. A number is not recognized.

If a second call needs the real ID of the first, promote the first one, and make
the second in a session of its own.

## How the copies are made

Each session gets a copy for the agent, and each verification makes a fresh one. `branch` under
`database` says how. Without it, everything works as before.

| `provider` | How | Needs |
| :--- | :--- | :--- |
| `dump` (default) | `pg_dump` and `pg_restore` once per session, into a database that nobody can connect to, and `CREATE DATABASE ... TEMPLATE` from it for each copy | `pg_dump` and `pg_restore`, and room for one more database on the server |
| `pg_template` | `CREATE DATABASE ... TEMPLATE ... STRATEGY FILE_COPY` from a golden template | PostgreSQL 18; 15 to 17 with `file_copy_method: copy` |
| `neon` | A branch of a Neon project, or of a service with the same API | An API key |

SQLite databases are always copied as a file. Every copy is made of the template or of the parent
branch and never of another copy, so no session sees what an agent wrote in another one. When a
provider cannot do its work, the session or the verification fails. Seigo does not try another
provider, and none of them writes to production.

With `pg_template` and `neon`, Seigo compares the schema of every new copy with production's. If they
differ, the session or the verification is refused. Rows may be older than production's: the promotion checks your invariants on production's own rows again.

Seigo removes the copies when a session ends. If `seigo.yaml` names another provider or address by
then, it does not touch them and the session stays `cleaned_up: false`. Put the old
settings back and end the session again.

It also stays `cleaned_up: false` while it is not known whether a copy was made, for example because
the answer of Neon's API was lost. `unsure_copies` names it. Discard the session again to have Seigo look
for the copy and remove it. If none turns up for 15 minutes after the attempt, the doubt ends.

### A golden template

```yaml
database:
  driver: postgres
  dsn_env: BILLING_DSN
  branch:
    provider: pg_template
    dsn_env: COPIES_DSN            # a role that may create databases and roles
    template: billing_golden
    # file_copy_method: copy       # full copies instead of clones
```

```bash
seigo shadow refresh-template --app billing      # once at first, and after each schema change
```

This command dumps production, restores it on the server of `COPIES_DSN` and puts the result in the
place of the old template in one step. It runs where you start it, and no caller of
`seigo serve` can start it. If it fails, the old template stays. It replaces only databases that it made
itself. Run it again after each promotion that changes the schema, and from cron if the rows should be fresh.

- **Use a server of its own for the copies**, not production's. `STRATEGY FILE_COPY` makes PostgreSQL
  write checkpoints, and the agent's queries take memory and disk.
- The template takes no connections: PostgreSQL cannot copy a database that somebody uses. Seigo
  refuses a template without `IS_TEMPLATE true` and `ALLOW_CONNECTIONS false`. So production itself can
  never be one.
- By default Seigo sets `file_copy_method` to `clone`, which needs PostgreSQL 18, and refuses an older
  server. `clone` shares the blocks of the files until one side changes them. That needs a file system
  that can do it, such as XFS with reflinks, Btrfs or APFS. `file_copy_method: copy` makes full
  copies, also with PostgreSQL 15 to 17.
- As with `dump`, no database of that server may be open to `PUBLIC`. The template holds production's rows as they are; `masking` changes each copy.
- You can also make the template yourself. Its tables must belong to an ordinary role that owns no
  database, and it must have no foreign server.

### Neon

```yaml
database:
  driver: postgres
  dsn_env: BILLING_DSN             # production, for the schema and the promotion
  branch:
    provider: neon
    api_key_env: NEON_API_KEY
    project_id: calm-sea-123456
    parent_branch_id: br-main-123456
    # api_url: https://console.neon.tech/api/v2
    # ready_timeout: 2m
```

- The key is read from the environment only. It is sent to `api_url` and nowhere else: Seigo follows no
  redirect and uses no proxy from the environment. An error of the API is shown by its status and code, without
  its text.
- **A branch has the roles of its parent, with the same passwords.** So Seigo does not hand that login out.
  The API makes a login that exists on the branch only, and Seigo uses the inherited one once, over
  verified TLS, to give it the database. No SQL statement contains a password. Seigo asks for a login
  outside of `neon_superuser` and refuses one that has more rights than a copy needs.
- **The address for the agent has `sslmode=verify-full` and `sslrootcert=system`.** `psql` and other
  programs with libpq need version 16 for that. An older one does not connect.
- All copies of a session start at the same point of the parent. Seigo refuses a branch without one, or
  with another one. After a schema change in production, start a new session.
- Seigo deletes a branch only if it has the name and the parent of a copy, and is neither the default branch nor
  protected. A creation that fails is undone.
- A branch has a compute of its own. What a compute does without being asked, for example jobs of `pg_cron`,
  may run there too. Choose a parent without such jobs. A database with a subscription is refused.
- `verify_command` and an agent on another machine need to reach the branch over the network.

The adapter is tested against a server on the same machine that answers like Neon's API, not against Neon.

### A managed PostgreSQL server

A login of a copy must not open any other database. PostgreSQL lets every login connect to every
database that is open to `PUBLIC`, so by default Seigo refuses to work until all of them are closed. On Amazon RDS or
Azure Database for PostgreSQL you may not be allowed to close them all. Say so:

```yaml
database:
  driver: postgres
  dsn_env: BILLING_DSN
  isolation_mode: managed_postgres
```

Seigo never chooses this mode itself. It needs no superuser: the role of `dsn_env` needs `CREATEDB` and `CREATEROLE`. Copies are
made with `pg_dump` and `pg_restore`. The providers `pg_template` and `neon` are refused in this mode.

For each new login, before the copy is restored, Seigo checks:

| Check | Default | `managed_postgres` |
| :--- | :--- | :--- |
| The login cannot connect to production, or to another copy | yes | yes |
| The login cannot connect to any other database | yes | **no** |
| The login is a member of no role | not checked | yes |
| In each database that the login can open, it can use no table, view, sequence, `SECURITY DEFINER` routine, large object or foreign server. Seigo connects as the login and looks. A closed schema does not help, because an operator or a type can lead into it. Objects of extensions do not count | not needed | yes |

If a check fails, there is no copy, and the server log names the database and the object. Production itself always
needs this, which its owner can run:

```sql
REVOKE CONNECT ON DATABASE billing FROM PUBLIC;
GRANT CONNECT ON DATABASE billing TO billing_app;   -- each role that needs it
```

**What you give up:**

- An agent can connect to the open databases. It sees their catalogs: the names of tables, roles and databases, and the source of functions.
- Up to PostgreSQL 14, `PUBLIC` may create tables in the schema `public` there. Agents can use that to leave data for each other, or to
  fill the disk. Run `REVOKE CREATE ON SCHEMA public FROM PUBLIC` where you can, also in `template1`.
- Seigo checks when it makes a copy. A right that somebody grants to `PUBLIC` later is open to the agents that are at work.
- All copies share the processors, memory and disk of production's server, as with `dump` in the default mode.

If that is too much, let `dsn_env` lead to a server of its own. The signed witness has `database_isolation`, and names the databases
that stayed open: `agent_copy_open_databases` for the agent's copy, and `open_databases` for the verified one. When a receipt is checked, the session and its
report must say the same.

This mode is tested with a role that is no superuser on PostgreSQL 14 and 18, but not on RDS or Azure.

### Without a copy

```yaml
database:
  skip_unchanged: true
```

A verification then makes no copy when nothing points to a database change. It makes one if the
session has any SQL or migration, if the app has `replay`, if no `migrations_dir` is set, or if a changed file
could be about the database: `*.sql`, `*.prisma`, or a path with a word such as `migration`, `schema`,
`models` or `db`. The report, the witness and the signed event say that the copy was left out, and why.

This is off by default because only you know what `verify_command` reads. Without a copy
`SEIGO_SHADOW_DATABASE` is not set, and the invariants are not checked. Tests that need the
database must fail without it, and not skip themselves.

A session that was started with `git push` gets its first copy when it is verified, because nobody receives a login for one before.

## Hide sensitive columns

`masking` changes columns in every copy, for the agent and for each verification, before anybody gets its address. It
works with SQLite and PostgreSQL and with each provider. Production is not written to.

```yaml
database:
  driver: postgres
  dsn_env: CRM_DSN
  sensitive_tables: [customers]
  masking:
    key_env: SHADOW_MASKING_KEY       # at least 32 characters, for hash and email
    transforms:
      customers.id: keep
      customers.email: email
      customers.tax_id: hash
      customers.phone: null
      customers.notes: redact
      customers.plan: { constant: basic }
      hr.staff.salary: { constant: "0" }
```

| Transform | The column holds |
| :--- | :--- |
| `null` | `NULL` |
| `redact` | `REDACTED` |
| `hash` | 32 hexadecimal digits of an HMAC-SHA-256 of the value. They fit into a `uuid` column too |
| `email` | `user-<24 digits of the HMAC>@example.invalid` |
| `constant` | The value that you wrote |
| `keep` | What production has. It says that you looked at the column |

- A `NULL` stays `NULL`. So a reader still sees whether there was a value, except with `null`.
- `hash` and `email` give the same result for the same value and key, in each table and each copy. So joins still work. Whoever has the
  key can test guesses, so keep it like a password. No child process gets it.
- Write names as the database has them, with capitals. A table without a schema is in `public`. A name with a dot cannot be written.
- `table.*` takes `keep` only.

**Label what is sensitive.** `sensitive_tables` labels tables, and `sensitive: true` the whole database. Then a missing decision is an
error:

- `seigo.yaml` does not load without `masking`, or without a transform other than `keep` for each labeled table.
- A session does not start, and a verification does not run, until each column of a labeled table has an entry. A new column in production stops new sessions until you decide about it.
- A label or a transform for a table or column that does not exist is an error too.

If a transform fails, for example `null` on a `NOT NULL` column, the copy is removed and there is no session. The server log
names the table and the reason, and no value.

What Seigo does so that no old value stays:

- All transforms run in one transaction, with the triggers of the copy switched off. An audit trigger would store the old value elsewhere.
- In PostgreSQL, materialized views are filled again, and `ANALYZE` renews the statistics, which hold frequent values. See below for
  statistics that it does not renew.
- In SQLite, the agent's file is written anew from the masked copy, because old values stay in unused pages.
- In PostgreSQL, a rule for `UPDATE`, a foreign table, or a row security policy that hides rows from the owner is refused. So is a large
  object in a database with `sensitive: true`.

**Statistics that `ANALYZE` does not renew.** It leaves the old ones if a table, partition, materialized view or partial index has no row, if a view
has no data, or if a column has `STATISTICS 0`. A copy made with `pg_template` or `neon` brings such statistics from its source. From PostgreSQL 18 on
Seigo clears them first. Before 18, and for `CREATE STATISTICS` objects in every version, a session does not start if a masked
table, its partitions or parents, or any materialized view has some. The server log names them. To get rid of them, do one of these in the source:

- Create the view, index or statistics object again. Do not run `ANALYZE` while it holds values.
- Set the target back with `ALTER TABLE ... ALTER COLUMN ... SET STATISTICS -1`.
- For an empty table, create the table again, or use the provider `dump`, which does not copy statistics.

An empty partition with `FORCE ROW LEVEL SECURITY` is refused too, because its statistics are hidden from the check.

**What masking does not cover:**

- Columns that you did not name, if their table has no label. A value that is also in another column, a `tsvector` or a full-text index needs an entry there.
- The schema: names, comments, default values, enum labels and the source of functions.
- What the promoted code reads. It runs on production's own rows.
- Recorded traffic for a replay. It holds answers of production: use `sensitive_fields` under `replay`.
- A golden template. It is raw until it is removed, and only the server opens it. The same is true of the snapshot of a SQLite database, in the directory `server` of the session.
- The file that `pg_dump` writes. It is raw, and Seigo removes it as soon as it is restored. The database `seigo_base_<session>` that it is restored into is masked before any copy is made of it.

A key that other tables refer to can be masked only if the reference is `ON UPDATE CASCADE`, or deferrable with the same transform on both columns.
With a cascade, name only the column that is referred to. An invariant that reads a masked column sees the masked value on the copy.

The session, the report and the witness list each masked column, its transform and the number of rows. The signed event `opened`, which comes
before the agent gets the address, has the digest of that list. If you change `masking`, open sessions have to be created again.

Use a version 2 file for this. Version 1 ignores a field that it does not know, so it does not notice `sensitve: true`.

## What a migration did

With PostgreSQL, a verification also records what the change did in its transaction on the copy:

- **locks**: the strongest lock on each table, index and view. `ACCESS EXCLUSIVE` also stops
  reads until the commit;
- **rewrites**: tables and indexes that PostgreSQL wrote anew. That takes time with the size of the table, and
  the lock is held all the while;
- **rows** inserted, updated and deleted in each table, also by triggers and cascades.

It stands under `migration_telemetry` in the report and in `seigo show`, and a signed event
holds its digest. **It informs you and decides nothing**: no check reads it, and the rules for destructive
changes are the same with or without it. It does not cover statements with `CONCURRENTLY`, and the time on the
copy is not the time in production.

## A database of another kind

PostgreSQL and SQLite are built in. For another database, or a staging system, write a `shadow.Surface` in Go and register it in
a build of your own. Seigo keeps the session, the witness, the steward, the receipt and the recovery after a crash.

```go
func init() {
	shadow.RegisterSurface("documents", func(options map[string]string) (shadow.Surface, error) {
		return openDocuments(options["url"], os.Getenv("DOCUMENTS_TOKEN"))
	})
}
```

```yaml
database:
  driver: surface
  surface: documents
  options: { url: "https://documents.internal" }   # no secrets
  secret_env: [DOCUMENTS_TOKEN]                    # no child process gets these
```

| Method | What it does |
| :--- | :--- |
| `Place` | Names production. A session never goes on at another place |
| `Clone` | Makes a copy that does not lead to production |
| `Verify` | Applies the changes to a copy, and names the state before and after |
| `Digest` | Names all that a copy holds, to find changes by `verify_command` |
| `Promote` | Opens production. `Apply` makes the changes and stores the session with them, both or neither. `Applied` finds that record after a crash |
| `Cleanup` | Removes a copy |

`Apply` calls `Check` with the state that it found and the one that it made, before it commits. Seigo compares both with the witness. A surface that
skips the check, or keeps no record of the session, gets `promotion_incomplete`. Seigo notices this
**after** the surface wrote. A surface runs inside the server and is trusted like the server, so review it like the server.

- The `sql` field of a change holds the text that the surface understands. It does not have to be SQL.
- A surface takes no `invariants`, `allow_destructive`, `skip_unchanged` or `branch`. Put such checks into `Verify`.
- It takes no `sensitive`, `sensitive_tables` or `masking` either. Mask in `Clone`.
- It cannot be used with `verifier_url`, and a rule about SQL refuses its sessions.
- `seigo serve` does not start if the file names a surface that the program does not have.

`internal/server/shadow_surface_e2e_test.go` has a complete one in 150 lines. The package is under `internal/`, so your build has
to be in a copy of this repository.

## What an agent's copy is

- The Git clone has the target branch only, not the objects of other sessions.
- A PostgreSQL copy has a login of its own, with at most 16 connections. The
  timeouts on it are defaults that the agent can change. The password is not in
  PostgreSQL's log: the server gets a verifier.
- The data is real, except for the columns under [`masking`](#hide-sensitive-columns).
