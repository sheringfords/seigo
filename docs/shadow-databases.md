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

## What an agent's copy is

- The Git clone has the target branch only, not the objects of other sessions.
- A PostgreSQL copy has a login of its own, with at most 16 connections. The
  timeouts on it are defaults that the agent can change. The password is not in
  PostgreSQL's log: the server gets a verifier.
- The data is real and not masked.
