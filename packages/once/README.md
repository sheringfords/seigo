# seigo-once

Send a write once from Node.js, with one table in your own PostgreSQL. There is no server to run, and the package has no dependencies.

An agent or a job sends a mail, and the answer gets lost. Did the mail go out? A retry can send it twice.
`once` records the write in your database before it sends. A repeat gets the saved result. If the outcome is unknown, `once` looks for the write and does not send it again.

## Start

You need Node.js 20 or newer (20.19+ for CommonJS `require`, or `await import("seigo-once")` on 20.0 to 20.18) and PostgreSQL 14 or newer. The types need TypeScript 5.4 or newer with `moduleResolution` set to `node16`, `nodenext`, or `bundler`.

```bash
npm install seigo-once pg
```

Version 0.1.0 is not on npm yet. Until then, clone the [repository](https://github.com/sheringfords/seigo) and run `npm install ../seigo/packages/once pg`.

```js
import pg from "pg";
import { ensureSchema, once } from "seigo-once";

const pool = new pg.Pool({ connectionString: process.env.DATABASE_URL });
await ensureSchema(pool); // creates the table seigo_once if it is not there

const mail = await once(pool, {
  key: "invoice-42-reminder",
  do: () => sendMail({ to, subject, body }),
  find: async () => {
    const mail = await findInSentItems("invoice-42-reminder");
    return mail ? { found: true, result: { id: mail.id } } : { found: false };
  },
});
```

To see a lost answer, run the [demo](https://github.com/sheringfords/seigo/blob/main/examples/seigo-once-demo.mjs) in the same folder. It sends a mail to an API on your machine, without `once` and with it. It uses a table of its own and deletes it. If you do not have PostgreSQL running locally, start a throwaway container first (`docker run --rm -p 5432:5432 -e POSTGRES_PASSWORD=postgres postgres:18`):

```bash
curl -fsSLO https://raw.githubusercontent.com/sheringfords/seigo/main/examples/seigo-once-demo.mjs
DATABASE_URL=postgres://postgres:postgres@127.0.0.1:5432/postgres node seigo-once-demo.mjs
```

## What a call does

| The key is | `once` |
| :--- | :--- |
| new | commits a row, runs `do`, saves the result and returns it |
| saved | returns the saved result |
| sent by another caller now | throws `InFlightError`, or waits up to `waitMs` |
| unknown, because `do` threw, the process died or the lease ended | runs `find` |
| settled as failed | throws `FailedError` with the saved result and note |

`find` settles an unknown write only with `{ found: true, result }`. If it answers `{ found: false }` or throws, `once` throws `UncertainError` and the write stays unknown.
It is not sent again, because a request can arrive late. The next call asks `find` again.

**Rules for your code**

- One intent has one key. Do not put a time or a random value into the key.
- `do` sends one write. Put the key into it, such as in a header or a field, so that `find` can look for it.
- `find` only reads.
- Throw `NotSentError` in `do` only if nothing left the process, such as for a failed check of the input. The next call then sends. Every other error makes the write unknown.
- `leaseMs` (60 seconds) is longer than `do` can take. After it, other callers ask `find`. They do not send.
- Results are saved as JSON, and every call gets what JSON gives back. TypeScript refuses a result that changes on the way, such as a `Date`, a `Map` or a `bigint`. Return `date.toISOString()` instead.

## Settle what nobody knows

```js
import { listUnknown, settleUnknown } from "seigo-once";

for (const write of await listUnknown(pool)) {
  console.log(write.key, write.attempts, write.createdAt, write.lastError);
}

await settleUnknown(pool, "invoice-42-reminder", {
  disposition: "succeeded", // or "failed"
  result: { id: "AAMk..." },
  note: "Ann saw it in Sent Items",
  expectedGeneration: 1, // write.generation from the list
});
```

`failed` says that the write did not happen. Its key never sends again, so send the write under a new key.
With `expectedGeneration`, a decision about an older send is refused with `NotUnknownError`.

## Other clients

`once` needs an object with `query(sql, params)` that returns `{ rows }`. A pool or a client of `pg` fits as it is. All parameters are text or null.

```js
const db = { query: async (text, params) => ({ rows: await sql.unsafe(text, params) }) };                 // postgres.js
const db = drizzle.$client;                                                                               // Drizzle with pg
const db = { query: async (text, params) => ({ rows: await prisma.$queryRawUnsafe(text, ...params) }) };  // Prisma
```

Each statement must be committed when `query` returns. Pass a `Pool` or an idle `Client`, not a `Client` inside `BEGIN ... COMMIT`: in an open transaction a crash would take the row away, so `once` refuses to send there (`IN_TRANSACTION`).
Your row security and session settings apply. A `query` that wraps each statement in a transaction of its own works.

## Options and errors

`once(db, { key, do, find, leaseMs, waitMs, inputHash, table })`. `table` is `name` or `schema.name`, and the other functions take it in a last argument: `listUnknown(db, { table })`.

`inputHash` is a hash of the input that you make. The same key with another hash, or with one where none was saved, is refused.

| Error | `code` | Meaning |
| :--- | :--- | :--- |
| `InFlightError` | `IN_FLIGHT` | Another caller sends now. `retryAfterMs` says when its lease ends |
| `UncertainError` | `UNCERTAIN` | The write may have happened |
| `ResultNotSavedError` | `RESULT_NOT_SAVED` | The write happened. `result` is what it gave, and the table does not have it. It is an `UncertainError` too |
| `FailedError` | `FAILED` | A person or a program settled the write as failed |
| `InputMismatchError` | `INPUT_MISMATCH` | The key belongs to another input |
| `NotUnknownError` | `NOT_UNKNOWN` | `settleUnknown` found nothing to settle |
| `OnceError` | `IN_TRANSACTION`, `NOT_STARTED`, `NOT_VISIBLE` | Nothing was sent: `db` is in a transaction, the claim took longer than the lease, or the role cannot read the row |

An error of your database client comes through as it is. Then `do` did not run.

## What it does not do

- **It controls what it sends, not what the target does.** That an effect happens exactly once also needs a `find` that tells the truth. If nothing was sent before a crash, the write stays unknown until somebody settles it.
- **The row has to survive.** With `synchronous_commit = off`, or after a failover to a replica that is behind, PostgreSQL can lose a committed row. The next call then sends again. This is also so if you delete a row.
- **Use one database that takes writes.** Two databases do not know each other's keys.
- **The table has your results and error messages.** Keep secrets out of them. Delete old rows whose state is `succeeded` or `failed` once no retry can come.

[Seigo](https://github.com/sheringfords/seigo) is the server for the case that the caller must not hold the credentials. This package does not need it.

## License

[Apache-2.0](LICENSE) or [MIT](LICENSE-MIT), at your option.
