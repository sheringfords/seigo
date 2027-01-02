// Sends a write once, with one table in the application's own PostgreSQL.
// States: pending (leased), unknown (may have happened), not_sent (safe to retry),
// succeeded (final), failed (final via settleUnknown). Expired pending counts as unknown.
// index.d.mts has the types and API docs; npm run check compares the two.

/** @import * as api from "./index.mjs" */
/**
 * @typedef {object} Row
 * @property {boolean} [claimed]
 * @property {"pending" | "unknown" | "not_sent" | "succeeded" | "failed"} state
 * @property {number} generation
 * @property {string | null} input_hash
 * @property {string | null} result
 * @property {string | null} note
 * @property {number | null} lease_ms
 */

export class NotSentError extends Error {
  name = "NotSentError";
}

/** @implements {api.OnceError} */
export class OnceError extends Error {
  name = "OnceError";

  /** @param {api.OnceErrorCode} code @param {string} key @param {string} message @param {ErrorOptions} [options] */
  constructor(code, key, message, options) {
    super(`seigo-once: ${JSON.stringify(key)}: ${message}`, options);
    this.code = code;
    this.key = key;
  }
}

/** @implements {api.InFlightError} */
export class InFlightError extends OnceError {
  name = "InFlightError";

  /** @param {string} key @param {number} retryAfterMs */
  constructor(key, retryAfterMs) {
    super("IN_FLIGHT", key, "another caller sends this write now");
    this.retryAfterMs = retryAfterMs;
  }
}

/** @implements {api.UncertainError} */
export class UncertainError extends OnceError {
  name = "UncertainError";

  /** @param {string} key @param {number} generation @param {string} message @param {ErrorOptions} [options] @param {api.OnceErrorCode} [code] */
  constructor(key, generation, message, options, code = "UNCERTAIN") {
    super(code, key, message, options);
    this.generation = generation;
  }
}

/** @implements {api.ResultNotSavedError} */
export class ResultNotSavedError extends UncertainError {
  name = "ResultNotSavedError";

  /** @param {string} key @param {number} generation @param {unknown} result @param {string} message @param {ErrorOptions} [options] */
  constructor(key, generation, result, message, options) {
    super(key, generation, message, options, "RESULT_NOT_SAVED");
    this.result = result;
  }
}

/** @implements {api.FailedError} */
export class FailedError extends OnceError {
  name = "FailedError";

  /** @param {string} key @param {api.JsonValue | undefined} result @param {string | null} note */
  constructor(key, result, note) {
    super("FAILED", key, `the write was settled as failed${note ? `: ${note}` : ""}`);
    this.result = result;
    this.note = note;
  }
}

export class InputMismatchError extends OnceError {
  name = "InputMismatchError";

  /** @param {string} key */
  constructor(key) {
    super("INPUT_MISMATCH", key, "the key belongs to a write with another inputHash, or with none");
  }
}

export class NotUnknownError extends OnceError {
  name = "NotUnknownError";

  /** @param {string} key @param {string} message */
  constructor(key, message) {
    super("NOT_UNKNOWN", key, message);
  }
}

// A lease that is over makes a pending row unknown, also if nobody has asked since.
const IS_UNKNOWN = "(state = 'unknown' OR (state = 'pending' AND lease_until <= clock_timestamp()))";
const IS_OPEN = "state IN ('pending', 'unknown')";

/** @type {typeof api.ensureSchema} */
export async function ensureSchema(db, options = {}) {
  const { table, index } = names(options.table);
  // The lock makes this safe if many processes start at once. A role that may not create
  // tables can call it too, once the table is there.
  await run(db, `DO $seigo$
BEGIN
  PERFORM pg_advisory_xact_lock(7300110210110101);
  IF to_regclass('${table}') IS NULL THEN
    CREATE TABLE ${table} (
      key         text PRIMARY KEY,
      state       text NOT NULL CHECK (state IN ('pending', 'unknown', 'not_sent', 'succeeded', 'failed')),
      generation  integer NOT NULL,
      input_hash  text,
      lease_until timestamptz,
      result      text,
      last_error  text,
      note        text,
      created_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
      updated_at  timestamptz NOT NULL DEFAULT clock_timestamp()
    );
    CREATE INDEX ${index} ON ${table} (created_at, key) WHERE ${IS_OPEN};
  END IF;
END
$seigo$`, []);
}

/** @type {typeof api.once} */
export async function once(db, options) {
  const { key, find, leaseMs = 60_000, waitMs = 0, inputHash } = options;
  const { table } = names(options.table);
  checkKey(key);
  checkInteger("leaseMs", leaseMs, 1);
  checkInteger("waitMs", waitMs, 0);
  if (typeof options.do !== "function" || (find !== undefined && typeof find !== "function")) {
    throw new TypeError("seigo-once: do must be a function, and find too if it is there");
  }
  if (inputHash !== undefined && (typeof inputHash !== "string" || inputHash === "")) {
    throw new TypeError("seigo-once: inputHash must be a string that is not empty");
  }

  const write = new Write(db, table, key);
  const deadline = performance.now() + waitMs;
  for (let pause = 20; ; pause = Math.min(pause * 2, 500)) {
    const started = performance.now();
    const hit = await write.claimOrRead(leaseMs, inputHash);
    if (hit?.claimed) {
      await write.checkClaim(hit.generation, started + leaseMs);
      return write.send(hit.generation, options.do);
    }

    // A concurrent insert can hide from this statement's snapshot; re-read once if empty.
    const row = hit ?? await write.read();
    if (!row) {
      throw new OnceError("NOT_VISIBLE", key, "the key is taken, and this role cannot read its row");
    }
    if (inputHash !== undefined && inputHash !== row.input_hash) {
      throw new InputMismatchError(key);
    }
    switch (row.state) {
      case "succeeded":
        return parse(row.result);
      case "failed":
        throw new FailedError(key, parse(row.result), row.note);
      case "unknown":
        return write.look(row.generation, find);
      case "not_sent":
        continue; // released since the claim
    }
    const left = deadline - performance.now();
    if (left <= 0) {
      throw new InFlightError(key, Math.ceil(row.lease_ms ?? 0));
    }
    await sleep(Math.min(pause, left));
  }
}

/** @type {typeof api.listUnknown} */
export async function listUnknown(db, options = {}) {
  const { table } = names(options.table);
  const { limit } = options;
  if (limit !== undefined) {
    checkInteger("limit", limit, 1);
  }
  const rows = await run(db, `SELECT key, generation, input_hash,
      coalesce(last_error, 'the lease ended before an outcome was saved') AS last_error,
      (extract(epoch FROM created_at) * 1000)::double precision AS created_ms,
      (extract(epoch FROM updated_at) * 1000)::double precision AS updated_ms
    FROM ${table} WHERE ${IS_OPEN} AND ${IS_UNKNOWN}
    ORDER BY created_at, key LIMIT $1::text::bigint`, [limit === undefined ? null : String(limit)]);
  return rows.map((row) => ({
    key: row.key,
    generation: row.generation,
    attempts: row.generation, // only a claim raises it
    inputHash: row.input_hash,
    lastError: row.last_error,
    createdAt: new Date(row.created_ms),
    updatedAt: new Date(row.updated_ms),
  }));
}

/** @type {typeof api.settleUnknown} */
export async function settleUnknown(db, key, settlement, options = {}) {
  const { disposition, result, note, expectedGeneration } = settlement;
  const { table } = names(options.table);
  checkKey(key);
  if (disposition !== "succeeded" && disposition !== "failed") {
    throw new TypeError('seigo-once: disposition must be "succeeded" or "failed"');
  }
  if (expectedGeneration !== undefined) {
    checkInteger("expectedGeneration", expectedGeneration, 1);
  }
  const settled = await run(db, `UPDATE ${table}
    SET state = $2::text, result = $3::text, note = $4::text, lease_until = NULL, updated_at = clock_timestamp()
    WHERE key = $1::text AND ${IS_UNKNOWN} AND generation = coalesce($5::text::integer, generation)
    RETURNING key`,
  [key, disposition, stringify(result), clean(note), expectedGeneration === undefined ? null : String(expectedGeneration)]);
  if (settled.length > 0) {
    return;
  }
  const row = await new Write(db, table, key).read();
  if (!row) {
    throw new NotUnknownError(key, "there is no such write");
  }
  throw new NotUnknownError(key, row.state === "unknown"
    ? `it has generation ${row.generation} now, not ${expectedGeneration}. Look at it again`
    : `its state is ${row.state}, so there is nothing to settle`);
}

// Write is one row of the table.
class Write {
  /** @param {api.Queryer} db @param {string} table @param {string} key */
  constructor(db, table, key) {
    this.db = db;
    this.table = table;
    this.key = key;
  }

  /**
   * Claims a new or not_sent key, or returns the existing row in one round trip.
   * @param {number} leaseMs @param {string | undefined} inputHash @returns {Promise<Row | undefined>}
   */
  async claimOrRead(leaseMs, inputHash) {
    const rows = await run(this.db, `WITH claimed AS (
      INSERT INTO ${this.table} AS held (key, state, generation, input_hash, lease_until)
      VALUES ($1::text, 'pending', 1, $2::text, clock_timestamp() + $3::text::double precision * interval '1 millisecond')
      ON CONFLICT (key) DO UPDATE
        SET state = 'pending', generation = held.generation + 1, lease_until = excluded.lease_until,
            last_error = NULL, updated_at = clock_timestamp()
        WHERE held.state = 'not_sent' AND (excluded.input_hash IS NULL OR excluded.input_hash = held.input_hash)
      RETURNING generation)
      SELECT true AS claimed, generation, NULL::text AS state, NULL::text AS input_hash, NULL::text AS result, NULL::text AS note, NULL::double precision AS lease_ms FROM claimed
      UNION ALL
      SELECT false AS claimed, generation, CASE WHEN ${IS_UNKNOWN} THEN 'unknown' ELSE state END AS state, input_hash, result, note,
        (extract(epoch FROM lease_until - clock_timestamp()) * 1000)::double precision AS lease_ms
      FROM ${this.table} WHERE key = $1::text AND NOT EXISTS (SELECT 1 FROM claimed)`, [this.key, inputHash ?? null, String(leaseMs)]);
    return rows[0];
  }

  /**
   * Gives the claim back if it must not be used. In a transaction a crash would take the
   * row away, and the next caller would send again.
   * @param {number} generation @param {number} leaseEnd
   */
  async checkClaim(generation, leaseEnd) {
    /** @type {unknown} */
    let problem;
    try {
      // Only a transaction that is still open has an ID here: the claim wrote a row.
      const [row] = await run(this.db, "SELECT txid_current_if_assigned() IS NOT NULL AS open", []);
      if (row?.open !== false) {
        problem = new OnceError("IN_TRANSACTION", this.key, "db is in a transaction. Give once a pool, or a client that commits each statement");
      } else if (performance.now() >= leaseEnd) {
        problem = new OnceError("NOT_STARTED", this.key, "the lease ended before do could start. Nothing was sent");
      } else {
        return;
      }
    } catch (error) {
      problem = error;
    }
    await this.close(generation, "not_sent", messageOf(problem)).catch(ignore);
    throw problem;
  }

  /**
   * @template T
   * @param {number} generation @param {() => Promise<T> | T} send
   * @returns {Promise<T>}
   */
  async send(generation, send) {
    let result;
    try {
      result = await send();
    } catch (cause) {
      const notSent = cause instanceof NotSentError;
      // If this fails too, the lease ends and the row is unknown.
      await this.close(generation, notSent ? "not_sent" : "unknown", messageOf(cause)).catch(ignore);
      if (notSent) {
        throw cause;
      }
      throw new UncertainError(this.key, generation, `do failed, and the write may have happened: ${messageOf(cause)}`, { cause });
    }
    return this.save(generation, result);
  }

  /**
   * Asks find about a write whose outcome is unknown. That it sees nothing proves
   * nothing: the request can still be on its way.
   * @template T
   * @param {number} generation @param {api.OnceOptions<T>["find"]} find
   * @returns {Promise<T>}
   */
  async look(generation, find) {
    if (!find) {
      throw new UncertainError(this.key, generation, "the write may have happened, and there is no find to ask");
    }
    let seen;
    try {
      seen = await find();
    } catch (cause) {
      throw new UncertainError(this.key, generation, `the write may have happened, and find failed: ${messageOf(cause)}`, { cause });
    }
    if (seen?.found !== true) {
      throw new UncertainError(this.key, generation, "the write may have happened, and find did not see it");
    }
    return this.save(generation, seen.result);
  }

  /**
   * Records that the write happened. The caller gets what the table has, so every call
   * returns the same.
   * @template T
   * @param {number} generation @param {T} result
   * @returns {Promise<T>}
   */
  async save(generation, result) {
    /** @type {unknown} */
    let cause;
    try {
      const text = stringify(result);
      for (const pause of [50, 250, 0]) {
        try {
          const rows = await run(this.db, `UPDATE ${this.table}
            SET state = 'succeeded', result = $3::text, last_error = NULL, lease_until = NULL, updated_at = clock_timestamp()
            WHERE key = $1::text AND generation = $2::text::integer AND ${IS_OPEN}
            RETURNING key`, [this.key, String(generation), text]);
          if (rows.length > 0) {
            return parse(text);
          }
          // Settled by somebody else, or by a try whose answer was lost.
          const row = await this.read();
          if (row?.state === "succeeded") {
            return parse(row.result);
          }
          cause = new Error(`the state of the row is ${row?.state ?? "not there"}`);
          break;
        } catch (error) {
          cause = error;
          await sleep(pause);
        }
      }
    } catch (error) {
      cause = error;
    }
    await this.close(generation, "unknown", `the write happened, and its result was not saved: ${messageOf(cause)}`).catch(ignore);
    throw new ResultNotSavedError(this.key, generation, result, `the write happened, and its result was not saved: ${messageOf(cause)}`, { cause });
  }

  /**
   * Ends a send without an outcome.
   * @param {number} generation @param {"unknown" | "not_sent"} state @param {string} error
   */
  async close(generation, state, error) {
    await run(this.db, `UPDATE ${this.table}
      SET state = $3::text, last_error = $4::text, lease_until = NULL, updated_at = clock_timestamp()
      WHERE key = $1::text AND generation = $2::text::integer AND ${IS_OPEN}`, [this.key, String(generation), state, clean(error)]);
  }

  /** @returns {Promise<Row | undefined>} */
  async read() {
    const rows = await run(this.db, `SELECT CASE WHEN ${IS_UNKNOWN} THEN 'unknown' ELSE state END AS state,
        generation, input_hash, result, note,
        (extract(epoch FROM lease_until - clock_timestamp()) * 1000)::double precision AS lease_ms
      FROM ${this.table} WHERE key = $1::text`, [this.key]);
    return rows[0];
  }
}

/** @param {api.Queryer} db @param {string} sql @param {(string | null)[]} params @returns {Promise<any[]>} */
async function run(db, sql, params) {
  const answer = await db.query(sql, params);
  if (!Array.isArray(answer?.rows)) {
    throw new TypeError("seigo-once: db.query must return { rows }");
  }
  return answer.rows;
}

/** @param {string} [table] */
function names(table = "seigo_once") {
  // PostgreSQL cuts a name after 63 bytes, and the index adds 5.
  if (typeof table !== "string" || !/^(?:[A-Za-z_][A-Za-z0-9_]{0,62}\.)?[A-Za-z_][A-Za-z0-9_]{0,57}$/.test(table)) {
    throw new TypeError("seigo-once: table must be name or schema.name, of letters, digits and _, with at most 58 characters in the name");
  }
  const parts = table.split(".");
  return { table: parts.map((part) => `"${part}"`).join("."), index: `"${parts.at(-1)}_open"` };
}

/** @param {string} key */
function checkKey(key) {
  // PostgreSQL has no zero byte in text, and half of a surrogate pair would become another key.
  if (typeof key !== "string" || key === "" || key.length > 512 || /[\0\p{Surrogate}]/u.test(key)) {
    throw new TypeError("seigo-once: key must be text of 1 to 512 characters");
  }
}

/** @param {string} name @param {number} value @param {number} least */
function checkInteger(name, value, least) {
  if (!Number.isInteger(value) || value < least || value > 2 ** 31 - 1) {
    throw new TypeError(`seigo-once: ${name} must be a whole number of at least ${least}`);
  }
}

/** @param {unknown} value @returns {string | null} */
function stringify(value) {
  const text = JSON.stringify(value);
  if (text === undefined && value !== undefined) {
    throw new TypeError("JSON has no form for the result");
  }
  return text ?? null;
}

/** @param {string | null} text @returns {any} */
function parse(text) {
  return text === null ? undefined : JSON.parse(text);
}

/** @param {string | undefined} text */
function clean(text) {
  return text === undefined ? null : text.replaceAll("\0", "").slice(0, 2000);
}

/** @param {unknown} error */
function messageOf(error) {
  return error instanceof Error ? error.message : String(error);
}

/** @param {number} ms */
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function ignore() {}
