// For a target: a service that `seigo serve` sends writes to, with
// `fence_token_header: true`.
//
// A lock of Seigo's ends after a time, also when the write that holds it is still on its
// way. The token of the next write has a higher epoch, so a target that remembers the
// highest one can refuse the late write.
//
// The comparison is worth nothing if it is made before the write: another write can come
// in between. Both have to be one transaction, so `store` below is a function that opens
// it.
//
// The token is not signed. A target has to know in another way that a request is from
// Seigo, for example by a credential that only Seigo has.
import { parse_fence_token } from "./protocol.mjs";

export class FenceError extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = "FenceError";
    this.status = status;
    this.code = code;
  }
}

/** A write with a higher epoch was here already. */
export class StaleFenceError extends FenceError {
  constructor(message = "a write with a newer fence token was applied already") {
    super(message, 409, "stale_fence_token");
    this.name = "StaleFenceError";
  }
}

/**
 * Whether a write may be applied after the last one. Every new generation has a higher
 * epoch. The same epoch is good only for the same holder: that is one request which
 * arrived twice.
 */
export function fenceAdmits(fence, last) {
  return !last || fence.epoch > BigInt(last.epoch) || fenceRepeats(fence, last);
}

/** Whether this is the write that was applied last. It must not be applied again. */
export function fenceRepeats(fence, last) {
  return !!last && fence.epoch === BigInt(last.epoch) && fence.holder !== "" && fence.holder === last.holder;
}

/**
 * Read the fence of a request. `resource` is what the request writes to, by the target's
 * own account: Seigo knows it only from the caller, so a token for another one proves
 * nothing.
 */
export function readFence(headers, resource) {
  const invalid = (why) => new FenceError(why, 400, "fence_token_invalid");
  const token = headers.get("x-seigo-fence-token");
  if (!token) throw new FenceError("the request has no X-Seigo-Fence-Token", 428, "fence_token_required");
  let parsed;
  try {
    parsed = parse_fence_token(token);
  } catch {
    throw invalid("the fence token cannot be read");
  }
  const [name, epoch, version] = parsed;
  if (!resource || name !== resource) throw invalid("the fence token is for another resource");
  // The first lock has the epoch 1.
  if (BigInt(epoch) === 0n) throw invalid("the fence token has no epoch");
  return { resource: name, epoch: BigInt(epoch), version: BigInt(version), holder: headers.get("idempotency-key") ?? "" };
}

class Rollback extends Error {}

/** See fence.d.mts. */
export function requireFence({ store, resource, write }) {
  return async (request) => {
    let answer;
    try {
      const fence = readFence(request.headers, await resource(request));
      await store(fence, async (tx, repeated) => {
        answer = undefined;
        const made = await write(request, { tx, fence, repeated });
        // The body is read here: a stream that fails must not follow a commit.
        const body = made.body === null ? null : await made.arrayBuffer();
        answer = new Response(body, { status: made.status, statusText: made.statusText, headers: made.headers });
        if (made.status >= 400) throw new Rollback("the write was refused");
      });
      if (!answer) throw new Error("the store did not call the write");
      return answer;
    } catch (err) {
      if (err instanceof Rollback && answer) return answer;
      if (err instanceof FenceError) return refuse(err.status, err.code);
      // Whatever failed, the caller cannot know what was committed.
      return refuse(500, "fence_store_failed");
    }
  };
}

function refuse(status, code) {
  return new Response(JSON.stringify({ error: code }), { status, headers: { "content-type": "application/json" } });
}

const TABLE = /^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$/;

function checked(table) {
  if (!TABLE.test(table)) throw new Error(`${JSON.stringify(table)} is no name of a table`);
  return table;
}

/** The table that advanceFence needs, for SQLite and PostgreSQL. */
export function fenceSchema(table) {
  return `CREATE TABLE IF NOT EXISTS ${checked(table)} (resource TEXT PRIMARY KEY, last_fence_epoch BIGINT NOT NULL, holder TEXT NOT NULL)`;
}

/** See fence.d.mts. */
export async function advanceFence(run, table, fence) {
  checked(table);
  // A database would round a larger number, or keep it for ever.
  if (fence.epoch > 0x7fffffffffffffffn) throw new FenceError("the epoch does not fit into a BIGINT", 400, "fence_token_invalid");
  const epoch = String(fence.epoch);
  // The comparison is part of the statement that stores the epoch.
  const newer = await run(
    `INSERT INTO ${table} AS t (resource, last_fence_epoch, holder) VALUES ($1, $2, $3)
     ON CONFLICT (resource) DO UPDATE SET last_fence_epoch = excluded.last_fence_epoch, holder = excluded.holder
     WHERE t.last_fence_epoch < excluded.last_fence_epoch`, [fence.resource, epoch, fence.holder]);
  if (Number(newer) > 0) return false;
  const same = await run(
    `UPDATE ${table} SET holder = $1 WHERE resource = $2 AND last_fence_epoch = $3 AND holder = $1 AND holder <> ''`,
    [fence.holder, fence.resource, epoch]);
  if (Number(same) > 0) return true;
  throw new StaleFenceError();
}
