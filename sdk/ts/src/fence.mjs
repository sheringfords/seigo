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
import crypto from "node:crypto";
import { parse_fence_token_parts } from "./protocol.mjs";

const FENCE_V2_DOMAIN = "seigo.fence.v2\0";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function toEd25519Key(publicKey) {
  if (publicKey instanceof crypto.KeyObject) {
    if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("not an ed25519 key");
    return publicKey;
  }
  if (typeof publicKey === "string") {
    const s = publicKey.trim();
    if (s.includes("BEGIN PUBLIC KEY")) {
      const key = crypto.createPublicKey(s);
      if (key.asymmetricKeyType !== "ed25519") throw new Error("not an ed25519 key");
      return key;
    }
    const raw = Buffer.from(s, "base64url");
    if (raw.length !== 32) throw new Error("invalid raw ed25519 key");
    return crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
  }
  if (publicKey instanceof Uint8Array) {
    const buf = Buffer.from(publicKey);
    if (buf.subarray(0, 26).toString("ascii") === "-----BEGIN PUBLIC KEY-----") {
      return toEd25519Key(buf.toString("ascii"));
    }
    if (buf.length === 32) {
      return crypto.createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, buf]), format: "der", type: "spki" });
    }
    if (buf.length === ED25519_SPKI_PREFIX.length + 32 && buf.subarray(0, ED25519_SPKI_PREFIX.length).equals(ED25519_SPKI_PREFIX)) {
      return crypto.createPublicKey({ key: buf, format: "der", type: "spki" });
    }
  }
  throw new Error("unsupported Ed25519 public key");
}

export class FenceError extends Error {
  constructor(message, status, code) {
    super(message);
    this.name = "FenceError";
    this.status = status;
    this.code = code;
  }
}

/** The fence token signature is missing or invalid. */
export class FenceSignatureError extends FenceError {
  constructor(message = "the fence token signature is missing or invalid") {
    super(message, 401, "fence_signature_invalid");
    this.name = "FenceSignatureError";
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
 * nothing. When `options.publicKey` is set, the token must be a signed ft2 token
 * verified against that Ed25519 public key.
 */
export function readFence(headers, resource, options = undefined) {
  const invalid = (why) => new FenceError(why, 400, "fence_token_invalid");
  const token = headers.get("x-seigo-fence-token");
  if (!token) throw new FenceError("the request has no X-Seigo-Fence-Token", 428, "fence_token_required");
  let parsed;
  try {
    parsed = parse_fence_token_parts(token);
  } catch {
    throw invalid("the fence token cannot be read");
  }
  const { resource: name, epoch, version, signature } = parsed;
  if (!resource || name !== resource) throw invalid("the fence token is for another resource");
  // The first lock has the epoch 1.
  if (BigInt(epoch) === 0n) throw invalid("the fence token has no epoch");
  const publicKey = options && typeof options === "object" ? options.publicKey : undefined;
  if (publicKey !== undefined && publicKey !== null) {
    if (!signature) throw new FenceSignatureError("the fence token is unsigned");
    let keyObj;
    try {
      keyObj = toEd25519Key(publicKey);
    } catch {
      throw new FenceSignatureError("invalid fence verification key");
    }
    const encRes = Buffer.from(name, "utf8").toString("base64url");
    const msg = Buffer.from(`${FENCE_V2_DOMAIN}ft2.${encRes}.${epoch}.${version}`, "utf8");
    if (!crypto.verify(null, msg, keyObj, signature)) {
      throw new FenceSignatureError("the fence token signature is invalid");
    }
  }
  return { resource: name, epoch: BigInt(epoch), version: BigInt(version), holder: headers.get("idempotency-key") ?? "" };
}

class Rollback extends Error {}

/** See fence.d.mts. */
export function requireFence({ store, resource, write, publicKey }) {
  return async (request) => {
    let answer;
    try {
      const fence = readFence(request.headers, await resource(request), publicKey !== undefined ? { publicKey } : undefined);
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
