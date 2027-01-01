/** Seigo v1 protocol helpers for Node/ESM. Trust anchors are always caller-pinned. */
import crypto from "node:crypto";

function requireValid(condition) {
  if (!condition) throw new Error("receipt verification failed");
}
function equal(a, b) {
  requireValid(a === b);
}

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

export function jcs(value, depth = 0) {
  if (depth > 128) throw new Error("JSON nesting exceeds 128");
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number");
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (typeof value === "string") {
    validString(value);
    return JSON.stringify(value);
  }
  if (Array.isArray(value))
    return "[" + value.map((v) => jcs(v, depth + 1)).join(",") + "]";
  if (
    typeof value !== "object" ||
    (Object.getPrototypeOf(value) !== Object.prototype &&
      Object.getPrototypeOf(value) !== null)
  )
    throw new Error("expected a JSON value");
  const keys = Object.keys(value).sort((a, b) => {
    const ba = Buffer.from(a, "utf16le").swap16();
    const bb = Buffer.from(b, "utf16le").swap16();
    return Buffer.compare(ba, bb);
  });
  return (
    "{" +
    keys.map((k) => jcs(k) + ":" + jcs(value[k], depth + 1)).join(",") +
    "}"
  );
}

class ReceiptNumber {
  constructor(literal) {
    this.literal = literal;
  }
  valueOf() {
    return Number(this.literal);
  }
}

function proofJSON(value, depth = 0) {
  if (depth > 128) throw new Error("receipt nesting exceeds 128");
  if (value instanceof ReceiptNumber) return value.literal;
  if (value === null || typeof value !== "object")
    return JSON.stringify(value)
      .replace(/\u2028/g, "\\u2028")
      .replace(/\u2029/g, "\\u2029");
  if (Array.isArray(value))
    return "[" + value.map((v) => proofJSON(v, depth + 1)).join(",") + "]";
  const keys = Object.keys(value).sort((a, b) =>
    Buffer.compare(Buffer.from(a), Buffer.from(b)),
  );
  return (
    "{" +
    keys
      .map((k) => proofJSON(k) + ":" + proofJSON(value[k], depth + 1))
      .join(",") +
    "}"
  );
}

export function canonical_key(c) {
  if (!c.principal.trim() || !c.target.trim())
    throw new Error("principal and target required");
  const obj = { v: 1, principal: c.principal.trim(), target: c.target.trim() };
  const explicit = (c.explicit_key || "").trim();
  let prefix;
  if (explicit) {
    obj.kind = "explicit";
    obj.key = explicit;
    prefix = "sk1x_";
  } else {
    if (!c.tool?.trim()) throw new Error("tool required for derived key");
    let args =
      typeof c.arguments === "string"
        ? strict_loads(c.arguments || "null")
        : (c.arguments ?? {});
    if (args === null) args = {};
    if (typeof args === "object" && !Array.isArray(args))
      args = Object.fromEntries(
        Object.entries(args).filter(([k]) => k !== "_meta"),
      );
    obj.kind = "derived";
    obj.tool = c.tool.trim();
    obj.arguments = args;
    prefix = "sk1_";
  }
  const data = Buffer.concat([
    Buffer.from("seigo.key.v1\0"),
    Buffer.from(jcs(obj), "utf8"),
  ]);
  return prefix + sha256Hex(data);
}

function parseUint64(s) {
  if (!/^(0|[1-9][0-9]*)$/.test(s)) throw new Error("invalid uint64");
  const n = BigInt(s);
  if (n < 0n || n > (1n << 64n) - 1n) throw new Error("uint64 overflow");
  return s;
}

export function parse_fence_token_parts(raw) {
  const s = raw.trim();
  let resource, epoch, version, signature = null;
  if (s.startsWith("ft2.")) {
    const parts = s.slice(4).split(".");
    if (parts.length !== 4) throw new Error("invalid ft2 fence");
    const [enc, ep, ver, sigEnc] = parts;
    if (!/^[A-Za-z0-9_-]+$/.test(enc)) throw new Error("invalid base64url");
    const decoded = Buffer.from(enc, "base64url");
    if (decoded.toString("base64url") !== enc)
      throw new Error("non-canonical base64url");
    resource = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(decoded);
    if (!/^[A-Za-z0-9_-]+$/.test(sigEnc)) throw new Error("invalid signature base64url");
    const sigBuf = Buffer.from(sigEnc, "base64url");
    if (sigBuf.length !== 64 || sigBuf.toString("base64url") !== sigEnc)
      throw new Error("non-canonical signature");
    epoch = ep;
    version = ver;
    signature = sigBuf;
  } else if (s.startsWith("ft1.")) {
    const parts = s.slice(4).split(".");
    if (parts.length !== 3) throw new Error("invalid ft1 fence");
    const [enc, ep, ver] = parts;
    if (!/^[A-Za-z0-9_-]+$/.test(enc)) throw new Error("invalid base64url");
    const decoded = Buffer.from(enc, "base64url");
    if (decoded.toString("base64url") !== enc)
      throw new Error("non-canonical base64url");
    resource = new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: true,
    }).decode(decoded);
    epoch = ep;
    version = ver;
  } else {
    const idx2 = s.lastIndexOf(":");
    const idx1 = s.lastIndexOf(":", idx2 - 1);
    if (idx1 <= 0 || idx2 <= idx1 + 1) throw new Error("invalid legacy fence");
    resource = s.slice(0, idx1);
    epoch = s.slice(idx1 + 1, idx2);
    version = s.slice(idx2 + 1);
  }
  if (!resource) throw new Error("empty resource");
  validString(resource);
  return { resource, epoch: parseUint64(epoch), version: parseUint64(version), signature };
}

export function parse_fence_token(raw) {
  const { resource, epoch, version } = parse_fence_token_parts(raw);
  return [resource, epoch, version];
}

// Domain in front of an event's digest, by event schema version. Version "1",
// from before v1.0, has none.
const EVENT_DOMAINS = new Map([
  ["1", ""],
  ["2", "seigo.event.v1\0"],
]);

/** Accept original JSON text/bytes to preserve signed receipt number spellings. */
export function verify_receipt(bundle, trustedPEM, descriptor) {
  if (typeof bundle === "string" || bundle instanceof Uint8Array)
    bundle = parseJSON(bundle, true);
  const pubKey = crypto.createPublicKey(trustedPEM);
  const spki = pubKey.export({ format: "der", type: "spki" });
  requireValid(pubKey.asymmetricKeyType === "ed25519");
  const rawPub = spki.subarray(spki.length - 32);
  const keyID = "ed25519:" + sha256Hex(rawPub).slice(0, 16);

  requireValid(
    typeof bundle.run.run_id === "string" && bundle.run.run_id.trim() !== "",
  );
  equal(bundle.key_id, keyID);
  equal(bundle.schema_version, "seigo.receipt.v1");
  equal(bundle.protocol, "seigo.wire.v1");
  const terminal = [
    "VERIFIED",
    "REPORTED_SUCCESS",
    "FAILED",
    "RECONCILED",
  ].includes(bundle.run.state);
  equal(bundle.finality, terminal ? "terminal" : "non_terminal");
  requireValid(
    ["unknown", "read_only", "idempotent", "compensatable", "pivot"].includes(
      bundle.effect_class,
    ),
  );
  if (bundle.public_key_pem)
    requireValid(
      crypto
        .createPublicKey(bundle.public_key_pem)
        .export({ format: "der", type: "spki" })
        .equals(spki),
    );
  requireValid(bundle.events.length > 0);
  equal(
    bundle.descriptor_hash,
    sha256Hex(Buffer.from(jcs(descriptor), "utf8")),
  );
  equal(Number(bundle.event_count), bundle.events.length);

  let prev = "";
  let schema = "";
  for (let i = 0; i < bundle.events.length; i++) {
    const ev = bundle.events[i];
    equal(Number(ev.seq), i + 1);
    requireValid(EVENT_DOMAINS.has(ev.schema_version));
    // A run open during an upgrade has old events, then new ones only.
    requireValid(schema !== "2" || ev.schema_version === "2");
    schema = ev.schema_version;
    equal(ev.key_id, keyID);
    for (const field of ["run_id", "action_name", "idempotency_key"])
      equal(ev[field], bundle.run[field]);
    equal(ev.previous_event_hash, prev);
    const payload = { ...ev };
    delete payload.event_hash;
    delete payload.signature;
    const evDigest = crypto
      .createHash("sha256")
      .update(EVENT_DOMAINS.get(schema) + proofJSON(payload))
      .digest();
    equal(evDigest.toString("hex"), ev.event_hash);
    const ok = crypto.verify(
      null,
      evDigest,
      pubKey,
      signatureBytes(ev.signature),
    );
    equal(ok, true, `event ${i + 1} signature invalid`);
    prev = ev.event_hash;
  }
  equal(prev, bundle.root_hash);

  const rPayload = { ...bundle };
  delete rPayload.receipt_hash;
  delete rPayload.signature;
  const rDigest = crypto
    .createHash("sha256")
    .update(
      Buffer.concat([
        Buffer.from("seigo.receipt.v1\0"),
        Buffer.from(proofJSON(rPayload), "utf8"),
      ]),
    )
    .digest();
  equal(rDigest.toString("hex"), bundle.receipt_hash);
  const ok = crypto.verify(
    null,
    rDigest,
    pubKey,
    signatureBytes(bundle.signature),
  );
  equal(ok, true, "receipt signature invalid");
  return true;
}

function signatureBytes(value) {
  const decoded = Buffer.from(value, "base64");
  requireValid(decoded.length === 64 && decoded.toString("base64") === value);
  return decoded;
}

export function downstream_idempotency_key(canonical) {
  return (
    "seigo-" +
    sha256Hex(Buffer.from("seigo.downstream.v1\0" + canonical)).slice(0, 40)
  );
}

export function encode_fence_token(resource_key, epoch, version) {
  for (const value of [epoch, version]) {
    if (typeof value === "number" && !Number.isSafeInteger(value)) {
      throw new Error("use decimal strings or bigint for uint64 fences");
    }
  }
  validString(resource_key);
  if (!resource_key) throw new Error("empty resource");
  return (
    "ft1." +
    Buffer.from(resource_key).toString("base64url") +
    "." +
    parseUint64(String(epoch)) +
    "." +
    parseUint64(String(version))
  );
}

function validString(value) {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff))
        throw new Error("lone surrogate");
    } else if (code >= 0xdc00 && code <= 0xdfff)
      throw new Error("lone surrogate");
  }
}

/** seigo.profile.v1 key fold: ASCII case, KELVIN SIGN to k, LONG S to s. */
export function fold_key(key) {
  return key.replace(/[A-Z\u212a\u017f]/g, (c) =>
    c === "\u212a" ? "k" : c === "\u017f" ? "s" : c.toLowerCase(),
  );
}

/** The value of a number literal as "sign digits e exponent", without outer zeros. */
function decimal(literal) {
  const [, sign, whole, frac = "", exp = "0"] =
    /^(-?)([0-9]+)(?:\.([0-9]+))?(?:[eE]([+-]?[0-9]+))?$/.exec(literal);
  const digits = (whole + frac).replace(/^0+/, "");
  return `${sign}${digits.replace(/0+$/, "")}e${Number(exp) + digits.length - frac.length}`;
}

/** Parse unambiguous JSON, rejecting duplicate members and inexact numbers. */
export function strict_loads(raw) {
  return parseJSON(raw, false);
}

function parseJSON(raw, preserveNumbers) {
  if (typeof raw !== "string")
    raw = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
      raw,
    );
  let pos = 0;
  const whitespace = () => {
    while (/[\x20\t\r\n]/.test(raw[pos] ?? "x")) pos++;
  };
  const string = () => {
    const start = pos++;
    while (pos < raw.length) {
      const c = raw[pos++];
      if (c === "\\") pos++;
      else if (c === '"') {
        const text = JSON.parse(raw.slice(start, pos));
        validString(text);
        return text;
      }
    }
    throw new Error("unterminated string");
  };
  const value = (depth) => {
    if (depth > 128) throw new Error("JSON nesting exceeds 128");
    whitespace();
    if (raw[pos] === '"') return string();
    if (raw[pos] === "{" || raw[pos] === "[") {
      const object = raw[pos++] === "{",
        result = object ? Object.create(null) : [],
        folded = new Set(),
        close = object ? "}" : "]";
      whitespace();
      if (raw[pos] === close) {
        pos++;
        return result;
      }
      while (true) {
        whitespace();
        if (object) {
          if (raw[pos] !== '"') throw new Error("expected object key");
          const key = string();
          if (Object.hasOwn(result, key)) throw new Error("duplicate member");
          if (folded.has(fold_key(key)))
            throw new Error("members differ only in case");
          folded.add(fold_key(key));
          whitespace();
          if (raw[pos++] !== ":") throw new Error("expected colon");
          result[key] = value(depth + 1);
        } else result.push(value(depth + 1));
        whitespace();
        const sep = raw[pos++];
        if (sep === close) return result;
        if (sep !== ",") throw new Error("expected separator");
      }
    }
    const match =
      /^(?:true|false|null|-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?)/.exec(
        raw.slice(pos),
      );
    if (!match) throw new Error("invalid JSON value");
    pos += match[0].length;
    if (preserveNumbers && /^-?[0-9]/.test(match[0]))
      return new ReceiptNumber(match[0]);
    const parsed = JSON.parse(match[0]);
    if (typeof parsed === "number") {
      if (!Number.isFinite(parsed)) throw new Error("nonfinite number");
      // From 2^53 on doubles are further apart than integers, however the
      // literal is spelled (9007199254740993, 9007199254740993.0, ...e0).
      if (Math.abs(parsed) >= 2 ** 53 && decimal(match[0]) !== decimal(String(parsed)))
        throw new Error("inexact number");
    }
    return parsed;
  };
  const result = value(0);
  whitespace();
  if (pos !== raw.length) throw new Error("trailing JSON data");
  return result;
}
