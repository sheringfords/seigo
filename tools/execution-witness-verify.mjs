#!/usr/bin/env node
// Offline verifier of Seigo Execution Witnesses (seigo.execution-witness.v1),
// standalone or in an in-toto/DSSE envelope. It needs Node 18 or later and
// nothing else: no package, no network, no Seigo. docs/witness-v1.md is the
// specification.
//
//   node execution-witness-verify.mjs <file> --key <key_id>=<base64> [--key ...]
//
// Exit codes: 0 a pinned key signed it, 1 invalid, 2 usage, 3 intact but not
// signed by a pinned key. Never treat 3 as success: anyone can make such a file.

import { createHash, createPublicKey, verify as edVerify } from "node:crypto";
import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";

const SCHEMA = "seigo.execution-witness.v1";
const WITNESS_DOMAIN = "seigo.execution-witness.v1\0";
const EVENT_DOMAIN = "seigo.event.v1\0";
const STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
const PREDICATE_TYPE = "https://seigo.dev/attestation/execution-witness/v1";
const PAYLOAD_TYPE = "application/vnd.in-toto+json";
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_DEPTH = 128;

const DIGEST = /^sha256:[0-9a-f]{64}$/;
const TIME = /^([1-9][0-9]{3})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(\.[0-9]{1,9})?Z$/;

export class WitnessError extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.detail = detail;
  }
}
const fail = (code, detail) => { throw new WitnessError(code, detail); };

// ---- JSON: RFC 8785 with canonical safe integers only ----
// JSON.parse is not enough: it drops duplicate keys and rounds numbers.
// Objects become Maps, so that no key ("__proto__") is special.

export function parse(bytes) {
  if (bytes.length > MAX_BYTES) fail("too_large", `more than ${MAX_BYTES} bytes`);
  let s;
  try {
    s = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    fail("invalid_utf8", "the file is not UTF-8");
  }
  let i = 0;
  const malformed = () => fail("malformed_json", `at character ${i}`);
  const space = () => { while (i < s.length && " \t\r\n".includes(s[i])) i++; };
  const take = (c) => {
    space();
    if (s[i] !== c) return false;
    i++;
    return true;
  };
  const escape = (prefix) => {
    const hex = s.slice(i + prefix.length, i + prefix.length + 4);
    if (!s.startsWith(prefix, i) || !/^[0-9a-fA-F]{4}$/.test(hex)) return -1;
    i += prefix.length + 4;
    return parseInt(hex, 16);
  };
  const text = () => {
    i++;
    let out = "";
    for (;;) {
      if (i >= s.length || s.charCodeAt(i) < 0x20) malformed();
      const c = s[i++];
      if (c === '"') return out;
      if (c !== "\\") {
        out += c;
        continue;
      }
      const e = i < s.length ? '"\\/bfnrt'.indexOf(s[i]) : -1;
      if (e >= 0) {
        i++;
        out += '"\\/\b\f\n\r\t'[e];
        continue;
      }
      const u = escape("u");
      if (u < 0) malformed();
      out += String.fromCharCode(u);
      if (u >= 0xd800 && u <= 0xdfff) {
        const low = u <= 0xdbff ? escape("\\u") : -1;
        if (low < 0xdc00 || low > 0xdfff) fail("lone_surrogate", `before character ${i}`);
        out += String.fromCharCode(low);
      }
    }
  };
  const number = () => {
    const start = i;
    while (i < s.length && "0123456789+-.eE".includes(s[i])) i++;
    const lit = s.slice(start, i);
    const n = Number(lit);
    if (!/^(0|-?[1-9][0-9]*)$/.test(lit) || !Number.isSafeInteger(n)) {
      fail("bad_number", `${lit.slice(0, 40)} is not a canonical integer within 2^53-1`);
    }
    return n;
  };
  const value = (depth) => {
    if (depth > MAX_DEPTH) fail("too_deep", `more than ${MAX_DEPTH} levels`);
    space();
    const c = s[i];
    if (c === "{") {
      i++;
      const out = new Map();
      if (take("}")) return out;
      for (;;) {
        space();
        if (s[i] !== '"') malformed();
        const k = text();
        if (out.has(k)) fail("duplicate_key", JSON.stringify(k));
        if (!take(":")) malformed();
        out.set(k, value(depth + 1));
        if (take("}")) return out;
        if (!take(",")) malformed();
      }
    }
    if (c === "[") {
      i++;
      const out = [];
      if (take("]")) return out;
      for (;;) {
        out.push(value(depth + 1));
        if (take("]")) return out;
        if (!take(",")) malformed();
      }
    }
    if (c === '"') return text();
    if (c !== undefined && "-0123456789".includes(c)) return number();
    for (const [word, v] of [["true", true], ["false", false], ["null", null]]) {
      if (s.startsWith(word, i)) {
        i += word.length;
        return v;
      }
    }
    return malformed();
  };
  const v = value(0);
  space();
  if (i !== s.length) malformed();
  return v;
}

// canonical returns the RFC 8785 text of a parsed value. JavaScript sorts
// strings by UTF-16 code units and JSON.stringify escapes as RFC 8785 asks.
export function canonical(v) {
  if (v instanceof Map) {
    return `{${[...v.keys()].sort().map((k) => `${JSON.stringify(k)}:${canonical(v.get(k))}`).join(",")}}`;
  }
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  return JSON.stringify(v);
}

// ---- Hashes and keys ----

const sha256 = (...parts) => parts.reduce((h, p) => h.update(p), createHash("sha256")).digest();
const digestOf = (domain, v) => sha256(domain, canonical(v));
const without = (m, ...keys) => new Map([...m].filter(([k]) => !keys.includes(k)));
export const keyID = (pub) => `sha256:${sha256(pub).toString("hex")}`;

function merkleRoot(leaves) {
  if (leaves.length === 1) return sha256(Buffer.from([0]), leaves[0]);
  let k = 1;
  while (k * 2 < leaves.length) k *= 2;
  return sha256(Buffer.from([1]), merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)));
}

function verified(pub, message, sig) {
  try {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: pub.toString("base64url") }, format: "jwk" });
    return edVerify(null, message, key, sig);
  } catch {
    return false;
  }
}

// unbase64 decodes the one standard, padded spelling. It returns null otherwise.
function unbase64(s, n) {
  const b = Buffer.from(s, "base64");
  return b.toString("base64") === s && (n === undefined || b.length === n) ? b : null;
}

// ---- Fields ----

class Obj {
  constructor(name, v) {
    if (!(v instanceof Map)) fail("bad_field", `${name} is not an object`);
    this.name = name;
    this.m = v;
  }
  bad(k, what) { fail("bad_field", `${this.name}.${k} is not ${what}`); }
  get(k) {
    if (!this.m.has(k)) fail("missing_field", `${this.name}.${k}`);
    return this.m.get(k);
  }
  only(...names) {
    for (const k of this.m.keys()) if (!names.includes(k)) fail("unknown_field", `${this.name}.${k.slice(0, 80)}`);
  }
  maybeEmpty(k) {
    const v = this.get(k);
    return typeof v === "string" ? v : this.bad(k, "a string");
  }
  str(k) { return this.maybeEmpty(k) || this.bad(k, "a non-empty string"); }
  obj(k) {
    const v = this.get(k);
    return v instanceof Map ? new Obj(`${this.name}.${k}`, v) : this.bad(k, "an object");
  }
  list(k) {
    const v = this.get(k);
    return Array.isArray(v) ? v : this.bad(k, "a list");
  }
  texts(k) {
    const l = this.list(k);
    return l.every((v) => typeof v === "string" && v !== "") ? l : this.bad(k, "a list of non-empty strings");
  }
  digest(k) {
    const s = this.str(k);
    return DIGEST.test(s) ? s : this.bad(k, "a sha256 digest");
  }
  time(k) {
    const m = TIME.exec(this.str(k));
    if (!m) this.bad(k, "a UTC time");
    const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number);
    const days = mo >= 1 && mo <= 12 ? new Date(Date.UTC(y, mo, 0)).getUTCDate() : 0;
    if (d < 1 || d > days || h > 23 || mi > 59 || s > 59) this.bad(k, "a UTC time");
  }
  oneOf(k, ...values) {
    const s = this.str(k);
    return values.includes(s) ? s : this.bad(k, "a known value");
  }
  base64(k, n) { return unbase64(this.str(k), n) ?? this.bad(k, `base64 of ${n} bytes`); }
}

// ---- The witness ----

function check(v) {
  const w = new Obj("witness", v);
  const schema = w.str("schema");
  if (schema !== SCHEMA) fail("unsupported_schema", JSON.stringify(schema.slice(0, 80)));
  w.only("schema", "issued_at", "issuer", "subject", "authorization", "execution", "evidence", "claim_boundary", "witness_id", "signature");

  const issuer = w.obj("issuer");
  const signature = w.obj("signature");
  const id = issuer.digest("key_id");
  const pub = issuer.base64("public_key", 32);
  const signedBy = signature.digest("key_id");
  const sig = signature.base64("value", 64);
  const algs = [issuer.str("alg"), signature.str("alg")];
  signature.only("alg", "key_id", "value"); // nothing signs this object
  if (algs.some((a) => a !== "ed25519")) fail("unsupported_alg", "only ed25519");
  if (keyID(pub) !== id || signedBy !== id) fail("key_id_mismatch", "the key IDs are not those of the public key");

  const witnessID = w.str("witness_id");
  w.time("issued_at");
  const subject = w.obj("subject");
  const runID = subject.str("run_id");
  subject.oneOf("kind", "effect", "run", "promotion", "session");
  subject.oneOf("effect_class", "read_only", "idempotent", "non_idempotent", "pivot");
  for (const k of ["action", "tool", "target", "idempotency_key"]) subject.str(k);
  subject.digest("args_digest");
  subject.digest("intent_digest");
  for (const k of ["session_id", "tenant"]) if (subject.m.has(k)) subject.str(k);
  const auth = w.obj("authorization");
  auth.oneOf("decision", "allow", "deny", "approval_required");
  auth.digest("policy_digest");
  auth.texts("taint");
  const claims = w.obj("claim_boundary");
  claims.texts("observed");
  claims.texts("verified");
  const notClaimed = claims.texts("not_claimed");
  for (const e of w.list("evidence")) {
    const ev = new Obj("evidence", e);
    ev.str("kind");
    ev.str("verdict");
    ev.digest("artifact_digest");
    ev.time("at");
  }
  const ex = w.obj("execution");
  const finality = ex.oneOf("finality", "confirmed", "failed", "uncertain", "reconciled_committed", "reconciled_absent");
  const assurance = ex.m.has("assurance") ? ex.oneOf("assurance", "reported", "probed", "independently_verified") : "";
  const root = ex.str("root");

  const types = checkEvents(ex.list("events"), root);
  const want = digestOf(WITNESS_DOMAIN, without(w.m, "witness_id", "signature"));
  if (want.toString("hex") !== witnessID) fail("witness_id_mismatch", "the witness was changed after it was signed");
  if (!verified(pub, want, sig)) fail("bad_signature", "the signature does not verify");
  if (notClaimed.length === 0) fail("claim_boundary", "not_claimed is empty");
  checkOutcome(finality, assurance, types);
  return { pub, result: { ok: true, trusted: false, format: "standalone", schema, witness_id: witnessID, key_id: id, run_id: runID, finality } };
}

function checkEvents(events, root) {
  if (events.length === 0) fail("event_seq", "no events");
  const leaves = [];
  let prev = "";
  const types = events.map((v, i) => {
    const e = new Obj("event", v);
    const type = e.str("type");
    const link = e.maybeEmpty("prev");
    const hash = e.str("hash");
    e.time("at");
    e.obj("detail");
    if (e.m.get("seq") !== i) fail("event_seq", `event ${i} has another seq`);
    if (link !== prev) fail("event_prev", `event ${i} does not follow the one before it`);
    const sum = digestOf(EVENT_DOMAIN, without(e.m, "hash"));
    prev = sum.toString("hex");
    if (prev !== hash) fail("event_hash", `event ${i} was changed`);
    leaves.push(sum);
    return type;
  });
  if (merkleRoot(leaves).toString("hex") !== root) fail("merkle_root", "the root is not that of the events");
  return types;
}

// checkOutcome holds the claimed outcome against the events. A signer cannot
// say more than its own log does.
function checkOutcome(finality, assurance, types) {
  const last = (...names) => types.findLastIndex?.((t) => names.includes(t)) ?? types.reduce((at, t, i) => (names.includes(t) ? i : at), -1);
  const [reported, checked, committed, absent] = ["target_reported", "independently_verified", "probe_confirmed_committed", "probe_confirmed_absent"];
  const reconciled = last("reconciled");
  const bad = (why) => fail("finality", `${finality}: ${why}`);
  const support = last(reported, checked, committed);
  if (finality === "confirmed" && (support < 0 || support < last("failed", "uncertain", "verification_failed", absent))) bad("no later event supports it");
  if (finality === "failed" && support > last("failed")) bad("the last word of the target is success");
  if (finality.startsWith("reconciled_") && (reconciled < 0 || reconciled < last("dispatched", "uncertain"))) bad("nothing was reconciled");
  if (finality !== "uncertain" && last(committed) >= 0 && last(absent) >= 0 && reconciled < Math.max(last(committed), last(absent))) bad("the probes contradict each other");
  const need = { reported: [reported], probed: [committed, absent], independently_verified: [checked] }[assurance];
  if (need && last(...need) < 0) fail("assurance", `${assurance}: no such event`);
}

function checkEnvelope(v) {
  const env = new Obj("envelope", v);
  const payload64 = env.str("payload");
  const type = env.str("payloadType");
  const signatures = env.list("signatures");
  env.only("payload", "payloadType", "signatures");
  if (type !== PAYLOAD_TYPE || signatures.length !== 1) fail("envelope", `want payloadType ${PAYLOAD_TYPE} and one signature`);
  const s = new Obj("envelope.signatures[0]", signatures[0]);
  const signedBy = s.str("keyid");
  const sig = s.base64("sig", 64);
  s.only("keyid", "sig");
  const payload = unbase64(payload64);
  if (!payload) fail("bad_field", "envelope.payload is not base64");
  const st = new Obj("statement", parse(payload));
  const [stType, predicateType, subjects, predicate] = [st.str("_type"), st.str("predicateType"), st.list("subject"), st.obj("predicate")];
  st.only("_type", "predicateType", "subject", "predicate");
  if (stType !== STATEMENT_TYPE || predicateType !== PREDICATE_TYPE || subjects.length !== 1) fail("envelope", "not a statement of one execution witness");
  const { pub, result } = check(predicate.m);
  const subject = subjects[0] instanceof Map ? subjects[0] : new Map();
  const digest = subject.get("digest");
  if (typeof subject.get("name") !== "string" || subject.get("name") === "" || !(digest instanceof Map) ||
      digest.get("sha256") !== result.witness_id || signedBy !== result.key_id) {
    fail("envelope", "the envelope is about another witness or key");
  }
  const pae = Buffer.concat([Buffer.from(`DSSEv1 ${Buffer.byteLength(type)} ${type} ${payload.length} `), payload]);
  if (!verified(pub, pae, sig)) fail("envelope", "the signature of the envelope does not verify");
  return { ...result, format: "in-toto" };
}

// verifyWitness checks a file's bytes. pins maps key IDs to 32-byte keys. The
// key inside the file is used for integrity only and never makes it trusted.
export function verifyWitness(bytes, pins = new Map()) {
  for (const [id, pub] of pins) if (pub.length !== 32 || keyID(pub) !== id) fail("bad_pin", `${id} is not the ID of its key`);
  const top = parse(bytes);
  if (!(top instanceof Map)) fail("bad_field", "the file is not a JSON object");
  const result = top.has("payloadType") ? checkEnvelope(top) : check(top).result;
  if (pins.has(result.key_id)) return { ...result, trusted: true };
  return { ...result, reason: "integrity verified; no pinned key for this key_id" };
}

// pin parses the value of --key.
export function pin(arg) {
  const at = arg.indexOf("=");
  const id = arg.slice(0, Math.max(at, 0));
  const pub = unbase64(arg.slice(at + 1), 32);
  if (at < 0 || !pub) fail("bad_pin", "want <key_id>=<base64 of the 32-byte public key>");
  if (keyID(pub) !== id) fail("bad_pin", `this key's ID is ${keyID(pub)}`);
  return [id, pub];
}

function main(args) {
  const pins = new Map();
  const files = [];
  try {
    for (let i = 0; i < args.length; i++) {
      if (args[i] === "--key" && i + 1 < args.length) pins.set(...pin(args[++i]));
      else if (args[i].startsWith("--key=")) pins.set(...pin(args[i].slice("--key=".length)));
      else if (args[i].startsWith("-")) fail("usage", `unknown option ${args[i]}`);
      else files.push(args[i]);
    }
    if (files.length !== 1) fail("usage", "node execution-witness-verify.mjs <file> --key <key_id>=<base64>");
  } catch (e) {
    console.error(e.message);
    return 2;
  }
  let bytes;
  try {
    bytes = readFileSync(files[0]);
  } catch (e) {
    console.error(e.message);
    return 2;
  }
  try {
    const result = verifyWitness(bytes, pins);
    console.log(JSON.stringify(result));
    if (result.trusted) return 0;
    console.error("NOT TRUSTED: the witness is intact, but no key given with --key signed it");
    return 3;
  } catch (e) {
    console.log(JSON.stringify({ ok: false, trusted: false, error: e.code ?? "internal", detail: e.detail ?? e.message }));
    console.error(`INVALID: ${e.message}`);
    return 1;
  }
}

if (process.argv[1] && realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
