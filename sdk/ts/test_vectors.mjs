#!/usr/bin/env node
// Independent Node/ESM v1 conformance runner (zero external dependencies).
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, "../../protocol/vectors/v1/vectors.json");

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function jcs(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("non-finite number");
    return Object.is(value, -0) ? "0" : String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(jcs).join(",") + "]";
  const keys = Object.keys(value).sort((a, b) => {
    const ba = Buffer.from(a, "utf16le").swap16();
    const bb = Buffer.from(b, "utf16le").swap16();
    return Buffer.compare(ba, bb);
  });
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + jcs(value[k])).join(",") + "}";
}

function proofJSON(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(proofJSON).join(",") + "]";
  const keys = Object.keys(value).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + proofJSON(value[k])).join(",") + "}";
}

function keyFor(c) {
  const obj = { v: 1, principal: c.principal.trim(), target: c.target.trim() };
  const explicit = (c.explicit_key || "").trim();
  let prefix;
  if (explicit) {
    obj.kind = "explicit";
    obj.key = explicit;
    prefix = "sk1x_";
  } else {
    let args = c.arguments ? JSON.parse(c.arguments) : {};
    if (args === null) args = {};
    if (typeof args === "object" && !Array.isArray(args)) delete args._meta;
    obj.kind = "derived";
    obj.tool = c.tool.trim();
    obj.arguments = args;
    prefix = "sk1_";
  }
  const data = Buffer.concat([Buffer.from("seigo.key.v1\0"), Buffer.from(jcs(obj), "utf8")]);
  return prefix + sha256Hex(data);
}

function parseUint64(s) {
  if (!/^(0|[1-9][0-9]*)$/.test(s)) throw new Error("invalid uint64");
  const n = BigInt(s);
  if (n < 0n || n > (1n << 64n) - 1n) throw new Error("uint64 overflow");
  return s;
}

function parseFence(raw) {
  const s = raw.trim();
  let resource, epoch, version;
  if (s.startsWith("ft1.")) {
    const parts = s.slice(4).split(".");
    if (parts.length !== 3) throw new Error("invalid ft1 fence");
    const [enc, ep, ver] = parts;
    if (!/^[A-Za-z0-9_-]+$/.test(enc)) throw new Error("invalid base64url");
    const decoded = Buffer.from(enc, "base64url");
    if (decoded.toString("base64url") !== enc) throw new Error("non-canonical base64url");
    resource = decoded.toString("utf8");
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
  return [resource, parseUint64(epoch), parseUint64(version)];
}

function verifyReceipt(bundle, trustedPEM, descriptor) {
  const pubKey = crypto.createPublicKey(trustedPEM);
  const spki = pubKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 32);
  const keyID = "ed25519:" + sha256Hex(rawPub).slice(0, 16);

  assert.equal(bundle.key_id, keyID);
  assert.equal(bundle.schema_version, "seigo.receipt.v1");
  assert.equal(bundle.protocol, "seigo.wire.v1");
  assert.equal(bundle.finality, "terminal");
  assert.equal(bundle.descriptor_hash, sha256Hex(Buffer.from(jcs(descriptor), "utf8")));
  assert.equal(bundle.event_count, bundle.events.length);

  let prev = "";
  for (let i = 0; i < bundle.events.length; i++) {
    const ev = bundle.events[i];
    assert.equal(ev.seq, i + 1);
    assert.equal(ev.previous_event_hash, prev);
    const payload = { ...ev };
    delete payload.event_hash;
    delete payload.signature;
    const evDigest = crypto.createHash("sha256").update(proofJSON(payload)).digest();
    assert.equal(evDigest.toString("hex"), ev.event_hash);
    const ok = crypto.verify(null, evDigest, pubKey, Buffer.from(ev.signature, "base64"));
    assert.equal(ok, true, `event ${i + 1} signature invalid`);
    prev = ev.event_hash;
  }
  assert.equal(prev, bundle.root_hash);

  const rPayload = { ...bundle };
  delete rPayload.receipt_hash;
  delete rPayload.signature;
  const rDigest = crypto
    .createHash("sha256")
    .update(Buffer.concat([Buffer.from("seigo.receipt.v1\0"), Buffer.from(proofJSON(rPayload), "utf8")]))
    .digest();
  assert.equal(rDigest.toString("hex"), bundle.receipt_hash);
  const ok = crypto.verify(null, rDigest, pubKey, Buffer.from(bundle.signature, "base64"));
  assert.equal(ok, true, "receipt signature invalid");
}

const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
assert.equal(vectors.schema, "seigo.conformance.v1");

for (const c of vectors.jcs) {
  assert.equal(jcs(JSON.parse(c.input)), c.canonical);
}

for (const c of vectors.canonical_keys) {
  const key = keyFor(c);
  assert.equal(key, c.canonical_key);
  const downstream = "seigo-" + sha256Hex(Buffer.concat([Buffer.from("seigo.downstream.v1\0"), Buffer.from(key, "utf8")])).slice(0, 40);
  assert.equal(downstream, c.downstream_key);
}

for (const c of vectors.fence_tokens) {
  const encoded = "ft1." + Buffer.from(c.resource_key, "utf8").toString("base64url") + "." + c.epoch + "." + c.version;
  assert.equal(encoded, c.encoded);
  assert.equal(`${c.resource_key}:${c.epoch}:${c.version}`, c.legacy);
  assert.deepEqual(parseFence(encoded), [c.resource_key, c.epoch, c.version]);
  assert.deepEqual(parseFence(c.legacy), [c.resource_key, c.epoch, c.version]);
}

for (const bad of vectors.fence_invalid) {
  assert.throws(() => parseFence(bad), `expected invalid fence to throw: ${bad}`);
}

verifyReceipt(vectors.receipt.bundle, vectors.receipt.trusted_public_key_pem, vectors.receipt.descriptor);

// Tamper checks
const badSig = structuredClone(vectors.receipt.bundle);
badSig.signature = "AAAA";
assert.throws(() => verifyReceipt(badSig, vectors.receipt.trusted_public_key_pem, vectors.receipt.descriptor));

const badEv = structuredClone(vectors.receipt.bundle);
badEv.events[0].summary = "tampered";
assert.throws(() => verifyReceipt(badEv, vectors.receipt.trusted_public_key_pem, vectors.receipt.descriptor));

console.log("PASS seigo.conformance.v1 (Node/TS): JCS, namespaced keys, downstream keys, fences, pinned Ed25519 receipt and tamper rejection");
