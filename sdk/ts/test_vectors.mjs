#!/usr/bin/env node
// Conformance tests for the actual public Node/ESM SDK exports.
import assert from "node:assert/strict";
import fs from "node:fs";
import {
  canonical_key,
  downstream_idempotency_key,
  encode_fence_token,
  parse_fence_token,
  jcs,
  strict_loads,
  verify_receipt,
} from "./seigo.mjs";
import * as sdk from "./seigo.mjs";
import { classifyProxy } from "./src/problem.mjs";
import { classify, directive, stepKey } from "./src/workflow.mjs";
const vectorsPath = new URL(
  "../../protocol/vectors/v1/vectors.json",
  import.meta.url,
);

const vectors = JSON.parse(fs.readFileSync(vectorsPath, "utf8"));
assert.equal(vectors.schema, "seigo.conformance.v1");

for (const c of vectors.jcs) {
  assert.equal(jcs(strict_loads(c.input)), c.canonical);
}

for (const raw of vectors.jcs_invalid)
  assert.throws(() => jcs(strict_loads(raw)));

for (const c of vectors.canonical_keys) {
  const key = canonical_key(c);
  assert.equal(key, c.canonical_key);
  const downstream = downstream_idempotency_key(key);
  assert.equal(downstream, c.downstream_key);
}

for (const c of vectors.fence_tokens) {
  const encoded = encode_fence_token(c.resource_key, c.epoch, c.version);
  assert.equal(encoded, c.encoded);
  assert.equal(`${c.resource_key}:${c.epoch}:${c.version}`, c.legacy);
  assert.deepEqual(parse_fence_token(encoded), [
    c.resource_key,
    c.epoch,
    c.version,
  ]);
  assert.deepEqual(parse_fence_token(c.legacy), [
    c.resource_key,
    c.epoch,
    c.version,
  ]);
}

for (const bad of vectors.fence_invalid) {
  assert.throws(
    () => parse_fence_token(bad),
    `expected invalid fence to throw: ${bad}`,
  );
}

verify_receipt(
  vectors.receipt.bundle,
  vectors.receipt.trusted_public_key_pem,
  vectors.receipt.descriptor,
);

const receiptJSON = JSON.stringify(vectors.receipt.bundle);
assert.equal(
  verify_receipt(
    receiptJSON,
    vectors.receipt.trusted_public_key_pem,
    vectors.receipt.descriptor,
  ),
  true,
);
assert.throws(() =>
  verify_receipt(
    receiptJSON.replace('"seq":1,', '"seq":1.0,'),
    vectors.receipt.trusted_public_key_pem,
    vectors.receipt.descriptor,
  ),
);
for (const field of ["run", "descriptor", "key"]) {
  const bad = structuredClone(vectors.receipt.bundle);
  if (field === "run") bad.run.run_id = "another-run";
  else if (field === "descriptor") bad.descriptor_hash = "0".repeat(64);
  else bad.key_id = "ed25519:0000000000000000";
  assert.throws(() =>
    verify_receipt(
      bad,
      vectors.receipt.trusted_public_key_pem,
      vectors.receipt.descriptor,
    ),
  );
}

// Tamper checks
const badSig = structuredClone(vectors.receipt.bundle);
badSig.signature = "AAAA";
assert.throws(() =>
  verify_receipt(
    badSig,
    vectors.receipt.trusted_public_key_pem,
    vectors.receipt.descriptor,
  ),
);

const badEv = structuredClone(vectors.receipt.bundle);
badEv.events[0].summary = "tampered";
assert.throws(() =>
  verify_receipt(
    badEv,
    vectors.receipt.trusted_public_key_pem,
    vectors.receipt.descriptor,
  ),
);

const events = vectors.receipt_events;
assert.equal(events.cases.length, 7);
for (const c of events.cases) {
  const verify = () =>
    verify_receipt(
      JSON.stringify(c.bundle),
      events.trusted_public_key_pem,
      events.descriptor,
    );
  if (c.accept) assert.equal(verify(), true, c.name);
  else assert.throws(verify, undefined, c.name);
}

assert.deepEqual(
  parse_fence_token(encode_fence_token("\ufeffresource", "7", "2")),
  ["\ufeffresource", "7", "2"],
);
assert.throws(() => strict_loads(Buffer.from("\ufeff{}")));
assert.throws(() =>
  encode_fence_token("resource", Number.MAX_SAFE_INTEGER + 1, "1"),
);
console.log(
  "PASS seigo.conformance.v1 (Node/TS): JCS, namespaced keys, downstream keys, fences, pinned Ed25519 receipt and tamper rejection",
);

const profile = strict_loads(
  fs.readFileSync(new URL("../../protocol/vectors/v1/profile.json", import.meta.url), "utf8"),
);
assert.equal(profile.schema, "seigo.profile.v1");
for (const c of profile.cases) {
  const label = `${c.class}/${c.name}`;
  let canon, key;
  try {
    canon = jcs(strict_loads(c.arguments));
    key = canonical_key({
      principal: profile.principal,
      target: profile.target,
      tool: profile.tool,
      arguments: c.arguments,
    });
  } catch (err) {
    assert.equal(c.accept, false, `${label}: rejected: ${err.message}`);
    continue;
  }
  assert.equal(c.accept, true, `${label}: accepted a profile-invalid value`);
  assert.equal(canon, c.canonical, `${label}: canonical`);
  assert.equal(key, c.canonical_key, `${label}: key`);
}
console.log(`PASS seigo.profile.v1 (Node/TS): ${profile.cases.length} cases`);

const adapters = JSON.parse(fs.readFileSync(new URL("../../protocol/vectors/adapters/workflow.json", import.meta.url), "utf8"));
const step = (c) => ({ engine: c.engine, namespace: c.namespace, workflowId: c.workflow_id, stepId: c.step_id });
for (const c of adapters.keys) assert.equal(stepKey(step(c)), c.key);
for (const c of adapters.invalid) assert.throws(() => stepKey(step(c)));
for (const c of adapters.answers) {
  const r = classify(c.status, c.headers["X-Seigo-State"] ?? "", c.body, c.headers["X-Seigo-Status"] ?? "");
  assert.equal(r.outcome, c.outcome, c.name);
  assert.equal(directive(r.outcome, r.code), c.directive, c.name);
}
console.log(`PASS seigo.adapters.workflow.v1 (Node/TS): ${adapters.keys.length} keys, ${adapters.answers.length} answers`);

// seigo.problems.v1: what a call is told, and the error that it becomes.
const problems = JSON.parse(fs.readFileSync(new URL("../../protocol/vectors/problems.json", import.meta.url), "utf8"));
const errors = {
  approval: sdk.ApprovalRequiredError, uncertain: sdk.UncertainError, in_flight: sdk.InFlightError, circuit: sdk.CircuitBreakerOpenError,
  denied: sdk.PolicyDeniedError, refused: sdk.RefusedError, other: sdk.SeigoError,
};
const seen = new Set();
const realFetch = globalThis.fetch;
for (const c of problems.answers) {
  seen.add(c.kind);
  globalThis.fetch = async () => new Response(JSON.stringify(c.body), { status: c.status, headers: c.headers });
  let got, err;
  try {
    got = await new sdk.SeigoClient().proxyPost("api", "pay", {});
  } catch (e) {
    err = e;
  }
  if (!c.kind) {
    assert.deepEqual([err, got], [undefined, c.body], c.name);
    continue;
  }
  assert.equal(err?.constructor, errors[c.kind], `${c.name}: ${err}`);
  const theirs = c.headers["X-Seigo-Answered-By"] === "target";
  assert.deepEqual(["X-Seigo-Status" in c.headers, err.fromTarget], [!theirs, theirs], c.name);
  assert.equal(err.runId, theirs ? c.headers["X-Seigo-Run-Id"] : c.headers["X-Seigo-Run-Id"] ?? c.body.run_id, c.name);
  if (theirs) assert.deepEqual([err.code, err.outcome, err.retryable, err.retryAfterMs], ["", "", false, 0], c.name);
  if ("X-Seigo-Status" in c.headers) {
    assert.deepEqual([err.code, err.outcome, err.retryable], [c.body.code, c.body.outcome, c.body.retryable === true], c.name);
  }
}
// A target may answer with JSON that is no object.
for (const body of [null, [1], "text", 5]) {
  const headers = { "X-Seigo-Answered-By": "target" };
  globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers });
  assert.deepEqual(await new sdk.SeigoClient().proxyPost("api", "pay", {}), body);
  globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 404, headers });
  await assert.rejects(new sdk.SeigoClient().proxyPost("api", "pay", {}), (err) => err.constructor === sdk.SeigoError && err.fromTarget && err.payload.raw !== undefined);
}
globalThis.fetch = realFetch;
assert.deepEqual([...seen].sort(), ["", ...Object.keys(errors)].sort());
// An error with a new code, an older server, and a proxy in front of the server.
for (const [status, headers, body, kind] of [
  [500, { "X-Seigo-Status": "500" }, { code: "new", outcome: "uncertain" }, "uncertain"],
  [409, {}, { error: "operation_in_flight" }, "in_flight"], [409, {}, { error: "uncertain_outcome" }, "uncertain"],
  [409, {}, { error: "idempotency_conflict" }, "other"], [502, {}, { raw: "<html>" }, "uncertain"], [504, {}, {}, "uncertain"],
  [409, { "X-Seigo-State": "FAILED" }, { code: "uncertain_outcome" }, "other"], [200, { "X-Seigo-State": "VERIFIED" }, { state: "UNCERTAIN" }, ""],
  [409, { "X-Seigo-State": "FAILED" }, { error: "operation_failed", run_id: "run_1", outcome: "failed" }, "other"],
  [403, { "X-Seigo-State": "FAILED" }, { error: "access_denied", run_id: "provider-1" }, "other"],
  [200, { "X-Seigo-State": "REPORTED_SUCCESS" }, { error: "provider_note", run_id: "provider-1", state: "UNCERTAIN" }, ""],
  [200, { "X-Seigo-Answered-By": "target" }, { state: "UNCERTAIN" }, ""], [502, { "X-Seigo-Answered-By": "target" }, {}, "other"],
  [202, { "X-Seigo-State": "AWAITING_APPROVAL" }, { approval_required: true }, "approval"],
]) assert.equal(classifyProxy(status, new Headers(headers), body), kind, JSON.stringify([status, headers, body]));
for (const c of problems.effects) {
  globalThis.fetch = async () => new Response(JSON.stringify(c.body), { status: c.status, headers: c.headers });
  let kind = "";
  try {
    await new sdk.SeigoClient().do("k", () => assert.fail(c.name), null, { target: "db", action: "transfer" });
  } catch (err) {
    kind = [...Object.entries(errors), ["failed", sdk.EffectFailedError]].find(([, type]) => err.constructor === type)?.[0] ?? String(err);
    if (c.status >= 400) assert.deepEqual([err.code, err.outcome], [c.body.code, c.body.outcome], c.name);
  }
  assert.equal(kind, c.kind, c.name);
}
globalThis.fetch = realFetch;
console.log(`PASS seigo.problems.v1 (Node/TS): ${problems.answers.length + problems.effects.length} answers`);
