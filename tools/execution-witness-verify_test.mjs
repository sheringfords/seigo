// Runs the shared conformance vectors against the Node verifier.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { canonical, parse, pin, verifyWitness } from "./execution-witness-verify.mjs";

const vectors = JSON.parse(readFileSync(new URL("../protocol/vectors/witness/v1/vectors.json", import.meta.url), "utf8"));
assert.equal(vectors.schema, "seigo.execution-witness.vectors.v1");
assert.ok(vectors.canonical.length > 30 && vectors.witnesses.length > 50);

const outcome = (fn) => {
  try {
    return { value: fn(), error: undefined };
  } catch (e) {
    return { value: undefined, error: e.code ?? String(e.stack) };
  }
};

for (const c of vectors.canonical) {
  const got = outcome(() => canonical(parse(Buffer.from(c.input, "utf8"))));
  assert.deepEqual(got, { value: c.canonical, error: c.error }, c.name);
}
const bytesOf = (c) => (c.input_base64 ? Buffer.from(c.input_base64, "base64") : Buffer.from(c.input, "utf8"));
for (const c of vectors.witnesses) {
  const { value, error } = outcome(() => verifyWitness(bytesOf(c), new Map((c.pins ?? []).map(pin))));
  assert.equal(error, c.error, c.name);
  if (error) continue;
  assert.equal(value.ok, true, c.name);
  assert.equal(value.trusted, c.trusted ?? false, c.name);
  assert.equal(value.format, c.format, c.name);
  assert.equal(value.witness_id, c.witness_id, c.name);
  assert.equal(value.finality, c.finality, c.name);
}

// The exit code is what a CI job sees.
const dir = mkdtempSync(join(tmpdir(), "witness-"));
try {
  const file = join(dir, "w.json");
  const run = (...args) => spawnSync(process.execPath, [fileURLToPath(new URL("./execution-witness-verify.mjs", import.meta.url)), ...args], { encoding: "utf8" });
  const good = vectors.witnesses[0];
  writeFileSync(file, good.input);
  assert.equal(run(file, "--key", good.pins[0]).status, 0);
  const untrusted = run(file);
  assert.equal(untrusted.status, 3);
  assert.equal(JSON.parse(untrusted.stdout).trusted, false);
  assert.equal(run(file, "--key", good.pins[0].replace("sha256:", "sha256:0")).status, 2);
  assert.equal(run(file, "--keys", good.pins[0]).status, 2);
  assert.equal(run(join(dir, "missing.json"), "--key", good.pins[0]).status, 2);
  assert.equal(run().status, 2);
  writeFileSync(file, good.input.replace("payments", "paymentz"));
  const bad = run(file, "--key", good.pins[0]);
  assert.equal(bad.status, 1);
  assert.equal(JSON.parse(bad.stdout).ok, false);
} finally {
  rmSync(dir, { recursive: true });
}
console.log(`ok: ${vectors.canonical.length} canonical and ${vectors.witnesses.length} witness vectors`);
