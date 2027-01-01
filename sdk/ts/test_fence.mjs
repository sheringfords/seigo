#!/usr/bin/env node
// Tests of the fence middleware for a target. Run it alone: it needs no server.
import assert from "node:assert/strict";
import {
  StaleFenceError, advanceFence, encode_fence_token, fenceAdmits, fenceRepeats, fenceSchema, requireFence,
} from "./seigo.mjs";

const fence = (epoch, holder) => ({ resource: "r", epoch: BigInt(epoch), version: 0n, holder });
for (const [f, last, admits, repeats] of [
  [fence(1, "a"), undefined, true, false],
  [fence(8, "a"), { epoch: 7, holder: "a" }, true, false],
  [fence(7, "a"), { epoch: "7", holder: "a" }, true, true],
  [fence(7, "b"), { epoch: 7n, holder: "a" }, false, false],
  [fence(7, ""), { epoch: 7, holder: "" }, false, false],
  [fence(6, "a"), { epoch: 7, holder: "a" }, false, false],
  [fence(9007199254740993n, "a"), { epoch: 9007199254740992n, holder: "b" }, true, false],
]) {
  assert.equal(fenceAdmits(f, last), admits, `${f.epoch} ${f.holder}`);
  assert.equal(fenceRepeats(f, last), repeats, `${f.epoch} ${f.holder}`);
}

// A database whose transactions run one after the other. It gives way in the middle of
// each, as a real one does.
const pause = () => new Promise((done) => setTimeout(done, Math.random() * 3));
class Database {
  marks = new Map();
  writes = [];
  line = Promise.resolve();

  transaction = (f, write) => {
    const turn = this.line.then(async () => {
      const tx = { marks: new Map(this.marks), writes: [...this.writes] };
      const last = tx.marks.get(f.resource);
      await pause();
      if (!fenceAdmits(f, last)) throw new StaleFenceError();
      tx.marks.set(f.resource, { epoch: f.epoch, holder: f.holder });
      await write(tx, fenceRepeats(f, last));
      await pause();
      [this.marks, this.writes] = [tx.marks, tx.writes];
    });
    this.line = turn.catch(() => {});
    return turn;
  };
}

function target(store) {
  const db = new Database();
  const serve = requireFence({
    store: store ?? db.transaction,
    resource: (request) => `account:${new URL(request.url).pathname.slice(1)}`,
    write: async (request, { tx, fence, repeated }) => {
      if (!repeated) tx.writes.push([fence.resource, Number(fence.epoch)]);
      const what = new URL(request.url).search;
      if (what === "?refuse") return new Response("no such account", { status: 422 });
      if (what === "?crash") throw new Error("in the middle");
      if (what === "?stream") return new Response(new ReadableStream({ pull() { throw new Error("the answer ends"); } }));
      return new Response("written", { status: 201, headers: { "x-repeated": String(repeated) } });
    },
  });
  const send = (path, token, key) => {
    const headers = new Headers();
    if (token) headers.set("X-Seigo-Fence-Token", token);
    if (key) headers.set("Idempotency-Key", key);
    return serve(new Request(`http://target${path}`, { method: "POST", headers }));
  };
  const epochs = (resource) => db.writes.filter(([r]) => r === resource).map(([, epoch]) => epoch);
  return { send, epochs };
}

{
  const { send, epochs } = target();
  const a = (epoch) => encode_fence_token("account:a", String(epoch), "0");
  for (const [path, token, key, status, says, applied] of [
    ["/a", a(5), "k1", 201, "written", [5]],
    ["/a", a(5), "k1", 201, "written", [5]], // the same request arrived twice
    ["/a", a(5), "k2", 409, "stale_fence_token", [5]],
    ["/a", a(5), undefined, 409, "stale_fence_token", [5]],
    ["/a", a(4), "k1", 409, "stale_fence_token", [5]],
    ["/a", a(6), "k1", 201, "written", [5, 6]],
    ["/a?refuse", a(9), "k3", 422, "no such account", [5, 6]],
    ["/a?crash", a(9), "k3", 500, "fence_store_failed", [5, 6]],
    ["/a?stream", a(9), "k3", 500, "fence_store_failed", [5, 6]],
    ["/a", a(7), "k4", 201, "written", [5, 6, 7]], // none of them left an epoch behind
    ["/a", undefined, "k5", 428, "fence_token_required", [5, 6, 7]],
    ["/a", "ft1.x.y.z", "k5", 400, "fence_token_invalid", [5, 6, 7]],
    ["/a", encode_fence_token("account:b", "99", "0"), "k5", 400, "fence_token_invalid", [5, 6, 7]],
    ["/a", a(0), "k5", 400, "fence_token_invalid", [5, 6, 7]],
  ]) {
    const got = await send(path, token, key);
    const text = await got.text();
    assert.equal(got.status, status, `${path} ${token} ${key}: ${text}`);
    assert.ok(text.includes(says), text);
    assert.deepEqual(epochs("account:a"), applied);
  }
  assert.equal((await send("/a", a(7), "k4")).headers.get("x-repeated"), "true");
}

{ // However the writes arrive, they are applied in the order of their epochs.
  const { send, epochs } = target();
  const order = Array.from({ length: 30 }, (_, i) => i + 1).sort(() => Math.random() - 0.5);
  const answers = await Promise.all(order.map(async (epoch) => {
    await pause();
    return (await send("/c", encode_fence_token("account:c", String(epoch), "0"), `k${epoch}`)).status;
  }));
  assert.ok(answers.every((s) => s === 201 || s === 409), String(answers));
  const applied = epochs("account:c");
  assert.deepEqual(applied, [...applied].sort((x, y) => x - y));
  assert.equal(applied.at(-1), 30);
}

{ // A store that never calls the write has written nothing.
  const { send } = target(async () => {});
  assert.equal((await send("/a", encode_fence_token("account:a", "1", "0"), "k")).status, 500);
}

{ // advanceFence decides by the number of changed rows.
  const run = (...rows) => () => rows.shift();
  assert.equal(await advanceFence(run(1), "fences", fence(3, "k")), false);
  assert.equal(await advanceFence(run(0, 1), "app.fences", fence(3, "k")), true);
  await assert.rejects(advanceFence(run(0, 0), "fences", fence(3, "k")), StaleFenceError);
  await assert.rejects(advanceFence(run(1), "fences", fence(1n << 63n, "k")), /BIGINT/);
  for (const table of ["f; DROP TABLE x", "", "1a"]) assert.throws(() => fenceSchema(table));
}

// Signed ft2 fence token conformance vectors (both PEM and raw base64url keys).
{
  const fs = await import("node:fs");
  const path = await import("node:path");
  const { fileURLToPath } = await import("node:url");
  const { FenceSignatureError, readFence } = await import("./seigo.mjs");
  const here = path.dirname(fileURLToPath(import.meta.url));
  const vec = JSON.parse(fs.readFileSync(path.resolve(here, "../../protocol/vectors/fence_signed.json"), "utf8"));
  for (const key of [vec.public_key_pem, vec.public_key_b64url]) {
    for (const c of vec.valid) {
      const f = readFence(new Headers({ "x-seigo-fence-token": c.token, "idempotency-key": "k-1" }), c.resource, { publicKey: key });
      if (f.resource !== c.resource || f.epoch !== BigInt(c.epoch) || f.version !== BigInt(c.version)) {
        throw new Error(`valid vector mismatch: ${c.name}`);
      }
    }
    for (const c of vec.invalid_signature) {
      let failed = false;
      try {
        readFence(new Headers({ "x-seigo-fence-token": c.token, "idempotency-key": "k-1" }), c.resource, { publicKey: key });
      } catch (err) {
        if (err instanceof FenceSignatureError && err.status === 401 && err.code === "fence_signature_invalid") {
          failed = true;
        }
      }
      if (!failed) throw new Error(`expected FenceSignatureError for ${c.name}`);
    }
  }
}

console.log("PASS fence middleware (Node/TS)");
