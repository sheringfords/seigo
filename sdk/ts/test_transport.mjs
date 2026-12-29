#!/usr/bin/env node
// How SeigoClient.do treats redirects and answers that do not come, with real servers.
import assert from "node:assert/strict";
import http from "node:http";
import { SeigoClient, SeigoError, UncertainError } from "./seigo.mjs";

const usual = (step, body) => {
  const out = { run_id: "run_1", operation_key: "op", state: "DISPATCHED", server_time: "2026-01-02T03:04:05Z" };
  if (step === "prepare") out.decision = "claim";
  if (step === "claim") Object.assign(out, { dispatch_owner: "the-owner", dispatch_generation: 1, fence_token: "ft1.x.1.0", timeout_ms: 5000 });
  if (step === "settle") Object.assign(out, { outcome: JSON.parse(body).outcome, state: "REPORTED_SUCCESS", receipt: "{}" });
  return out;
};

// fake grants every claim. trouble(res, step, n, path) may answer instead.
async function fake(trouble) {
  const got = {};
  const server = http.createServer(async (req, res) => {
    let body = "";
    for await (const part of req) body += part;
    const step = req.url.split("/").at(-1);
    (got[step] ??= []).push(body);
    if (!trouble(res, step, got[step].length, req.url)) res.end(JSON.stringify(usual(step, body)));
  });
  await new Promise((ready) => server.listen(0, "127.0.0.1", ready));
  return { got, url: `http://127.0.0.1:${server.address().port}`, close: () => { server.closeAllConnections(); server.close(); } };
}

const effect = { target: "db", action: "transfer" };
const outcome = (call) => call.then((value) => ({ value }), (err) => ({ err }));

for (const status of [301, 302, 303, 307, 308]) {
  for (const at of ["prepare", "claim", "settle", "reconcile"]) {
    const what = `${status} ${at}`;
    const other = await fake(() => false);
    const srv = await fake((res, step, n, path) => {
      if (step !== at) return false;
      res.writeHead(status, { Location: other.url + path });
      res.end(JSON.stringify({ run_id: "run_1", outcome: "succeeded", decision: "settled", state: "VERIFIED", receipt: "{}" }));
      return true;
    });
    let ran = 0;
    const { err } = await outcome(new SeigoClient(srv.url, { token: "the-token" }).do("k", () => {
      ran++;
      if (at === "reconcile") throw new Error("lost");
      return "the-result";
    }, () => ({ verdict: "succeeded" }), effect));
    const late = at === "settle" || at === "reconcile";
    assert.ok(err instanceof SeigoError, what);
    assert.match(err.message, /redirect/, what);
    assert.deepEqual([err instanceof UncertainError, ran], [late, late ? 1 : 0], what);
    assert.deepEqual(other.got, {}, `${what}: the other server got a request`);
    srv.close();
    other.close();
  }
}

for (const trickle of [false, true]) {
  for (const [at, stalled, tries, settled] of [["settle", 1, 2, true], ["settle", 99, 4, false], ["claim", 99, 1, false], ["prepare", 99, 1, false]]) {
    const what = `${at}, ${stalled} stalled, trickle ${trickle}`;
    const srv = await fake((res, step, n) => {
      if (step !== at || n > stalled) return false;
      if (trickle) {
        const timer = setInterval(() => res.write(" "), 20);
        res.on("close", () => clearInterval(timer));
      }
      return true;
    });
    const start = Date.now();
    const { err } = await outcome(new SeigoClient(srv.url, { effectTimeoutMs: 300 }).do("k", () => 1, null, effect));
    assert.ok(Date.now() - start < 10_000, `${what}: it took too long`);
    assert.equal(err === undefined, settled, `${what}: ${err}`);
    assert.equal(srv.got[at].length, tries, what);
    if (!settled) assert.equal(err instanceof UncertainError, at === "settle", `${what}: ${err}`);
    srv.close();
  }
}

// The body of a redirect is not read: this one never ends, and the client hangs up.
for (const at of ["prepare", "settle"]) {
  let left = 0;
  const srv = await fake((res, step) => {
    if (step !== at) return false;
    res.writeHead(307, { Location: "/elsewhere" });
    const timer = setInterval(() => res.write("{"), 5);
    res.on("close", () => { left++; clearInterval(timer); });
    return true;
  });
  const start = Date.now();
  const { err } = await outcome(new SeigoClient(srv.url).do("k", () => 1, null, effect));
  assert.match(err.message, /redirect/);
  assert.ok(Date.now() - start < 5000, `${at}: it waited for the body of the redirect`);
  await new Promise((done) => setTimeout(done, 100));
  assert.equal(left, srv.got[at].length, `${at}: the body was not cancelled`);
  srv.close();
}

// An answer that is empty, cut off or silent about the outcome settles nothing.
for (const answer of ["", " \n\t ", '{"outcome":', "null", "[]", "{}"]) {
  const what = `settlement answered with ${JSON.stringify(answer)}`;
  const once = await fake((res, step, n) => step === "settle" && n === 1 && (res.end(answer), true));
  const got = await new SeigoClient(once.url).do("k", () => 1, null, effect);
  assert.deepEqual([got.state, once.got.settle.length], ["REPORTED_SUCCESS", 2], what);
  once.close();
  const always = await fake((res, step) => step === "settle" && (res.end(answer), true));
  const { err } = await outcome(new SeigoClient(always.url).do("k", () => 1, null, effect));
  assert.ok(err instanceof UncertainError, `${what}: ${err}`);
  assert.equal(always.got.settle.length, 4, what);
  always.close();
}

for (const bad of [0, -1, NaN, Infinity]) assert.throws(() => new SeigoClient("http://127.0.0.1:1", { effectTimeoutMs: bad }));
console.log("PASS transport of do (Node/TS): redirects, stalled and unreadable answers");
