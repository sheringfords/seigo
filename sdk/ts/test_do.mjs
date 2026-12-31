#!/usr/bin/env node
// Tests of SeigoClient.do against a running server. TestDoFromNode in internal/server
// starts this file with the address of a server whose clock it can advance, and verifies
// the receipts that it prints. The target is a file with one line for each write: an
// effect that is carried out twice is two lines.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  EffectFailedError, InFlightError, NotApplied, PolicyDeniedError, SeigoClient, UncertainError,
} from "./seigo.mjs";

const [url, file, crashKey, crashWhen] = process.argv.slice(2);
if (!url) {
  console.error("usage: test_do.mjs <address>, which TestDoFromNode in internal/server does");
  process.exit(2);
}
const folder = file ? undefined : fs.mkdtempSync(path.join(os.tmpdir(), "seigo-do-"));
const ledger = file ?? path.join(folder, "ledger");
const api = new SeigoClient(url, { token: "tok-alice" });

const write = (claim) => {
  assert.match(claim.fenceToken, /^ft2\./);
  fs.appendFileSync(ledger, `${claim.operationKey}\n`);
  return { written: true };
};
const lines = (op) => fs.readFileSync(ledger, "utf8").split("\n").filter((l) => l && (!op || l === op)).length;
const probe = async ({ operationKey }) => {
  const rows = lines(operationKey);
  return { verdict: rows ? "succeeded" : "confirmed_absent", reason: `${rows} lines in the ledger`, evidence: { rows } };
};
const run = (key, fn = write, look = probe) =>
  api.do(key, fn, look, { target: "db", action: "transfer", input: { amount: 5 }, resourceKey: `account:${key}` });
const never = () => assert.fail("the function ran again");

if (file) { // a process of its own, which ends in the middle of the effect
  await run(crashKey, (claim) => {
    if (crashWhen === "after") write(claim);
    process.exit(9);
  });
  process.exit(1);
}

const crashed = (key, when) => {
  const got = spawnSync(process.execPath, [fileURLToPath(import.meta.url), url, ledger, key, when], { timeout: 60000, stdio: "inherit" });
  assert.equal(got.status, 9);
};
const advance = (seconds) => fetch(`${url}/test/advance?seconds=${seconds}`, { method: "POST" }).then((r) => r.text());
const raises = async (kind, call) => {
  try {
    await call;
  } catch (err) {
    assert.equal(err.constructor, kind, String(err?.stack ?? err));
    return err;
  }
  return assert.fail(`no ${kind.name}`);
};

try {
  fs.writeFileSync(ledger, "");
  // It is carried out once, and the key gives the stored outcome from then on.
  const first = await run("ok");
  const again = await run("ok", never);
  assert.deepEqual([first.value, again.value], [{ written: true }, { written: true }]);
  assert.deepEqual([first.repeated, again.repeated, again.runId], [false, true, first.runId]);
  const receipts = [first.receipt];

  // The process ends after the write: the probe finds it.
  crashed("after", "after");
  await raises(InFlightError, run("after", never));
  await advance(61);
  const found = await run("after", never);
  assert.deepEqual([found.repeated, found.state, lines()], [true, "RECONCILED", 2]);
  receipts.push(found.receipt);

  // The process ends before the write: too early to say, and then it is done once.
  crashed("before", "before");
  await advance(61);
  const early = await raises(UncertainError, run("before", never));
  assert.ok(early.retryAfterMs > 0);
  assert.equal(lines(), 2);
  await advance(60);
  const late = await run("before");
  assert.deepEqual([late.repeated, lines()], [false, 3]);
  receipts.push(late.receipt);

  // The answer of the target is lost after the write.
  const lost = async (claim) => {
    write(claim);
    throw new Error("connection reset");
  };
  const seen = await run("lost", lost);
  assert.deepEqual([seen.repeated, seen.value, lines()], [false, undefined, 4]);
  receipts.push(seen.receipt);

  // Without a probe the outcome stays unknown, and nothing is repeated.
  const err = await raises(UncertainError, run("blind", lost, null));
  assert.equal(err.cause.message, "connection reset");
  await raises(UncertainError, run("blind", never, null));
  assert.equal(lines(), 5);

  // A probe that fails does not decide.
  const broken = () => { throw new Error("no route"); };
  await raises(UncertainError, run("broken", lost, broken));
  await raises(UncertainError, run("broken", never, broken));
  assert.equal(lines(), 6);

  // Nothing changed, for certain.
  const no = await raises(EffectFailedError, run("refused", () => { throw new NotApplied("the account is closed"); }));
  assert.match(no.message, /account is closed/);
  await raises(EffectFailedError, run("refused", never));

  // It happened, whatever it returned.
  const odd = await run("odd", (claim) => { write(claim); return 1n; });
  assert.equal(odd.state, "REPORTED_SUCCESS");

  await raises(PolicyDeniedError, api.do("denied", never, null, { target: "db", action: "drop" }));
  for (const receipt of receipts) console.log(receipt);
} finally {
  fs.rmSync(folder, { recursive: true, force: true });
}
