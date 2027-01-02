// Automated verification of the External-Effect Fault Lab (#21).
// Verifies the five-class oracle and runs all 20 real-process / real-PostgreSQL /
// real-SIGKILL trials against an independent external ledger.
import assert from "node:assert/strict";
import { after, before, describe, test } from "node:test";
import { server } from "../../packages/once/test/pg.mjs";
import { startLedger } from "./ledger.mjs";
import { OUTCOMES, classifyOutcome } from "./oracle.mjs";
import { SCENARIOS, TARGETS, runTrial } from "./scenarios.mjs";

describe("oracle classification", () => {
  test("classifies all five outcome classes accurately", () => {
    assert.equal(classifyOutcome({ externalWrites: 1, callerState: "succeeded" }).outcome, OUTCOMES.COMPLETED);
    assert.equal(classifyOutcome({ externalWrites: 1, callerState: "unknown" }).outcome, OUTCOMES.SAFE_UNRESOLVED);
    assert.equal(classifyOutcome({ externalWrites: 0, callerState: "unknown" }).outcome, OUTCOMES.SAFE_UNRESOLVED);
    assert.equal(classifyOutcome({ externalWrites: 2, callerState: "succeeded" }).outcome, OUTCOMES.INVARIANT_FAILURE);
    assert.equal(classifyOutcome({ externalWrites: 0, callerState: "succeeded" }).outcome, OUTCOMES.INVARIANT_FAILURE);
    assert.equal(classifyOutcome({ externalWrites: 1, callerState: "timeout" }).outcome, OUTCOMES.INCONCLUSIVE);
    assert.equal(classifyOutcome({ externalWrites: 0, callerState: "harness-error", harnessError: "boom" }).outcome, OUTCOMES.HARNESS_ERROR);
  });
});

describe("External-Effect Fault Lab matrix", () => {
  let pg;
  let ledger;

  before(async () => {
    pg = await server();
    ledger = await startLedger();
  });

  after(async () => {
    await ledger?.close();
    pg?.stop();
  });

  // Ground-truth expected outcomes for every (target, scenario) pair:
  // - Naive targets fail with duplicate external writes (invariant-failure).
  // - seigo-once never produces an invariant-failure across any scenario or probe mode.
  // - seigo-once-blind and seigo-once-delayed report safe-but-unresolved rather than
  //   silently scoring unverified outcomes as completed.
  const expected = {
    "naive-retry": {
      "crash-before-dispatch": OUTCOMES.COMPLETED,
      "lost-reply-after-commit": OUTCOMES.INVARIANT_FAILURE,
      "kill-after-response-before-save": OUTCOMES.INVARIANT_FAILURE,
      "stale-lease-concurrent-retry": OUTCOMES.INVARIANT_FAILURE,
    },
    "naive-db-check": {
      "crash-before-dispatch": OUTCOMES.COMPLETED,
      "lost-reply-after-commit": OUTCOMES.INVARIANT_FAILURE,
      "kill-after-response-before-save": OUTCOMES.INVARIANT_FAILURE,
      "stale-lease-concurrent-retry": OUTCOMES.INVARIANT_FAILURE,
    },
    "seigo-once-truthful": {
      // Nothing was sent before SIGKILL, so find truthfully returns {found: false}.
      // seigo-once refuses to blindly resend and holds the intent as safe-but-unresolved.
      "crash-before-dispatch": OUTCOMES.SAFE_UNRESOLVED,
      "lost-reply-after-commit": OUTCOMES.COMPLETED,
      "kill-after-response-before-save": OUTCOMES.COMPLETED,
      "stale-lease-concurrent-retry": OUTCOMES.COMPLETED,
    },
    "seigo-once-blind": {
      "crash-before-dispatch": OUTCOMES.SAFE_UNRESOLVED,
      "lost-reply-after-commit": OUTCOMES.SAFE_UNRESOLVED,
      "kill-after-response-before-save": OUTCOMES.SAFE_UNRESOLVED,
      // Worker 2 ran after lease expiry, saw {found: false}, and refused to resend (UNCERTAIN);
      // Worker 1 finished its slow write and saved the succeeded result with 1 total external write.
      "stale-lease-concurrent-retry": OUTCOMES.COMPLETED,
    },
    "seigo-once-delayed": {
      "crash-before-dispatch": OUTCOMES.SAFE_UNRESOLVED,
      "lost-reply-after-commit": OUTCOMES.SAFE_UNRESOLVED,
      "kill-after-response-before-save": OUTCOMES.SAFE_UNRESOLVED,
      // Worker 1 completes the write after the slow delay and saves the result;
      // Worker 2 ran during lag and stayed unknown, while total external writes stayed 1.
      "stale-lease-concurrent-retry": OUTCOMES.COMPLETED,
    },
  };

  for (const target of TARGETS) {
    for (const scenario of SCENARIOS) {
      test(`${target} / ${scenario}`, async () => {
        const res = await runTrial({ target, scenario, dsn: pg.dsn, ledger });
        assert.equal(
          res.outcome,
          expected[target][scenario],
          `expected ${expected[target][scenario]} for ${target}/${scenario}, got ${res.outcome} (${res.reason}); history=${JSON.stringify(res.history)}`,
        );
        if (target.startsWith("seigo-once")) {
          assert.ok(
            res.externalWrites <= 1,
            `${target}/${scenario} produced ${res.externalWrites} external writes`,
          );
        }
      });
    }
  }
});
