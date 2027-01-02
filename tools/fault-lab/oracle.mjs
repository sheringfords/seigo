// Five-class outcome oracle for the External-Effect Fault Lab (#21).
// Ground truth is always the independent external ledger, never the SUT's own trace.
//
// Outcome classes:
//   - "invariant-failure"   : external ledger recorded >= 2 writes for the same intent key.
//   - "harness-error"       : test harness or setup failed unexpectedly.
//   - "inconclusive"        : oracle exhausted or could not establish final state.
//   - "completed"           : external ledger recorded exactly 1 write AND caller settled succeeded.
//   - "safe-but-unresolved" : external ledger recorded <= 1 write AND caller held action as unknown
//                             (never scored as completed).

export const OUTCOMES = Object.freeze({
  COMPLETED: "completed",
  SAFE_UNRESOLVED: "safe-but-unresolved",
  INVARIANT_FAILURE: "invariant-failure",
  HARNESS_ERROR: "harness-error",
  INCONCLUSIVE: "inconclusive",
});

/**
 * Classifies one trial from independent ledger entries and caller-reported state.
 *
 * @param {{
 *   externalWrites: number,
 *   callerState: "succeeded" | "unknown" | "failed" | "harness-error" | "timeout",
 *   harnessError?: string | null,
 * }} input
 */
export function classifyOutcome({ externalWrites, callerState, harnessError }) {
  if (harnessError || callerState === "harness-error") {
    return {
      outcome: OUTCOMES.HARNESS_ERROR,
      reason: harnessError ?? "unexpected harness error",
    };
  }
  if (externalWrites >= 2) {
    return {
      outcome: OUTCOMES.INVARIANT_FAILURE,
      reason: `duplicate external effect: ledger recorded ${externalWrites} writes for one intent key`,
    };
  }
  if (callerState === "timeout") {
    return {
      outcome: OUTCOMES.INCONCLUSIVE,
      reason: `worker timed out with ${externalWrites} external write(s) on ledger`,
    };
  }
  if (externalWrites === 1 && callerState === "succeeded") {
    return {
      outcome: OUTCOMES.COMPLETED,
      reason: "exactly 1 external write and caller settled succeeded",
    };
  }
  if (externalWrites === 0 && callerState === "succeeded") {
    return {
      outcome: OUTCOMES.INVARIANT_FAILURE,
      reason: "false completion: caller reported succeeded with 0 external writes on ledger",
    };
  }
  if (externalWrites <= 1 && (callerState === "unknown" || callerState === "failed")) {
    return {
      outcome: OUTCOMES.SAFE_UNRESOLVED,
      reason: `no duplicate (${externalWrites} external write), held as ${callerState} for recovery`,
    };
  }
  return {
    outcome: OUTCOMES.INCONCLUSIVE,
    reason: `unclassified state: externalWrites=${externalWrites}, callerState=${callerState}`,
  };
}
