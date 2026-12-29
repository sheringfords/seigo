// The effects of `do`: prepare, claim, run the function, settle, and ask the probe about
// an outcome that is unknown. post(path, body) returns {status, data}; fail(kind, text,
// status, data, cause) returns the error to throw.

/** Throw it when it is certain that nothing changed: a transaction that was rolled back,
 * a request that was refused as invalid. A timeout or a broken connection is no such proof. */
export class NotApplied extends Error {
  constructor(message = "not applied", options) {
    super(message, options);
    this.name = "NotApplied";
  }
}

const maxReason = 1000; // bytes, which is what the server takes
const cut = (text) => new TextDecoder().decode(new TextEncoder().encode(String(text)).slice(0, maxReason)).replace(/\uFFFD+$/, "").trim();
const say = (err) => (err instanceof Error ? `${err.name}: ${err.message}` : String(err));
const pause = (ms) => new Promise((done) => setTimeout(done, ms));

function end(fail, { status, data }, repeated, cause) {
  const { outcome, error: code, decision, state } = data;
  const no = (kind, text) => {
    const detail = data.detail ?? data.reason ?? code;
    return fail(kind, detail ? `${text}: ${detail}` : text, status, data, cause);
  };
  if (outcome === "succeeded") {
    return { runId: data.run_id, state, value: data.result, receipt: data.receipt, repeated };
  }
  if (outcome === "failed" || outcome === "rolled_back") throw no("failed", "the effect did not happen");
  if (outcome === "uncertain") throw no("uncertain", "the outcome of the effect is unknown");
  if (decision === "approval_required" || code === "approval_required") throw no("approval", "the effect waits for an approval");
  if (decision === "in_flight" || code === "operation_in_flight" || code === "resource_conflict") {
    throw no("in_flight", "another caller holds the effect or its resource");
  }
  if (code === "lease_lost" || state === "UNCERTAIN" || state === "DISPATCHED") throw no("uncertain", "the outcome of the effect is unknown");
  if (code === "circuit_breaker_open") throw no("circuit", "calls to the target are paused");
  if (status === 403) throw no("denied", "the effect was refused");
  throw no("other", `effects HTTP ${status}`);
}

async function look(post, data, probe) {
  let found;
  try {
    found = await probe({ runId: data.run_id, operationKey: data.operation_key });
  } catch (err) {
    found = { verdict: "inconclusive", reason: `the probe failed: ${say(err)}` };
  }
  const body = { verdict: found.verdict, reason: cut(found.reason ?? "") || "the probe of the caller" };
  if (found.evidence) body.evidence = found.evidence;
  body.observed_after = data.server_time; // the probe began after this answer came
  return post(`${data.run_id}/reconcile`, body);
}

// settle sends a settlement until the server has it. It takes a repetition for what it is.
async function settle(post, fail, claim, outcome, reason, value) {
  const body = { dispatch_owner: claim.dispatch_owner, dispatch_generation: claim.dispatch_generation, outcome, result: value };
  if (outcome !== "succeeded") body.reason = cut(reason) || "no reason was given";
  let problem;
  for (let attempt = 0; attempt < 4; attempt++) {
    await pause(attempt * attempt * 100);
    let got;
    try {
      got = await post(`${claim.run_id}/settle`, body);
    } catch (err) {
      problem = say(err);
      continue;
    }
    if (got.status === 200 || got.data.error === "lease_lost") return got;
    problem = `HTTP ${got.status} ${got.data.error ?? ""}`;
    if (got.status === 413 && body.result !== undefined) body.result = undefined; // the outcome counts more than the value
    else if (got.status < 500 && got.status !== 429) break;
  }
  throw fail("uncertain", `the outcome ${outcome} could not be recorded: ${problem}`, 0, { run_id: claim.run_id });
}

export async function runEffect(post, fail, key, fn, probe, effect) {
  const body = { idempotency_key: key, target: effect.target, action: effect.action, input: effect.input ?? {} };
  if (effect.resourceKey) body.resource_key = effect.resourceKey;
  if (effect.searchAttributes) body.search_attributes = effect.searchAttributes;
  if (effect.callbackUrl) body.callback_url = effect.callbackUrl;
  let now = await post("prepare", body);
  if (now.data.decision === "uncertain" && probe && !now.data.target_probe) now = await look(post, now.data, probe);
  // The server decides whether an unknown outcome allows another claim.
  if (now.data.decision !== "claim" && now.data.decision !== "uncertain") return end(fail, now, true);
  const got = await post(`${now.data.run_id}/claim`, {});
  if (got.status !== 200 || !got.data.dispatch_owner) return end(fail, got, true);
  const claim = got.data;

  const over = new AbortController();
  let timer;
  const late = new Promise((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`no result within ${claim.timeout_ms} ms`);
      over.abort(err);
      reject(err);
    }, claim.timeout_ms);
  });
  let outcome = "succeeded", reason = "", value, failure;
  try {
    value = await Promise.race([
      Promise.resolve().then(() => fn({ runId: claim.run_id, operationKey: claim.operation_key, fenceToken: claim.fence_token,
        generation: claim.dispatch_generation, timeoutMs: claim.timeout_ms, signal: over.signal })),
      late,
    ]);
  } catch (err) {
    failure = err;
    outcome = err instanceof NotApplied ? "failed" : "uncertain";
    reason = say(err);
  } finally {
    clearTimeout(timer);
  }
  let stored;
  try {
    const text = JSON.stringify(value);
    stored = text === undefined ? undefined : JSON.parse(text);
  } catch {
    stored = undefined; // it happened, whatever it returned
  }
  now = await settle(post, fail, claim, outcome, reason, stored);
  if (now.data.outcome === "uncertain" && !now.data.error && probe && !now.data.target_probe) {
    try {
      now = await look(post, now.data, probe);
    } catch (err) {
      throw fail("uncertain", `the finding could not be recorded: ${say(err)}`, 0, now.data, failure);
    }
  }
  return end(fail, now, false, failure);
}
