// What an error answer of Seigo says, read from its problem (RFC 9457) and not from the
// HTTP status alone. A 409 can be a call that is still running, a key that was used for
// another call or a session that was rolled back. Only `outcome` says whether the effect may
// have happened. sdk/python/seigo/problem.py has the same rules.

export const OUTCOMES = Object.freeze(["done", "failed", "refused", "awaiting_approval", "uncertain", "retry"]);

// For older servers, whose errors do not have an outcome on every route.
const uncertain = new Set(["uncertain_outcome", "blocked_blind_replay", "dispatch_lease_lost", "lease_lost", "answer_too_large",
  "broker_origin_error", "broker_secret_error"]);
const inFlight = new Set(["operation_in_flight", "resource_conflict", "previous_occurrence_open"]);
const settled = new Set(["REPORTED_SUCCESS", "VERIFIED", "FAILED", "RECONCILED"]);

/** The stable code of an error, or "". */
export function codeOf(data) {
  for (const value of [data.code, data.error]) if (typeof value === "string" && value) return value;
  return "";
}

/** The outcome of a problem, or "" if it has none of the six. */
export const outcomeOf = (data) => (OUTCOMES.includes(data.outcome) ? data.outcome : "");

/** The kind of an answer of Seigo's own, or "" if it is no error. */
export function classify(status, data) {
  const code = codeOf(data), outcome = outcomeOf(data);
  if (data.state === "UNCERTAIN" || outcome === "uncertain" || data.blocked_blind_replay === true || uncertain.has(code)) return "uncertain";
  if (outcome === "awaiting_approval" || data.approval_required === true || code === "approval_required") return "approval";
  if (status < 400) return "";
  if (inFlight.has(code)) return "in_flight";
  if (outcome === "retry") return status === 503 ? "circuit" : "other";
  if (outcome === "failed") return "failed";
  if (outcome === "refused") return status === 403 ? "denied" : "refused";
  if (outcome === "done") return "other";
  // A server without outcomes, or a proxy in between.
  if (code === "policy_denied" || status === 403) return "denied";
  if (code === "circuit_breaker_open" || status === 503) return "circuit";
  if (status === 502 || status === 504) return "uncertain"; // whoever wrote it, the call can have arrived
  return "other";
}

/** Whether the target wrote this answer of /proxy/ and not Seigo. headers is a Headers. Only
 * headers that a target cannot set decide. Its body, its status and its Content-Type can look
 * like Seigo's. An older server does not name the author: there a settled run means the target,
 * and any other answer counts as Seigo's. */
export function fromTarget(headers) {
  if (headers.get("X-Seigo-Status")) return false;
  return headers.get("X-Seigo-Answered-By") === "target" || settled.has(headers.get("X-Seigo-State"));
}

/** classify for an answer of /proxy/. One of the target's is "other" for an error and "" for a
 * success, whatever its body says. */
export function classifyProxy(status, headers, data) {
  if (fromTarget(headers)) return status >= 400 ? "other" : "";
  return classify(status, data);
}

/** The text of an error for a person. */
export function textOf(data, otherwise) {
  for (const value of [data.detail, data.message, data.error]) if (typeof value === "string" && value) return value;
  return otherwise;
}
