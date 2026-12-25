// Run the side effects of a durable workflow (Temporal, Restate, ...) through
// Seigo. The engine keeps order, timers and retries. Seigo decides whether an
// effect may happen, and knows whether it did. See docs/adapters/workflow-engines.md.
import { createHash } from "node:crypto";

const DIRECTIVES = { done: "complete", failed: "fail", refused: "fail", awaiting_approval: "wait", uncertain: "wait" };
const SETTLED_CONFLICTS = new Set(["stale_epoch_replay", "epoch_abandoned", "business_intent_replanned",
  "stored_request_corrupt", "semantic_snapshot_drift", "idempotency_conflict"]);
// Refusals that Seigo gives after it looked for a run under the step's key. Any
// other says nothing about earlier attempts, whose effect may have happened.
const ABSENT = new Set(["policy_denied", "missing_operand", "unknown_tool"]);

/** The idempotency key of a step. Never put an attempt number in a part. */
export function stepKey({ engine, namespace, workflowId, stepId }) {
  const h = createHash("sha256").update("seigo-workflow-v1");
  for (const part of [engine, namespace, workflowId, stepId]) {
    const raw = Buffer.from(part ?? "", "utf8");
    if (raw.length < 1 || raw.length > 1024)
      throw new Error("engine, namespace, workflowId and stepId are required, each up to 1024 bytes");
    const n = Buffer.alloc(4);
    n.writeUInt32BE(raw.length);
    h.update(n).update(raw);
  }
  return "wf1_" + h.digest("hex");
}

// An answer of Seigo's own on /mcp/ is a JSON-RPC response, often with status
// 200. X-Seigo-Status, which a target cannot set, has the status it stands for.
function unframe(status, body, answerStatus) {
  if (!/^[0-9]{3}$/.test(answerStatus ?? "")) return { status, body };
  const envelope = (body?.result?.structuredContent ?? body?.error?.data)?.seigo;
  if (typeof envelope?.code !== "string") return { status: Number(answerStatus), body };
  const settled = envelope.outcome === "done" || envelope.outcome === "awaiting_approval";
  return { status: Number(answerStatus), body: { ...envelope, error: settled ? "" : envelope.code } };
}

/** The state header is Seigo's own; the body may be the target's. answerStatus
 * is the X-Seigo-Status header, if there is one. */
export function classify(status, state, body, answerStatus = "") {
  ({ status, body } = unframe(status, body, answerStatus));
  const ok = status >= 200 && status < 300;
  if (state === "REPORTED_SUCCESS" || state === "VERIFIED") return { outcome: "done", code: "" };
  if (state === "FAILED") return { outcome: "failed", code: "" };
  const error = body?.error ?? "";
  const code = typeof error === "string" ? error : "rejected";
  if (state === "RECONCILED") return { outcome: ok ? "done" : "failed", code };
  if (state === "AWAITING_APPROVAL") return { outcome: "awaiting_approval", code };
  if (state === "UNCERTAIN") return { outcome: "uncertain", code };
  if (!state && ok) return { outcome: "done", code: "" };
  const retry = (status === 409 && !SETTLED_CONFLICTS.has(code)) || status === 408 || status === 429 || status >= 500;
  return { outcome: retry ? "retry" : "refused", code };
}

/** What the engine does next. An uncertain effect waits, and so does a refusal
 * that says nothing about earlier attempts: neither fails the step, because an
 * engine that compensates would undo or repeat what happened. */
export const directive = (outcome, code = "") =>
  outcome === "refused" && !ABSENT.has(code) ? "wait" : DIRECTIVES[outcome] ?? "retry";

/** Send one step's effect: an MCP tool ({target, tool, arguments}) or a request
 * ({target, method, path, body}). Call it again with the same step until the
 * directive is "complete" or "fail". */
export async function runStep({ url, token, headers = {}, timeoutMs = 300000 }, step, call) {
  if ((call.tool === undefined) === (call.path === undefined)) throw new Error("give either tool or path");
  const key = stepKey(step);
  let { method = "POST", path, body } = call;
  if (call.tool !== undefined) {
    method = "POST";
    path = `/mcp/${call.target}`;
    body = { jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: call.tool, arguments: call.arguments ?? {} } };
  } else path = `/proxy/${call.target}${path}`;
  let resp, text;
  try {
    resp = await fetch(url.replace(/\/+$/, "") + path, {
      method, redirect: "manual", signal: AbortSignal.timeout(timeoutMs), // a redirect would carry the token elsewhere
      headers: { ...headers, Accept: "application/json, text/event-stream", "Content-Type": "application/json",
        "X-Seigo-Key": key, ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    text = await resp.text();
  } catch {
    return { outcome: "retry", directive: "retry", code: "seigo_unreachable", runId: null, value: null };
  }
  let value = text;
  try { value = text.trim() ? JSON.parse(text) : null; } catch { /* not JSON */ }
  const r = classify(resp.status, resp.headers.get("X-Seigo-State") ?? "", value, resp.headers.get("X-Seigo-Status") ?? "");
  return { ...r, directive: directive(r.outcome, r.code), runId: resp.headers.get("X-Seigo-Run-Id"), value };
}
