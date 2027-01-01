/**
 * Zero-dependency native async ESM SDK for `seigo serve` (Node 18+, Bun, Deno).
 * TypeScript declarations live in `./seigo.d.ts` (and full TS source in `./seigo.ts`).
 */

import { checkTimeout, runEffect } from "./src/effects.mjs";
import { classifyProxy, codeOf, fromTarget, outcomeOf, textOf } from "./src/problem.mjs";

export class SeigoError extends Error {
  // What Seigo said: nothing if the target wrote the payload.
  #said;

  constructor(message, status = 0, runId = undefined, payload = {}, fromTarget = false) {
    super(message);
    this.name = "SeigoError";
    this.status = status;
    this.runId = runId;
    this.payload = payload;
    /** Whether the target wrote the payload. Then code, outcome and the rest say nothing. */
    this.fromTarget = fromTarget;
    this.#said = fromTarget ? {} : payload;
  }

  /** Milliseconds until the same call can lead further, or 0. */
  get retryAfterMs() {
    return Number(this.#said.retry_after_ms ?? 0);
  }

  /** The stable code of the answer, such as "idempotency_conflict", or "". */
  get code() {
    return codeOf(this.#said);
  }

  /** What is known about the effect, or "" if the answer does not say. */
  get outcome() {
    return outcomeOf(this.#said);
  }

  /** Whether the same call may be sent again. */
  get retryable() {
    return this.#said.retryable === true;
  }
}

export class UncertainError extends SeigoError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "UncertainError";
  }
}

export class ApprovalRequiredError extends SeigoError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "ApprovalRequiredError";
  }
}

/** Seigo did not carry out the call and never will as it is: it is not valid, its key was used
 * for another call, or its session is over. `code` says why. */
export class RefusedError extends SeigoError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "RefusedError";
  }
}

/** A policy, a grant or another check denies the call. */
export class PolicyDeniedError extends RefusedError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "PolicyDeniedError";
  }
}

export class CircuitBreakerOpenError extends SeigoError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "CircuitBreakerOpenError";
  }
}

/** Somebody else holds the claim of an effect, or its resource. */
export class InFlightError extends SeigoError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "InFlightError";
  }
}

/** An effect did not happen, and never will under its key. */
export class EffectFailedError extends SeigoError {
  constructor(message, status, runId, payload) {
    super(message, status, runId, payload);
    this.name = "EffectFailedError";
  }
}

const errors = {
  failed: EffectFailedError, uncertain: UncertainError, approval: ApprovalRequiredError, in_flight: InFlightError,
  circuit: CircuitBreakerOpenError, denied: PolicyDeniedError, refused: RefusedError, other: SeigoError,
};

// token is the agent's token. Give a client an operator's token only in a program
// that no agent controls: it can approve calls. A token is not sent in clear text
// to another machine, and fetch drops it when a redirect leaves the origin.
// A redirect ends a request of do with an error, and so does effectTimeoutMs (30 seconds
// by default). It has to be longer than a claim may wait in line at the server.
export class SeigoClient {
  #token;

  constructor(baseUrl = "http://127.0.0.1:7700", { token, effectTimeoutMs = 30_000 } = {}) {
    this.effectTimeoutMs = checkTimeout(effectTimeoutMs);
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    const { protocol, hostname } = new URL(baseUrl);
    if (token && protocol !== "https:" && !/^(localhost|127(\.\d+){3}|\[::1\])$/.test(hostname)) {
      throw new Error("a token needs https:// or a loopback address");
    }
    this.#token = token;
  }

  _send(method, path, body, extraHeaders = {}, init = {}) {
    const headers = { Accept: "application/json", ...extraHeaders };
    if (this.#token) headers.Authorization = `Bearer ${this.#token}`;
    if (body !== undefined) headers["Content-Type"] = "application/json";

    return fetch(`${this.baseUrl}/${path.replace(/^\/+/, "")}`, {
      ...init,
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  }

  async _request(method, path, body, extraHeaders = {}) {
    const res = await this._send(method, path, body, extraHeaders);
    const text = await res.text();
    let data = {};
    try {
      data = text.trim() ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    return { status: res.status, headers: res.headers, data };
  }

  /**
   * Send one write. `opts.key` names it: a retry sends the same key, a second write another
   * one. A call without a key is refused, unless the server declares effect_identity for the
   * target. Then a repeat throws a SeigoError with the code "duplicate_call" and the first
   * answer in `payload`.
   */
  async proxyPost(target, path, payload, opts = {}) {
    const extra = opts && opts.key ? { "X-Seigo-Key": opts.key } : {};
    const { status, headers, data } = await this._request("POST", `/proxy/${target}/${path.replace(/^\/+/, "")}`, payload, extra);
    const said = data !== null && typeof data === "object" && !Array.isArray(data) ? data : { raw: data };
    const kind = classifyProxy(status, headers, said);
    if (!kind) return data;
    const theirs = fromTarget(headers);
    const runId = headers.get("X-Seigo-Run-Id") ?? (!theirs && typeof said.run_id === "string" ? said.run_id : undefined);
    if (kind === "other") throw new SeigoError(`seigo proxy HTTP ${status}`, status, runId, said, theirs);
    throw new errors[kind](textOf(said, `seigo proxy HTTP ${status}`), status, runId, said);
  }

  /**
   * Carry out an effect once for `key` that Seigo cannot send itself: a SQL statement,
   * an RPC, a message to a queue. `fn` runs only under a claim. Any error but NotApplied
   * means that the outcome is unknown. If an earlier attempt ended without an outcome,
   * `probe` says what became of it before anything is done again. Without it the server
   * decides alone.
   */
  async do(key, fn, probe, effect) {
    return runEffect(
      (path, body, init) => this._send("POST", `/v1/effects/${path}`, body, {}, init),
      this.effectTimeoutMs,
      (kind, message, status, data, cause) => {
        const err = new errors[kind](message, status, data.run_id, data);
        if (cause !== undefined) err.cause = cause;
        return err;
      },
      key, fn, probe, effect,
    );
  }

  // deep adds counts, the circuit breaker and secret references, and needs an
  // operator token.
  async health({ deep = false } = {}) {
    const { status, data } = await this._request("GET", deep ? "/v1/health?deep=1" : "/v1/health");
    if (status !== 200) throw new SeigoError(`health HTTP ${status}`, status, undefined, data);
    return data;
  }

  async approve(runId, actor = "ts-sdk-operator") {
    const { status, data } = await this._request("POST", `/v1/runs/${runId}/approve`, { actor });
    if (status >= 400) throw new SeigoError(`approve HTTP ${status}`, status, runId, data);
    return data;
  }

  async reconcile(runId, disposition, reason, actor = "ts-sdk-operator") {
    const { status, data } = await this._request("POST", `/v1/runs/${runId}/reconcile`, { disposition, reason, actor });
    if (status >= 400) throw new SeigoError(`reconcile HTTP ${status}`, status, runId, data);
    return data;
  }

  async verifyProof(runId) {
    const { status, data } = await this._request("GET", `/v1/runs/${runId}/proof?verify=true`);
    if (status >= 400) throw new SeigoError(`verify proof HTTP ${status}`, status, runId, data);
    return data;
  }
}

/**
 * Wrap a tool so that its payload goes through Seigo. `key` gets the arguments of the tool
 * and returns the name of this one write, such as an order number. Without it the server has
 * to declare effect_identity for the target, or it refuses the call.
 */
export function seigoGuard(client, target, path, buildPayload, key) {
  return async (...args) => {
    const payload = await buildPayload(...args);
    return client.proxyPost(target, path, payload, key ? { key: key(...args) } : {});
  };
}

export {canonical_key, downstream_idempotency_key, encode_fence_token,
  parse_fence_token, jcs, strict_loads, verify_receipt, fold_key} from "./src/protocol.mjs";

export { NotApplied } from "./src/effects.mjs";

export {FenceError, FenceSignatureError, StaleFenceError, advanceFence, fenceAdmits, fenceRepeats, fenceSchema,
  readFence, requireFence} from "./src/fence.mjs";
