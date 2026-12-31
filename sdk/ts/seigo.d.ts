import type { EffectClaim, EffectRef, EffectResult, EffectSpec, Finding } from "./src/effects.mjs";
import type { Outcome } from "./src/problem.mjs";

export declare class SeigoError extends Error {
  readonly status: number;
  readonly runId?: string;
  readonly payload: Record<string, unknown>;
  /** Whether the target wrote the payload. Then code, outcome, retryable and retryAfterMs say nothing. */
  readonly fromTarget: boolean;
  /** Milliseconds until the same call can lead further, or 0. */
  readonly retryAfterMs: number;
  /** The stable code of the answer, such as "idempotency_conflict", or "". */
  readonly code: string;
  /** What is known about the effect, or "" if the answer does not say. */
  readonly outcome: Outcome | "";
  /** Whether the same call may be sent again. */
  readonly retryable: boolean;
  constructor(message: string, status?: number, runId?: string, payload?: Record<string, unknown>, fromTarget?: boolean);
}

export declare class UncertainError extends SeigoError {}
export declare class ApprovalRequiredError extends SeigoError {}
/** Seigo did not carry out the call and never will as it is. `code` says why. */
export declare class RefusedError extends SeigoError {}
/** A policy, a grant or another check denies the call. */
export declare class PolicyDeniedError extends RefusedError {}
export declare class CircuitBreakerOpenError extends SeigoError {}
/** Somebody else holds the claim of an effect, or its resource. */
export declare class InFlightError extends SeigoError {}
/** An effect did not happen, and never will under its key. */
export declare class EffectFailedError extends SeigoError {}

export declare class SeigoClient {
  /** effectTimeoutMs bounds each request of do, with its answer. It is 30 seconds by default. */
  constructor(baseUrl?: string, options?: { token?: string; effectTimeoutMs?: number });
  /**
   * Send one write. `opts.key` names it: a retry sends the same key, a second write another
   * one. A call without a key is refused, unless the server declares effect_identity for the
   * target. Then a repeat throws a SeigoError with the code "duplicate_call" and the first
   * answer in `payload`.
   */
  proxyPost(
    target: string,
    path: string,
    payload: Record<string, unknown>,
    opts?: { key?: string },
  ): Promise<Record<string, unknown>>;
  /**
   * Carry out an effect once for `key` that Seigo cannot send itself: a SQL statement,
   * an RPC, a message to a queue. `fn` runs only under a claim. Any error but NotApplied
   * means that the outcome is unknown. If an earlier attempt ended without an outcome,
   * `probe` says what became of it before anything is done again. Without it the server
   * decides alone.
   */
  do<T>(
    key: string,
    fn: (claim: EffectClaim) => Promise<T> | T,
    probe: ((ref: EffectRef) => Promise<Finding> | Finding) | undefined | null,
    effect: EffectSpec,
  ): Promise<EffectResult<T>>;
  health(options?: { deep?: boolean }): Promise<Record<string, unknown>>;
  approve(runId: string, actor?: string): Promise<Record<string, unknown>>;
  reconcile(
    runId: string,
    disposition: "succeeded" | "failed" | "rolled_back",
    reason: string,
    actor?: string,
  ): Promise<Record<string, unknown>>;
  verifyProof(runId: string): Promise<Record<string, unknown>>;
}

/**
 * Wrap a tool so that its payload goes through Seigo. `key` gets the arguments of the tool
 * and returns the name of this one write, such as an order number. Without it the server has
 * to declare effect_identity for the target, or it refuses the call.
 */
export declare function seigoGuard<TArgs extends unknown[]>(
  client: SeigoClient,
  target: string,
  path: string,
  buildPayload: (...args: TArgs) => Promise<Record<string, unknown>> | Record<string, unknown>,
  key?: (...args: TArgs) => string,
): (...args: TArgs) => Promise<Record<string, unknown>>;

export {canonical_key, downstream_idempotency_key, encode_fence_token,
  parse_fence_token, jcs, strict_loads, verify_receipt} from "./src/protocol.mjs";

export { NotApplied } from "./src/effects.mjs";
export type { EffectClaim, EffectRef, EffectResult, EffectSpec, Finding } from "./src/effects.mjs";

export {FenceError, FenceSignatureError, StaleFenceError, advanceFence, fenceAdmits, fenceRepeats, fenceSchema,
  readFence, requireFence} from "./src/fence.mjs";
export type { Outcome } from "./src/problem.mjs";
export type {Fence, FenceMark, FenceOptions, FenceStore, ReadFenceOptions} from "./src/fence.mjs";
