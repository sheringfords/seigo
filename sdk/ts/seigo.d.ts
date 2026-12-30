import type { EffectClaim, EffectRef, EffectResult, EffectSpec, Finding } from "./src/effects.mjs";

export declare class SeigoError extends Error {
  readonly status: number;
  readonly runId?: string;
  readonly payload: Record<string, unknown>;
  /** Milliseconds until the same call can lead further, or 0. */
  readonly retryAfterMs: number;
  constructor(message: string, status?: number, runId?: string, payload?: Record<string, unknown>);
}

export declare class UncertainError extends SeigoError {}
export declare class ApprovalRequiredError extends SeigoError {}
export declare class PolicyDeniedError extends SeigoError {}
export declare class CircuitBreakerOpenError extends SeigoError {}
/** Somebody else holds the claim of an effect, or its resource. */
export declare class InFlightError extends SeigoError {}
/** An effect did not happen, and never will under its key. */
export declare class EffectFailedError extends SeigoError {}

export declare class SeigoClient {
  /** effectTimeoutMs bounds each request of do, with its answer. It is 30 seconds by default. */
  constructor(baseUrl?: string, options?: { token?: string; effectTimeoutMs?: number });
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

export declare function seigoGuard<TArgs extends unknown[]>(
  client: SeigoClient,
  target: string,
  path: string,
  buildPayload: (...args: TArgs) => Promise<Record<string, unknown>> | Record<string, unknown>,
): (...args: TArgs) => Promise<Record<string, unknown>>;

export {canonical_key, downstream_idempotency_key, encode_fence_token,
  parse_fence_token, jcs, strict_loads, verify_receipt} from "./src/protocol.mjs";

export { NotApplied } from "./src/effects.mjs";
export type { EffectClaim, EffectRef, EffectResult, EffectSpec, Finding } from "./src/effects.mjs";

export {FenceError, StaleFenceError, advanceFence, fenceAdmits, fenceRepeats, fenceSchema,
  readFence, requireFence} from "./src/fence.mjs";
export type {Fence, FenceMark, FenceOptions, FenceStore} from "./src/fence.mjs";
