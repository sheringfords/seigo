/** Throw it when it is certain that nothing changed. A timeout or a broken connection
 * is no such proof. */
export declare class NotApplied extends Error {
  constructor(message?: string, options?: { cause?: unknown });
}

/** What a probe gets. operationKey is the same for every attempt: store it with the change. */
export interface EffectRef {
  runId: string;
  operationKey: string;
}

/** The right to carry out an effect once. fenceToken grows with each claim of the same
 * resource, so that a target can refuse a worker that comes back late. */
export interface EffectClaim extends EffectRef {
  fenceToken: string;
  generation: number;
  timeoutMs: number;
  /** It is aborted when the time of the claim is over. */
  signal: AbortSignal;
}

export interface Finding {
  verdict: "succeeded" | "failed" | "confirmed_absent" | "inconclusive";
  /** What was read. */
  reason?: string;
  evidence?: Record<string, unknown>;
}

export interface EffectSpec {
  /** A target with worker: true. */
  target: string;
  action: string;
  input?: Record<string, unknown>;
  resourceKey?: string;
  searchAttributes?: Record<string, string>;
  callbackUrl?: string;
}

export interface EffectResult<T> {
  runId: string;
  state: string;
  /** What the function returned. It is undefined when a probe settled the effect. */
  value: T | undefined;
  /** The signed evidence. Keep the text as it is: `seigo verify` checks it offline. */
  receipt: string;
  /** True if this call did not run the function. */
  repeated: boolean;
}

export type FailureKind = "failed" | "uncertain" | "approval" | "in_flight" | "circuit" | "denied" | "other";

export declare function checkTimeout(ms: number): number;

export declare function runEffect<T>(
  send: (path: string, body: Record<string, unknown>, init: RequestInit) => Promise<{ status: number; data: Record<string, unknown> }>,
  timeout: number,
  fail: (kind: FailureKind, message: string, status: number, data: Record<string, unknown>, cause?: unknown) => Error,
  key: string,
  fn: (claim: EffectClaim) => Promise<T> | T,
  probe: ((ref: EffectRef) => Promise<Finding> | Finding) | undefined | null,
  effect: EffectSpec,
): Promise<EffectResult<T>>;
