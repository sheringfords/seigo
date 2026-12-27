export declare class SeigoError extends Error {
  readonly status: number;
  readonly runId?: string;
  readonly payload: Record<string, unknown>;
  constructor(message: string, status?: number, runId?: string, payload?: Record<string, unknown>);
}

export declare class UncertainError extends SeigoError {}
export declare class ApprovalRequiredError extends SeigoError {}
export declare class PolicyDeniedError extends SeigoError {}
export declare class CircuitBreakerOpenError extends SeigoError {}

export declare class SeigoClient {
  constructor(baseUrl?: string, options?: { token?: string });
  proxyPost(
    target: string,
    path: string,
    payload: Record<string, unknown>,
    opts?: { key?: string },
  ): Promise<Record<string, unknown>>;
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
