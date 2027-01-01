/** The right to write to a resource, as long as no newer one was used. */
export interface Fence {
  resource: string;
  /** Grows each time that the lock of the resource is taken. */
  epoch: bigint;
  version: bigint;
  /** The Idempotency-Key of the request. */
  holder: string;
}

/** What a target stores for a resource. */
export interface FenceMark {
  epoch: bigint | number | string;
  holder: string;
}

export declare class FenceError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(message: string, status: number, code: string);
}

/** The fence token signature is missing or invalid. */
export declare class FenceSignatureError extends FenceError {
  constructor(message?: string);
}

/** A write with a higher epoch was here already. */
export declare class StaleFenceError extends FenceError {
  constructor(message?: string);
}

export interface ReadFenceOptions {
  /** Ed25519 public key (PEM string, base64url 32-byte key, raw 32-byte Uint8Array, or KeyObject). */
  publicKey?: string | Uint8Array | object;
}

export declare function fenceAdmits(fence: Fence, last: FenceMark | undefined | null): boolean;
export declare function fenceRepeats(fence: Fence, last: FenceMark | undefined | null): boolean;
export declare function readFence(headers: Headers, resource: string, options?: ReadFenceOptions): Fence;

/**
 * Applies a write if the fence is not stale. In one transaction it compares the fence with
 * what is stored for its resource, stores it, and calls `write`. It throws
 * StaleFenceError, and does not call `write`, unless `fenceAdmits`. `repeated` is
 * `fenceRepeats`: the write was committed before. If `write` throws, nothing may be left
 * of the transaction, and the store throws the same error.
 */
export type FenceStore<Tx> = (fence: Fence, write: (tx: Tx, repeated: boolean) => Promise<void>) => Promise<void>;

export interface FenceOptions<Tx> {
  store: FenceStore<Tx>;
  /** Optional Ed25519 public key to verify signed ft2 fence tokens. */
  publicKey?: string | Uint8Array | object;
  /** What a request writes to. For a caller in a tenant other than the default one, Seigo puts `tenant/<tenant>/` in front of it. */
  resource: (request: Request) => string | Promise<string>;
  /**
   * Answers a request with changes in `tx` only. If `repeated` is true it changes nothing
   * and answers as it did the first time. With a status of 400 or more the transaction is
   * rolled back.
   *
   * A fence does not replace the Idempotency-Key: a retry of the same call after a crash
   * comes with the same key and a higher epoch, and the target has to know it by the key.
   */
  write: (request: Request, context: { tx: Tx; fence: Fence; repeated: boolean }) => Response | Promise<Response>;
}

/**
 * Returns a handler that lets through only writes with a fence token that is not stale.
 * The answer leaves only after the transaction was committed. It is 428 without a token,
 * 400 for one that is not valid, 409 for a stale one, and 500 if the store fails. Seigo
 * takes 409 and 500 for an unknown outcome and asks its probe.
 */
export declare function requireFence<Tx>(options: FenceOptions<Tx>): (request: Request) => Promise<Response>;

/** The table that advanceFence needs, for SQLite and PostgreSQL. */
export declare function fenceSchema(table: string): string;

/**
 * Compares the fence with the last one and stores it, inside a transaction that you
 * opened. `run` executes a statement with `$1` parameters there and returns the number of
 * changed rows. Throws StaleFenceError, or returns whether the write was applied already.
 */
export declare function advanceFence(
  run: (sql: string, params: string[]) => Promise<number | bigint> | number | bigint,
  table: string,
  fence: Fence,
): Promise<boolean>;
