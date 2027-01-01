/** What once needs of a PostgreSQL client or pool. A `Pool` of `pg` fits as it is. */
export interface Queryer {
  /** Runs one statement and commits it. Every parameter is a string or null. */
  query(sql: string, params: (string | null)[]): Promise<{ rows: unknown[] }>;
}

export interface TableOptions {
  /** The table, `name` or `schema.name`. Default: `seigo_once`. */
  table?: string;
}

/** What JSON gives back. */
export type JsonValue = null | boolean | number | string | readonly JsonValue[] | { readonly [key: string]: JsonValue | undefined };

/**
 * T, if JSON gives back what it got, and never where it does not, as for a Date, a Map, a
 * bigint or a method. Unlike JsonValue it also takes an interface.
 */
export type JsonSafe<T> = 0 extends 1 & T ? T // any
  : T extends JsonValue | undefined | void ? T
  : T extends ((...args: never[]) => unknown) | { toJSON: unknown } ? never
  : T extends readonly unknown[] ? { [K in keyof T]: JsonItem<T[K]> }
  : T extends object ? { [K in keyof T]: JsonSafe<T[K]> }
  : never;
/** In an array JSON makes null of undefined. */
type JsonItem<T> = 0 extends 1 & T ? T : undefined extends T ? never : JsonSafe<T>;
type RefuseOther<T> = [T] extends [JsonSafe<T>] ? unknown : { "JSON changes this result": never };

/** What `find` saw at the target. Only `found: true` settles the write. */
export type Found<T> = { found: true; result: T } | { found: false };

export interface OnceOptions<T> extends TableOptions {
  /** Names the write, such as `invoice-42`. One intent has one key. */
  key: string;
  /** Sends the write. It runs at most once for each key, unless it throws NotSentError. */
  do: () => Promise<T> | T;
  /** Looks for the write at the target, and changes nothing there. */
  find?: () => Promise<Found<NoInfer<T>>> | Found<NoInfer<T>>;
  /** How long `do` may take before another caller asks `find`. Default: 60000. */
  leaseMs?: number;
  /** How long to wait for another caller who sends the same key. Default: 0. */
  waitMs?: number;
  /** A hash of the input. The same key with another hash is refused. */
  inputHash?: string;
}

/** A write whose outcome nobody knows. */
export interface UnknownWrite {
  key: string;
  /** Names the state that you look at. Give it to settleUnknown as expectedGeneration. */
  generation: number;
  /** How often `do` was started, or was about to start. */
  attempts: number;
  inputHash: string | null;
  lastError: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface Settlement<T = JsonValue | undefined> {
  /** `succeeded`: the write happened. `failed`: it did not, and this key never sends again. */
  disposition: "succeeded" | "failed";
  /** What later calls of once get. */
  result?: T;
  /** Who decided this, and why. */
  note?: string;
  /** Refuses if the write was sent again since you looked. */
  expectedGeneration?: number;
}

/** Creates the table if it is not there. */
export function ensureSchema(db: Queryer, options?: TableOptions): Promise<void>;

/**
 * Sends a write under a key, and returns its result as JSON gives it back. Later calls
 * with the key get the same result and send nothing.
 */
export function once<T>(db: Queryer, options: OnceOptions<T> & RefuseOther<T>): Promise<T>;

/** Lists the writes whose outcome nobody knows, the oldest first. */
export function listUnknown(db: Queryer, options?: TableOptions & { limit?: number }): Promise<UnknownWrite[]>;

/** Records what a person or a program found out about a write that listUnknown lists. */
export function settleUnknown<T = undefined>(db: Queryer, key: string, settlement: Settlement<T> & RefuseOther<T>, options?: TableOptions): Promise<void>;

/** Throw this in `do` if the write certainly did not leave. The next call sends it. */
export class NotSentError extends Error {
  constructor(message?: string, options?: ErrorOptions);
}

export type OnceErrorCode =
  | "IN_TRANSACTION"
  | "NOT_STARTED"
  | "NOT_VISIBLE"
  | "IN_FLIGHT"
  | "UNCERTAIN"
  | "RESULT_NOT_SAVED"
  | "FAILED"
  | "INPUT_MISMATCH"
  | "NOT_UNKNOWN";

/** Every refusal of this package. */
export class OnceError extends Error {
  readonly code: OnceErrorCode;
  readonly key: string;
  constructor(code: OnceErrorCode, key: string, message: string, options?: ErrorOptions);
}

/** Another caller sends this key now. */
export class InFlightError extends OnceError {
  /** After this time the lease of the other caller ends. */
  readonly retryAfterMs: number;
  constructor(key: string, retryAfterMs: number);
}

/** The write may have happened. It is held, and no call sends it again. */
export class UncertainError extends OnceError {
  readonly generation: number;
  constructor(key: string, generation: number, message: string, options?: ErrorOptions, code?: OnceErrorCode);
}

/** The write happened, and `result` is what it gave, perhaps with no form in JSON. The table does not have it. */
export class ResultNotSavedError extends UncertainError {
  readonly result: unknown;
  constructor(key: string, generation: number, result: unknown, message: string, options?: ErrorOptions);
}

/** settleUnknown recorded that the write did not happen. */
export class FailedError extends OnceError {
  readonly result: JsonValue | undefined;
  readonly note: string | null;
  constructor(key: string, result: JsonValue | undefined, note: string | null);
}

/** The key belongs to a write with another input. */
export class InputMismatchError extends OnceError {
  constructor(key: string);
}

/** settleUnknown found nothing to settle: the write is not there, is settled, runs, or was sent again. */
export class NotUnknownError extends OnceError {
  constructor(key: string, message: string);
}
