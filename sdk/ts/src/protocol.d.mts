/** Protocol helpers use caller-authenticated principal and pinned trust anchors. */
export type JSONValue =
  | null
  | boolean
  | number
  | string
  | JSONValue[]
  | { [key: string]: JSONValue };
export interface CanonicalKeyInput {
  principal: string;
  target: string;
  tool?: string;
  arguments?: JSONValue;
  explicit_key?: string;
}
export declare function canonical_key(input: CanonicalKeyInput): string;
export declare function downstream_idempotency_key(canonical: string): string;
/** Decimal strings or bigint preserve uint64 values above Number.MAX_SAFE_INTEGER. */
export declare function encode_fence_token(
  resource_key: string,
  epoch: string | bigint,
  version: string | bigint,
): string;
export declare function parse_fence_token(
  raw: string,
): [resource_key: string, epoch: string, version: string];
export declare function jcs(value: JSONValue): string;
export declare function strict_loads(raw: string | Uint8Array): JSONValue;
export declare function fold_key(key: string): string;
/** Returns true or throws on failure. Never trusts an embedded public key. */
export declare function verify_receipt(
  bundle: unknown,
  trustedPEM: string,
  descriptor: JSONValue,
): true;
