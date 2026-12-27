# Seigo v1 conformance vectors

`vectors.json` is the single checked-in source of expected results for Go,
Python, and Node interoperability tests. All inputs are synthetic and public.
The pinned PEM is a test trust anchor; it must never be used as an operator or
production trust anchor. No production signing keys are included.

Run from the repository root:

```
go test -race -count=1 ./internal/protocol/...
python3 sdk/python/test_vectors.py
node sdk/ts/test_vectors.mjs
```

Python uses only the standard library plus the installed `openssl` command
(OpenSSL 3+ with Ed25519 `pkeyutl -rawin` support). Node uses built-in `crypto`
(Node 18+). The Python and Node runners are independent reference test code;
they do not claim that the existing HTTP SDKs expose wire key/receipt APIs.
Go exercises the actual production protocol functions.

The file has the following sections:

- `jcs`: raw JSON text and its expected RFC 8785 canonical UTF-8 text. Includes
  `1`, `1.0`, `1e0`, `1e2`, negative zero, exponent boundaries, Unicode UTF-16
  object-member sorting, and escaping. `jcs_invalid` pins duplicate members,
  lone surrogates, overflow, an inexact integer, and trailing data rejection.
- `canonical_keys`: authenticated principal/target namespace coordinates,
  optional explicit key, tool and raw arguments, expected canonical key and
  expected downstream key. Top-level `_meta` is excluded. Reusing an explicit
  key across principals or targets yields distinct keys. Numeric-equivalent
  arguments yield the same derived key. Two entries use the shapes `seigo
  serve` derives for REST (`target` = target name, `tool` = `METHOD
  /path?query`, `arguments` = `{"body": ...}`) and HTTP-MCP (`target` =
  `mcp:<name>`), per RFC-006 §2.1.
- `fence_tokens`: resource and unsigned epoch/version as decimal **strings**,
  expected structured `ft1` encoding, and legacy encoding. Strings preserve
  all uint64 values, including `18446744073709551615`, across JSON runtimes.
  `fence_invalid` covers malformed and noncanonical encodings.
- `receipt`: pinned trusted PEM, canonical descriptor, and a real signed
  `ExecutionReceiptBundle` with three signed, hash-linked events. Every runner
  checks the pinned key, descriptor digest, event hashes and signatures,
  chain/root binding, receipt digest and signature, and tamper rejection.

- `receipt_events`: seven receipts under a second test key. Accepted: events of
  schema `"2"`, of schema `"1"`, and `"1"` then `"2"` (a run that was open
  during the upgrade). Refused although every signature is genuine: `"1"` after
  `"2"`, either schema with the digest of the other, and an unknown schema.

Wire JCS and the existing receipt/proof signature profile are distinct. JCS
normalizes JSON numbers and sorts UTF-16 keys. Existing proof signatures sort
UTF-8 object keys and preserve number spellings using `proof.CanonicalJSON`.
Receipt digests exclude `receipt_hash` and `signature`, then hash
`seigo.receipt.v1 NUL || canonical payload`. Event digests exclude `event_hash`
and `signature`. An event of `schema_version` `"2"`, the only one signed since
v1.0, hashes `seigo.event.v1 NUL || canonical payload`; one of `"1"` hashes the
payload without a domain. Ed25519 signs the raw 32-byte digest,
not its hexadecimal spelling. Receipt vectors deliberately use ASCII object
keys and integer numbers, on which the profiles agree. The foreign-language
runners verify this fixture profile; they are not general-purpose receipt
parsers and must not normalize arbitrary signed receipts through JCS.

`profile.json` pins which JSON two parsers can read in one way only. From 2^53 on
a number is refused unless it is the shortest form of the double that holds it.
Before Seigo 1.6 this looked at integers without a fraction or an exponent only,
so `9007199254740993.0` got the key of `9007199254740992`. Such a literal now has
no key. The canonical form of every number that is still accepted is unchanged.

Expected results are static reviewable fixtures, not recomputed by the tests
under test. Changes to a vector require explaining the contract change and
running all three runners. A new incompatible contract belongs in a new vector
version; do not silently reinterpret v1. A valid signature establishes the
included worker observations relative to a pinned key, not completeness or
external-world truth.
