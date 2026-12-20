# RFC-011: Cross-Language Wire Conformance Vectors and Read-Only Inspector

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.9–v1.0, local branch) |
| Implementation | `protocol/vectors/v1/vectors.json`, `internal/protocol/vectors_test.go`, `sdk/python/test_vectors.py`, `sdk/ts/test_vectors.mjs`, `cmd/seigo-inspect/main.go` |
| Depends on | RFC-006 |

## 1. Cross-Language Wire Conformance Vectors (`protocol/vectors/v1/`)

`protocol/vectors/v1/vectors.json` (`schema: "seigo.conformance.v1"`) defines
pinned, language-independent test vectors covering:

- JCS canonical JSON normalization (including `1`/`1.0`/`1e2` number forms and
  rejection of duplicate keys / non-finite numbers);
- Namespaced `CanonicalKey` (`sk1_` / `sk1x_`) and `DownstreamIdempotencyKey`
  (`seigo-...`) derivation;
- Structured `ft1.<b64url(resource)>.<epoch>.<version>` and legacy
  `resource:epoch:version` fence token encoding, decoding, and invalid-input
  rejection;
- Full Ed25519 `ExecutionReceiptBundle` (`seigo.receipt.v1`) verification
  against a pinned trust-anchor public key PEM, plus signature and event
  tamper rejection.

Go (`go test -race ./internal/protocol/... -run TestV1ConformanceVectors`),
Python (`python3 sdk/python/test_vectors.py`), and Node/ESM
(`node sdk/ts/test_vectors.mjs`) all verify the exact same vector file.

## 2. Optional Read-Only Inspector (`cmd/seigo-inspect/`)

`cmd/seigo-inspect` is a standalone, zero-coupling optional binary that keeps
`cmd/seigo` strictly headless. It binds to loopback, proxies only a fixed
read-only allowlist (`GET /v1/health`, `GET /v1/runs`, `GET /v1/tx`,
`GET /v1/events` SSE), rejects all non-GET methods (`405`), keeps operator
bearer tokens strictly server-side, and renders a dark-mode circuit-telemetry
SVG/HTML dashboard.
