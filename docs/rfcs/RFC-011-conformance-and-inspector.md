# RFC-011: Wire conformance and standalone read-only inspector

Status: implemented opt-in artifacts, v0.9 to v1.0

## Scope and compatibility

The v1 wire protocol needs one set of reviewable cross-language expectations.
Operators also need to inspect runs, saga steps, and live observations without
installing a privileged control plane. This RFC adds static vectors, independent
verification runners, and an optional companion binary. It does not rename the
wire protocol, migrate stored runs, change existing SDK behavior, or alter
`cmd/seigo`, server routes, permissions, or configuration schemas.

## Cross-language conformance

`protocol/vectors/v1/vectors.json` is authoritative test data, identified by
`seigo.conformance.v1`. Go uses production protocol functions; Python and Node
independently implement just the algorithms necessary to check these vectors.
The tests never regenerate expected values at runtime. Foreign-language
runners are interoperability oracles, not replacement production SDKs.

Coverage includes RFC 8785 JCS equivalence (`1`, `1.0`, `1e0`, `1e2`), numeric
notation boundaries, negative zero, escaping, and UTF-16 key ordering; malformed
and ambiguous JSON rejection; derived and explicit namespaced `CanonicalKey`;
`DownstreamIdempotencyKey`; structured `ft1` and legacy fences; and a real
Ed25519-signed receipt with a pinned public PEM and full signed event chain.
Epoch/version fields in vector metadata are decimal strings so JavaScript does
not round uint64 values. Runners check canonical unsigned integers, strict
base64url, Unicode decoding, and maximum uint64. Key derivation preserves the
existing authenticated principal and target namespaces and excludes top-level
MCP `_meta` from effect identity.

The existing signature profile is not wire JCS: `proof.CanonicalJSON` preserves
numeric spellings and sorts UTF-8 keys, while JCS normalizes numbers and sorts
UTF-16 keys. Signed fixtures use ASCII keys and integers, where the profiles
agree. This avoids modifying the legacy signature contract under the guise of
conformance. General receipt implementations must preserve the signed profile;
these small reference runners are not complete receipt parsers. A future broad
foreign-language SDK must add strict parsing and additional lexical vectors.

The receipt test trusts the separate fixture PEM, never merely a key embedded
in the bundle. It checks the canonical descriptor digest, key identifier,
per-event run binding, sequence, prior hash, event digest, every signature,
event count, root hash, receipt digest, and receipt signature. Altered signature
and event content must fail. Fixture identities are synthetic, public, and
unsuitable for production trust. Established Go Ed25519, Node `crypto`, and
OpenSSL perform signature verification; no cryptographic primitives are
reimplemented. Python requires OpenSSL 3+ and otherwise uses the standard
library. Node requires version 18+ and built-in modules only.

An incompatible wire/profile change requires a new versioned vector directory.
An intentional v1 fixture correction requires review explaining the difference
and successful runs in all three languages. These vectors are a bounded
conformance corpus, not a proof that every possible input interoperates.

## Inspector topology and read-only boundary

```
local browser -> loopback seigo-inspect -> existing seigo serve
                 GET /                 GET /v1/runs
                 GET /api/runs          GET /v1/runs/{validated-id}
                 GET /api/run?id=...    GET /v1/tx
                 GET /api/tx            GET /v1/events (SSE)
                 GET /api/events
```

`cmd/seigo-inspect` imports only the Go standard library. It is separately
buildable, optional, and has no imports from `cmd/seigo` or runtime access to
its database/signing keys. It delegates authorization and redaction to the
running server through its existing operator read endpoints. It neither
rewrites nor weakens server roles. The existing API has no separate read-only
operator role, so the token can have broader upstream powers; the inspector
never forwards those powers to its browser API. Use an appropriately scoped
upstream token if a deployment provides one.

Run independently:

```
go build -o /tmp/seigo-inspect ./cmd/seigo-inspect
# Set SEIGO_INSPECT_TOKEN through the operator's existing secret mechanism.
/tmp/seigo-inspect -upstream http://127.0.0.1:7700 -listen 127.0.0.1:7701
```

Open `http://127.0.0.1:7701`. `-token-env` selects a different environment variable;
there is no secret-valued command-line flag, token query parameter, local token
file, or token in HTML. Unauthenticated upstreams remain supported where the
server already permits them. Remote bearer-authenticated upstreams require
HTTPS. HTTPS upstreams use normal platform certificate verification.

The listener accepts only literal loopback IP addresses. Host must exactly
match the configured listener; Origin and Fetch Metadata reject cross-origin
and cross-site requests, including DNS rebinding. Local processes and other
users able to reach loopback remain within the machine's trust boundary; this
is not a multiuser authorization service. Do not expose it through a tunnel or
reverse proxy without adding a separate authenticated read boundary.

Only GET is accepted. Local route names are an explicit allowlist; no generic
reverse proxy, arbitrary URLs, request bodies, or mutating routes exist. Run IDs
must match a bounded ASCII identifier, query duplicates and extra fields are
rejected, and no browser-supplied credentials, cookies, headers, paths, or query
values influence upstream authorization. Upstream redirects are disabled and
response headers/errors are not forwarded. Snapshot reads have deadlines and a
4 MiB body cap. Stream cancellation propagates to the upstream; response-header
and downstream-write deadlines constrain stalled connections. Shutdown closes
long-lived streams after a bounded graceful interval. Access logs never print
upstream URLs, tokens, records, or request headers.

The dashboard uses dark circuit telemetry styling, an SVG view of observed run
nodes and available parent edges, an inspectable run table, redacted selected
run/event details, a saga ledger strip, and a live SSE feed. No external fonts,
assets, CDN, analytics, or build step are required. Browser policy pins scripts
and styles with per-response nonces, denies framing and form submission, and
restricts connections to the same origin. Upstream data is rendered through
`textContent`, never HTML interpolation. Authentication errors and stale reads
are visible; unknown circuit state is not rendered as healthy.

## Observation limits and reliability

The server's run list is limited to the latest 100 records; topology renders
at most 20 nodes. This is a bounded operational view, not a complete provenance
DAG. Snapshot polling is every five seconds and refreshes on live events.
Selection requests carry a generation counter so a late response cannot replace
a newly selected run. Saga steps use persisted order/state. The live feed keeps
at most 200 displayed events. There is no fake/demo data in production paths.

The existing SSE endpoint starts at its current cursor and has no replay API.
Reconnects therefore may omit events; the dashboard explicitly says so. It
never treats an empty stream as proof of no activity or an absent record as
proof an effect did not occur. Persistent audit and receipt verification remain
server responsibilities. Visible signed events are not automatically verified;
operators must use the existing pinned-key receipt verifier for authenticity.
No local persistence or mutating reconciliation action is introduced.

## Validation and rollout

Required checks:

```
go vet ./...
go test -race -count=1 ./internal/gitfence/... ./internal/reconcile/... ./internal/protocol/... ./cmd/seigo-inspect/...
python3 sdk/python/test_vectors.py
node sdk/ts/test_vectors.mjs
```

Inspector tests exercise actual HTTP snapshot and SSE fixtures, GET-only route
allowlisting, Host/origin isolation, token containment, upstream redirect/error
handling, response-size bounds, and cancellation of a disconnected stream.
These are runtime transport checks; they do not claim live-provider coverage or
a browser screenshot review. Build the optional binary separately to ship it.
There is no existing binary coupling, database migration, server restart,
production endpoint change, automatic deployment, or new mandatory dependency.
