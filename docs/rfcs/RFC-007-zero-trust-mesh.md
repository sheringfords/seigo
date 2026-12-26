# RFC-007: Multi-Machine Zero-Trust Mesh

Status: Implemented (v0.7.0)

Depends on RFC-002 fencing, RFC-003 capability leases, RFC-004 Airlock, and
RFC-006 asynchronous approvals. No new dependency or schema migration is required.

## 1. Trust model and invariants

Network location does not grant permission. Authenticate a workload, authorize its
role and capability, check current device binding, then dispatch through existing
fencing/idempotency controls. A certificate, tailnet membership, DPoP proof, or
notification acknowledgement alone MUST NOT approve or execute an operation.

Replicas MUST share one authoritative database, token/device registry, replay
cache, and webhook integration configuration. Independent SQLite databases do not
form a mesh. SQLite supports contenders sharing one local WAL database; use
PostgreSQL across machines, rather than SQLite WAL on a network filesystem.
Database rollback can restore consumed nonces and old epochs: invalidate affected
tokens/approval callbacks and rotate integration keys during disaster recovery.
Capability leases and approval tokens carry an authority incarnation. The server that
starts, or that takes over the leadership from another one, begins a new one, which ends all
that were issued before. `seigo serve --authority-checkpoint` detects the rollback
itself (see [operations](../operations.md#restore)).

**Tenant binding (v0.8).** A tenant is an attribute of the authenticated
principal, never of the request. `principal_tenants` in `seigo.yaml` maps a
token label or namespaced workload ID (the same ID mTLS and DPoP enrollment
authenticate) to a tenant. If the map is empty, the server has one tenant,
`default`. Once it names anyone, a principal that is not in it, a global operator
included, is refused with `403`
(`https://seigo.dev/problems/tenant-unbound`). The
`X-Seigo-Tenant-Id` header is an assertion only: when present it MUST equal
the bound tenant, otherwise the request is refused with `403`
(`https://seigo.dev/problems/tenant-mismatch`) before any route runs. Repeated
tenant headers are refused. With no authentication configured, all requests
are in `default`. Before v0.8 the header selected the tenant, which let a caller
re-scope idempotency and business-intent identity (see `CHANGELOG.md`).

## 2. Transport identity: mTLS and Tailscale hooks

`server.TLSConfig(certificate, clientCAs)` requires TLS 1.3 and
`RequireAndVerifyClientCert`, using an explicit, cloned trust pool.
`MTLSIdentity(request)` accepts only the peer leaf from a verified TLS chain.
It selects one SPIFFE URI SAN, otherwise the first DNS SAN, otherwise legacy CN;
all DNS SANs and CN remain available for an explicit policy mapping. Multiple
SPIFFE identities and SPIFFE URIs with userinfo, query, fragment, or port fail
closed. Applications SHOULD prefer SPIFFE over CN and restrict trust domains.

The returned principal/workload identity MUST be mapped to an operator-managed
allowlist. It MUST NOT automatically grant the operator role. Never inspect a
raw peer certificate without verified chains, or trust identity headers.

`ListenerProvider.Listen(network, address)` permits a tsnet adapter or a normal
listener without adding a Tailscale dependency. `ListenMesh` wraps it in mTLS.
A separate `WhoIsProvider.WhoIs(ctx, remoteAddr)` adapter supplies authenticated
node/user identity for tailnet policy. `TailnetIdentity` uses the actual remote
socket address, never forwarded headers. The adapter MUST verify membership,
node identity and control-plane errors; proxy deployments need an authenticated
identity channel. Tailnet membership does not replace application authorization.

Certificate issuance, expiry/rotation, trust-domain admission, and revocation
are deployment responsibilities. Short-lived certificates are recommended.

## 3. RFC 9449 DPoP and boot/fork binding

This resource-server profile uses Ed25519 with JWT header
`{"typ":"dpop+jwt","alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":"..."}}`.
Only embedded public JWKs are accepted. Private members, unsupported headers,
critical extensions, duplicate JSON members, malformed encodings and oversized
proofs fail closed. Thumbprints use RFC 7638 canonical JWK members and SHA-256.

For each resource request, `DeviceKey.Proof` signs:

- `htm`: exact, case-sensitive HTTP method;
- `htu`: HTTPS public resource URI, excluding query and fragment;
- `jti`: fresh 192-bit random identifier;
- `iat`: integer issuance time;
- `ath`: base64url SHA-256 of the access token;
- optional `nonce`: server challenge, required when the verifier expects one.

`DPoPVerifier.Verify` checks signature, issuer-authenticated `cnf.jkt`, all request
bindings, age (default 60 seconds), and clock skew (default 5 seconds). URI matching
normalizes scheme/host case, HTTPS default port and empty path; other escaped path
spellings must match. The proof itself MUST omit query and fragment. DPoP does not
bind the body/query; existing operation descriptors and capability checks do.

Authenticate the access token's signature, audience, expiry, role and scope FIRST.
Pass its authenticated confirmation key to `VerifyHTTPRequest`, together with a
configured trusted external URL. Do not derive that URL from untrusted Host or
forwarded headers. Require exactly one DPoP header. A DPoP-bound token MUST NOT fall
back to the bearer-only authentication path. DPoP always requires HTTPS.

`NewDPoPReplayCache(backend)` atomically reserves a hash of JKT and JTI through
the proof's entire acceptable lifetime, pruning expired entries on insertion.
The durable cache is shared across replicas and restarts, caps active entries at
10,000, and fails closed on exhaustion/storage failure. Its nil-backend variant
is only for a single process whose restart invalidates all tokens. Reserve a JTI
only after all proof checks pass. Use consistent clocks and configured windows
across replicas. Large deployments should replace the cache with an indexed TTL
implementation of the same atomic interface.

The trusted boot supervisor generates one in-memory `DeviceKey` per VM boot/fork
and supplies an externally trustworthy fresh boot ID. Never serialize the key
into VM images/checkpoints. Issuance stores `DeviceBinding{WorkloadID, BootID,
JKT, Epoch}` in signed token claims or an authenticated durable token registry.
`BindDevice` is a privileged enrollment operation with expected-epoch CAS; it
rejects competing enrollment at an old epoch and reuse of the current boot/key.
A successful rotation increments the epoch and requires explicit token reissue.
`VerifyBoundDPoP` checks the token's binding against the durable current binding,
then validates the proof. Fence effects at commit time against the current device
and resource epochs when revocation must also stop in-flight requests.

A stolen token alone cannot produce a valid proof. A reboot/fork with a fresh key
cannot reuse the old binding. **A live-memory clone containing the same private
key and boot identity is indistinguishable using DPoP alone.** Prevent it through
trusted clone hooks/key rotation or non-exportable platform keys plus external
attestation. Do not claim automatic detection of arbitrary memory snapshots.

References: [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449.html),
[RFC 7638](https://www.rfc-editor.org/rfc/rfc7638.html).

## 4. Signed asynchronous approval and Airlock notifications

`Webhook.Prepare` persists an unpredictable 256-bit nonce bound to the event ID,
kind (`approval.pending` or `airlock.quarantined`) and expiry before delivery.
Persist the returned event in the caller's workflow/outbox and reuse it on retries;
never create a second approval because a delivery acknowledgement was lost.

`Deliver` posts to an operator-configured HTTPS endpoint with bounded timeout,
no redirects, no response-body logging, and:

```
X-Seigo-Signature: t=<decimal Unix seconds>,v1=<hex HMAC-SHA256>
MAC input: <decimal timestamp>.<exact raw JSON body bytes>
```

Use independent random inbound/outbound keys of at least 32 bytes per integration.
The timestamp window is five minutes in `Webhook` (the standalone verifier accepts
an explicit window). Timestamp checks alone do not stop within-window replay.
Nonce state is additionally scoped to the integration's inbound key fingerprint.
Key rotation invalidates that integration's outstanding callbacks; reissue or
finish them under an explicit rotation policy.

Generic JSON carries the event directly. Slack uses plain-text blocks; Telegram
requires a configured chat ID and disables previews; Discord disables mentions and
rejects messages exceeding its content limit. Summaries MUST be redacted and omit
raw arguments, credentials, target output, and secret URLs. Native provider
interactions require a trusted bridge that authenticates provider requests and
operator identity, then signs Seigo's callback schema; these are not provider-
native signature verifiers or interactive bot registrations.

`VerifyCallback(ctx, signature, body)` checks the MAC in constant time, timestamp,
strict schema, decision (`approve`/`deny`), event kind/ID and nonce expiry. It
atomically consumes the nonce AND persists the accepted decision. Concurrent,
restarted and cross-integration replays fail. `AcceptedCallbacks` exposes durable
accepted decisions for recovery. The coordinator MUST authorize the attested
approver, verify tenant/event ownership and current approval/quarantine state,
and apply a decision idempotently by nonce. A crash after verification must not
lose or replay the workflow transition. Signature validity is not permission.

Delivery is at-least-once; receivers deduplicate by event/nonce. There is no
network I/O inside a database transaction. Pending/accepted records are retained
for audit/recovery; the integration must define archival and outbox retention.
No notification means no approval; Airlock remains quarantined until an authorized
durable state transition completes.

## 5. HA sweeper leadership

`store.NewLeader(backend, name, ttl)` gives each contender a random owner ID.
`TryAcquire`, `Renew`, and `Release` serialize through `Backend.UpdateKV` under a
stable namespaced lease row. The row contains owner, expiry, and monotonic epoch.
An expired lease cannot renew. Acquisition increments the epoch; release preserves
it. Owner+epoch CAS prevents a stale owner from renewing/releasing a successor.
Corrupt records or epoch exhaustion fail closed. No process-local mutex substitutes
for the backend's transactional exclusion.

PostgreSQL additionally takes `pg_try_advisory_lock` on a dedicated physical
connection, uses database time and unlocks on that same session. The connection is
detached from the pool, so a one-slot pool can still update lease state. Every exit
closes the physical session, including ambiguous unlocks. Session loss releases
the advisory lock; a successor also waits for TTL expiry. A stalled but connected
leader retains its advisory lock: deployments need sensible TCP/session failure
detection and supervision for timely failover.

SQLite/generic backends use the atomic TTL row and comparable wall clocks. They
must implement cross-process atomic `UpdateKV`. Do not delete lease rows because
that would reset fencing epochs.

`LeaderLoop` waits as a follower, starts non-overlapping cooperative work after
acquisition, and renews every TTL/3 independently of work duration. Renewal is
bounded by the current expiry. On storage/renewal failure it cancels and joins the
worker, releases leadership, and returns the error for supervisor retry/backoff.
Callbacks MUST honor cancellation; durable writes MUST enforce fencing epochs in
the mutation transaction. Leadership is scheduling exclusion, not an exactly-once
external-effect guarantee. Existing run claims and reconciliation CAS remain
mandatory. Shutdown cancels work before releasing the lease.

## 6. Integration and verification gate

Mounting/configuration changes belong to the coordinator: select listener and
identity policy, enforce token+DPoP/device checks on protected routes, mount a
bounded callback endpoint, provide a durable notification outbox/recovery consumer,
and start named reconciliation/expiry loops with fenced writes. These primitives
do not silently change current HTTP authentication or approval behavior.

Tests cover real mTLS handshakes, missing/untrusted clients, identity selection,
DPoP binding and replay races, boot rotation, durable callback races/recovery,
provider JSON and HTTPS redirects, SQLite contention/fencing, long-running sweep
renewal/cancellation, and real PostgreSQL session-loss failover when
`SEIGO_TEST_PG_DSN` is configured. Run `go vet ./...` and
`go test -race -count=1 ./internal/server/... ./internal/lease/... ./internal/notify/... ./internal/store/...`.
