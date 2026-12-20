# RFC-007: Multi-Machine Zero-Trust Mesh

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.7, local branch) |
| Implementation | `internal/server/mtls.go`, `internal/lease/dpop.go`, `internal/notify/webhook.go`, `internal/store/leader.go` |
| Depends on | RFC-001, RFC-003, RFC-006 |

## 1. Summary

Autonomous agent fleets span laptops, local workstations, CI runners, and
ephemeral cloud VM forks. RFC-007 extends Seigo's single-host boundary into a
multi-machine zero-trust mesh with four primitives:

1. **Mutual TLS & Tailscale-compatible listener hooks (`internal/server/mtls.go`):**
   `TLSConfig` enforces TLS 1.3 and `tls.RequireAndVerifyClientCert`;
   `MTLSIdentity` extracts SPIFFE URI SANs (`spiffe://...`) or DNS/CN peer
   identities into `MeshIdentity`; `ListenerProvider` and `WhoIsProvider`
   (`ListenMesh`, `TailnetIdentity`) allow zero-dependency integration with
   overlay networks such as Tailscale/`tsnet`.
2. **RFC 9449 DPoP proof-of-possession & post-fork device binding (`internal/lease/dpop.go`):**
   Each agent boot generates an ephemeral Ed25519 `DeviceKey`. Every request
   carries a signed `typ: dpop+jwt` proof binding `(htm, htu, jti, iat, ath)`
   and embedded JWK thumbprint (`jkt`). `DPoPVerifier` rejects duplicate JSON
   keys, enforces bounded clock skew, consumes `jti` nonces in
   `DPoPReplayCache`, and `BindDevice` / `VerifyBoundDPoP` binds `(workload,
   boot_id, jkt, epoch)` in `store.Backend` so cloning a VM invalidates stolen
   bearer tokens and detects forks.
3. **Signed headless async approval webhooks (`internal/notify/webhook.go`):**
   `Webhook` uses separate outbound and inbound HMAC-SHA256 keys, formats
   `AWAITING_APPROVAL` and Airlock quarantine alerts for `generic`, `slack`,
   `telegram`, and `discord`, signs outbound payloads with
   `X-Seigo-Signature: t=<ts>,v1=<hex>` (HTTPS enforced, redirects refused),
   and `VerifyCallback` atomically verifies HMAC + replay window and consumes
   the one-time nonce while persisting the accepted decision in the same
   `store.Backend` transaction.
4. **HA Postgres/SQLite sweeper leader election (`internal/store/leader.go`):**
   `Leader` coordinates background reconciliation and lease-expiry sweepers
   across multiple `seigo serve` replicas using `pg_try_advisory_lock` on
   PostgreSQL and an atomic TTL lease row in `UpdateKV` on SQLite, retaining
   monotonic fencing epochs across releases. `LeaderLoop` renews leadership
   and stops work immediately on lease loss.

## 2. Security Invariants

- **No stolen-token replay across VM forks:** Bearer tokens bound via DPoP
  cannot be replayed without the ephemeral `DeviceKey`, and re-binding a
  workload with a new `boot_id`/`jkt` advances the epoch and invalidates old
  keys.
- **No forged or replayed approval callbacks:** Inbound callbacks fail closed
  on invalid HMAC, expired timestamp, or reused nonce; invalid callbacks never
  consume a valid pending nonce.
- **At-most-one active sweeper per fencing epoch:** `Leadership.Epoch` grows
  monotonically across acquisitions and releases so stale leaders cannot race
  with a newly elected leader.
