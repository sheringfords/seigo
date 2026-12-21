# RFC-008: Verifiable, rollback-safe agent memory

Status: Implemented (v0.7.0)

## Problem and claim boundary

An agent can encounter a fabricated reasoning trace claiming a safety check was
already performed. Repetition must not turn that assertion into execution evidence.
The [FARMA paper](https://arxiv.org/abs/2607.05029) describes poisoning remembered
reasoning. [Proof-of-Execution Memory](https://arxiv.org/abs/2608.16032) motivates
grounding claims in execution records. This RFC specifies Seigo's own controls;
it makes no claim to reproduce either paper's evaluation.

The protected boundary is promotion into receipt-backed memory. An arbitrary
assertion remains an assertion, regardless of repetition, wording, or retrieval
frequency. This does not solve arbitrary prompt injection inside model reasoning.
Consumers MUST preserve entry kinds, provenance, and quarantine status when
constructing prompts, and MUST NOT use remembered assertions as authorization.

An Ed25519 signature establishes integrity relative to a pinned server key. It
does not establish that every statement in an event is true, that an external
operation committed, or that the event chain is complete. In particular,
`authorized`, `target_reported`, `independently_verified`, and `reconciled` events
have different meanings. Referencing authorization cannot prove a safety check
passed. A caller needing independent verification MUST inspect the event type
and the relevant verifier's policy rather than interpreting any receipt as success.

## Model and API

`Entry` contains immutable ID, content, provenance, principal, session ID, epoch,
branch ID, optional transaction ID, IFC label set, entry kind, optional run ID
and event hash, server-assigned sequence, and server-owned quarantine status.
Entry kinds are `fact`, `assertion`, and `execution_outcome`. Provenance is exactly
`trusted_user`, `untrusted_web`, `untrusted_tool_output`, or
`execution_receipt:<event_hash>`.

`New(backend, identity, options)` accepts `store.Backend` and copies only the
server identity's public key. A nil backend provides isolated in-memory storage
for tests and cannot accept receipt-backed writes. It is not a durable production
configuration. No new database schema or environment variable is required.

`Write(ctx, entry)` appends, assigning a random ID when omitted and assigning a
monotonic sequence inside the storage transaction. Existing principal/ID pairs
cannot be overwritten. Callers should retain IDs; a duplicate write returns
`ErrEntryExists` rather than silently altering content or provenance. Sequence
and quarantine values supplied by the client are ignored. Input sizes are bounded.
Same-ID retries do not re-execute an external effect.

## Receipt-grounded write gate

Every `execution_outcome` and every `execution_receipt:` entry MUST:

1. Name a run and event hash in the durable backend; the provenance suffix must
   exactly equal that event hash.
2. Reference a run whose server-owned `_seigo_submitter` equals the entry principal.
   Legacy runs without an ownership binding fail closed.
3. Reference an event in that run's stored event chain. Every event must match
   the run ID, action, idempotency key, schema, sequence, and hash linkage, and
   verify using the pinned `proof.Identity.PublicKey`. Embedded or caller-provided
   public keys are not trust anchors. Key rotation requires an explicit policy
   extension; old-key entries fail closed under the new key.
4. Use exactly the signed event summary as content. A valid hash accompanying a
   different claim is rejected. Consumers can fetch the referenced event for
   structured evidence. Free-form interpretation belongs in an untrusted assertion,
   never in the protected entry.

Failure returns `ErrUnverifiedMemoryWrite`; HTTP maps it to 403 without leaking
run existence, foreign ownership, or backend details. An entry carrying a receipt
reference cannot escape this gate by changing its kind to `fact` or `assertion`.
Entry lifecycle coordinates identify where memory was recorded; they do not
assert the receipt's operation happened in that same inference epoch.

Receipt verification precedes the memory transaction because the SQLite backend
uses one connection. Receipt records and signed events are expected to remain
append-only under the existing backend contract; direct database modification or
a compromised server identity is outside the trust boundary. The memory rollback
fence is checked inside the memory transaction, so rollback racing with receipt
verification cannot admit a late entry from the aborted coordinates.

## Bounded occupancy and retrieval

Defaults: 256 entries per principal, 64 per partition, 16 partitions per principal;
all workers sharing the backend MUST use the same admission configuration.
A partition is `(trust tier, canonical IFC label set)` within a principal. The
trust tiers distinguish receipt provenance, trusted input, and untrusted input.
Untrusted provenance always joins its corresponding IFC label into the stored set.
HTTP also joins server-owned observation/session taint; callers cannot subtract it.
Receipt provenance never declassifies confidentiality or other supplied taint.

On capacity pressure, eviction chooses the oldest eligible untrusted,
non-receipt entry by transaction-assigned sequence. A partition overflow may
evict only within that partition; total overflow may evict another eligible
partition. Trusted and receipt-backed entries are never evicted by admission.
When no eligible victim exists, the write fails with `ErrCapacity` (409).
Quarantined entries count toward occupancy. Saturation is explicit rather than
silently deleting protected evidence. Partition creation is itself bounded, so
inventing new taint labels cannot evade the per-principal limit.

`Query(ctx, QueryOptions{Principal, AllowedTaint, MaxResults,
ExcludeQuarantined})` filters principal and the IFC `FlowsTo` lattice relation
before selection. Confidential and untrusted labels must be allowed; the lattice
absorbs `trusted_user` when combined with untrusted input. It returns at most 256 results;
HTTP defaults to 32. Protected partitions precede untrusted partitions. Within
each tier, selection uses deterministic round-robin across lexically sorted
partitions, newest sequence first inside each partition. There is no additive
frequency, similarity, or self-referential confidence score. Flooding an untrusted
partition cannot displace protected entries or consume every other partition's
slot while those partitions have eligible entries.

`ExcludeQuarantined` MUST be true for inference. False is reserved for trusted
audit callers; HTTP always excludes quarantine and rejects attempts to include it.
The library is an internal trusted API, not an authorization layer.

## Epoch and saga rollback

`RollbackEpoch(ctx, sessionID, branchID, fromEpoch)` atomically quarantines all
entries on that session and branch with epoch >= the cutoff. It writes a durable
fence even when no entries exist yet. Repeated calls are idempotent; a lower
cutoff widens the cut, and a higher cutoff cannot shrink it. Other branches and
earlier epochs survive. Epoch numbers are positive monotonic identifiers, not
wall-clock time. A fork needs a fresh branch ID.

`RollbackTx(ctx, txID)` atomically quarantines all entries belonging to an aborted
saga across its sessions, branches, and epochs. It also fences future writes for
that transaction. Multiple compensations or repeated rollback calls cannot
resurrect memory. Quarantine preserves receipt evidence for audit; rollback does
not revoke signatures or undo external effects.

Both public rollback APIs are operator-level APIs spanning principals. The HTTP
handler uses principal-scoped internal variants, so identical session or saga
names in two tenants cannot cross an ownership boundary.

All entries and fences reside in one `agent_memory` / `state` KV document.
`UpdateKV` serializes each mutation using the backend transaction; `GetKV` reads
committed snapshots. This deliberately trades write throughput for an atomic cut
across all sessions in a saga without modifying the backend interface. Multiple
Store instances do not maintain a stale durable cache. In-memory fallback uses
the same serialized document under a mutex and commits only successful updates.

Fences are durable anti-resurrection metadata and are not automatically garbage
collected. Entry caps do not bound total tenants or historical rollback fences.
Deployments need authenticated admission/rate limits and a retention plan; fence
deletion is unsafe while delayed writers or coordinate reuse remain possible.
Large installations may later replace the document with transactional indexed
records, preserving the same atomicity and anti-resurrection guarantees.

## HTTP integration contract

> **Scope at 1.0 (library-level isolation only).** The T12 retrieval
> predicates (`Retrieve`: tenant, readers, epoch, origin and derivation
> eligibility before ranking) are implemented and tested in
> `internal/memory`, but the HTTP product does not use them yet:
> `GET /v1/memory/query` calls `Query`, not `Retrieve`; runs do not record
> `_seigo_epoch`; and the checkpoint abandonment coordinator
> (`internal/epoch/abandon.go`) is not wired. Memory epoch/origin isolation
> is therefore **not** a 1.0 product claim. See
> `docs/conformance/evidence-v1.0.md` §2.6.

Mount `Handler(authFn)` at `/v1/memory` and `/v1/memory/` on the server mux:

| Route | Behavior |
| --- | --- |
| POST `/v1/memory` | Validate and append an entry; return 201 |
| GET `/v1/memory/query` | Principal-scoped, authorized-taint query; return 200 |
| POST `/v1/memory/rollback` | Exactly one epoch or saga cut; return 204 |

The host callback returns authenticated `Access`: principal, allowed read taint,
server-owned write taint, explicit trusted-input permission, and rollback
permission. A nil callback denies all requests. Never grant `CanWriteTrusted`
merely because an agent has a valid bearer token; it is for an authenticated human
input path. Never derive these capabilities from memory request fields. Host
authorization must validate the originating session/epoch/branch and observation
labels before granting write access. Memory is not the owner of the epoch tracker.
The callback can inspect a middleware-populated request context; routes reject
principal spoofing. Query taint may narrow, but cannot expand, the authorized set.

Bodies have a 64 KiB limit, reject unknown fields and trailing JSON values, and
return generic 500 errors on backend failure. Protected operations are not logged.
Responses carry `Cache-Control: no-store`. The host retains TLS, bearer/CSRF
controls as appropriate, request deadlines, rate limits, and audit policy.

Integration MUST fence memory before acknowledging an epoch rewind or saga abort,
and before allowing the next inference turn. Because epoch/saga state and this KV
document are separate transactions, use the durable workflow's retry/outbox path:
pause new inference, apply the idempotent memory cut, invalidate speculative
cache, persist/complete the transition, then resume. On any failure keep inference
paused and retry; do not report a successful rollback while memory remains live.
This library does not auto-wire those hooks or change existing server behavior.

## Verification and rollout

Tests exercise real SQLite persistence across close/reopen, distinct Store
instances racing against rollback, pinned/foreign/missing receipts, unrelated
claim rejection, ownership isolation, immutable IDs, bounded eviction, protected
occupancy, partition-fair retrieval, taint filters, HTTP permission enforcement,
malformed bodies, and canceled contexts. Production PostgreSQL integration and
host route/epoch/saga wiring require separate end-to-end validation.

Roll out with explicit mounting and authorization, then enable memory retrieval
only after rollback hooks are verified in the host. No existing memory is migrated
or silently promoted. Back up the durable backend and server signing identity
together. Disabling retrieval is the safe rollback for the feature; preserve the
namespace and fences for audit and potential re-enablement.
