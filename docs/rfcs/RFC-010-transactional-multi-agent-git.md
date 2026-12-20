# RFC-010: Transactional multi-agent Git and deployment probes

Status: implemented opt-in libraries, v0.9

## Problem and claim boundary

Concurrent agents need to express semantic ownership, test a candidate against a
specific integration head, and reconcile an ambiguous deployment without blindly
repeating it. File locks alone miss cross-file symbols; a successful build alone
does not establish an external commit. This RFC deliberately separates admission,
preflight, promotion, and external observation. None is a distributed transaction
across Git, the build runner, and a cloud provider.

No existing action configuration, server authorization, CLI command, factory,
or production dispatch path changes. Operators explicitly instantiate these
libraries. Integrating a driver into configuration is separate work that must
preserve probe input allowlists and operator-owned endpoint configuration.

## Hierarchical semantic intent fencing

Canonical grammar:

```
repo:<name>
repo:<name>/pkg:<relative/path>
repo:<name>/pkg:<relative/path>/sym:<symbol>
```

Names and path components use ASCII letters, numbers, underscore, dot, and
hyphen. Names start with an alphanumeric or underscore. Dot segments, absolute
paths, empty components, whitespace, alternate separators, and control bytes are
rejected. Symbols start with a letter or underscore and may contain letters,
numbers, underscores, and dots (for qualified receiver names). Scopes are at
most 1024 bytes; an admission contains at most 256 nonoverlapping scopes.
Identifiers are case-sensitive. Callers must agree on repository aliases and
symbol naming; this is coordination, not semantic discovery or access control.

A package intent covers its package subtree. A symbol intent covers only that
symbol; sibling symbols and sibling packages may execute concurrently. A repo
intent conflicts with every descendant. Overlapping scopes within one request
are rejected rather than silently broadening authority.

`gitfence.Controller` layers admission on `concurrency.Controller`. It gathers
all ancestor and exact admission keys, deduplicates them, and acquires them in
lexicographical order. A failed partial acquisition releases in reverse order
before retrying, bounded by caller context. A cryptographically random lease
identifier is used as the internal holder, so sharing a run ID cannot exploit
exact-controller reentrancy.

Admission keys are held briefly. Exact edit keys remain leased for the edit.
An atomic intent registry checks parent/child overlap and records all scopes
or none. Holding exclusive ancestor keys throughout an edit would serialize all
agents in one repository, so admission keys are released before executing work.
Exact locks are acquired outside the registry transaction: nested backend
transactions would deadlock single-connection SQLite. A registry failure aborts
all acquired exact locks; expired orphan locks can temporarily reject admission
but cannot admit an overlap. TTL is bounded by the underlying five-minute limit.

`New` wrappers share registry state for the same in-memory controller.
`NewWithBackend` persists the registry and exact locks through atomic backend
updates, supporting independent processes on the same SQLite/PostgreSQL store.
Separate stores or separate in-memory controllers are separate fencing domains.
Expired entries are pruned during admission. Abort is epoch-safe and release is
idempotent; an expired lease cannot release its replacement. Failed cleanup is
reported, or a bounded admission lease expires. There is no automatic renewal;
long-running editors must stop before expiry and reacquire/revalidate intent.
These leases do not magically fence a filesystem or remote Git server. Every
participant must cooperate; the promotion boundary must enforce its own CAS.

## Headless pivot and witness

`reconcile.GitDriver.Check` requires a full expected `base_sha`, a base reference,
a candidate reference, and an Ed25519 signing key. It resolves both commits once,
rejects base drift, and invokes:

```
git merge-tree --write-tree <base_sha> <branch_sha>
```

Exit 1 is a conflict. Unsupported/error cases use a real no-commit merge in an
isolated shared clone, never `read-tree` as an approximation of content merging.
The fallback imports only objects; it does not advance caller refs or alter the
caller index/worktree. The merged tree is materialized through a private index
and temporary worktree, then an optional operator-provided argv executes there.
The argv is never interpolated from untrusted inputs and no implicit shell is
used. A caller may explicitly configure a shell as the executable.

Git hooks are disabled, inherited Git overrides are removed, terminal prompting
is disabled, and verification output is discarded rather than leaking secrets
into evidence. The verification process group is killed on cancellation. The
base reference is checked again after verification. A build directory is not a
sandbox: trusted Git configuration, filters, submodules, network access, and
arbitrary build code require a separately isolated worker for hostile inputs.
Gitlink/submodule contents and LFS hydration are not synthesized. A failing
command that exits normally still produces a signed failure witness; launch,
cancellation, merge, or drift failures produce no success witness.

A `BuildTestWitness` binds schema, exact base and branch SHAs, merged tree SHA,
SHA-256 of compact JSON argv, exit code, whether verification actually ran, and
UTC observation time. Signature input is SHA-256 of
`seigo.build-test-witness.v1 NUL || JCS(witness with empty signature)`. The
signature is Ed25519 over that digest. Verification requires a pinned caller key;
there is no self-trusting embedded key. No command means merge-only evidence,
explicitly indicated by `verification_ran=false`.

Promotion must compare-and-swap the expected base SHA at the target ref after
validating the witness and ensuring its command hash matches the required build
policy. Any intervening ref change requires a new pivot. A signature proves
what the signing worker observed, not the adequacy of its tests or the honesty
of the worker. `Probe` therefore remains `INCONCLUSIVE` about an external
commit, even when its `ready` evidence is true. It must never clear an uncertain
deployment merely because a merge or test passed.

## Deployment and object reconciliation

All probes use context deadlines, read-only GET/HEAD requests, and a copied HTTP
client with redirects disabled. Endpoints and headers are operator-trusted;
URLs reject userinfo and fragments. Existing safe URL substitutions reject path
steering. Integrations must restrict agent-controlled inputs and pin the exact
resource that the original effect addressed. HTTPS and least-privilege provider
credentials are required outside trusted local networks.

`DeployDriver` requires an expected deployment or revision ID. JSON is bounded
to 64 KiB and parsed strictly (including duplicate-member rejection). Generic
HTTP compares `id`, optional `revision`, and typed `ready=true`. Vercel defaults
to `id` and `readyState=READY`. Fly Machine API defaults to `id`, `version`, and
`state=started`; applications needing fleet rollout health must provide an
authoritative aggregate endpoint. Kubernetes Deployment probes compare UID
and/or the revision annotation using a JSON pointer, require observed generation
to cover current generation, and require positive desired replicas with equal
total, updated, and available counts. Dot paths and RFC 6901 JSON pointers allow
operator-specified API versions; fixtures pin the selected shapes. Provider
readiness is a snapshot, not proof of ongoing application health.

`ObjectDriver` issues HEAD and requires at least one exact state constraint:
opaque ETag, nonnegative Content-Length, or `x-amz-meta-*` metadata. All supplied
constraints must match; duplicate/missing validator headers are inconclusive.
ETags are not assumed to be MD5 or cryptographic content hashes. Length alone is
weak evidence; use an immutable version URL and digest/revision metadata when
identity matters. Objects may change after observation; conditional writes or
versioned object identifiers remain necessary at the mutation boundary.

Only a matching ready deployment or matching object returns
`CONFIRMED_COMMITTED`. Missing records, 404/403, redirects, changed versions,
failed rollouts, malformed/oversized JSON, transport errors, and timeouts return
`INCONCLUSIVE`, never `CONFIRMED_ABSENT`. This avoids treating eventual
consistency, permission masking, or deleted records as authorization to replay.
Evidence contains status and match flags, not tokens, response bodies, or URLs.
No rollout, object write, retry, promotion, or compensation is performed.

## Validation and deployment

Tests use real temporary Git repositories for clean merges, conflicts, fallback
merges, failed commands, base drift before/during verification, witness tampering,
and untouched caller state. Hierarchy tests cover parent/child conflict in both
directions, sibling concurrency, multi-intent rollback, expiry, stale release,
and shared-backend coordination. HTTP fixtures cover provider identities,
readiness, opaque object validators, duplicate JSON, redirects, failures, and
cancellation. Run `go test -race -count=1 ./internal/gitfence/... ./internal/reconcile/...`
and `go vet ./...`. There is no schema migration, new service, or environment
variable requirement. Keep signing identity and durable store in the existing
operator-controlled recovery boundary.
