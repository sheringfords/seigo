# RFC-009: Inference-aware execution and safe speculation

Status: Implemented (v0.7.0)

## Motivation and scope

Parallel agent trajectories often repeat identical reads and propose the same
mutation. Read reuse can reduce tool latency, but sharing a mutation without
durable execution discipline can duplicate an external effect. Long waits for
approval or reconciliation also differ from short fenced tool calls: an inference
scheduler should not assume the same KV-cache residency policy for all three.

This RFC separates three controls: an epoch-scoped read cache, advisory wait
headers, and one-winner coordination for mutations. None grants authorization,
changes a run's state machine, or bypasses approval, IFC, reconciliation, resource
fencing, or durable idempotency. It adds no speculative writes to a production
target and no new inference-server dependency.

## Related systems and integration boundary

The [CacheTTL/Continuum line of work](https://arxiv.org/abs/2511.02230) explores
retaining KV state across tool-call gaps. [TOPAS](https://arxiv.org/abs/2608.25523)
studies workflow-aware prefix residency and scheduling. These motivate exposing
wait information; Seigo does not implement their schedulers or claim their
performance results.

[SGLang's HiCache documentation](https://docs.sglang.io/docs/advanced_features/hicache_design)
describes prefix KV reuse across storage tiers. [vLLM's automatic prefix caching
documentation](https://docs.vllm.ai/en/v0.35.0/features/automatic_prefix_caching/)
describes reuse of common prompt-prefix state. A cached tool response in Seigo
is a different artifact from an inference engine's KV tensors. The HTTP headers
below are Seigo metadata for an explicit orchestration adapter; they are not
documented native SGLang, vLLM, TOPAS, or CacheTTL control headers. Without an
adapter they have no effect on provider residency or scheduling.

## Epoch-pinned read-only tool cache

`NewCache(CacheOptions{TTL, MaxEntries, MaxValueBytes, Now})` creates a bounded,
thread-safe, in-process cache. Defaults are a 30-second TTL, 256 entries, and a
1 MiB value limit. The optional clock is for deterministic testing; production
uses `time.Now`, retaining monotonic clock behavior. No durable cache state is
required: a process restart safely loses reusable reads.

The key is exactly `(authenticated principal, canonical descriptor hash,
session ID, epoch)`. Principal and session IDs are bounded nonempty strings;
epoch is positive; descriptor hash is lowercase 64-hex SHA-256. The hash comes
from `protocol.DescriptorHash` over the complete tool descriptor, including target,
tool, arguments, representation/version, and every input affecting the response.
Principal and epoch must come from server authorization and the epoch tracker,
never from an unchecked agent header. Branches within the same epoch can reuse
an identical read; other principals, sessions, descriptors, or epochs cannot.

`Put(key, effect, bytes)` accepts only the server-resolved `read_only` effect.
`idempotent`, `compensatable`, `irreversible`, `unknown`, an empty effect, and
unrecognized effects return `ErrMutationNotCacheable`. Idempotent writes are
still writes. A caller must not relabel a tool to make it cacheable. The host
MUST apply authentication, authorization, current policy, IFC sink checks, and
epoch validation before a cache lookup; a hit is not permission to serve data.
The value should include any taint/provenance envelope required downstream.
Only complete successful tool responses should be admitted by the host.

TTL starts when a value is inserted; an entry is expired at, not after, its
deadline. Reads do not extend TTL. Insertion prunes expired entries, then evicts
the oldest insertion when full. Values are copied both into and out of the
cache. Nil/empty results can be valid hits. The cache does not estimate semantic
freshness: reads requiring a live external snapshot must opt out or use an
appropriately short TTL.

`InvalidateEpoch(sessionID, epoch)` immediately evicts that epoch and earlier
epochs of the session and monotonically fences future fills for those epochs.
Invalidating only resident entries would be insufficient: a read begun before
rollback could finish afterward and repopulate stale data. `InvalidateSession`
evicts every entry for the session and permanently retires the ID for that cache
instance. Both cuts span principals because the operator owns session invalidation;
session IDs should be globally unique server-issued coordinates. A fresh fork
uses a fresh session ID or the next monotonic epoch as directed by the host.

A write that the server dispatches in a session invalidates that session's epoch,
before it is sent and again after it. The session then reads from the target until its
next epoch, so it never gets a value from before its own write. A write without the
session's headers cannot be told to belong to it, and a write of another session or
from outside Seigo is seen when the entry expires.

Invalidation metadata persists for the cache object's lifetime. The entry bound
does not bound historical session fences. Only trusted lifecycle code should
invoke invalidation; rotate a cache instance only after old fills have drained
and durable epoch checks make coordinate reuse impossible. Automatic fence
eviction would permit stale fills and is intentionally absent.

## Wait-class and KV-TTL hints

`ClassifyWait(state, effect, estMs)` returns `WaitHint{Class, EstWaitMs}`.
`ApplyWaitHeaders` writes exactly these response headers, replacing old values:

| Header | Value |
| --- | --- |
| `X-Seigo-Wait-Class` | `fast_fenced`, `reconciling`, or `human_approval_long` |
| `X-Seigo-Est-Wait-Ms` | Nonnegative decimal milliseconds; 0 means unknown |

State takes precedence over effect. `UNCERTAIN`, `RECONCILING`, and
`COMPENSATION_UNCERTAIN` classify as `reconciling`; approval states classify as
`human_approval_long`, including for reads. Known terminal states classify as
`fast_fenced` because no further execution wait is predicted. Pending/authorized/
dispatched `read_only` or `idempotent` calls classify as `fast_fenced`. Other
pending effects and unknown states conservatively classify as
`human_approval_long`. This last class expresses a conservative scheduling choice,
not a claim that a human approval is actually required. Negative estimates become
zero. Invalid caller-constructed classes are replaced with the conservative class;
raw strings cannot inject additional headers. A nil header map is safe.

The host should set hints on the final current state, before writing the response.
A hint is neither an SLA nor a retry schedule. `fast_fenced` does not imply
permission to cache, safe re-execution, successful external delivery, or a receipt.
Changing a hint must never change effect authorization or execution state.

A hint that comes back in a request is what the caller says, and any caller can say
it. An adapter must not serve a turn ahead of others for it unless the caller has shown
that it may: `seigo inference serve` wants a token for that and otherwise treats
`fast_fenced` as no preference. The Seigo server itself acts on no wait class in a request.

An inference adapter can use the hint with its own residency budget:

* `fast_fenced`: consider a short bounded KV retention interval when the predicted
  wait fits the adapter's configured memory budget.
* `reconciling`: release or offload KV unless an independently bounded probe wait
  makes retention worthwhile. Never translate this class into a mutation retry.
* `human_approval_long`: normally release/offload KV and resume from durable
  context when the operator decision arrives.

The adapter owns its TTL formula, estimation history, model/prefix/tenant cache
identity, and memory-pressure policy. Do not retain KV indefinitely on an unknown
estimate; do not equate Seigo tool-cache TTL with provider KV TTL. An adapter for
CacheTTL, TOPAS, SGLang, or vLLM must use the actual provider APIs and verify the
resulting cache behavior. This milestone supplies metadata and primitives, not
provider integration or measured inference speedups.

## Speculative branch mutation deduplication

`NewBranchDeduplicator(identity, maxEntries)` copies the server's pinned public
key and creates one bounded coordinator. The default capacity is 256 mutation
intents. `Do(ctx, BranchRequest, execute)` canonically hashes the descriptor and
elects one callback for `(principal, descriptor hash, session, epoch)`. Branch ID
is deliberately absent from the key: trajectories proposing the same intent
must converge. Descriptor key order and numerically equivalent JCS values do
not create additional winners. The effect is checked for consistency but is
not a key dimension; relabeling an identical mutation cannot create another winner.

The descriptor MUST identify the complete logical mutation, including target,
tool, arguments, resource/version constraints, and operation identity. A second
intentional identical payment needs a distinct logical operation ID, not a new
branch or a bypass of deduplication. Authorization derives the principal and
validates all context before admission. `read_only` effects belong in the read
cache; invalid effect classifications are rejected.

The winning callback MUST use Seigo's durable execution path and stable canonical
idempotency key, with existing principal ownership, policy, approvals, epoch,
fencing, and reconciliation controls. The coordinator itself is process-local;
it cannot prevent a new coordinator, another process, restart, or another epoch
from invoking a callback. Durable execution prevents duplicated target effects
across those boundaries. Do not wrap a raw outbound mutation in this API and
describe the result as durable exactly-once execution.

All contenders wait on one completion channel. A waiting branch can cancel its
wait without canceling the winner. The winner uses its own context and must
cooperate with cancellation. A callback panic is contained and closes the channel
as an abort; it does not strand waiters. A callback returning an error, a canceled
winner, a failed/nonterminal receipt, or `UNCERTAIN` leaves a sticky failure. The
coordinator never elects a replacement or retries. An uncertain receipt returns
`ErrUncertain`; external reconciliation remains required. `RECONCILED` is not
promoted automatically to successful output because a reconciliation may assert
absence rather than commitment.

## Verified shared receipt and output

The callback returns `BranchResult{Receipt, Result}`. Before sharing, the
coordinator takes a deep snapshot and verifies the RFC-006 receipt with the
pinned server key, never its embedded key. It requires matching descriptor hash,
effect, session, epoch, and a terminal `VERIFIED` or `REPORTED_SUCCESS` state.
These states retain their existing meanings: reported success is not independent
verification of the external world.

One signed event in the receipt must contain BOTH:

* `speculative_principal`: exactly the authenticated request principal.
* `speculative_result_sha256`: lowercase SHA-256 of the exact raw result bytes.

The durable execution adapter must append this event through the normal signed
event path before exporting the receipt. This binds both ownership and output;
a valid receipt attached to another principal's or unrelated result bytes fails
closed. These details are server-owned metadata, never copied as authority from
an untrusted tool response. Missing binding metadata returns
`ErrUnverifiedResult`, including for pre-milestone receipts. The additional
binding is required because RFC-006's run summary does not itself contain raw
tool result bytes or an authenticated principal field.

Result size is bounded at 1 MiB and the serialized receipt at 4 MiB. Every branch
gets independent copies of the same signed receipt and raw result bytes, including
the winning branch ID recorded in the receipt. Mutating one result cannot alter
another branch's evidence. Receipt verification failure never triggers another
execution. Callbacks must transfer ownership of returned objects and not mutate
them concurrently while the snapshot is being created.

Completed successes and failures remain in the coordinator for its lifetime.
On capacity exhaustion new intents return `ErrDedupCapacity`; old intents remain
joinable. There is no TTL eviction or public reset that could accidentally replay
a completed mutation. Retire the coordinator with its workflow after durable
outcomes are recorded; new coordinators still require durable execution keys.

## Integration, failure handling, and observability

Host sequence for a tool call:

1. Authenticate; resolve effect and complete canonical descriptor; enforce current
   policy, IFC, ownership, approval, and epoch guards.
2. For reads, check the epoch-pinned cache and otherwise execute/read then cache
   only an eligible complete result with its taint/provenance envelope.
3. For mutations, join the workflow's shared coordinator. The elected callback
   dispatches via durable Seigo execution, records signed result/owner binding,
   and exports the final receipt. Unknown outcomes remain uncertain.
4. Emit wait headers using the actual state and a host-owned estimate. Preserve
   ordinary status, receipt, error, and audit semantics.

On epoch advance, rollback, or saga abort, suspend new inference first, apply the
idempotent memory cut (RFC-008) and speculative-cache invalidation, and complete
the durable workflow transition before resuming. Never reuse stale approvals or
the old coordinator for a different logical mutation. A failed hook keeps the
workflow paused; a recovery/outbox path retries the idempotent cut. These primitives
do not atomically transact with epoch or saga records and do not auto-wire hooks.

Production integration should count cache hits/misses/expiry/invalidations,
mutation joins/elections, receipt rejections, uncertainty, capacity denials, and
wait-class frequencies. Avoid logging raw descriptors, result bytes, receipts,
credentials, or principal identifiers. Such instrumentation belongs at the host
boundary; this package emits no logs or external telemetry. No migration,
provider credentials, or deployment environment variable is introduced.

## Verification and rollout limits

Race tests cover exact TTL expiry, copied cache values, four-dimensional key
isolation, strict effect rejection, occupancy, invalidation racing against fills,
wait-state precedence and header sanitization, canonical descriptor equivalence,
32 parallel mutation branches sharing one verified result, output/principal/
descriptor/session/epoch/effect receipt binding, foreign key rejection, panic and
failure retention, cancellation, and capacity without re-election.

Required acceptance commands are `go vet ./...` and
`go test -race -count=1 ./internal/memory/... ./internal/speculate/...`.
These establish library behavior; they do not prove host routing, durable adapter
binding events, multi-process target execution, live provider KV residency, or a
production performance improvement. Those require explicit end-to-end integration
checks. Enable cache reuse and mutation coordination separately behind the host's
existing configuration. Disable the optimization to roll it back while preserving
durable run/receipt/epoch records and normal execution safety.
