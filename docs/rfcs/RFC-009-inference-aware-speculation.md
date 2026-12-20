# RFC-009: Inference-Aware Execution and Safe Speculation

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.8, local branch) |
| Implementation | `internal/speculate/cache.go`, `internal/speculate/waitclass.go`, `internal/speculate/branch.go` |
| Depends on | RFC-001, RFC-002, RFC-006 |

## 1. Summary

Modern agent harnesses run speculative parallel trajectories and rely on
KV-cache-aware inference schedulers (`CacheTTL`, `TOPAS`, SGLang, vLLM).
RFC-009 adds three primitives to `internal/speculate/` so speculative decoding
and parallel branches remain fast without ever violating Seigo's safety
invariants:

1. **Epoch-pinned speculative `read_only` cache (`internal/speculate/cache.go`):**
   `Cache` keys entries by `(principal, descriptor_hash, session_id, epoch)`
   with a strict TTL and bounded entry cap. `Put` rejects every non-`read_only`
   `protocol.EffectClass` (`ErrMutationNotCacheable`). `InvalidateEpoch` and
   `InvalidateSession` immediately evict stale reads whenever a checkpoint
   epoch advances or rolls back.
2. **KV-TTL & Wait-Class response headers (`internal/speculate/waitclass.go`):**
   `ClassifyWait(state, effect, estMs)` and `ApplyWaitHeaders` emit
   `X-Seigo-Wait-Class` (`fast_fenced`, `reconciling`, `human_approval_long`)
   and `X-Seigo-Est-Wait-Ms` on proxy/MCP responses so upstream LLM schedulers
   can choose whether to pin KV cache pages or offload them during long
   human approvals or reconciliations.
3. **Speculative branch deduplication (`internal/speculate/branch.go`):**
   `BranchDeduplicator` coordinates N parallel speculative trajectories
   emitting the same canonical mutation descriptor so `execute` runs at most
   once. Waiting branches receive the verified Ed25519 receipt and result once
   verified against `proof.Identity`; failed and `UNCERTAIN` outcomes are
   retained for the coordinator's lifetime so speculative retries never
   re-execute a potentially landed mutation.
