# RFC-006: Seigo Effect Wire Protocol v1

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.6.0) |
| Implementation | `internal/protocol/` (`wire.go`, `jcs.go`, `key.go`, `fork.go`, `receipt.go`, `connect.go`, `client.go`), `internal/server/protocol_ifc.go` (`GET /v1/runs/{id}/receipt`, `X-Seigo-Protocol: seigo.wire.v1`), `cmd/seigo/protocol_cmd.go` (`seigo connect`, `seigo receipt verify`) |
| Protocol identifier | `seigo.wire.v1` |
| Depends on | RFC-001 … RFC-005 |

## 1. Summary

Seigo already speaks three transports:

- the CLI;
- stdio MCP (`seigo proxy`);
- HTTP and Streamable-HTTP MCP (`seigo serve`).

The transports use ad-hoc `X-Seigo-*` headers. RFC-006 freezes them into one
**harness-agnostic wire protocol**. Any agent harness, whether Claude Code,
Codex, Cursor, a custom planner or a CI bot, can use the protocol to obtain
the RFC-001 guarantees over MCP, HTTP, Git or SQL without linking Seigo code.
The protocol defines:

1. a **canonical operation descriptor** and its operation key;
2. request and response **headers** (HTTP) and **`_meta` keys** (MCP);
3. **capability lease**, **epoch** and **fork token** propagation;
4. **asynchronous approval** with webhooks;
5. portable, signed **Execution Receipt Bundles**.

## 2. Canonical operation descriptor

```json
{
  "protocol":  "seigo.wire.v1",
  "transport": "http",                  // http | mcp | git | sql | cli
  "target":    "payments",
  "operation": "POST /v1/refunds",      // http: METHOD + normalized path?canonical-query
                                        // mcp: tool name; git: push <ref>; sql: statement kind
  "resource":  "customer:42",           // fence resource key (optional)
  "effect":    "idempotent",            // RFC-002 class
  "args_sha256": "…"                    // SHA-256 of canonical JSON args / body / statement params
}
```

- Canonical JSON: sorted keys, no insignificant whitespace, UTF-8, numbers as
  shortest round-trip form (`proof.CanonicalJSON`).
- **Operation key**: `op:` + hex(SHA-256(canonical(descriptor without
  effect))). The key is stable across retries, restarts, context compaction
  and argument reordering. Leaving `effect` out means that reclassifying a
  target never splits one operation into two keys.
- Per-transport normalisation:

| Transport | `operation` | `args_sha256` over |
| :--- | :--- | :--- |
| HTTP | `METHOD /clean/path?sorted=query` | canonical JSON body (raw bytes if not JSON) |
| MCP | tool name | canonical `params.arguments` |
| Git | `push <remote> <ref>` | `{old_sha, new_sha, force}` |
| SQL | `exec <verb>` (`insert`, `update`, `delete`, `ddl`) | `{normalized_statement, params}` (whitespace-collapsed, literals parameterised) |
| CLI | action name | canonical inputs |

### 2.1 Idempotency keys used by `seigo serve` (v0.8)

A write needs an explicit key, or a target whose `effect_identity` covers the
operation. A write with neither is refused with `428` and `intent_key_required`
before there is a run, unless an older version left a run for the same call that
is open or ended within the window. For a target with an `effect_identity` the
server derives the run's idempotency key with `protocol.CanonicalKey` (`sk1_` +
hex(SHA-256("seigo.key.v1\0" + JCS{v, kind:"derived", principal, target,
tool, arguments}))):

| Route | `principal` | `target` | `tool` | `arguments` |
| :--- | :--- | :--- | :--- | :--- |
| REST `/proxy/<t>/…` | authenticated principal (`local-unauthenticated` only when `--insecure-local-dev` is explicitly set since v1.5.0) | `<t>` | `METHOD /path?canonical-query` | `{"body": <body>}` if the body is profile JSON, `{"form": "<name-sorted encoding>"}` for a form, else `{"body_sha256": "<hex>"}`; plus `"headers": {"stripe-account": "acct_..."}` when the caller names a connected account |
| HTTP-MCP `/mcp/<t>` | as above | `mcp:<t>` | `params.name` | `params.arguments` without top-level `_meta` |

A derived key has a scope, a number from 1. From 2 on, the hashed object also has
`"scope": <n>`. A scope ends when every run in it has been over for the
`effect_identity_window` (24 hours by default), and the next equal call begins
the next one. An open run never lets its scope end. Of callers that begin a scope
at once, all get the same one. A run is created only in the scope that is in force.
If the scope ended after a call looked for its key and before its run was created, the
call is refused with `409` and `operation_conflict`, and nothing is sent. The same call
again finds the new scope. Without a declared `effect_identity` the scope in force is
still looked at, so that an open run is found after the declaration is taken away.

A derived call whose run is over gets `409` with the code `duplicate_call`,
`duplicate_of` (the run) and the first answer in `original_status` and
`original_response`. On `/mcp/` the directive is `done`, or `failed` if the run
failed. It gets the plain answer if it was told before to come back, because the
run waited for a person or was `UNCERTAIN`. A call with an explicit key always gets the
answer of its run, with `X-Seigo-Deduplicated: true` and `X-Seigo-Duplicate-Of`.

`params._meta["io.seigo/intent-key"]` is an explicit key as well, and so is the
member that `mcp_idempotency` names. All keys of one request MUST be equal
(`400`). Seigo removes `io.seigo/intent-key` before the call goes on. A key that was
used for another call is refused with `idempotency_conflict`.

An explicit `X-Seigo-Key` / `Idempotency-Key` from an authenticated principal
becomes `sk1x_` + hash(JCS{principal, target, key}) with the same `target`
values. A non-default tenant prefixes the stored key with
`tenant:<tenant>:`.

Upgrade rule: runs admitted before v0.8 were keyed with
`identity.Fingerprint("http:<t>", METHOD+" "+path, body)` (REST) and
`identity.ForMCPTool("http-mcp:[<principal>:]<t>", tool, args)` (MCP). For a
derived admission the server looks up the canonical key first, then the
legacy key, and reuses the first that names an existing run, so a run that
was UNCERTAIN across the upgrade is reconciled instead of re-executed under a
new key. A lookup error other than "not found" fails closed (HTTP 500, no
run). New runs always use the canonical key. The stdio `seigo proxy` does the
same, with its scope as the target.

`params._meta["io.seigo/occurrence"]`, an integer from 1, numbers identical
`tools/call` requests that are separate intents. From 2 on, the hashed object
also has `"occ": <n>`. Occurrence `n` is admitted only once `n-1` is settled
(`REPORTED_SUCCESS`, `VERIFIED`, `FAILED` or `RECONCILED`); before that the
answer is about `n-1`. It is refused together with an explicit key. All occurrences
are in the scope of the first, and need an `effect_identity`. From 2 on they have the
declared identity of the one before, so an operator decides.

`protocol/vectors/v1/vectors.json` includes a REST-shaped and an MCP-shaped
derived key; the Go, Python and Node runners must agree on both.

## 3. Headers and `_meta`

### 3.1 Request (agent → Seigo)

| HTTP header | MCP `_meta` key | Meaning |
| :--- | :--- | :--- |
| `Idempotency-Key` / `X-Seigo-Key` | `io.seigo/intent-key` | Explicit operation key (else derived for a target with `effect_identity`, §2.1) |
| `X-Seigo-Protocol` | `seigo/protocol` | `seigo.wire.v1` |
| `X-Seigo-Lease` | `seigo/lease` | Capability lease (RFC-003), base64url JSON |
| `X-Seigo-Session-Id`, `X-Seigo-Epoch` | `seigo/session`, `seigo/epoch` | Checkpoint epoch continuity |
| `X-Seigo-Fork-Token` | `seigo/fork` | `<session>:<epoch>:<branch>:<sig>`, signed by Seigo when a session is forked (VM or worktree fork). It binds a fork to its parent epoch, so replays from a rolled-back branch are refused |
| `X-Seigo-Branch-Id`, `X-Seigo-Approval-Id` | `seigo/branch`, `seigo/approval` | Epoch branch and approval references |
| `X-Seigo-Resource-Key`, `X-Seigo-Expected-Version`, `X-Seigo-Lock-TTL-Ms` | `seigo/resource`, … | Resource fencing |
| `X-Seigo-Parent-Run-Id`, `X-Seigo-Tx-Id` | `seigo/parent_run`, `seigo/tx` | Provenance DAG and saga membership |
| `X-Seigo-Taint`, `X-Seigo-Arg-Labels` | `seigo/labels` | IFC labels (RFC-004), add-only |
| `X-Seigo-Attr-<name>` | none, the header only | A declared search attribute of the run. Not signed, not part of the input hash, and not forwarded |
| `X-Seigo-Callback-URL` | none, the header only | Where Seigo sends word when a run that has to wait goes on. It must be in `callback_allowlist`. Not signed, not part of the input hash, and not forwarded |
| `Authorization: Bearer` | transport auth | RBAC principal |

Workload identity is **never** taken from the agent when auth is enforced. It
comes from mTLS or the bearer principal (RFC-003 §4.4).

### 3.2 Response (Seigo → agent)

| Header | Meaning |
| :--- | :--- |
| `X-Seigo-Protocol` | `seigo.wire.v1` |
| `X-Seigo-Run-Id`, `X-Seigo-Operation-Key` | Durable run and its key |
| `X-Seigo-State` | RFC-001 state after this request |
| `X-Seigo-Deduplicated`, `X-Seigo-Reconciled` | Replay served from the durable record |
| `X-Seigo-Duplicate-Of` | With `X-Seigo-Deduplicated`: the run whose answer this is. A tool result has it in `_meta["io.seigo/duplicate_of"]` |
| `X-Seigo-Effect` | Resolved RFC-002 class |
| `X-Seigo-Receipt` | URL of the Execution Receipt (`/v1/runs/{id}/receipt`) |
| `X-Seigo-Status` | On `/proxy/` and `/mcp/`, only if Seigo itself answers: its status, or the one that a JSON-RPC answer stands for (§3.2.1). A target cannot set it |
| `X-Seigo-Settlement-Warning` | `not_recorded` on the success of a target that Seigo could not store. The effect took place, and the same key is not sent again |
| `X-Seigo-Answered-By` | `target` on every other answer on `/proxy/` and `/mcp/`. A target cannot set it (§3.2.2) |

Status mapping: `202` awaiting approval, `409` blocked blind replay / conflict
 / stale epoch / duplicate of a call without a key, `428` no intent key, `403` policy, lease, IFC or quarantine denial, `502` uncertain
outcome, `503` circuit open (with `Retry-After` if calls in flight fill it: send
the same key again) or `seigo_overloaded` (too much work, or too many calls wait
for the lock: always with `Retry-After`). An error is a problem (§3.2.2).

#### 3.2.1 Answers on `/mcp/<target>` and the agent feedback envelope

An MCP client reads JSON-RPC and nothing else. Whatever Seigo itself answers on
`/mcp/<target>`, through `seigo connect --stdio` or in `seigo proxy` is therefore
a JSON-RPC 2.0 response to the request's `id`: a tool result with `isError:
true` for `tools/call`, and an error object for any other method.

The HTTP status is `200` for a held call. Any other refusal is `200` for a client
whose `Accept` includes `text/event-stream`, and otherwise the status of the
table above. `401`, and an answer to a message whose `id` cannot be read, keep
their status. `X-Seigo-Status` always has the original one.

```json
{"jsonrpc": "2.0", "id": 7, "result": {
  "isError": true,
  "content": [{"type": "text", "text": "Seigo: This kind of action is not allowed here. …"}],
  "structuredContent": {"seigo": {"v": 1, "outcome": "refused",
    "directive": "choose_other_approach", "code": "policy_denied",
    "message": "…", "run_id": "run_…", "limit_class": "amount"}},
  "_meta": {"io.seigo/state": "…", "io.seigo/operation_key": "…", "io.seigo/operator_hint": "…"}}}
```

| `outcome` | `directive` |
| :--- | :--- |
| `done` | `done` |
| `awaiting_approval` | `wait_for_human` |
| `retry` | `retry_same`: the same call again, later |
| `uncertain` | `do_not_retry_outcome_unknown` |
| `refused` | `fix_call`, `choose_other_approach` or `stop_session` |
| `failed` | `failed`: the target refused it |

`/proxy/` keeps its status and flat body, with `outcome`, `directive`, `code`,
`message` added. It has no command for a person: its reader is the agent.

- The message is a fixed sentence for the code. It holds no threshold, no text of
  a risk classifier and no command.
- A command for a person (`seigo approve …`, `seigo reconcile …`) is in
  `_meta["io.seigo/operator_hint"]` only. A harness should show it to its user and
  not to the model. For a call that a server holds it has `--server <url>`.
- `Retry-After` comes only with `retry_same`.
- For a request without valid credentials, at most 64 KiB are read to find the
  `id`. If it is not in there whole, the `id` of the answer is `null`.
- The target's `agent_feedback.disclosure` decides what the agent learns about
  the rule: `none`, `class` (the argument it is about, the default), `rule_id` or
  `rule_text`.
- A repeated refusal gets the same code and directive.

#### 3.2.2 Errors are problems

Every error of Seigo's own on `/proxy/` and `/v1/`, with a status from 400 on, is a
problem of RFC 9457 with the content type `application/problem+json`:

```json
{"type": "https://seigo.dev/problems/idempotency-mismatch", "title": "…", "status": 422, "detail": "…",
 "code": "idempotency_conflict", "outcome": "refused", "retryable": false,
 "error": "idempotency_conflict", "run_id": "run_…", "state": "…"}
```

| Member | Meaning |
| :--- | :--- |
| `type`, `title`, `status`, `detail` | As in RFC 9457. `type` is an identifier and need not lead to a page. Do not parse `title` and `detail` |
| `code` | The stable name of the error. A client that decides by the kind of error MUST use it, or `outcome` |
| `outcome` | What is known about the effect: one of the six values below. There are no others |
| `retryable` | `true` exactly if `outcome` is `retry` |
| `error` | What the member had before errors were problems: the code, or on many routes under `/v1/` a sentence. It stays for older clients |
| others | Such as `run_id`, `state`, `retry_after_ms`: they depend on the error |

| `outcome` | The effect | The same request again |
| :--- | :--- | :--- |
| `done` | happened | changes nothing |
| `failed` | was tried and did not happen | gets the same answer |
| `refused` | was not tried | is refused again |
| `awaiting_approval` | waits for a person | after the decision |
| `uncertain` | may have happened | is held back until the outcome is known |
| `retry` | was not tried now | may be sent. Seigo does not carry it out twice |

A client MUST NOT take a status alone for an unknown outcome. A `409` can be a call that
is still running (`retry`), a stale epoch (`refused`), an effect that is settled (`done` or
`failed`), or a repeated call that Seigo held back (`uncertain`).

Outside of `/proxy/`, a failure inside of Seigo (`500`) is `uncertain` for a request that changes
something, because nobody knows how far it came. It is `retry` for a read and for a request about
an effect under `/v1/effects/`, which finds the effect by its key or its ID.

These are no problems: an answer with a status below 400 such as `202`, the report of `/v1/health`,
JSON-RPC answers on `/mcp/` (§3.2.1), and what a target answers. An error of a target on `/proxy/` comes
as the target sent it, with `X-Seigo-Answered-By: target` and without `X-Seigo-Status`.

On `/proxy/` a client MUST tell the two apart by these headers, and MUST NOT take a member of the
target's body for a statement of Seigo. Neither the body nor its `Content-Type` is a proof: a target
may send `application/problem+json` too, and Seigo passes its `Content-Type` on. An older server sends
no `X-Seigo-Answered-By`. There an answer without `X-Seigo-Status` is the target's if `X-Seigo-State`
is `REPORTED_SUCCESS`, `VERIFIED` or `FAILED`.

Under `/v1/effects/`, `effect_outcome` says how the effect ended (`succeeded`, `failed`,
`rolled_back`, `uncertain`). An answer below 400 has the same value in `outcome`, as it had
before `effect_outcome` existed.

`protocol/vectors/problems.json` has answers of a server, and the kind of error that a client has to
make of each. The Go, Python and Node SDKs are tested against it.

#### 3.2.3 Trace context

`traceparent` and `tracestate` (W3C Trace Context Level 1, the Recommendation) MAY be sent on every request. Seigo writes
the trace ID as `trace_id` into the details of the events `admitted` and `dispatched`. A header that
is not valid counts as absent and never fails the request. The trace ID is a claim of the
caller: it is not part of the key or of the input hash, and decides nothing. A key of `tracestate`
that only the draft of Level 2 allows (`1a`, `a@b@c`) is not valid.

### 3.3 Downstream (Seigo → target)

The headers below are set by Seigo. Agent-supplied values are discarded.

| Header | Meaning |
| :--- | :--- |
| `Idempotency-Key` | The operation key. `idempotent` targets MUST dedupe on it |
| `X-Seigo-Fence-Token` | `<resource>:<fence_epoch>:<version>`. Fencing-aware targets SHOULD reject non-monotonic tokens |
| `X-Seigo-Run-Id`, `X-Seigo-Dispatch-Owner`, `X-Seigo-Dispatch-Generation` | Only to a target with a `heartbeat_timeout`. A worker sends them back with `POST /v1/runs/{id}/heartbeat` |
| `traceparent`, `tracestate` | Only to a target with `trace_context: true`: those of the call that made the run, unchanged |
| broker-injected credentials | RFC-003. Never visible upstream of Seigo |

## 4. Asynchronous approval

1. Seigo answers `202` with `{"approval_required": true, "run_id",
   "operation_key", "receipt_url"}`, or on `/mcp/` as in §3.2.1.
2. If `approval_webhook` is configured, Seigo POSTs a signed
   `{"event": "approval_requested", "run_id", "descriptor", "labels",
   "effect"}` with `X-Seigo-Signature: ed25519=<sig over body>`.
3. An operator calls `POST /v1/runs/{id}/approve` (self-approval rejected).
   Seigo dispatches the *stored* request (method, URL, body), never a re-sent
   one.
4. The agent waits with `GET /v1/runs/{id}/wait`, polls `GET /v1/runs/{id}`, or
   re-sends the identical request, which deduplicates to the final state.
5. If the request had `X-Seigo-Callback-URL`, Seigo POSTs each later change of the
   state there, with `X-Seigo-Idempotency-Key` and `X-Seigo-Callback-Signature`.
   See [operations](../operations.md#let-seigo-call).

## 5. Execution Receipt Bundle

A portable, offline-verifiable statement of what Seigo observed:

```json
{
  "receipt_version": "seigo-receipt/1",
  "protocol": "seigo.wire.v1",
  "descriptor": { … },                 // §2
  "operation_key": "op:…",
  "run": { "run_id", "state", "effect", "disposition", "dispatch_generation", … },
  "proof": { … },                      // the existing seigo.proof.v1 Bundle (hash-chained, signed events)
  "workload": "principal:agent-a",
  "lease_id": "lease_…",
  "issued_at": "…",
  "issuer": { "key_id": "ed25519:…", "public_key_pem": "…" },
  "signature": "base64(ed25519(canonical(receipt without signature)))"
}
```

`seigo receipt verify <file> [--trusted-key <pem>]` performs four checks:

1. the detached receipt signature;
2. the embedded event chain (`proof.VerifyBundleWithKeys`);
3. that `run.state` equals the state implied by the last event;
4. that `operation_key` equals the key recomputed from `descriptor`.

**Event digest.** An event with `schema_version` `"2"` is signed over
`SHA-256("seigo.event.v1\0" ‖ canonical(event without event_hash and signature))`.
Events from before v1.0 have `"1"` and no prefix, and still verify. Any other
version is refused, and so is a `"1"` that follows a `"2"` in one chain. The
`receipt_events` cases in `protocol/vectors/v1/vectors.json` cover this.

As with proofs (README "Trust and recovery limits"), a receipt shows the
integrity and provenance of what Seigo observed. It does not prove the
external world's state.

## 6. `seigo connect`: zero-config remote harness shim

```bash
# Generate token-free harness config (references ${SEIGO_TOKEN}, never prints secrets):
seigo connect --harness claude --server https://seigo.internal:7700 --target tickets
seigo connect --harness mcp-http --server https://seigo.internal:7700 --target tickets

# Or bridge stdio JSON-RPC directly to Streamable-HTTP using SEIGO_TOKEN from env:
SEIGO_TOKEN=… seigo connect --stdio --server https://seigo.internal:7700 --target tickets
```

`seigo connect` renders zero-config harness snippets (`claude`, `codex`, `cursor`,
`mcp-http`, `generic`) via `protocol.Render` referencing `SEIGO_TOKEN` (never printing
raw bearer tokens to stdout), and with `--stdio` bridges line-delimited JSON-RPC
frames over stdin/stdout to `POST <server>/mcp/<target>` via `protocol.ConnectClient`
(refusing redirects, requiring HTTPS off-loopback, stripping agent-supplied
`_meta.seigo/*` identity keys, and preserving MCP Streamable-HTTP headers).
Every request gets one response with its own `id`, also when the server is gone,
does not answer within `--timeout` (10 minutes) or answers with something else.

## 7. Versioning

- `seigo.wire.v1` is additive-only. New optional headers and `_meta` keys may
  be added. Semantics of existing ones never change.
- A server that receives another version (`seigo.wire.v2`) on
  `X-Seigo-Protocol`, or the header more than once, answers
  `400 unsupported_protocol` on every route, before it authenticates the caller
  or reads another header. The answer lists the versions in `supported`. A
  request without the header is taken as `seigo.wire.v1`.

## 8. References

- Model Context Protocol specification (stdio and Streamable HTTP transports, `_meta`).
- IETF draft "The Idempotency-Key HTTP Header Field".
- RFC 8785, JSON Canonicalization Scheme.
- in-toto / SLSA attestation formats (receipt design inspiration).
