# Changelog

## Unreleased (v0.8)

### Behaviour changes (may require configuration)

- **Tenancy is bound to authentication.** The tenant is no longer read from
  `X-Seigo-Tenant-Id`. Map principals (token labels or namespaced mTLS/DPoP
  workload IDs) to tenants with `principal_tenants:` in `seigo.yaml`;
  unlisted principals are in `default`. The header is now only an assertion:
  if present and different from the bound tenant, or repeated, the request is
  refused with `403` and problem type
  `https://seigo.dev/problems/tenant-mismatch`. With no authentication
  configured (local development) every request is in `default` and a
  non-default header is refused. Previously a caller could pick another
  tenant per request, which gave a fresh idempotency and business-intent
  scope for the same operation.
- **Shell actions over HTTP are off by default.** `POST /v1/runs/{id}/approve`
  and `POST /v1/runs/{id}/probe` on a configured shell (CLI) action now return
  `403` (`https://seigo.dev/problems/shell-actions-disabled`) unless
  `seigo serve --allow-shell-actions` is passed. When it is, the server prints
  a loud startup warning. Shell actions are **not sandboxed**: they run as the
  server's OS user, can read anything that user can (including file-provider
  secrets) and give no credential isolation. Local `seigo run --approve` is
  unchanged.
- **`seigo proxy` no longer trusts downstream `readOnlyHint`.** Tools the
  operator has not classified (`--read-only-tools`, `--mutating-tools`,
  `tool_effects`/`effect` in `seigo.yaml`) are treated as effectful, as on the
  HTTP-MCP route. Pass `--trust-tool-annotations` to restore the old
  behaviour. Previously a hostile or compromised MCP server could mark a tool
  such as `refund` read-only and skip approval.
- **Wire profile `seigo.profile.v1` is enforced on admission.** REST effect
  bodies, HTTP-MCP and stdio JSON-RPC envelopes must be strict I-JSON:
  - object keys that differ only by ASCII case (or by U+212A / U+017F folding)
    are rejected, as are exact duplicate keys. Previously Go's
    case-insensitive field matching let an envelope such as
    `{"params":{"name":"refund","NAME":"read_balance"}}` be classified as one
    tool while the downstream server executed another;
  - integer literals of magnitude ≥ 2^53 that an IEEE-754 double cannot
    represent exactly (for example `9007199254740993`) are rejected,
    including JSON-RPC `id` values (REST: `400`; MCP: JSON-RPC `-32700`).
    They would otherwise collide with a neighbouring integer across
    languages. Clients that use large numeric ids should switch to string ids
    or integers within ±(2^53 − 1);
  - lone surrogates and invalid UTF-8 are rejected.
  Read-only REST passthrough bodies are not profile-checked yet.
- **stdio proxy:** a `tools/call` without an `id` (a notification) is refused
  with `-32600` instead of being forwarded unrecorded.
- **Stored request integrity.** Approve and retry recompute the admission
  descriptor hash from the stored request. A row that no longer matches
  (storage corruption or tampering) is refused with `409` and never
  dispatched. Rows written by v0.7 (inputs-map hash) still verify.
- **Business intent.** `Seigo-Business-Intent` binds a business action to its
  first operation key; re-planning it under a fresh key returns `409`
  (`business-intent-replanned`).
- **MCP method allowlist.** `/mcp/<target>` and `seigo proxy` forward only
  `tools/call` (admitted) and an exact, case-sensitive allowlist:
  `initialize`, `notifications/initialized`, `ping`, `tools/list`,
  `resources/list`, `resources/templates/list`, `prompts/list`,
  `logging/setLevel`. Every other method fails closed, including
  `resources/read`, `prompts/get`, `completion/complete`, vendor methods and
  case variants such as `Tools/call`. HTTP returns `403` with JSON-RPC
  `-32601`; stdio returns `-32601`; unlisted notifications are dropped.
  Opt in per target with `mcp_passthrough_methods:` or with
  `seigo proxy --passthrough-methods`. `tools/call` cannot be listed.
  JSON-RPC members Seigo classifies on (`jsonrpc`, `id`, `method`, `params`,
  `result`, `error`, `params.name`, `params.arguments`) must be spelled
  exactly; `"Method"` is refused with `-32700`. A client's response to a
  server request (no method, with `result` or `error`) is forwarded.
- **Operators are scoped to their tenant.** Run list, get, approve,
  approval-token, reconcile, probe, proof, receipt, webhook approval and the
  `/v1/events` stream only show runs of the operator's bound tenant
  (`principal_tenants`); other tenants' runs answer `404`. List
  `global_operators:` in `seigo.yaml` for cross-tenant administrators.
  Deployments that bound agents to tenants but kept a single unbound
  operator must add that operator to `global_operators` or bind it.
  `/v1/tx`, `/v1/quarantine`, leases, epochs and concurrency routes remain
  global to operators.
- **Approvals use signed one-shot tokens.** `POST /v1/runs/{id}/approval-token`
  returns an Ed25519-signed token bound to the run, its input hash, the
  authority incarnation and the approver. `POST /v1/runs/{id}/approve`
  accepts it as `approval_token`; without one the server mints and consumes
  a token itself, so every approval is recorded once with a signed
  `approval_token_consumed` event. Another run, another approver, a changed
  input hash, a rotated incarnation or expiry return `403
  approval-token-invalid`; reuse returns `409 approval-token-reused`.
- **Derived idempotency keys are `protocol.CanonicalKey`.** Without an explicit
  key, REST and HTTP-MCP runs are keyed `sk1_…` as the SDKs compute it
  (RFC-006 §2.1). Runs admitted by earlier versions under the legacy key are
  still found and reused; a key lookup error fails closed with `500`.

### Storage and recovery

- Migration v7 adds `meta_json` to memory entries and fixes the run
  tenant/principal round trip on both SQLite and PostgreSQL.
- The maintenance sweep deadline is derived from the leader lease and the
  injected clock rather than the wall clock.
- **Evidence before effect is atomic.** The `runs` row and its first signed
  `admitted` event commit in one transaction on SQLite and PostgreSQL
  (`store.Backend.CreateRunWithEventIfNotExists`), for REST, HTTP-MCP, stdio
  proxy and engine admissions. A run can no longer exist without its signed
  admission record.

### Reconciliation and tooling

- **Witness probes.** `reconcile.witnesses:` adds independent probes. A
  CONFIRMED_COMMITTED / CONFIRMED_ABSENT disagreement leaves the run
  UNCERTAIN with reason `CONFLICTING_EVIDENCE`; absence needs every probe to
  confirm it.
- **`seigo policy test <policy.yaml> <fixtures.json>`** checks fixture
  decisions, reports rules no fixture reaches, and searches adversarial
  variants (key case, number as string, missing field, padded or re-cased
  strings, literal dotted keys) for blind spots. Exit codes: 1 mismatch,
  2 usage, 3 blind spots.

### Tests and evidence

- Mutation suite (`SEIGO_MUTATION=1 go test ./internal/conformance`) gains
  mutants for the three fixes above; see `docs/conformance/evidence-v1.0.md`.
- `TestBackendContractPostgres` uses random keys and is now repeatable against
  a reused database.
- The v0.7.1 security regression tests run on this branch unchanged.
- Nine more mutants cover the allowlist, atomic admission, approval tokens,
  tenant RBAC and witness escalation. The mutation harness now reports a
  mutant that fails to compile as such instead of as a survivor.

### Documented scope limits for 1.0

- Memory epoch/origin isolation (`memory.Retrieve`) is library-level only:
  `/v1/memory/*` uses `Query`, runs do not record `_seigo_epoch`, and the
  abandonment coordinator is not wired.
- IFC envelopes (`ifc/tree.go`, `ifc/flow.go`) and the Speculator are not
  wired into HTTP routes.

See `docs/conformance/evidence-v1.0.md` §2.6.
