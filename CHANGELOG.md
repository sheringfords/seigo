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

### Storage and recovery

- Migration v7 adds `meta_json` to memory entries and fixes the run
  tenant/principal round trip on both SQLite and PostgreSQL.
- The maintenance sweep deadline is derived from the leader lease and the
  injected clock rather than the wall clock.

### Tests and evidence

- Mutation suite (`SEIGO_MUTATION=1 go test ./internal/conformance`) gains
  mutants for the three fixes above; see `docs/conformance/evidence-v1.0.md`.
- `TestBackendContractPostgres` uses random keys and is now repeatable against
  a reused database.

### Documented scope limits for 1.0

- Memory epoch/origin isolation (`memory.Retrieve`) is library-level only:
  `/v1/memory/*` uses `Query`, runs do not record `_seigo_epoch`, and the
  abandonment coordinator is not wired.
- IFC envelopes (`ifc/tree.go`, `ifc/flow.go`) and the Speculator are not
  wired into HTTP routes.

See `docs/conformance/evidence-v1.0.md` §2.6.
