# MCP manifests and memory lineage reference

An operator can enroll a target's observed MCP definitions as an approved,
content-addressed manifest. A subsequent list never replaces that approval.
Targets without a pin retain the previous observation behavior for compatibility;
`seigo doctor` warns about configured targets without a pin. The configuration
uses the same target type for HTTP and MCP, so this warning also covers targets
used only for REST.

## Manifest commands

Approval requires a complete `tools/list` observed through Seigo. The commands
below show the definitions, their canonical digest, the diff, and approval:

```sh
seigo manifest show crm --server http://127.0.0.1:7700
seigo manifest diff crm --server http://127.0.0.1:7700
seigo manifest approve crm --digest tm1:<reviewed-digest> --server http://127.0.0.1:7700
```

`SEIGO_TOKEN` must contain an operator token. The HTTP routes are
`GET /v1/manifests/{target}` and `POST /v1/manifests/{target}/approve`, with
`{"digest":"tm1:..."}` as the approval body. Shared target approvals require a
global operator when tenant bindings are configured. The digest is a precondition:
a changed observation or incomplete page cannot be approved using an older digest.

Local stdio proxies use `stdio:<scope>` as the target and `--state <dir>`
instead of `--server`. Ownership of the state directory is local operator authority,
as with local run approval. Agents with write access to that directory or its signing
key can change local approvals.

Definitions use strict canonical JSON from `internal/canonjson`. Duplicate keys,
case-colliding keys, and numbers outside the supported canonical profile are refused.
The manifest includes the full definition, including name, description, input schema
and annotations. Any changed, added or removed definition holds the entire target:
the list is withheld, and tool calls, including configured read-only calls, are
refused. Restore the approved definitions or explicitly approve a new revision.
A paginated observation can detect additions and modifications, but only a complete
unpaginated observation can establish removals or become approvable.

`show` and `diff` expose exact before and after definitions and signed per-target
events. Approval and drift events are chained and stored atomically with the manifest
state. They are separate from execution event chains. Their signatures attest to
what this Seigo installation observed and approved, not to the upstream server's
identity or behavior. Detection begins when Seigo observes a changed list.

## Descriptions and argument integrity

Tool descriptions remain untrusted data after approval. Successful list responses
carry `X-Seigo-Tool-Descriptions: untrusted_tool_output`. Configured IFC targets
also durably taint the reading principal before the definitions are returned.
Legacy targets without IFC retain their existing execution behavior.

`ifc.sensitive_fields` identifies destination or authority arguments. For MCP,
these are pointers into the JSON-RPC body, such as `/params/arguments/to`. A pinned
target with sensitive fields requires a signed IFC envelope even if
`require_envelope` was not separately set. Existing field-label and context checks
reject untrusted values in those fields. A pin alone cannot prove that an argument
is safe. A stdio proxy has no signed per-field envelope transport, so pinned tools
on a scope with sensitive fields are refused there. The HTTP path supports them.

Code-mode registrations accept `tool_manifest_digests`, a map from target to the
reviewed `tm1:` digest. The gateway binds every MCP call to that digest. A pinned
target refuses code-mode calls without a binding or after its approved digest
changes. Re-registering an execution ID with another manifest binding is refused;
a new revision requires another execution ID. Registrations for legacy unpinned
targets remain compatible.

## Memory origins and lineage

HTTP writes ignore caller-supplied `origin` and `origins`. The server stamps the
origin from the authenticated tenant and principal, using
`principal:<escaped-tenant>/<escaped-principal>`. Sessions, provenance strings and
invented run IDs cannot create additional influence domains. This deliberately
groups a principal's observations conservatively; separate source identities need
separate authenticated principals. Direct Go memory writes are trusted host APIs.

Summaries inherit source labels and origins. Query, retrieval and summary admission
share a lineage eligibility check. A missing, quarantined or ineligible ancestor
excludes its descendants, including summaries in other sessions. Rollback and source
revocation also materialize transitive quarantine in the same database transaction.
Verified execution receipts remain historical facts and are exempt from rollback
and source-revocation quarantine. The audit-only Go query mode can still expose
quarantined entries; the HTTP query route cannot enable it.

Migration 13 adds derivation, origin, revocation and read-set indexes on SQLite and
PostgreSQL and backfills existing metadata. Existing origin strings are retained;
their historical attribution cannot be upgraded to authenticated provenance.
Revocations remain durable after eviction and block future writes from the same
origin. Missing-source references and origin records outlive eviction. PostgreSQL
serializes memory mutations with a transaction-scoped advisory lock so a summary
cannot race a rollback or source revocation. This adds serialization to writes.

## Source revocation and influence commands

```sh
seigo memory revoke 'principal:/worker' --server http://127.0.0.1:7700
seigo memory influence 'principal:/worker' --server http://127.0.0.1:7700
```

The operator routes are `POST /v1/memory/revoke {"origin":"..."}` and
`GET /v1/memory/influence?origin=...`. Both are confined to the operator's bound
tenant. Revocation is exact-origin matching, not a prefix match. Repeating a
revocation returns the original signed record. It includes quarantined entry IDs.
The operation requires indexed storage; a host providing only the compatibility
KV interface receives an error instead of an incomplete revocation.

Query and retrieval persist read sets before returning content. Retrieval uses its
epoch session; HTTP query uses the validated IFC session or the scoped
`X-Seigo-Session-Id` header. A legacy query without either is recorded under a
principal context, since no session was supplied. Influence results list memory IDs,
reader principals, sessions, first read times and subsequent runs whose stored
principal and session match. This is a review list, not proof that a read caused an
effect. It cannot attribute an unscoped legacy query to an unnamed session.

Revocation, quarantine, and signatures do not undo external effects. The existing
run and transaction repair procedures support review and compensation of affected
effects.
