# RFC-003: Attenuated Capabilities and the Zero-Secret Credential Broker

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.6.0) |
| Implementation | `internal/broker/broker.go` (env/file/vault providers, `(origin, path_prefix)` clearance binding, templated URL expansion, response scrubbing), `internal/lease/lease.go`, `internal/lease/rfc003.go` (caveats, segment-aware workload binding, signed ancestors, offline verification, monotonic signed revocation lists), wired in `internal/server/server.go`, `internal/server/auth.go`, `internal/reconcile/http.go` |
| Depends on | RFC-001, RFC-002 |

## 1. Summary

Fencing and approval (RFC-001, RFC-002) only constrain an agent that goes
through Seigo. An agent that holds a raw API key can call the target directly,
and every guarantee disappears. RFC-003 closes this bypass with two mechanisms:

1. **Zero-secret brokering.** Agent hosts (laptops, CI runners, ephemeral VM
   forks, remote harnesses) hold **no** target credentials. Targets reference
   `secret_refs` (env, file or vault-style providers) that only the
   `seigo serve` process can resolve. Secrets are injected into the *outbound*
   request after every gate has passed. They are never returned to the agent,
   never written to run inputs, events or proofs, and they are scrubbed from
   upstream responses before persistence.
2. **Attenuated capabilities.** Capability leases (`X-Seigo-Lease`) gain
   Macaroon/Biscuit-style first-party **caveats** and **workload identity
   binding**. A parent can delegate a narrower lease to a sub-agent offline. The
   sub-agent can only use it from the bound workload. Verifiers can check
   leases offline and honour revocation during partitions through signed,
   sequence-numbered revocation lists.

## 2. Threat model

| Adversary | Capability | Mitigation |
| :--- | :--- | :--- |
| Prompt-injected agent | Arbitrary tool calls with valid syntax | Policy, approval, effect class (RFC-002), IFC sinks (RFC-004) |
| Compromised agent host or VM fork | Reads its env, files and memory | **No secret is present to steal**: the broker holds the secrets |
| Lease thief | Replays a captured `X-Seigo-Lease` from another host | Workload binding: the lease names `principal:<p>` or `spiffe://…`; Seigo derives the caller identity from auth or mTLS, never from the agent |
| Over-delegating parent | Mints a child with wider rights | Monotonic attenuation: actions ⊆, resource prefix narrower, amount ≤, calls ≤ remaining, expiry ≤, caveats ⊇, binding narrower |
| Partitioned verifier | Cannot reach the issuer for revocation | Signed revocation list with `seq` and `max_staleness`. Fail closed when the list is stale |
| Curious operator log reader | Reads run inputs, events, proof bundles | Secrets never enter inputs or events. Response bodies are scrubbed of injected values |

Out of scope: a compromised `seigo serve` host. That host is the trust anchor.
Run it as a hardened, isolated service.

[The security model](../security-model.md) says who is trusted with what, and
which checks can be made offline and which need the store.

## 3. Zero-secret broker

### 3.1 Configuration

```yaml
targets:
  github:
    base_url: https://api.github.com
    policy: { default: require_approval }
    effect: compensatable
    reconcile: { driver: github, repo: example/repo, kind: release }
    secret_refs:
      - name: gh_token
        provider: env              # env | file | vault
        ref: SEIGO_SECRET_GH_TOKEN # resolved in the seigo serve process only
        header: Authorization
        format: "Bearer {{secret}}"
      - name: signing_key
        provider: file
        ref: /run/secrets/sign.key # must not be group/world readable
        header: X-Signature-Key
      - name: payments_api
        provider: vault
        ref: secret/data/payments#api_key   # KV v2 path#field; VAULT_ADDR/VAULT_TOKEN in serve env
        header: X-Api-Key
        inject_on_read: true       # also inject on GET/HEAD passthrough (default false)
```

### 3.2 Providers

| Provider | Resolution | Hardening |
| :--- | :--- | :--- |
| `env` | `os.Getenv(ref)` in the serve process | Empty value fails closed |
| `file` | Reads `ref`, trims a trailing newline | Rejects group/world-readable files, symlinks to other users' files and files over 64 KiB |
| `vault` | `GET $VAULT_ADDR/v1/<path>`, then `data.data.<field>` (KV v2) or `data.<field>` (KV v1), with `X-Vault-Token` | `VAULT_ADDR` must be `https://`, without user, query or fragment. `http://` works only for a loopback IP address with `SEIGO_VAULT_LOOPBACK_HTTP=1`. Redirects disabled, bounded timeout. TTL-bounded in-memory cache. Never logged |

Resolution is lazy. The resolved value lives only in process memory as a
`broker.Secret`, whose `String()` and `MarshalJSON` print
`[REDACTED:secret_ref:<name>]`.

### 3.3 Injection gate

`broker.Broker.Inject(req, target, clearance)` is the only code path that
writes secret material into a request. It requires a `broker.Clearance` with
the following fields:

| Field | Meaning |
| :--- | :--- |
| `RunID`, `Owner`, `Generation > 0` | The CAS claim of RFC-001 succeeded: `DISPATCHED` with a live dispatch lease |
| `PolicyPassed` | Circuit breaker and target policy evaluated to allow |
| `GuardsPassed` | Airlock, epoch, capability lease and resource fence acquired (`guard.Kernel.CheckExecutionAndAcquire`) |
| `Approved` | `true` if approval was required and granted, or not required |
| `ReadOnly` | Passthrough path; injection only for refs with `inject_on_read` |
| `Probe` | Reconcile probe path (`ReconcileConfig.SecretRefs`); redirects disabled (`http.ErrUseLastResponse`) |
| `ExpectedOrigin`, `ExpectedPathPrefix` | Exact target `scheme://host` and normalized segment-aware base path prefix; `Inject` and `ExpandURL` fail closed on any origin or path-prefix mismatch |

`Inject` refuses an incomplete clearance or an origin/path mismatch. It overwrites any same-named header the agent may have supplied. `ExpandURL` expands `{{secret.<url_var>}}` placeholders in templated target/probe URLs at dispatch time so path-embedded secrets are never stored in plain URLs. The proxy never forwards agent headers except `Content-Type`, so the agent cannot smuggle an `Authorization` header. `Inject` and `ExpandURL` return a `broker.Injected` handle whose `Scrub([]byte)` replaces every injected value (raw, standard/URL-safe base64, and query/path URL-encoded forms) with the redaction marker. The server scrubs the upstream response before it is written to the agent or persisted as `target_output`.

### 3.4 What the agent sees

The agent sees `401` or `403` from Seigo when gates fail, and the scrubbed
upstream response when they pass. It never sees a credential. In
`/v1/health?deep=1`, operators see only the names of configured refs and whether each
one resolved, never a value.

## 4. Attenuated capabilities

### 4.1 Lease structure (v0.6 extension)

```json
{
  "id": "lease_…", "parent_lease_id": "lease_…",
  "version": 4, "ancestors": ["lease_parent", "lease_root"],
  "allowed_actions": ["http:payments:post:/v1/refunds"],
  "max_calls": 3, "resource_prefix": "customer:42/", "max_amount": "50",
  "max_total_amount": "120.50", "currency": "USD", "max_total_tokens": 200000,
  "expires_at": "2026-12-20T18:00:00Z",
  "bound_workload": "spiffe://example.internal/agent/fork-7",
  "allow_fine_grained_ifc": false,
  "caveats": [
    {"type": "method", "value": "POST"},
    {"type": "transport", "value": "http"},
    {"type": "workload_prefix", "value": "spiffe://example.internal/agent/"}
  ],
  "key_id": "ed25519:…", "signature": "…"
}
```

`version`, `ancestors`, `bound_workload`, `caveats`, and `allow_fine_grained_ifc` are included in the Ed25519 signed digest only when non-empty/non-zero. Workload prefix matching is strictly segment-aware (`fork-7` matches `fork-7` and `fork-7/...`, never `fork-70`). `allow_fine_grained_ifc` is a top-level field that attenuation may only clear, never enable.

**The signature.** A lease signed now has version 4. What is signed is
`SHA-256("seigo.lease.v4" || 0x00 || JCS(fields))`. The prefix keeps the signature from
being taken for that of another artifact of the same key. In version 4 the amounts are
texts, so that no reader rounds them. Version 3 had the prefix `seigo.lease.v3` and `max_amount` as a
number, and versions 0 to 2, issued up to Seigo 1.5, had no prefix. They still verify byte for byte, but are not
issued any more. A lease of these versions that has one of the fields from §4.7, or an amount
that a `float64` does not hold exactly, is refused, because its signature does not cover it. The version is one of the signed fields from version 1 on, and version 0 has
none, so a lease cannot change its version. An unknown version is refused.

**What `resource_prefix` is compared with.** Seigo names the resource from the
call itself. By default the name is the path of a REST call, the tool of an MCP
call, or the action. With `lease_resource` in `guards:`, the name comes from the
parameters:

```yaml
targets:
  payments:
    guards: { require_lease: true, lease_resource: "customer:{customer}/" }
```

A call with `"customer": 42` then touches `customer:42/`. A call that does not
state the parameter, states it twice or with another spelling, or gives it a value
with a separator is refused. **`X-Seigo-Resource-Key` never counts here**: the
caller chooses it, so it can name a lock and not what the call touches.

A prefix ends at a boundary. `acct/12` holds `acct/12` and `acct/12/refunds`,
never `acct/123`. A prefix whose last character is not a letter or a digit
(`acct/`, `customer:42/`, `transfer_`) sets its own boundary.

### 4.2 Attenuation rules (child versus parent)

All v0.5 rules continue to apply: actions ⊆, `resource_prefix` equal or beneath the
parent's at a boundary (§4.1),
`max_amount` ≤, `max_calls` ≤ remaining, `expires_at` ≤, depth ≤ 16, no
cycles. In addition:

- **Caveats ⊇.** The child carries every parent caveat verbatim and may add more.
  This is the Macaroons rule: caveats can only be appended.
- **Totals and currency.** `max_total_amount` and `max_total_tokens` ≤ the parent's, and
  ≤ what the parent has left when the child is made. If the parent has a currency, the
  child has the same.
- **Workload binding narrows.** If the parent is bound to `W`, the child must be
  bound to `W` or to a path-descendant `W/…` (for example a VM fork of the
  parent's VM). An unbound parent may bind a child to anything.

**The rules are checked at use too.** `AuthorizeAndConsume` and `Reserve` read the chain
from the store and verify, from the leaf to the root:

- the signature of each lease, and that its row (parent, calls, expiry) says the same;
- that each lease is the parent that the one below was signed with;
- every rule of this section, except what the parent had left. That is what the shared budget is for.

A signed child that this rule set would not have made is refused with
`ErrPrivilegeEscalation`, and a changed row with `ErrLeaseCorrupt`. Whoever has the
signing key can still sign a new root.

### 4.3 Caveat language

The caveat language is a closed, deterministic set with no code evaluation.
Biscuit's Datalog is deliberately not adopted.

| Caveat | Satisfied when |
| :--- | :--- |
| `method` | Request method equals the value (case-insensitive) |
| `transport` | Request transport ∈ {`http`, `mcp`, `cli`} equals the value |
| `workload_prefix` | Caller workload identity has the prefix |
| `resource_prefix` | The resource of the call (§4.1) is the prefix or beneath it (an additional narrowing beyond the field) |
| `not_before` | `now ≥ value` (RFC 3339) |
| `max_amount` | Amount ≤ value. A call that states no amount, or that also names it in the query string, is refused |

An unknown caveat type fails verification, as the Macaroons rule requires.

### 4.4 Workload identity binding

The caller's workload identity is **derived by Seigo, never asserted by the
agent**:

1. mTLS peer certificate URI SAN `spiffe://…` (SPIFFE X.509-SVID), if present;
2. otherwise `principal:<name>` from the authenticated bearer token (RBAC);
3. only when auth is disabled (`--insecure-local-dev`) AND the connection originates from a loopback address (`127.0.0.1`/`::1`), the `X-Seigo-Workload-Id` header.

Ephemeral forks and remote runners receive a lease bound to their SVID or
principal. A lease exfiltrated to another host fails with
`lease_denied: workload binding mismatch`.

### 4.5 Offline verification and partition-tolerant revocation

- `lease.VerifyOffline(l, pubKey, ctx)` checks the signature, expiry and caveats
  with only the issuer's public key. Remote verifiers do not need the store. It sees neither
  the totals that are spent nor the parent.
- `Manager.SignedRevocations()` returns a signed `RevocationList`:
  `{version, issuer_key_id, seq, issued_at, revoked: [ids…], signature}`.
  The signature is under `"seigo.revocations.v2" || 0x00` from version 2 on; version 1
  had no prefix and still verifies. `lease.VerifyRevocations` checks either.
  `seq` is persisted durably in `store.Backend` and grows monotonically by one on every revocation.
  It is a feed for operators and caches, not a basis for accepting a lease.
- There is no offline check that includes revocation. An offline verifier
  cannot tell whether the list it holds is the latest one: it has only its own
  clock and the last `seq` it happens to remember. An earlier function that
  accepted a lease on that basis was removed.
- Online verification (`AuthorizeAndConsume`) stays authoritative. It checks
  durable revocation and budget for the whole ancestor chain inside one store
  transaction. If one of the signed `ancestors`, or a parent named in the store, has no row,
  the lease is refused (`ErrAncestorMissing`): what is not there cannot be charged or
  seen to be revoked. `Attenuate` refuses such a parent too.

### 4.6 Authority incarnation

A lease is signed, so it outlives the database, while what was spent of it is only
in the database. After a restore from a backup, a spent lease would work again. Each lease therefore carries the
`authority_incarnation` that issued it, and `Charge` and `Attenuate` refuse any
other than the one in force (`ErrLeaseSuperseded`). Approval tokens do the same.

`seigo serve` goes on in the same incarnation after a clean stop, if it has a checkpoint outside of the
database (`--authority-checkpoint`) and both have the word of that stop, or if a server that leads the store admits it.
Every other start begins a new one, and so does the lead after a server that crashed, or
`--rotate-incarnation`. A server that gives the leadership up after a failed sweep and takes
it again keeps its incarnation. A database that goes back while the servers run, as in a
failover that loses transactions, shows only in the checkpoint: restart the servers after
one ([operations](../operations.md#restore)). An incarnation's number is above the one before and not below the
current time in milliseconds. Beside it are 64 random bits, `authority_nonce`, which the lease carries too. A clock
that is behind can give a number again after a restore, but not the same incarnation. **So a crash or a restore
ends all outstanding leases, and a clean restart does not.** An offline verifier cannot check the incarnation.

### 4.7 Totals and currency

`max_amount` limits one call. Two more fields limit all calls of a lease together, those
of its descendants included:

| Field | Counts | A call that does not state it |
| :--- | :--- | :--- |
| `max_total_amount`, with a `currency` | The amount of each call | is refused |
| `max_total_tokens` | The most tokens that each call may use: `max_tokens`, or the parameter in `token_field` | is refused |

- Amounts are exact decimals (`internal/model`). JSON may have them as numbers or texts.
- `currency` is an ISO 4217 code. A call in another currency, or that names none, is refused. A
  `max_total_amount` needs one, because amounts of different currencies cannot be added.
- A negative amount or token count is refused, because it would fill the total up again.
- One transaction of the store adds the call to the lease and all its ancestors, or to none. On
  PostgreSQL it locks the rows in one order. So calls at the same time cannot spend more than the total.
- The reservation is made right before the call is sent. A retry of the same dispatch pays once. A call that
  was certainly not sent gets its amount back, and one with an unknown outcome does not.
- The amount is what the call states. Seigo does not know what a target charged in the end,
  or how many tokens a model used.

## 5. Interaction with other RFCs

- RFC-001: the broker gates on the CAS claim, so a zombie (stale generation)
  never gets a secret injected.
- RFC-002: `read_only` passthrough injects only refs marked `inject_on_read`.
  `pivot` requires approval, so a pivot request is never authenticated before a
  human has approved it.
- RFC-004: the `secret` IFC label covers any value that resembles a broker
  secret. Because agents never hold secrets, a `secret` label on an agent input
  indicates a leak or an exfiltration attempt.
- RFC-006: the wire protocol carries `X-Seigo-Lease` and the derived workload
  identity in Execution Receipts. It never carries secrets.

## 6. References

- A. Birgisson et al., "Macaroons: Cookies with Contextual Caveats for Decentralized Authorization in the Cloud", NDSS 2014.
- Biscuit authorization tokens specification (biscuitsec.org).
- UCAN (User Controlled Authorization Networks) specification.
- SPIFFE / SPIRE specifications (X.509-SVID, workload API).
- J. Dennis, E. Van Horn, "Programming Semantics for Multiprogrammed Computations", CACM 1966 (capabilities).
