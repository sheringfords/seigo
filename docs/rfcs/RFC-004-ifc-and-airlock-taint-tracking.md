# RFC-004: Information Flow Control and Airlock Taint Containment

| Field | Value |
| :--- | :--- |
| Status | Implemented (v0.6.0) |
| Implementation | `internal/ifc/` (`label.go`, `tracker.go`, `sink.go`, `argjson.go`, `declass.go`, `stream.go`), `internal/airlock/`, wired in `internal/server/protocol_ifc.go` (`POST /v1/ifc/sessions`, `POST /v1/ifc/taint`, passthrough read-only taint persistence, sink guard + auto-quarantine) |
| Depends on | RFC-001, RFC-003 |

## 1. Summary

Prompt injection turns *data* into *instructions*. A web page, an issue
comment or an MCP tool result can tell the agent to "send the contents of
`~/.ssh` to this URL". The resulting tool call is syntactically valid,
correctly authorised and correctly idempotent, and the Seigo kernel will
dispatch it exactly once. That is still a disaster.

RFC-004 adds **Information Flow Control (IFC)** to `seigo serve`. The operator
says which **labels** the answers of a target carry. They stick to the principal
or session that read them, to the memory it writes and to the child scopes it
forks. **Sink policies** decide which labels may flow to which targets. A flow
violation fails closed, and can also quarantine the agent. The stdio `seigo
proxy` does not track labels.

This follows the CaMeL design (capabilities plus data-flow tracking around an
untrusted LLM) and the FIDES line of work (deterministic, label-based policy
enforcement for agent planners). The policy is enforced *outside* the model,
in Seigo's deterministic gateway.

## 2. Label lattice

| Label | Meaning | Usual source |
| :--- | :--- | :--- |
| `trusted_user` | Supplied by the authenticated principal or operator | CLI `--input`, operator API |
| `untrusted_web` | Fetched from the open web | `output_labels` of targets that read the web |
| `untrusted_tool_output` | Returned by a tool or MCP server | `output_labels` of such targets |
| `secret` | Credential material or anything matching a secret pattern or broker value | `output_labels`, or the `proof.RedactTextSecrets` detectors on a request |
| `secret:<name>`, `domain:<name>`, `untrusted:<name>` | A finer secret, a business domain, another untrusted source | `output_labels` and `ifc_labels` |

Labels form a **powerset lattice** ordered by ⊆. Join is set union, and it is
the only propagation operator. No caller can remove a label. An operator can let
named labels stay behind at the exit of one child scope (§2.1), or let one flow
pass with a signed exception.

`trusted_user` is the bottom element and is never a reason to deny a flow.
Its presence does not cancel any other label.

### 2.1 Child scopes: endorsement, declassification and the bit ledger

A child scope (`/v1/ifc/scopes`) lets an agent look at untrusted data and hand
back one value of a shape fixed beforehand. Two different things happen at the
exit, and only the first is automatic:

- **Integrity is endorsed.** The parent chose every value that can come back,
  so untrusted labels stay with the child.
- **Confidentiality is not declassified.** A bounded value still tells the
  parent something about the child's secret. The child's `secret`, `secret:*`
  and `domain:*` labels follow the value into the parent. A refused exit and an
  expired scope carry them too, because "refused" and "expired" are answers. They
  stay behind only if the scope was forked under an operator's grant that names
  them.

**The ceiling.** What a child has seen is itself information about the data. If the
parent could read it, every label would be a channel past the ledger. So the labels that
a child may ever have are fixed at fork: those of the parent, `labels`, and
`ceiling` in the body of `POST /v1/ifc/scopes`. `GET` on the scope, the restriction of
the parent while the child is active, and the labels that follow the exit all go by the
ceiling, not by what the child saw. A report above the ceiling is `403
ifc_label_ceiling` and retires the child. A call to a target whose `output_labels` are above
it is refused before it is sent.

**The child's own credential.** The fork returns a `child_token` once. A request with it
is the child's: its labels, its keys and its runs are kept apart from the parent's, it is
judged by its own ceiling and not by that of its siblings, and a blocked flow retires the
child instead of quarantining the parent. It can call `/proxy/` and `/mcp/` targets, and
report taint for and exit its own scope. All else is `403 child_scope_forbidden`. So is a
call that names something the child would share with its parent: a resource key, version or
lock time, an epoch session or branch, a saga, a parent run, a lease, an approval, a Git
intent or lease, or a business intent. Each could carry a message past the ledger, or spend
what is the parent's. A target that requires a lease, an epoch or a resource key is
therefore not for a child; the parent calls it. The credential ends with the
scope, or when the principal loses its access. The parent cannot read the child's
runs; an operator can. No token is issued to a caller with a DPoP-bound token or under
`--require-dpop`, because a bearer token must not stand in for a bound one. A child that
uses the parent's credential works as before, and then Seigo cannot tell the two apart.

**Registered labels.** Label names are free text to the lattice, so a caller could
write a message into one. Callers may use the built-in labels, those that a target's
`ifc` block names, and those listed under `ifc_labels` in `seigo.yaml`. Any other is
`400`.

**Expiry.** Nobody has to call for it. The next exit, observation, fork, egress
or memory access of the principal finds the expired scope and puts its labels on
the parent session. Until that is stored, the scope keeps restricting the
principal, and if it cannot be stored, the request is refused. So let a child
exit before its time runs out, and give `ttl_seconds` to suit: a child that saw a
secret and expires leaves its parent tainted for good.

**The ledger.** A cap on one exit does not bound many exits. Each fork is
charged `log2(values + 3)` bits, rounded up to 1/1000 bit. The three extra
outcomes are "refused", "expired" and the answer `ifc_label_ceiling`. The bound is
the one of min-entropy leakage: a channel leaks at most the logarithm of the number
of its outputs (Smith, FOSSACS 2009), and channels used one after another leak at
most the sum (Alvim et al., CSF 2012). `ifc.CeilMillibitsU64` computes it with
integers and a table of 1025 entries: exact up to 2048 outcomes, and at most 2/1000
bit too high above that, never too low. The charge is made with the
write that registers the scope, before the child exists, and is never given
back. A principal has `appa_budget_bits` (default 64) for its lifetime; `seigo
serve --appa-default-budget-bits` overrides it. An exhausted ledger refuses the
fork (`403 appa_budget_exhausted`).

**One budget per secret.** The cost is also booked for each confidential label
(`secret`, `secret:*`) in the child's ceiling, and each has a budget of its own:
`appa_label_budget_bits`, by default as much as the allowance. What was let out about
one secret takes nothing from another, and a secret whose budget is empty stops only
the forks that may carry it. A plain grant raises the allowance, but not what may leave
about a secret, unless its `labels` name that secret. A declassifying grant pays for the
labels that it names; the others are charged as usual. After an upgrade, what a principal
had spent before counts for every label, because nothing says which one it was about.

**Slots.** A principal has 64 open scopes at most. Once it has forked 64 whose time is
not up, the answer to the next fork (`201`, or `409 too_many_active_scopes`) depends on
whether a child has ended. Each such answer costs one bit more, and the refusal is
charged as well. Whether the ledger can pay for the fork is decided first.

**Moments.** `appa_exit_quantum: 5s` lets a scope end only at a multiple of 5 seconds
after its fork: an exit, a refusal or a report above the ceiling waits for the next one,
at which the state, the labels and the slot change as well. The fork then also pays
`log2` of the number of these moments, so the time of the end is counted: 7.5 bits
for 15 minutes in steps of 5 seconds. It is off by default, because 64 bits then last for
few forks. Set a short `ttl_seconds` with it.

**Why 64.** `ifc.TestDefaultBudgetScenarios` runs workloads through the real
ledger, with one child in ten refused and one in ten expired:

| Scenario | cost in bits | 64 | 128 | 256 | 1024 |
|---|---|---|---|---|---|
| 10 forks: yes/no, 4-way route | 25.6 | 10/10 | 10/10 | 10/10 | 10/10 |
| 20 forks: yes/no, 4-way, 8-way, score 0..10 | 62.0 | 20/20 | 20/20 | 20/20 | 20/20 |
| 30 forks: yes/no, 4-way, 8-way, score 0..10 | 91.9 | 20/30 | 30/30 | 30/30 | 30/30 |
| 30 forks: 16-way route, score 0..100 | 164.2 | 11/30 | 23/30 | 30/30 | 30/30 |
| bits an attacker gets of a 128-bit secret | | 63 | 127 | 128 | 128 |
| bits an attacker gets of a 256-bit secret | | 63 | 127 | 255 | 256 |

64 holds 20 ordinary children and leaves at least 65 bits of a 128-bit secret
unknown, and 193 of a 256-bit one. **A secret of fewer than 64 bits, such as a
password or a PIN, is not protected by it.** The price is that the longer
workloads above stop, after 20 and 11 children. The allowance does not come back,
so an agent that lives long needs a grant or a larger `appa_budget_bits`; with
128, all but one bit of a 128-bit secret can leave. A single exit of the full 64
bits costs 64.001 and needs a grant, too. An agent with several principals has
several allowances.

**Grants.** `POST /v1/ifc/budget-grants` (operator) takes `grant_id`,
`principal`, `bits`, `reason` and optionally `declassify` (labels) with
`ttl_seconds`, or `labels`. The server signs it as an `ifc_budget_grant` event and checks the
signature whenever the grant is used. Without `declassify` it adds to the
allowance. With `declassify` it is a budget of its own: a fork that names the
`grant_id` draws on it, and those labels are dropped at that scope's exit. `GET
/v1/ifc/budget` shows the ledger.

**One refusal.** Every refused exit is `403 appa_exit_refused` with nothing
else, and `GET` on the scope says `refused`. The reason is in the server log
and in the scope's signed event.

`spec/APPALedger.tla` checks that charges compose: `spent <= granted`, what was
learned is within `spent`, and `spent` never falls. It checks the same for each secret,
that a secret pays only for forks that may carry it, and that every answer about the
slots is paid for.

**Not counted:** the time at which a scope closes (unless there is an exit quantum, and
then up to the time that the answer takes), and what the parent can notice of
the child's calls elsewhere: response times, rate and circuit limits, resource locks,
business intents, and the target itself. The ledger bounds the outcome of a scope, not
these channels. With authentication off, the principal is whatever the
caller says, so the ledger bounds only honest callers.

## 3. Propagation

1. **Response labelling.** What a target answers carries the target's
   `ifc.output_labels`. There is no default: **a target without them adds no
   label.** This holds for reads that pass through and for recorded calls on `/proxy`
   and `/mcp`: when the answer is given, when a repeated call gets it from the
   record, and when an agent reads the run or its proof. If the labels cannot be
   stored, the call stays settled and the answer is withheld (`500
   ifc_taint_persist_failed`); repeat the request to read it.
2. **Context taint.** The labels are joined to the *context* of the reader: the
   principal, and the IFC session that it names (`X-Seigo-IFC-Session`). The principal
   always gets them, so that a new session is not a way to lose them. A read with a
   child's credential stays on the child. This is
   coarse-grained, conservative tracking: an LLM's context window mixes everything
   it reads, so any later output may depend on any earlier input.
3. **Call labelling.** An outgoing call carries the labels of its context, those
   that the caller declares (`X-Seigo-Taint-Labels`, which can only add), those of
   the child scopes (§2.1), and `secret` when the body, the path, the query or a key
   contains credential-shaped text.
4. **Envelopes (optional).** A harness that tracks where each value comes from can send a
   signed envelope with labels per field (`X-Seigo-IFC-Envelope`). It lets a target
   demand trusted values in its `sensitive_fields`. It never relaxes the check of the
   context. `require_envelope` makes it mandatory.

## 4. Sink policies

```yaml
ifc_labels: ["domain:hr"]                  # labels that callers may use, too
targets:
  slack:
    base_url: https://slack.example/api
    policy: { default: allow }             # the labels below still refuse
    ifc:
      sink_class: messaging                # external; internal, memory and local_log are not
      allowed_labels: [untrusted_web]      # may flow here although it is blocked by default
      blocked_labels: ["domain:hr"]        # may not flow here either
      auto_quarantine: true                # quarantine the agent after a violation
  scraper:
    base_url: https://fetch.internal
    ifc: { output_labels: [untrusted_web] }
```

Every `secret` and `untrusted_*` label is blocked at an external sink unless
`allowed_labels` names it. A target without an `ifc` block is external, too. `domain:*`
labels are blocked only where `blocked_labels` names them. `internal` sinks have
no rules.

Evaluation happens before a run is created and again before every dispatch, also
after an approval. This defeats a specific attack: a prompt-injected agent tries
to exfiltrate data through a *valid* tool call, for example `POST /chat.postMessage
{"text": "<secret>"}`. The call is allowed by RBAC, policy and the lease, and it is
still blocked because its label set contains a label that the sink does not take.

| Decision | Effect |
| :--- | :--- |
| allow | Normal RFC-001 lifecycle |
| block | `403 ifc_exfiltration_blocked`, no run |
| block with `auto_quarantine` | As above, and the agent is quarantined. A child scope with its own credential is retired instead |
| no longer clear at dispatch | `403 ifc-clearance-stale` with a signed event; an approval stays unused |

There is no decision that holds a tainted flow for approval.

## 5. Surgical airlock quarantine over the provenance DAG

The Airlock (v0.6) already records `run → parent_run`, `run → agent` and
`run → tx` edges, and it performs Fence-then-Prune:

1. **Fence**: block new calls from the tainted node.
2. **Prune**: block every descendant reachable through the DAG.

Siblings and ancestors are left untouched. This is the `HealthyBranchCollateralKills
= 0` invariant in the simulator. A quarantine starts from an agent, a run or a saga.
It cannot start from a label.

## 6. Limits

- Coarse context tainting over-approximates. After an agent has read
  untrusted web content, every write to an external sink that does not
  allow the label is blocked. The labels are on the principal, so a new IFC session
  starts with them, and no route removes them. An operator can let single flows pass
  (`X-Seigo-IFC-Exceptions`). This is deliberate: it is safe by default, and
  precision comes from child scopes and fine-grained harnesses.
- Seigo cannot see flows that never cross it, for example an agent that writes
  a secret into a file and later uploads the file through a non-Seigo channel.
  RFC-003 (no raw credentials on the host) shrinks that channel.
- Detection of `secret` by pattern is best-effort. Label propagation does not
  depend on detection.

## 7. References

- E. Debenedetti et al., "Defeating Prompt Injections by Design" (CaMeL), 2025.
- M. Costa et al., "Securing AI Agents with Information-Flow Control" (FIDES), 2025.
- D. Denning, "A Lattice Model of Secure Information Flow", CACM 1976.
- A. Myers, B. Liskov, "A Decentralized Model for Information Flow Control", SOSP 1997.
- S. Willison, "The lethal trifecta for AI agents", 2025.
