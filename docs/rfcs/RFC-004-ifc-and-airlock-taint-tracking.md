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

RFC-004 adds **Information Flow Control (IFC)** to the effect kernel. Every
value that crosses a Seigo boundary carries a **provenance label set**. Labels
propagate across tool calls, MCP responses and the Airlock provenance DAG.
**Sink policies** decide which labels may flow to which effects. A flow
violation fails closed, and can optionally quarantine the offending subgraph
surgically.

This follows the CaMeL design (capabilities plus data-flow tracking around an
untrusted LLM) and the FIDES line of work (deterministic, label-based policy
enforcement for agent planners). The policy is enforced *outside* the model,
in Seigo's deterministic gateway.

## 2. Label lattice

| Label | Meaning | Default source |
| :--- | :--- | :--- |
| `trusted_user` | Supplied by the authenticated principal or operator | CLI `--input`, operator API |
| `untrusted_web` | Fetched from the open web or any target declared `trust: web` | HTTP passthrough responses of web targets |
| `untrusted_tool_output` | Returned by any tool or MCP server | MCP `tools/call` results, HTTP proxy responses |
| `secret` | Credential material or anything matching a secret pattern or broker value | RFC-003 broker values, `proof.RedactTextSecrets` detectors |

Labels form a **powerset lattice** ordered by ⊆. Join is set union, and it is
the only propagation operator. Labels can be added freely, but they can only
be *removed* by an explicit, signed **declassification** event recorded by an
operator. That event is the IFC analogue of reconciliation.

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

**Expiry.** Nobody has to call for it. The next exit, observation, fork, egress
or memory access of the principal finds the expired scope and puts its labels on
the parent session. Until that is stored, the scope keeps restricting the
principal, and if it cannot be stored, the request is refused. So let a child
exit before its time runs out, and give `ttl_seconds` to suit: a child that saw a
secret and expires leaves its parent tainted for good.

**The ledger.** A cap on one exit does not bound many exits. Each fork is
charged `log2(values + 2)` bits, computed exactly and rounded up to 1/1000 bit.
The two extra outcomes are "refused" and "expired". The charge is made with the
write that registers the scope, before the child exists, and is never given
back. A principal has `appa_budget_bits` (default 64) for its lifetime; `seigo
serve --appa-default-budget-bits` overrides it. An exhausted ledger refuses the
fork (`403 appa_budget_exhausted`).

**Why 64.** `ifc.TestDefaultBudgetScenarios` runs workloads through the real
ledger, with one child in ten refused and one in ten expired:

| Scenario | cost in bits | 64 | 128 | 256 | 1024 |
|---|---|---|---|---|---|
| 10 forks: yes/no, 4-way route | 22.9 | 10/10 | 10/10 | 10/10 | 10/10 |
| 20 forks: yes/no, 4-way, 8-way, score 0..10 | 58.0 | 20/20 | 20/20 | 20/20 | 20/20 |
| 30 forks: yes/no, 4-way, 8-way, score 0..10 | 85.8 | 22/30 | 30/30 | 30/30 | 30/30 |
| 30 forks: 16-way route, score 0..100 | 162.9 | 11/30 | 23/30 | 30/30 | 30/30 |
| bits an attacker gets of a 128-bit secret | | 63 | 127 | 128 | 128 |
| bits an attacker gets of a 256-bit secret | | 63 | 127 | 255 | 256 |

64 holds 20 ordinary children and leaves at least 65 bits of a 128-bit secret
unknown, and 193 of a 256-bit one. **A secret of fewer than 64 bits, such as a
password or a PIN, is not protected by it.** The price is that the longer
workloads above stop, after 22 and 11 children. The allowance does not come back,
so an agent that lives long needs a grant or a larger `appa_budget_bits`; with
128, all but one bit of a 128-bit secret can leave. A single exit of the full 64
bits costs 64.001 and needs a grant, too. An agent with several principals has
several allowances.

**Grants.** `POST /v1/ifc/budget-grants` (operator) takes `grant_id`,
`principal`, `bits`, `reason` and optionally `declassify` (labels) and
`ttl_seconds`. The server signs it as an `ifc_budget_grant` event and checks the
signature whenever the grant is used. Without `declassify` it adds to the
allowance. With `declassify` it is a budget of its own: a fork that names the
`grant_id` draws on it, and those labels are dropped at that scope's exit. `GET
/v1/ifc/budget` shows the ledger.

**One refusal.** Every refused exit is `403 appa_exit_refused` with nothing
else, and `GET` on the scope says `refused`. The reason is in the server log
and in the scope's signed event.

`spec/APPALedger.tla` checks that charges compose: `spent <= granted`, what was
learned is within `spent`, and `spent` never falls.

Not counted: the time at which a scope closes, and the label names that the
harness reports for a child. The harness must label data by its source and not
copy text from it. With authentication off, the principal is whatever the
caller says, so the ledger bounds only honest callers.

## 3. Propagation

1. **Response labelling.** When `seigo serve` or `seigo proxy` returns a tool
   or MCP result to an agent, the result is labelled with the target's
   `ifc.output_label` (default `untrusted_tool_output`, or `untrusted_web` for
   `trust: web`). The label set is stored against the run
   (`kv: ifc/run/<run_id>`).
2. **Context taint.** Each `(agent_id, session_id)` pair has a *context label*
   `C`. Every labelled response delivered to the agent performs `C := C ⊔ L`.
   This is coarse-grained, conservative tracking: an LLM's context window mixes
   everything it reads, so any later output may depend on any earlier input.
3. **Call labelling.** An outgoing call `x` is labelled
   `L(x) = C ⊔ L(parent_run) ⊔ declared(x) ⊔ detected(x)`, where:
   - `parent_run` comes from `X-Seigo-Parent-Run-Id` (the Airlock DAG edge);
   - `declared` is any `X-Seigo-Taint` header (agents may *add* labels, never
     remove them);
   - `detected` adds `secret` when the arguments contain a broker secret value
     or a high-confidence secret pattern.
4. **Fine-grained mode (optional).** Harnesses that track value provenance
   themselves (CaMeL-style interpreters) may send per-argument labels in
   `_meta.seigo/labels` (MCP) or `X-Seigo-Arg-Labels` (HTTP). Seigo treats them
   as a *lower bound*. It still joins the context label unless the session is
   flagged `fine_grained: true` by an operator-issued lease caveat.

## 4. Sink policies

```yaml
targets:
  slack:
    base_url: https://slack.example/api
    ifc:
      sink: external                       # external | internal
      deny_labels: [secret]                # hard deny
      approval_labels: [untrusted_web, untrusted_tool_output]  # human must approve
      quarantine_on_violation: true        # auto-quarantine the agent subgraph
  scraper:
    base_url: https://fetch.internal
    trust: web
    ifc: { output_label: untrusted_web }
```

Default policy for `sink: external`: `deny_labels: [secret]`, `approval_labels:
[untrusted_web]`. `internal` sinks have no implicit rules.

Evaluation happens in the guard kernel **before** a run is created and again
before dispatch, together with the airlock and epoch checks. This defeats a
specific attack: a prompt-injected agent tries to exfiltrate data through a
*valid* tool call, for example `POST /chat.postMessage {"text": "<secret>"}`.
The call is allowed by RBAC, policy and the lease, and it is still blocked
because its label set contains `secret` or reaches an `external` sink with
`untrusted_*` taint and no approval.

| Decision | Effect |
| :--- | :--- |
| allow | Normal RFC-001 lifecycle |
| require approval | `PENDING → AWAITING_APPROVAL`. The approval event records the label set the operator saw |
| deny | `403 ifc_sink_violation`, signed `ifc_violation` event, run `FAILED` |
| deny + quarantine | As above, plus `airlock.Quarantine(agent_id)` |

## 5. Surgical airlock quarantine over the provenance DAG

The Airlock (v0.6) already records `run → parent_run`, `run → agent` and
`run → tx` edges, and it performs Fence-then-Prune:

1. **Fence**: block new calls from the tainted node.
2. **Prune**: block every descendant reachable through the DAG.

Siblings and ancestors are left untouched.

RFC-004 adds **label-directed cuts**. `airlock.QuarantineByLabel(label,
since)` quarantines exactly the runs whose label set contains `label` *and*
their descendants. For example, it can cut every run that consumed an
`untrusted_web` response from a page later found to be malicious. Healthy
branches are untouched. This is the `HealthyBranchCollateralKills = 0`
invariant in the simulator.

## 6. Limits

- Coarse context tainting over-approximates. After an agent has read
  untrusted web content, every external write needs approval until the session
  rolls over (a new epoch, RFC-005/RFC-006) or an operator declassifies it.
  This is deliberate: it is safe by default, and precision comes from
  fine-grained harnesses.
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
