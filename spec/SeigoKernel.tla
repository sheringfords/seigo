---------------------------- MODULE SeigoKernel ----------------------------
(***************************************************************************)
(* Formal model of the Seigo effect kernel (RFC-001).                      *)
(*                                                                         *)
(* The model covers one durable Run per idempotency key and the            *)
(* compensation lifecycle of each successful Run.  It abstracts the        *)
(* transport (CLI shell command, HTTP proxy, Streamable-HTTP MCP, stdio    *)
(* MCP) into a single gateway that:                                        *)
(*                                                                         *)
(*   1. evaluates policy, rate-limit admission and approval,               *)
(*   2. claims a dispatch lease with a compare-and-swap (CAS) out of       *)
(*      PENDING / RETRYABLE_CONFLICT / AWAITING_APPROVAL, bumping a        *)
(*      monotonic lease generation,                                        *)
(*   3. sends the external effect only while holding the current           *)
(*      generation,                                                        *)
(*   4. records the outcome with a CAS fenced on (owner, generation),      *)
(*   5. never replays an UNCERTAIN effect without an authoritative probe   *)
(*      or a human reconciliation.                                         *)
(*                                                                         *)
(* The external target is modelled by `applied[r]`, the number of times    *)
(* the target actually applied Run r's effect, and `compApplied[r]` for    *)
(* the inverse (compensating) effect.                                      *)
(*                                                                         *)
(* Assumption A1 (bounded delay): a dispatch lease never expires while a   *)
(* request it authorised is still in flight.  Seigo realises A1 by         *)
(* setting lease TTL = transport timeout + 30s and cancelling the request  *)
(* context on lease loss (guard.StartLeaseRenewerWithFence).  See RFC-002  *)
(* for the targets where A1 cannot be guaranteed and where the target      *)
(* itself must check the fencing token or Idempotency-Key.                 *)
(*                                                                         *)
(* VERIFIED is the "CONFIRMED" state: the target reported success and an   *)
(* independent check confirmed it.                                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Runs,        \* set of run identifiers (one idempotency key each)
    Workers,     \* gateway workers / processes that can claim dispatch leases
    MaxRetries,  \* bound on probe-confirmed-absent controlled retries
    RateLimit,   \* max runs admitted in the (single, modelled) rate window
    MaxGen,      \* bound on lease generations (keeps the state space finite)
    None         \* model value: "no worker" / "no resource holder"

RunStates == {"PENDING", "RETRYABLE_CONFLICT", "AWAITING_APPROVAL",
              "DISPATCHED", "UNCERTAIN", "REPORTED_SUCCESS", "VERIFIED",
              "FAILED", "RECONCILED"}

TerminalStates  == {"REPORTED_SUCCESS", "VERIFIED", "FAILED", "RECONCILED"}
SucceededStates == {"REPORTED_SUCCESS", "VERIFIED", "RECONCILED"}
ClaimableStates == {"PENDING", "RETRYABLE_CONFLICT", "AWAITING_APPROVAL"}
CompStates      == {"NONE", "COMPENSATING", "COMPENSATION_UNCERTAIN", "COMPENSATED"}
Outcomes        == {"none", "applied", "rejected", "lost"}

(***************************************************************************)
(* The run-level transition relation.  internal/store/statemachine.go      *)
(* MUST contain exactly these pairs; TestTransitionTableMatchesTLASpec     *)
(* parses the block between the markers below and fails on any drift.     *)
(***************************************************************************)
\* BEGIN-LEGAL-TRANSITIONS
LegalTransitions == {
    <<"PENDING", "AWAITING_APPROVAL">>,
    <<"PENDING", "RETRYABLE_CONFLICT">>,
    <<"PENDING", "DISPATCHED">>,
    <<"PENDING", "FAILED">>,
    <<"RETRYABLE_CONFLICT", "AWAITING_APPROVAL">>,
    <<"RETRYABLE_CONFLICT", "DISPATCHED">>,
    <<"RETRYABLE_CONFLICT", "FAILED">>,
    <<"AWAITING_APPROVAL", "DISPATCHED">>,
    <<"AWAITING_APPROVAL", "FAILED">>,
    <<"DISPATCHED", "REPORTED_SUCCESS">>,
    <<"DISPATCHED", "VERIFIED">>,
    <<"DISPATCHED", "FAILED">>,
    <<"DISPATCHED", "UNCERTAIN">>,
    <<"UNCERTAIN", "DISPATCHED">>,
    <<"UNCERTAIN", "RECONCILED">>
}
\* END-LEGAL-TRANSITIONS

\* Saga / compensation lifecycle (internal/tx).  Mirrors CompTransitions in
\* internal/tx/statemachine.go.
\* BEGIN-COMP-TRANSITIONS
CompTransitions == {
    <<"NONE", "COMPENSATING">>,
    <<"COMPENSATING", "COMPENSATED">>,
    <<"COMPENSATING", "COMPENSATION_UNCERTAIN">>,
    <<"COMPENSATION_UNCERTAIN", "COMPENSATING">>,
    <<"COMPENSATION_UNCERTAIN", "COMPENSATED">>
}
\* END-COMP-TRANSITIONS

VARIABLES
    state,          \* state[r] \in RunStates
    gen,            \* gen[r]: monotonic dispatch lease generation (CAS-bumped)
    owner,          \* owner[r]: worker holding the current lease, or None
    held,           \* held[w][r]: generation worker w believes it holds (0 = none)
    sent,           \* sent[r]: last generation for which the effect was sent
    inflight,       \* inflight[r]: generation of an in-flight request (0 = none)
    outcome,        \* outcome[r]: what happened to the last request
    applied,        \* applied[r]: times the external target applied r's effect
    retries,        \* retries[r]: controlled retries after a CONFIRMED_ABSENT probe
    policyOK,       \* policyOK[r]: static policy decision (deny_if etc.)
    needsApproval,  \* needsApproval[r]: static approval requirement
    approved,       \* approved[r]: an operator approved r
    admitted,       \* runs admitted by the rate limiter
    fence,          \* resource fence holder (resource-keyed concurrency), or None
    everDispatched, \* history: r was ever claimed for dispatch
    firstTerminal,  \* history: first terminal state reached by r ("NONE" if none)
    comp,           \* comp[r] \in CompStates
    compSent,       \* the current compensation attempt has been sent
    compInflight,   \* a compensation request is in flight
    compApplied     \* times the target applied r's compensating effect

runVars  == <<state, gen, owner, held, sent, inflight, outcome, applied, retries>>
gateVars == <<policyOK, needsApproval, approved, admitted, fence>>
histVars == <<everDispatched, firstTerminal>>
compVars == <<comp, compSent, compInflight, compApplied>>
vars     == <<runVars, gateVars, histVars, compVars>>

-----------------------------------------------------------------------------
(* Helpers *)

\* The only way state may change: a CAS that is also a legal transition.
\* firstTerminal records the first terminal state for TerminalImmutability.
CAS(r, from, to) ==
    /\ state[r] = from
    /\ <<from, to>> \in LegalTransitions
    /\ state' = [state EXCEPT ![r] = to]
    /\ firstTerminal' = IF to \in TerminalStates /\ firstTerminal[r] = "NONE"
                           THEN [firstTerminal EXCEPT ![r] = to]
                           ELSE firstTerminal

PassedGates(r) ==
    /\ policyOK[r]
    /\ r \in admitted
    /\ needsApproval[r] => approved[r]

-----------------------------------------------------------------------------
TypeOK ==
    /\ state \in [Runs -> RunStates]
    /\ gen \in [Runs -> 0..MaxGen]
    /\ owner \in [Runs -> Workers \cup {None}]
    /\ held \in [Workers -> [Runs -> 0..MaxGen]]
    /\ sent \in [Runs -> 0..MaxGen]
    /\ inflight \in [Runs -> 0..MaxGen]
    /\ outcome \in [Runs -> Outcomes]
    /\ applied \in [Runs -> Nat]
    /\ retries \in [Runs -> 0..MaxRetries]
    /\ policyOK \in [Runs -> BOOLEAN]
    /\ needsApproval \in [Runs -> BOOLEAN]
    /\ approved \in [Runs -> BOOLEAN]
    /\ admitted \subseteq Runs
    /\ fence \in Runs \cup {None}
    /\ everDispatched \in [Runs -> BOOLEAN]
    /\ firstTerminal \in [Runs -> TerminalStates \cup {"NONE"}]
    /\ comp \in [Runs -> CompStates]
    /\ compSent \in [Runs -> BOOLEAN]
    /\ compInflight \in [Runs -> BOOLEAN]
    /\ compApplied \in [Runs -> Nat]

Init ==
    /\ state = [r \in Runs |-> "PENDING"]
    /\ gen = [r \in Runs |-> 0]
    /\ owner = [r \in Runs |-> None]
    /\ held = [w \in Workers |-> [r \in Runs |-> 0]]
    /\ sent = [r \in Runs |-> 0]
    /\ inflight = [r \in Runs |-> 0]
    /\ outcome = [r \in Runs |-> "none"]
    /\ applied = [r \in Runs |-> 0]
    /\ retries = [r \in Runs |-> 0]
    /\ policyOK \in [Runs -> BOOLEAN]
    /\ needsApproval \in [Runs -> BOOLEAN]
    /\ approved = [r \in Runs |-> FALSE]
    /\ admitted = {}
    /\ fence = None
    /\ everDispatched = [r \in Runs |-> FALSE]
    /\ firstTerminal = [r \in Runs |-> "NONE"]
    /\ comp = [r \in Runs |-> "NONE"]
    /\ compSent = [r \in Runs |-> FALSE]
    /\ compInflight = [r \in Runs |-> FALSE]
    /\ compApplied = [r \in Runs |-> 0]

-----------------------------------------------------------------------------
(* Admission: policy, rate limit, approval, resource fence *)

PolicyDeny(r) ==
    /\ ~policyOK[r]
    /\ CAS(r, "PENDING", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

Admit(r) ==
    /\ state[r] = "PENDING"
    /\ policyOK[r]
    /\ r \notin admitted
    /\ Cardinality(admitted) < RateLimit
    /\ admitted' = admitted \cup {r}
    /\ UNCHANGED <<runVars, policyOK, needsApproval, approved, fence, histVars, compVars>>

RateLimited(r) ==
    /\ policyOK[r]
    /\ r \notin admitted
    /\ Cardinality(admitted) >= RateLimit
    /\ CAS(r, "PENDING", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

RequestApproval(r) ==
    /\ r \in admitted
    /\ needsApproval[r]
    /\ ~approved[r]
    /\ \/ CAS(r, "PENDING", "AWAITING_APPROVAL")
       \/ CAS(r, "RETRYABLE_CONFLICT", "AWAITING_APPROVAL")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

Approve(r) ==
    /\ state[r] = "AWAITING_APPROVAL"
    /\ ~approved[r]
    /\ approved' = [approved EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<runVars, policyOK, needsApproval, admitted, fence, histVars, compVars>>

RejectApproval(r) ==
    /\ ~approved[r]
    /\ CAS(r, "AWAITING_APPROVAL", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

FenceConflict(r) ==
    /\ r \in admitted
    /\ fence \notin {None, r}
    /\ CAS(r, "PENDING", "RETRYABLE_CONFLICT")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

ConflictAbandon(r) ==
    /\ CAS(r, "RETRYABLE_CONFLICT", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

-----------------------------------------------------------------------------
(* Dispatch lease: CAS out of a claimable state with generation bump *)

Claim(w, r) ==
    /\ state[r] \in ClaimableStates
    /\ PassedGates(r)
    /\ fence \in {None, r}
    /\ gen[r] < MaxGen
    /\ CAS(r, state[r], "DISPATCHED")
    /\ gen' = [gen EXCEPT ![r] = gen[r] + 1]
    /\ owner' = [owner EXCEPT ![r] = w]
    /\ held' = [held EXCEPT ![w][r] = gen[r] + 1]
    /\ outcome' = [outcome EXCEPT ![r] = "none"]
    /\ fence' = r
    /\ everDispatched' = [everDispatched EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<sent, inflight, applied, retries, policyOK, needsApproval,
                   approved, admitted, compVars>>

\* The gateway sends the effect only while holding the CURRENT generation.
Send(w, r) ==
    /\ state[r] = "DISPATCHED"
    /\ owner[r] = w
    /\ held[w][r] = gen[r]
    /\ sent[r] < gen[r]
    /\ inflight[r] = 0
    /\ sent' = [sent EXCEPT ![r] = gen[r]]
    /\ inflight' = [inflight EXCEPT ![r] = gen[r]]
    /\ UNCHANGED <<state, gen, owner, held, outcome, applied, retries,
                   gateVars, histVars, compVars>>

Deliver(r) ==
    /\ inflight[r] > 0
    /\ applied' = [applied EXCEPT ![r] = applied[r] + 1]
    /\ inflight' = [inflight EXCEPT ![r] = 0]
    /\ outcome' = [outcome EXCEPT ![r] = "applied"]
    /\ UNCHANGED <<state, gen, owner, held, sent, retries, gateVars, histVars, compVars>>

Reject(r) ==
    /\ inflight[r] > 0
    /\ inflight' = [inflight EXCEPT ![r] = 0]
    /\ outcome' = [outcome EXCEPT ![r] = "rejected"]
    /\ UNCHANGED <<state, gen, owner, held, sent, applied, retries, gateVars, histVars, compVars>>

Lose(r) ==
    /\ inflight[r] > 0
    /\ inflight' = [inflight EXCEPT ![r] = 0]
    /\ outcome' = [outcome EXCEPT ![r] = "lost"]
    /\ UNCHANGED <<state, gen, owner, held, sent, applied, retries, gateVars, histVars, compVars>>

\* Outcome recording is fenced on (owner, generation): CompleteDispatchedRun.
Fenced(w, r) ==
    /\ state[r] = "DISPATCHED"
    /\ owner[r] = w
    /\ held[w][r] = gen[r]
    /\ sent[r] = gen[r]
    /\ inflight[r] = 0

ReportSuccess(w, r) ==
    /\ Fenced(w, r)
    /\ outcome[r] = "applied"
    /\ \/ CAS(r, "DISPATCHED", "REPORTED_SUCCESS")
       \/ CAS(r, "DISPATCHED", "VERIFIED")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, applied, retries,
                   policyOK, needsApproval, approved, admitted, everDispatched, compVars>>

ReportFailure(w, r) ==
    /\ Fenced(w, r)
    /\ outcome[r] = "rejected"
    /\ CAS(r, "DISPATCHED", "FAILED")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, applied, retries,
                   policyOK, needsApproval, approved, admitted, everDispatched, compVars>>

\* Timeout, transport error, 5xx, unparsable reply: any outcome may be UNCERTAIN.
\* The resource fence stays held until reconciliation.
ReportUncertain(w, r) ==
    /\ Fenced(w, r)
    /\ CAS(r, "DISPATCHED", "UNCERTAIN")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

\* Crash recovery: an expired lease moves DISPATCHED -> UNCERTAIN (A1: nothing in flight).
\* The crashed worker keeps its stale `held` generation (a zombie) but every later
\* CAS it attempts is fenced out because gen[r] or state[r] has moved on.
LeaseExpire(r) ==
    /\ inflight[r] = 0
    /\ CAS(r, "DISPATCHED", "UNCERTAIN")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, applied, retries,
                   gateVars, everDispatched, compVars>>

-----------------------------------------------------------------------------
(* Reconciliation: authoritative probe or human disposition *)

ProbeCommitted(r) ==
    /\ applied[r] > 0
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   policyOK, needsApproval, approved, admitted, everDispatched, compVars>>

\* CONFIRMED_ABSENT permits at most MaxRetries controlled retries, each with a
\* fresh generation, after re-checking every admission gate.
ProbeAbsentRetry(w, r) ==
    /\ applied[r] = 0
    /\ inflight[r] = 0
    /\ retries[r] < MaxRetries
    /\ PassedGates(r)
    /\ fence \in {None, r}
    /\ gen[r] < MaxGen
    /\ CAS(r, "UNCERTAIN", "DISPATCHED")
    /\ gen' = [gen EXCEPT ![r] = gen[r] + 1]
    /\ owner' = [owner EXCEPT ![r] = w]
    /\ held' = [held EXCEPT ![w][r] = gen[r] + 1]
    /\ outcome' = [outcome EXCEPT ![r] = "none"]
    /\ retries' = [retries EXCEPT ![r] = retries[r] + 1]
    /\ fence' = r
    /\ everDispatched' = [everDispatched EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<sent, inflight, applied, policyOK, needsApproval, approved,
                   admitted, compVars>>

ProbeAbsentDispose(r) ==
    /\ applied[r] = 0
    /\ inflight[r] = 0
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   policyOK, needsApproval, approved, admitted, everDispatched, compVars>>

HumanReconcile(r) ==
    /\ inflight[r] = 0
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, applied, retries,
                   policyOK, needsApproval, approved, admitted, everDispatched, compVars>>

-----------------------------------------------------------------------------
(* Compensation (Dependency-Closed Compensation, internal/tx) *)

CompStep(r, from, to) ==
    /\ comp[r] = from
    /\ <<from, to>> \in CompTransitions
    /\ comp' = [comp EXCEPT ![r] = to]

BeginComp(r) ==
    /\ state[r] \in SucceededStates
    /\ CompStep(r, "NONE", "COMPENSATING")
    /\ compSent' = [compSent EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, compInflight, compApplied>>

CompSend(r) ==
    /\ comp[r] = "COMPENSATING"
    /\ ~compSent[r]
    /\ ~compInflight[r]
    /\ compSent' = [compSent EXCEPT ![r] = TRUE]
    /\ compInflight' = [compInflight EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<runVars, gateVars, histVars, comp, compApplied>>

CompDeliver(r) ==
    /\ compInflight[r]
    /\ compApplied' = [compApplied EXCEPT ![r] = compApplied[r] + 1]
    /\ compInflight' = [compInflight EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, comp, compSent>>

CompLose(r) ==
    /\ compInflight[r]
    /\ compInflight' = [compInflight EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, comp, compSent, compApplied>>

CompAck(r) ==
    /\ compSent[r]
    /\ ~compInflight[r]
    /\ compApplied[r] > 0
    /\ CompStep(r, "COMPENSATING", "COMPENSATED")
    /\ UNCHANGED <<runVars, gateVars, histVars, compSent, compInflight, compApplied>>

CompTimeout(r) ==
    /\ compSent[r]
    /\ ~compInflight[r]
    /\ CompStep(r, "COMPENSATING", "COMPENSATION_UNCERTAIN")
    /\ UNCHANGED <<runVars, gateVars, histVars, compSent, compInflight, compApplied>>

\* Only an authoritative reconciliation of the prior attempt may re-arm a send
\* (EngineCompensator refuses to rotate keys while an attempt is UNCERTAIN).
CompReconcile(r) ==
    /\ ~compInflight[r]
    /\ \/ /\ compApplied[r] > 0
          /\ CompStep(r, "COMPENSATION_UNCERTAIN", "COMPENSATED")
          /\ UNCHANGED compSent
       \/ /\ compApplied[r] = 0
          /\ CompStep(r, "COMPENSATION_UNCERTAIN", "COMPENSATING")
          /\ compSent' = [compSent EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, compInflight, compApplied>>

-----------------------------------------------------------------------------
Next ==
    \/ \E r \in Runs :
          \/ PolicyDeny(r) \/ Admit(r) \/ RateLimited(r)
          \/ RequestApproval(r) \/ Approve(r) \/ RejectApproval(r)
          \/ FenceConflict(r) \/ ConflictAbandon(r)
          \/ Deliver(r) \/ Reject(r) \/ Lose(r) \/ LeaseExpire(r)
          \/ ProbeCommitted(r) \/ ProbeAbsentDispose(r) \/ HumanReconcile(r)
          \/ BeginComp(r) \/ CompSend(r) \/ CompDeliver(r) \/ CompLose(r)
          \/ CompAck(r) \/ CompTimeout(r) \/ CompReconcile(r)
    \/ \E w \in Workers, r \in Runs :
          \/ Claim(w, r) \/ Send(w, r)
          \/ ReportSuccess(w, r) \/ ReportFailure(w, r) \/ ReportUncertain(w, r)
          \/ ProbeAbsentRetry(w, r)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety invariants *)

\* The external target applies each Run's effect at most once.
NoDoubleExecution == \A r \in Runs : applied[r] <= 1

\* Nothing is ever dispatched without passing policy, rate-limit admission and
\* (when required) explicit approval.
NoPolicyBypass ==
    \A r \in Runs : everDispatched[r] => PassedGates(r)

\* A compensating (inverse) effect is never replayed while a prior attempt is
\* unreconciled: the target applies each compensation at most once.
NoUnreconciledCompensationReplay == \A r \in Runs : compApplied[r] <= 1

\* Lease generations identify a unique holder; a worker never believes it holds
\* a generation newer than the store's; the recorded owner holds the current one.
MonotonicLeaseOwnership ==
    /\ \A r \in Runs, w \in Workers : held[w][r] <= gen[r]
    /\ \A r \in Runs : owner[r] # None => held[owner[r]][r] = gen[r]
    /\ \A r \in Runs, w1, w2 \in Workers :
          (w1 # w2 /\ held[w1][r] > 0) => held[w1][r] # held[w2][r]
    /\ \A r \in Runs : state[r] = "DISPATCHED" => owner[r] # None

\* Once a Run reaches a terminal state it never leaves it.
TerminalImmutability ==
    \A r \in Runs : firstTerminal[r] # "NONE" => state[r] = firstTerminal[r]

\* The rate limiter never admits more runs than its window allows.
RateLimitAdmission == Cardinality(admitted) <= RateLimit

\* Bounded controlled retry.
BoundedRetry == \A r \in Runs : retries[r] <= MaxRetries

SafetyInvariant ==
    /\ TypeOK
    /\ NoDoubleExecution
    /\ NoPolicyBypass
    /\ NoUnreconciledCompensationReplay
    /\ MonotonicLeaseOwnership
    /\ TerminalImmutability
    /\ RateLimitAdmission
    /\ BoundedRetry

(* Temporal (action) properties *)

LeaseMonotonic == [][\A r \in Runs : gen'[r] >= gen[r]]_vars

OnlyLegalTransitions ==
    [][\A r \in Runs : state'[r] # state[r] => <<state[r], state'[r]>> \in LegalTransitions]_vars

TerminalStutters ==
    [][\A r \in Runs : state[r] \in TerminalStates => state'[r] = state[r]]_vars

=============================================================================
