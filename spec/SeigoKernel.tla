---------------------------- MODULE SeigoKernel ----------------------------
(***************************************************************************)
(* Formal model of the Seigo effect kernel (RFC-001).                      *)
(*                                                                         *)
(* The model covers one durable Run per idempotency key, the binding of    *)
(* saga steps to successful Runs, and the compensation lifecycle of each   *)
(* bound step.  Steps stands for the steps of all sagas.  It abstracts the *)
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
(* the target actually applied Run r's effect, and `compApplied[s]` for    *)
(* the inverse (compensating) effect of the Run that backs step s.         *)
(*                                                                         *)
(* Delivery is DELAYED, not instantly lost (Round 5): when the gateway     *)
(* gives up on a request (timeout, transport error), the bytes may still   *)
(* be in the network or a target-side queue (`late[r]`) and may be         *)
(* applied later (LateDeliver).  The same holds for the request of a       *)
(* compensation (`compLate[s]`): an undo that seemed lost can still land.  *)
(*                                                                         *)
(* Probes are not perfect.  A probe can say nothing (ProbeInconclusive),   *)
(* and it can read a target that does not show an effect yet (`lag[r]`),   *)
(* and then says "absent" about an effect that happened.  So an absent     *)
(* verdict counts only when nothing can still land or appear (Quiet).      *)
(*                                                                         *)
(* An error of a target says that the call failed, and not that it changed  *)
(* nothing (Reject).  Only a target that its operator declared atomic      *)
(* (AtomicRuns, atomic_errors in seigo.yaml) is taken at its word, and     *)
(* then the run is FAILED.  Every other error leaves it UNCERTAIN.         *)
(*                                                                         *)
(* A target that dedupes (DedupeRuns) forgets a key after a time           *)
(* (KeyExpires).  A run is sent again without that a probe is trusted      *)
(* only while the target remembers the key (`keyLive[r]`).                 *)
(*                                                                         *)
(* Timeouts are liveness signals, never proofs.  A run that waits for an   *)
(* approval fails at its total deadline (ApprovalDeadlineExpire), because  *)
(* nothing was sent for it.                                                *)
(*                                                                         *)
(* Clocks and pauses: a lease ends by the clock of the database, and it    *)
(* can end at any time (LeaseRunsOut).  That covers a worker whose clock   *)
(* is slow, one whose process stands still, one that sends no heartbeat,   *)
(* and one whose renewals do not arrive.  It does not have to notice.  Its *)
(* request can be in flight when somebody ends the claim (LeaseExpire):    *)
(* the run becomes UNCERTAIN, the worker is fenced out, and the request    *)
(* can still land, which Quiescent counts.  No assumption says that a      *)
(* lease outlives its request.  A claim that was never used sent nothing   *)
(* (ClaimUnused).  A success that the worker gets too late still settles   *)
(* the run, if nobody claimed it again (LateSuccess).                      *)
(*                                                                         *)
(* A worker can stand still between the use of its claim and the first     *)
(* byte.  `inflight` begins with the use, so such a request is in flight,  *)
(* and A2 has to cover the pause as well.  See RFC-002 for the targets     *)
(* that must check the fencing token or the Idempotency-Key themselves.    *)
(*                                                                         *)
(* Assumption A2 (bounded lag): the time that Seigo waits before it trusts *)
(* an absent verdict (config.AbsentRetryQuiescenceCheck: dispatch timeout  *)
(* plus grace) is longer than a late request, the pause of its worker and  *)
(* the lag of the target's reads together.  The time is counted from the   *)
(* attempt timeout, never from the heartbeat timeout.                      *)
(*                                                                         *)
(* Assumption A3 (retention): a target remembers a key longer than a retry *)
(* needs from its claim to its landing.  Seigo retries only within half of *)
(* the declared retention (config.IdempotentRetryWindow).                  *)
(*                                                                         *)
(* Intents: a caller wants an effect (Intents) and gets a run for it       *)
(* (runOf).  It names the intent with a key of its own, or Seigo derives   *)
(* the key from the call (Derived).  Equal calls then look the same,       *)
(* whether a caller asks again or another intent wants a second effect.    *)
(* So a derived key holds for a time only (ScopeEnds), and an equal call   *)
(* within that time is told that it is a duplicate, and never gets the     *)
(* answer of the other call as its own (NoSilentReplay).  With Intents =   *)
(* {} every run is wanted from the beginning, and nothing here changes.    *)
(*                                                                         *)
(* VERIFIED is the "CONFIRMED" state: the target reported success and an   *)
(* independent check confirmed it.                                         *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS
    Runs,        \* set of run identifiers (one idempotency key each)
    Workers,     \* gateway workers / processes that can claim dispatch leases
    MaxRetries,  \* bound on probe-confirmed-absent controlled retries
    RateLimit,   \* max runs admitted in the (single, modelled) rate window
    MaxGen,      \* bound on lease generations (keeps the state space finite)
    Steps,       \* saga steps, of all sagas together
    DedupeRuns,  \* runs whose target dedupes on Idempotency-Key (RFC-002)
    AtomicRuns,  \* runs whose target changes nothing when it answers with an error
    Intents,     \* what callers want: each of them one effect
    Derived,     \* intents without a key of their own, whose calls are all equal
    Callbacks,   \* runs whose caller asked for a callback
    None         \* model value: "no worker" / "no resource holder"

ASSUME DedupeRuns \subseteq Runs /\ Callbacks \subseteq Runs /\ AtomicRuns \subseteq Runs
ASSUME Derived \subseteq Intents

RunStates == {"PENDING", "RETRYABLE_CONFLICT", "AWAITING_APPROVAL",
              "DISPATCHED", "UNCERTAIN", "REPORTED_SUCCESS", "VERIFIED",
              "FAILED", "RECONCILED"}

TerminalStates  == {"REPORTED_SUCCESS", "VERIFIED", "FAILED", "RECONCILED"}
ClaimableStates == {"PENDING", "RETRYABLE_CONFLICT", "AWAITING_APPROVAL"}
CompStates      == {"NONE", "COMPENSATING", "COMPENSATION_UNCERTAIN", "COMPENSATED"}
Outcomes        == {"none", "applied", "rejected", "lost"}
\* Reconciliation disposition of a RECONCILED run (Round 5): only
\* CONFIRMED_PRESENT (store: "succeeded") counts as a successful effect.
Dispositions    == {"NONE", "CONFIRMED_PRESENT", "CONFIRMED_ABSENT"}
\* heard: the receiver has it, but its answer was lost, so it is sent again.
\* moved: sending it changed more than the outbox.  No step may lead there.
CallbackStates  == {"none", "queued", "heard", "answered", "moved"}
Told            == {"nothing", "answer", "duplicate"}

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
    late,           \* late[r]: generation of a request the gateway gave up on that may still land (0 = none)
    applied,        \* applied[r]: times the external target applied r's effect
    disposition,    \* disposition[r] \in Dispositions (set by reconciliation)
    retries,        \* retries[r]: controlled retries of an UNCERTAIN run
    lag,            \* lag[r]: the effect happened, but a probe does not see it yet
    keyLive,        \* keyLive[r]: a deduping target still remembers r's key
    over,           \* over[r]: the lease of the current claim is over by the clock of the database
    policyOK,       \* policyOK[r]: static policy decision (deny_if etc.)
    needsApproval,  \* needsApproval[r]: static approval requirement
    approved,       \* approved[r]: an operator approved r
    admitted,       \* runs admitted by the rate limiter
    fence,          \* resource fence holder (resource-keyed concurrency), or None
    everDispatched, \* history: r was ever claimed for dispatch
    gatedGen,       \* history: highest generation whose claim evaluated ALL gates at claim time
    firstTerminal,  \* history: first terminal state reached by r ("NONE" if none)
    callback,       \* callback[r]: the outbox row of the last change that r's caller waits for
    stepRun,        \* stepRun[s]: the Run that a committed step s cites, or None
    comp,           \* comp[s] \in CompStates
    compSent,       \* the current compensation attempt has been sent
    compInflight,   \* a compensation request is in flight
    compLate,       \* the gateway gave up on a compensation request that may still land
    compApplied,    \* times the target applied s's compensating effect
    runOf,          \* runOf[i]: the run that the call of intent i led to, or None
    opened,         \* the intents whose call made a new run
    current,        \* the run that the derived key leads to now, or None
    told            \* told[i] \in Told: what the caller of i was told about its effect

runVars  == <<state, gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over>>
gateVars == <<policyOK, needsApproval, approved, admitted, fence>>
histVars == <<everDispatched, gatedGen, firstTerminal, callback>>
compVars == <<stepRun, comp, compSent, compInflight, compLate, compApplied>>
intentVars == <<runOf, opened, current, told>>
vars     == <<runVars, gateVars, histVars, compVars, intentVars>>

-----------------------------------------------------------------------------
(* Helpers *)

\* The only way state may change: a CAS that is also a legal transition.
\* firstTerminal records the first terminal state for TerminalImmutability.
\* A change that ends a wait puts the callback into the outbox in the same step,
\* as does every later one (the trigger of store migration v22).
CAS(r, from, to) ==
    /\ state[r] = from
    /\ <<from, to>> \in LegalTransitions
    /\ state' = [state EXCEPT ![r] = to]
    /\ firstTerminal' = IF to \in TerminalStates /\ firstTerminal[r] = "NONE"
                           THEN [firstTerminal EXCEPT ![r] = to]
                           ELSE firstTerminal
    /\ callback' = IF r \in Callbacks /\ (from \in {"AWAITING_APPROVAL", "UNCERTAIN"} \/ callback[r] # "none")
                      THEN [callback EXCEPT ![r] = "queued"]
                      ELSE callback

PassedGates(r) ==
    /\ policyOK[r]
    /\ r \in admitted
    /\ needsApproval[r] => approved[r]

\* Somebody asked for r.
Wanted(r) == Intents = {} \/ \E i \in Intents : runOf[i] = r

\* A successful effect: reported/verified, or reconciled as CONFIRMED_PRESENT.
\* RECONCILED alone is NOT success (Round 5: TLC found compensation of an
\* effect that never happened when RECONCILED counted as succeeded).
Succeeded(r) ==
    \/ state[r] \in {"REPORTED_SUCCESS", "VERIFIED"}
    \/ state[r] = "RECONCILED" /\ disposition[r] = "CONFIRMED_PRESENT"

\* No request of r can still land: nothing in flight, nothing late.
Quiescent(r) == inflight[r] = 0 /\ late[r] = 0

\* What a probe that answers sees.
Shown(r) == applied[r] > 0 /\ ~lag[r]

\* Nothing of r can still land, or appear after it landed (A2).
Quiet(r) == Quiescent(r) /\ ~lag[r]

\* Applying an effect at the target.  A deduping target applies a key at most
\* once, for as long as it remembers the key.
Duplicate(r) == r \in DedupeRuns /\ keyLive[r] /\ applied[r] > 0
Apply(r) == IF Duplicate(r) THEN applied[r] ELSE applied[r] + 1
Land(r) ==
    /\ applied' = [applied EXCEPT ![r] = Apply(r)]
    /\ lag' = [lag EXCEPT ![r] = @ \/ ~Duplicate(r)]

-----------------------------------------------------------------------------
TypeOK ==
    /\ state \in [Runs -> RunStates]
    /\ gen \in [Runs -> 0..MaxGen]
    /\ owner \in [Runs -> Workers \cup {None}]
    /\ held \in [Workers -> [Runs -> 0..MaxGen]]
    /\ sent \in [Runs -> 0..MaxGen]
    /\ inflight \in [Runs -> 0..MaxGen]
    /\ outcome \in [Runs -> Outcomes]
    /\ late \in [Runs -> 0..MaxGen]
    /\ applied \in [Runs -> Nat]
    /\ disposition \in [Runs -> Dispositions]
    /\ retries \in [Runs -> 0..MaxRetries]
    /\ lag \in [Runs -> BOOLEAN]
    /\ keyLive \in [Runs -> BOOLEAN]
    /\ over \in [Runs -> BOOLEAN]
    /\ policyOK \in [Runs -> BOOLEAN]
    /\ needsApproval \in [Runs -> BOOLEAN]
    /\ approved \in [Runs -> BOOLEAN]
    /\ admitted \subseteq Runs
    /\ fence \in Runs \cup {None}
    /\ everDispatched \in [Runs -> BOOLEAN]
    /\ gatedGen \in [Runs -> 0..MaxGen]
    /\ firstTerminal \in [Runs -> TerminalStates \cup {"NONE"}]
    /\ callback \in [Runs -> CallbackStates]
    /\ stepRun \in [Steps -> Runs \cup {None}]
    /\ comp \in [Steps -> CompStates]
    /\ compSent \in [Steps -> BOOLEAN]
    /\ compInflight \in [Steps -> BOOLEAN]
    /\ compLate \in [Steps -> BOOLEAN]
    /\ compApplied \in [Steps -> Nat]
    /\ runOf \in [Intents -> Runs \cup {None}]
    /\ opened \subseteq Intents
    /\ current \in Runs \cup {None}
    /\ told \in [Intents -> Told]

Init ==
    /\ state = [r \in Runs |-> "PENDING"]
    /\ gen = [r \in Runs |-> 0]
    /\ owner = [r \in Runs |-> None]
    /\ held = [w \in Workers |-> [r \in Runs |-> 0]]
    /\ sent = [r \in Runs |-> 0]
    /\ inflight = [r \in Runs |-> 0]
    /\ outcome = [r \in Runs |-> "none"]
    /\ late = [r \in Runs |-> 0]
    /\ applied = [r \in Runs |-> 0]
    /\ disposition = [r \in Runs |-> "NONE"]
    /\ retries = [r \in Runs |-> 0]
    /\ lag = [r \in Runs |-> FALSE]
    /\ keyLive = [r \in Runs |-> TRUE]
    /\ over = [r \in Runs |-> FALSE]
    /\ policyOK \in [Runs -> BOOLEAN]
    /\ needsApproval \in [Runs -> BOOLEAN]
    /\ approved = [r \in Runs |-> FALSE]
    /\ admitted = {}
    /\ fence = None
    /\ everDispatched = [r \in Runs |-> FALSE]
    /\ gatedGen = [r \in Runs |-> 0]
    /\ firstTerminal = [r \in Runs |-> "NONE"]
    /\ callback = [r \in Runs |-> "none"]
    /\ stepRun = [s \in Steps |-> None]
    /\ comp = [s \in Steps |-> "NONE"]
    /\ compSent = [s \in Steps |-> FALSE]
    /\ compInflight = [s \in Steps |-> FALSE]
    /\ compLate = [s \in Steps |-> FALSE]
    /\ compApplied = [s \in Steps |-> 0]
    /\ runOf = [i \in Intents |-> None]
    /\ opened = {}
    /\ current = None
    /\ told = [i \in Intents |-> "nothing"]

-----------------------------------------------------------------------------
(* Admission: policy, rate limit, approval, resource fence *)

PolicyDeny(r) ==
    /\ Wanted(r)
    /\ ~policyOK[r]
    /\ CAS(r, "PENDING", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

Admit(r) ==
    /\ Wanted(r)
    /\ state[r] = "PENDING"
    /\ policyOK[r]
    /\ r \notin admitted
    /\ Cardinality(admitted) < RateLimit
    /\ admitted' = admitted \cup {r}
    /\ UNCHANGED <<runVars, policyOK, needsApproval, approved, fence, histVars, compVars>>

RateLimited(r) ==
    /\ Wanted(r)
    /\ policyOK[r]
    /\ r \notin admitted
    /\ Cardinality(admitted) >= RateLimit
    /\ CAS(r, "PENDING", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

RequestApproval(r) ==
    /\ r \in admitted
    /\ needsApproval[r]
    /\ ~approved[r]
    /\ \/ CAS(r, "PENDING", "AWAITING_APPROVAL")
       \/ CAS(r, "RETRYABLE_CONFLICT", "AWAITING_APPROVAL")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

\* Policy is re-evaluated at every dispatch, and it may change between
\* admission and dispatch (an operator tightens deny_if, a circuit breaker
\* trips).  PolicyRevoke models that change (Round 5 B1-H3).
PolicyRevoke(r) ==
    /\ policyOK[r]
    /\ state[r] \notin TerminalStates  \* nobody reads it afterwards
    /\ policyOK' = [policyOK EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<runVars, needsApproval, approved, admitted, fence, histVars, compVars>>

\* Approval-time policy re-evaluation (Round 5 B1-C1): an approved run whose
\* policy no longer passes is FAILED instead of dispatched.
ApprovalDispatchDenied(r) ==
    /\ approved[r]
    /\ ~policyOK[r]
    /\ CAS(r, "AWAITING_APPROVAL", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

Approve(r) ==
    /\ state[r] = "AWAITING_APPROVAL"
    /\ ~approved[r]
    /\ approved' = [approved EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<runVars, policyOK, needsApproval, admitted, fence, histVars, compVars>>

RejectApproval(r) ==
    /\ ~approved[r]
    /\ CAS(r, "AWAITING_APPROVAL", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

\* The total deadline passes while the run waits, approved or not.  A claim that
\* came first wins, because both are a CAS out of AWAITING_APPROVAL.
ApprovalDeadlineExpire(r) ==
    /\ CAS(r, "AWAITING_APPROVAL", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

FenceConflict(r) ==
    /\ r \in admitted
    /\ fence \notin {None, r}
    /\ CAS(r, "PENDING", "RETRYABLE_CONFLICT")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

ConflictAbandon(r) ==
    /\ CAS(r, "RETRYABLE_CONFLICT", "FAILED")
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, everDispatched, gatedGen, compVars>>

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
    /\ gatedGen' = [gatedGen EXCEPT ![r] = gen[r] + 1]
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<sent, inflight, late, applied, disposition, retries, lag, keyLive, policyOK, needsApproval,
                   approved, admitted, compVars>>

\* The lease runs out.  It can do so at any time, whatever the worker does and
\* believes: its process stands still, its clock is slow, or the database did not get
\* its renewals.  Nobody has to notice.
LeaseRunsOut(r) ==
    /\ state[r] = "DISPATCHED"
    /\ ~over[r]
    /\ over' = [over EXCEPT ![r] = TRUE]
    /\ UNCHANGED <<state, gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive,
                   gateVars, histVars, compVars>>

\* The gateway sends the effect only while holding the CURRENT generation, and only
\* while its lease lasts by the clock of the database.
Send(w, r) ==
    /\ state[r] = "DISPATCHED"
    /\ owner[r] = w
    /\ held[w][r] = gen[r]
    /\ ~over[r]                  \* read in the database, in the transaction that uses the claim
    /\ sent[r] < gen[r]
    /\ inflight[r] = 0
    /\ sent' = [sent EXCEPT ![r] = gen[r]]
    /\ inflight' = [inflight EXCEPT ![r] = gen[r]]
    /\ UNCHANGED <<state, gen, owner, held, outcome, late, applied, disposition, retries, lag, keyLive, over,
                   gateVars, histVars, compVars>>

Deliver(r) ==
    /\ inflight[r] > 0
    /\ Land(r)
    /\ inflight' = [inflight EXCEPT ![r] = 0]
    /\ outcome' = [outcome EXCEPT ![r] = "applied"]
    /\ UNCHANGED <<state, gen, owner, held, sent, late, disposition, retries, keyLive, over, gateVars, histVars, compVars>>

\* The target answers with an error.  It may have done the effect all the same, or a
\* part of it, unless it is declared atomic.
Reject(r) ==
    /\ inflight[r] > 0
    /\ \/ UNCHANGED <<applied, lag>>
       \/ r \notin AtomicRuns /\ Land(r)
    /\ inflight' = [inflight EXCEPT ![r] = 0]
    /\ outcome' = [outcome EXCEPT ![r] = "rejected"]
    /\ UNCHANGED <<state, gen, owner, held, sent, late, disposition, retries, keyLive, over, gateVars, histVars, compVars>>

\* The gateway stops waiting (timeout / transport error / lost response), but
\* the request is NOT gone: it becomes `late` and may still be applied.
Timeout(r) ==
    /\ inflight[r] > 0
    /\ late' = [late EXCEPT ![r] = inflight[r]]
    /\ inflight' = [inflight EXCEPT ![r] = 0]
    /\ outcome' = [outcome EXCEPT ![r] = "lost"]
    /\ UNCHANGED <<state, gen, owner, held, sent, applied, disposition, retries, lag, keyLive, over, gateVars, histVars, compVars>>

\* A late request lands at the target, whatever Seigo has concluded meanwhile.
LateDeliver(r) ==
    /\ late[r] > 0
    /\ Land(r)
    /\ late' = [late EXCEPT ![r] = 0]
    /\ UNCHANGED <<state, gen, owner, held, sent, inflight, outcome, disposition, retries, keyLive, over, gateVars, histVars, compVars>>

\* The delivery bound elapses: the late request was really lost.
LateDrop(r) ==
    /\ late[r] > 0
    /\ late' = [late EXCEPT ![r] = 0]
    /\ UNCHANGED <<state, gen, owner, held, sent, inflight, outcome, applied, disposition, retries, lag, keyLive, over, gateVars, histVars, compVars>>

\* The target shows the effect to whoever asks.
ShowEffect(r) ==
    /\ lag[r]
    /\ lag' = [lag EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<state, gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, keyLive, over,
                   gateVars, histVars, compVars>>

\* A deduping target forgets the key.  By A3 no request that was sent while it
\* knew the key is still on its way.  It matters only for a run that may be
\* sent again.
KeyExpires(r) ==
    /\ r \in DedupeRuns
    /\ keyLive[r]
    /\ state[r] = "UNCERTAIN"
    /\ Quiescent(r)
    /\ keyLive' = [keyLive EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<state, gen, owner, held, sent, inflight, outcome, late, applied, disposition, retries, lag, over,
                   gateVars, histVars, compVars>>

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
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

\* An error ends the run only if it says that nothing happened.  It speaks of this
\* attempt.  A run that is sent again without that a probe looked (DedupeRuns) may
\* have had its effect before.
ReportFailure(w, r) ==
    /\ Fenced(w, r)
    /\ outcome[r] = "rejected"
    /\ r \in AtomicRuns                      \* atomic_errors
    /\ gen[r] = 1 \/ r \notin DedupeRuns     \* nobody asked about the attempt before
    /\ CAS(r, "DISPATCHED", "FAILED")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

\* Timeout, transport error, 5xx, unparsable reply, an error that is not atomic: any outcome may be UNCERTAIN.
\* The resource fence stays held until reconciliation.
ReportUncertain(w, r) ==
    /\ Fenced(w, r)
    /\ CAS(r, "DISPATCHED", "UNCERTAIN")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive,
                   gateVars, everDispatched, gatedGen, compVars>>

\* Recovery: the lease of a claim that was used is over.  The request can be in
\* flight still.  It stays there: it can land, and the worker can get the answer, but
\* Fenced keeps it from recording it as the holder.  A worker that crashed, or stood
\* still, keeps its stale `held` generation (a zombie), and every later CAS that it
\* attempts is fenced out because gen[r] or state[r] has moved on.
LeaseExpire(r) ==
    /\ over[r]
    /\ sent[r] = gen[r]
    /\ CAS(r, "DISPATCHED", "UNCERTAIN")
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive,
                   gateVars, everDispatched, gatedGen, compVars>>

\* Recovery: the lease is over and the claim was never used, so nothing was sent
\* under this generation.  The first one ends as FAILED, like a call that the last
\* gate refused.  A later one says nothing about the generations before it.
ClaimUnused(r) ==
    /\ over[r]
    /\ sent[r] < gen[r]         \* read in the same transaction
    /\ IF gen[r] = 1
          THEN /\ CAS(r, "DISPATCHED", "FAILED")
               /\ fence' = IF fence = r THEN None ELSE fence
          ELSE /\ CAS(r, "DISPATCHED", "UNCERTAIN")
               /\ UNCHANGED fence
    /\ owner' = [owner EXCEPT ![r] = None]
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<gen, held, sent, inflight, outcome, late, applied, disposition, retries, lag, keyLive,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

\* The worker gets a success after its claim had ended.  The run waits for somebody
\* who knows the outcome of this generation, and the worker does.  Once the run was
\* claimed again, gen[r] has moved on.
LateSuccess(w, r) ==
    /\ held[w][r] = gen[r]
    /\ sent[r] = gen[r]
    /\ inflight[r] = 0
    /\ outcome[r] = "applied"   \* what the target answered
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ disposition' = [disposition EXCEPT ![r] = "CONFIRMED_PRESENT"]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, retries, lag, keyLive, over,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

-----------------------------------------------------------------------------
(* Reconciliation: probe or human disposition *)

\* The target did not answer, or its answer says nothing: the run stays as it is.
ProbeInconclusive(r) ==
    /\ state[r] = "UNCERTAIN"
    /\ UNCHANGED vars

ProbeCommitted(r) ==
    /\ Shown(r)
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ disposition' = [disposition EXCEPT ![r] = "CONFIRMED_PRESENT"]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, retries, lag, keyLive, over,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

\* An UNCERTAIN run may be sent again at most MaxRetries times, each with a fresh
\* generation, after re-checking every admission gate (policy is re-evaluated
\* now, B1-H3).  Either the target dedupes and still knows the key, and then
\* nobody has to ask it (config.ProbeFreeRetryAllowed).  Or a probe said that
\* the effect is absent, once nothing could still land or appear (B1-H2).
MayRepeat(r) ==
    IF r \in DedupeRuns THEN keyLive[r] ELSE ~Shown(r) /\ Quiet(r)

RetryUncertain(w, r) ==
    /\ MayRepeat(r)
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
    /\ gatedGen' = [gatedGen EXCEPT ![r] = gen[r] + 1]
    /\ over' = [over EXCEPT ![r] = FALSE]
    /\ UNCHANGED <<sent, inflight, late, applied, disposition, lag, keyLive, policyOK, needsApproval, approved,
                   admitted, compVars>>

ProbeAbsentDispose(r) ==
    /\ ~Shown(r)
    /\ Quiet(r)
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ disposition' = [disposition EXCEPT ![r] = "CONFIRMED_ABSENT"]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, retries, lag, keyLive, over,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

\* An operator inspects the target (once it is quiet) and records what it saw.
HumanReconcile(r) ==
    /\ Quiet(r)
    /\ CAS(r, "UNCERTAIN", "RECONCILED")
    /\ disposition' = [disposition EXCEPT ![r] =
                          IF Shown(r) THEN "CONFIRMED_PRESENT" ELSE "CONFIRMED_ABSENT"]
    /\ fence' = IF fence = r THEN None ELSE fence
    /\ UNCHANGED <<gen, owner, held, sent, inflight, outcome, late, applied, retries, lag, keyLive, over,
                   policyOK, needsApproval, approved, admitted, everDispatched, gatedGen, compVars>>

-----------------------------------------------------------------------------
(* Saga steps and compensation (Dependency-Closed Compensation, internal/tx) *)

\* CommitStep: a step commits by citing the Run that performed its effect.
\* One effect backs at most one step, over all sagas (the durable binding
\* saga_run_binding).  A Run that backed two steps would be undone twice.
BindStep(s, r) ==
    /\ stepRun[s] = None
    /\ Succeeded(r)
    /\ \A other \in Steps : stepRun[other] # r
    /\ stepRun' = [stepRun EXCEPT ![s] = r]
    /\ UNCHANGED <<runVars, gateVars, histVars, comp, compSent, compInflight, compLate, compApplied>>

CompStep(s, from, to) ==
    /\ comp[s] = from
    /\ <<from, to>> \in CompTransitions
    /\ comp' = [comp EXCEPT ![s] = to]

BeginComp(s) ==
    /\ stepRun[s] # None
    /\ CompStep(s, "NONE", "COMPENSATING")
    /\ compSent' = [compSent EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, compInflight, compLate, compApplied>>

CompSend(s) ==
    /\ comp[s] = "COMPENSATING"
    /\ ~compSent[s]
    /\ ~compInflight[s]
    /\ compSent' = [compSent EXCEPT ![s] = TRUE]
    /\ compInflight' = [compInflight EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, comp, compLate, compApplied>>

CompDeliver(s) ==
    /\ compInflight[s]
    /\ compApplied' = [compApplied EXCEPT ![s] = compApplied[s] + 1]
    /\ compInflight' = [compInflight EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, comp, compSent, compLate>>

\* The gateway stops waiting; the request may still land.
CompLose(s) ==
    /\ compInflight[s]
    /\ compInflight' = [compInflight EXCEPT ![s] = FALSE]
    /\ compLate' = [compLate EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, comp, compSent, compApplied>>

CompLateDeliver(s) ==
    /\ compLate[s]
    /\ compLate' = [compLate EXCEPT ![s] = FALSE]
    /\ compApplied' = [compApplied EXCEPT ![s] = compApplied[s] + 1]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, comp, compSent, compInflight>>

CompLateDrop(s) ==
    /\ compLate[s]
    /\ compLate' = [compLate EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, comp, compSent, compInflight, compApplied>>

CompAck(s) ==
    /\ compSent[s]
    /\ ~compInflight[s]
    /\ compApplied[s] > 0
    /\ CompStep(s, "COMPENSATING", "COMPENSATED")
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, compSent, compInflight, compLate, compApplied>>

CompTimeout(s) ==
    /\ compSent[s]
    /\ ~compInflight[s]
    /\ CompStep(s, "COMPENSATING", "COMPENSATION_UNCERTAIN")
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, compSent, compInflight, compLate, compApplied>>

\* Only an authoritative reconciliation of the prior attempt may re-arm a send
\* (EngineCompensator refuses to rotate keys while an attempt is UNCERTAIN).
CompReconcile(s) ==
    /\ ~compInflight[s]
    /\ \/ /\ compApplied[s] > 0
          /\ CompStep(s, "COMPENSATION_UNCERTAIN", "COMPENSATED")
          /\ UNCHANGED compSent
       \/ /\ compApplied[s] = 0
          /\ ~compLate[s]            \* else a second undo could follow the first
          /\ CompStep(s, "COMPENSATION_UNCERTAIN", "COMPENSATING")
          /\ compSent' = [compSent EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<runVars, gateVars, histVars, stepRun, compInflight, compLate, compApplied>>

-----------------------------------------------------------------------------
(* Callbacks: notify.DrainCallbacks *)

\* The row is sent at any time after the commit, also by another server after a
\* crash, and again for as long as no answer arrives.
SendCallback(r) ==
    /\ callback[r] \in {"queued", "heard"}
    /\ UNCHANGED <<runVars, gateVars, compVars>>  \* it looks at the outbox only
    /\ \E next \in {"heard", "answered"} :
          callback' = [callback EXCEPT ![r] =
              IF <<runVars, gateVars, compVars>>' = <<runVars, gateVars, compVars>> THEN next ELSE "moved"]
    /\ UNCHANGED <<everDispatched, gatedGen, firstTerminal>>

-----------------------------------------------------------------------------
(* Intents and keys (admission.ResolveIntent) *)

\* A run that nobody asked for yet, so its key is new.
Fresh(r) == \A i \in Intents : runOf[i] # r

\* The caller of i sends its call.  With a key of its own it gets a run of its own.
\* Without one it gets the run of the last equal call, for as long as the scope of the
\* derived key lasts.  The same caller may ask again at any time; it gets the same run.
\*
\* This is one step here.  The program looks for the key first and creates the run later.
\* The store makes that one step again: it creates the run only in the scope that is in
\* force, and a scope ends only after a second look at its runs under the same lock.
\* The tests of admission and store check that, and this spec does not.
Ask(i) ==
    /\ runOf[i] = None
    /\ IF i \in Derived /\ current # None
          THEN /\ runOf' = [runOf EXCEPT ![i] = current]
               /\ UNCHANGED <<opened, current>>
          ELSE \E r \in Runs :
               /\ Fresh(r)
               /\ runOf' = [runOf EXCEPT ![i] = r]
               /\ opened' = opened \cup {i}
               /\ current' = IF i \in Derived THEN r ELSE current
    /\ UNCHANGED <<runVars, gateVars, histVars, compVars, told>>

\* The run is over and the caller hears of it.  Only the call that made the run gets
\* the answer as the answer to its own call.
Answer(i) ==
    /\ runOf[i] # None
    /\ told[i] = "nothing"
    /\ state[runOf[i]] \in TerminalStates
    /\ told' = [told EXCEPT ![i] = IF i \in opened THEN "answer" ELSE "duplicate"]
    /\ UNCHANGED <<runVars, gateVars, histVars, compVars, runOf, opened, current>>

\* effect_identity_window: the run has been over for long enough, and the next equal
\* call is a new intent.
ScopeEnds ==
    /\ current # None
    /\ state[current] \in TerminalStates  \* an open run keeps its key
    /\ current' = None
    /\ UNCHANGED <<runVars, gateVars, histVars, compVars, runOf, opened, told>>

-----------------------------------------------------------------------------
\* Explicit terminal stutter (Round 5 B1-C3): once every run is terminal,
\* quiescent and its compensation settled, the system may idle.  This keeps
\* TLC's deadlock check meaningful: any OTHER state without a successor is a
\* real deadlock and is reported.
Settled(r) ==
    \/ state[r] \in TerminalStates /\ Quiescent(r)
    \/ ~Wanted(r)

StepSettled(s) ==
    /\ ~compInflight[s]
    /\ ~compLate[s]
    /\ comp[s] \in {"NONE", "COMPENSATED"}

Terminated ==
    /\ \A r \in Runs : Settled(r)
    /\ \A s \in Steps : StepSettled(s)
    /\ \A i \in Intents : runOf[i] # None
    /\ UNCHANGED vars

Kernel ==
    \/ \E r \in Runs :
          \/ PolicyDeny(r) \/ Admit(r) \/ RateLimited(r)
          \/ PolicyRevoke(r) \/ ApprovalDispatchDenied(r)
          \/ RequestApproval(r) \/ Approve(r) \/ RejectApproval(r)
          \/ ApprovalDeadlineExpire(r)
          \/ FenceConflict(r) \/ ConflictAbandon(r)
          \/ Deliver(r) \/ Reject(r) \/ Timeout(r)
          \/ LeaseRunsOut(r) \/ LeaseExpire(r) \/ ClaimUnused(r)
          \/ LateDeliver(r) \/ LateDrop(r) \/ ShowEffect(r) \/ KeyExpires(r)
          \/ ProbeInconclusive(r)
          \/ ProbeCommitted(r) \/ ProbeAbsentDispose(r) \/ HumanReconcile(r)
          \/ SendCallback(r)
    \/ \E s \in Steps :
          \/ BeginComp(s) \/ CompSend(s) \/ CompDeliver(s) \/ CompLose(s)
          \/ CompLateDeliver(s) \/ CompLateDrop(s)
          \/ CompAck(s) \/ CompTimeout(s) \/ CompReconcile(s)
          \/ \E r \in Runs : BindStep(s, r)
    \/ \E w \in Workers, r \in Runs :
          \/ Claim(w, r) \/ Send(w, r)
          \/ ReportSuccess(w, r) \/ ReportFailure(w, r) \/ ReportUncertain(w, r)
          \/ LateSuccess(w, r) \/ RetryUncertain(w, r)

Next ==
    \/ Kernel /\ UNCHANGED intentVars
    \/ \E i \in Intents : Ask(i) \/ Answer(i)
    \/ ScopeEnds
    \/ Terminated

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Liveness.  Fairness says what has to go on for a run to end: the        *)
(* gateway works, a lease that ran out is noticed, a request ends or is    *)
(* given up, a person answers and looks.  Nothing here says that a request *)
(* arrives, except for a compensation that is repeated for ever            *)
(* (CompDeliver).  Checked by SeigoKernelLive.cfg.                         *)
(***************************************************************************)
Gateway(r) ==
    \/ PolicyDeny(r) \/ Admit(r) \/ RateLimited(r) \/ RequestApproval(r)
    \/ ApprovalDispatchDenied(r) \/ FenceConflict(r)
    \/ \E w \in Workers : Claim(w, r)
Person(r)     == Approve(r) \/ RejectApproval(r)
Record(r)     == \E w \in Workers : ReportSuccess(w, r) \/ ReportFailure(w, r) \/ ReportUncertain(w, r)
Look(r)       == ProbeCommitted(r) \/ ProbeAbsentDispose(r) \/ HumanReconcile(r)

\* Fairness is about the kernel: no step of it moves an intent.
Only(A) == A /\ UNCHANGED intentVars

Fairness ==
    /\ \A r \in Runs :
          /\ WF_vars(Only(Gateway(r)))
          /\ WF_vars(Only(Person(r)))
          /\ WF_vars(Only(Record(r)))
          /\ WF_vars(Only(LeaseRunsOut(r)))
          /\ WF_vars(Only(LeaseExpire(r) \/ ClaimUnused(r)))
          /\ WF_vars(Only(ConflictAbandon(r)))
          /\ WF_vars(Only(Deliver(r) \/ Reject(r) \/ Timeout(r)))
          /\ WF_vars(Only(LateDeliver(r) \/ LateDrop(r)))
          /\ WF_vars(Only(ShowEffect(r)))
          /\ WF_vars(Only(Look(r)))
    /\ \A s \in Steps :
          /\ WF_vars(Only(CompSend(s)))
          /\ WF_vars(Only(CompDeliver(s) \/ CompLose(s)))
          /\ SF_vars(Only(CompDeliver(s)))
          /\ WF_vars(Only(CompLateDeliver(s) \/ CompLateDrop(s)))
          /\ WF_vars(Only(CompAck(s) \/ CompTimeout(s)))
          /\ WF_vars(Only(CompReconcile(s)))

FairSpec == Spec /\ Fairness

\* L1: a dispatched run gets an outcome, also when its worker died.
L1 == \A r \in Runs : (state[r] = "DISPATCHED") ~> (state[r] # "DISPATCHED")

\* L2: a run with an unknown outcome is settled in the end.
L2 == \A r \in Runs : (state[r] = "UNCERTAIN") ~> (state[r] \in TerminalStates)

\* L3: every run ends, so no key and no resource stays blocked for ever.
L3 == \A r \in Runs : <>[](state[r] \in TerminalStates /\ fence # r)

\* L4: a compensation that was started ends with the effect undone.
L4 == \A s \in Steps : (comp[s] = "COMPENSATING") ~> (comp[s] = "COMPENSATED")

-----------------------------------------------------------------------------
(* Safety invariants *)

\* The external target applies each Run's effect at most once.
NoDoubleExecution == \A r \in Runs : applied[r] <= 1

\* Every generation whose bytes were sent was claimed by an action that
\* evaluated policy, rate-limit admission and approval AT THAT CLAIM (B1-H3):
\* the dispatched bytes satisfy the policy in force at dispatch time, even if
\* policy changed after admission or before an absent-retry.
NoPolicyBypass ==
    \A r \in Runs : sent[r] <= gatedGen[r]

\* Compensation only ever undoes an effect that actually happened (B1-H1).
NoCompensationWithoutEffect ==
    \A s \in Steps : comp[s] # "NONE" => stepRun[s] # None /\ applied[stepRun[s]] > 0

\* One Run backs at most one saga step (B3-1).
StepRunInjective ==
    \A a, b \in Steps : (a # b /\ stepRun[a] # None) => stepRun[a] # stepRun[b]

\* An effect is never undone more often than it happened, whichever steps and
\* sagas cite it.
CompensationsLeqEffects ==
    \A r \in Runs : Cardinality({s \in Steps : stepRun[s] = r /\ comp[s] # "NONE"}) <= applied[r]

\* A reconciliation disposition is sound: CONFIRMED_ABSENT is only recorded
\* when nothing was (or can still be) applied.
SoundDisposition ==
    \A r \in Runs :
        /\ disposition[r] = "CONFIRMED_ABSENT" => applied[r] = 0 /\ late[r] = 0 /\ inflight[r] = 0
        /\ disposition[r] = "CONFIRMED_PRESENT" => applied[r] > 0
        /\ disposition[r] # "NONE" <=> state[r] = "RECONCILED"

\* A run that FAILED did nothing, and nothing of it is on its way.  So the caller can
\* ask for the same again under another key.
FailedIsHarmless ==
    \A r \in Runs : state[r] = "FAILED" => applied[r] = 0 /\ Quiescent(r)

\* Whoever gets the answer of a run made it: nobody takes the answer to another call
\* for the answer to its own.
NoSilentReplay ==
    \A i, j \in Intents : (i # j /\ told[i] = "answer") => (runOf[j] # runOf[i] \/ told[j] # "answer")

\* An intent with a key of its own shares its run with nobody.
ExplicitKeyIsOwn ==
    \A i, j \in Intents : (i # j /\ i \notin Derived /\ runOf[i] # None) => runOf[j] # runOf[i]

\* While a run without an own key is open, an equal call leads to it.  So asking again
\* never makes a second run beside one that may still take effect.
OpenRunKeepsItsKey ==
    \A i \in Derived : (runOf[i] # None /\ state[runOf[i]] \notin TerminalStates) => current = runOf[i]

\* A compensating (inverse) effect is never replayed while a prior attempt is
\* unreconciled: the target applies each compensation at most once.
NoUnreconciledCompensationReplay == \A s \in Steps : compApplied[s] <= 1

\* A step counts as compensated only when its inverse was applied, and nothing
\* of it is still on its way.
CompensatedIsUndone ==
    \A s \in Steps : comp[s] = "COMPENSATED" => compApplied[s] = 1 /\ ~compLate[s] /\ ~compInflight[s]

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

\* A callback tells, and does nothing: however often it is sent, no run, no gate
\* and no compensation changes, and the target gets no request.
CallbackNeverMutatesEffect == \A r \in Runs : callback[r] # "moved"

SafetyInvariant ==
    /\ TypeOK
    /\ NoDoubleExecution
    /\ NoPolicyBypass
    /\ NoCompensationWithoutEffect
    /\ StepRunInjective
    /\ CompensationsLeqEffects
    /\ SoundDisposition
    /\ FailedIsHarmless
    /\ NoSilentReplay
    /\ ExplicitKeyIsOwn
    /\ OpenRunKeepsItsKey
    /\ NoUnreconciledCompensationReplay
    /\ CompensatedIsUndone
    /\ MonotonicLeaseOwnership
    /\ TerminalImmutability
    /\ RateLimitAdmission
    /\ BoundedRetry
    /\ CallbackNeverMutatesEffect

(* Temporal (action) properties *)

\* Nothing is sent under a lease that is over, whatever the worker believes.
SendsUnderALease == [][\A r \in Runs : sent'[r] # sent[r] => ~over[r]]_vars

LeaseMonotonic == [][\A r \in Runs : gen'[r] >= gen[r]]_vars

OnlyLegalTransitions ==
    [][\A r \in Runs : state'[r] # state[r] => <<state[r], state'[r]>> \in LegalTransitions]_vars

TerminalStutters ==
    [][\A r \in Runs : state[r] \in TerminalStates => state'[r] = state[r]]_vars

(***************************************************************************)
(* Multi-agent anomaly invariants (v0.8 Phase B item 3) live in the       *)
(* companion module SeigoMultiAgent.tla, which adds epochs, a shared      *)
(* resource and a tool contract on top of this kernel's lease discipline:  *)
(*                                                                         *)
(*   NoStaleGeneration  one lease generation per Run sends                 *)
(*                      (here: NoDoubleExecution + MonotonicLeaseOwnership)*)
(*   NoPhantomTool      no send under a tool contract other than the       *)
(*                      admitted one                                       *)
(*   NoCausalCascade    no send of an intent whose epoch was abandoned     *)
(*                      before egress admission                            *)
(*   NoReordering       no older-epoch effect after a newer-epoch effect   *)
(*                      on one resource                                    *)
(*                                                                         *)
(* They are kept in a separate module so this kernel model, and its        *)
(* exhaustive Go mirror, keep their state space.                           *)
(***************************************************************************)

-----------------------------------------------------------------------------
\* The steps are interchangeable, so SeigoKernel.cfg looks at one of each two
\* states that differ only in their names.  Not for liveness.
StepSymmetry == Permutations(Steps)

=============================================================================
