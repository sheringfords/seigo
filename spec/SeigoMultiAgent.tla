--------------------------- MODULE SeigoMultiAgent ---------------------------
(***************************************************************************)
(* Multi-agent concurrency anomalies (v0.8 Phase B item 3).               *)
(*                                                                         *)
(* Companion to SeigoKernel.tla.  SeigoKernel models one durable Run per   *)
(* key and its dispatch lease; this module models several agents' Runs     *)
(* sharing one checkpoint session (epochs), one resource and one tool,     *)
(* and the v0.8 pre-dispatch gate:                                         *)
(*                                                                         *)
(*   - semantic snapshot: the tool contract pinned at admission must equal *)
(*     the current contract at dispatch (absent tool = contract 0);        *)
(*   - egress admission: an intent whose epoch was abandoned before it     *)
(*     reached egress is never sent;                                       *)
(*   - resource frontier: an effect planned in an older epoch is never     *)
(*     sent after one planned in a newer epoch (claimed atomically before  *)
(*     dispatch, under the resource fence);                                *)
(*   - dispatch lease: one generation per Run sends (claimable states only *)
(*     -- the kernel's lease CAS, abstracted to a phase change).           *)
(*                                                                         *)
(* A contract here stands for the content of a tool definition, as its      *)
(* digest does in Seigo (admission.Digest).  Announced says which version  *)
(* the tool gives itself.  Two contents may carry one version, because a   *)
(* server can change a tool in place, and the same content can come back   *)
(* under a later one.  So the gate compares contents (SameContract).  A    *)
(* gate that compares versions lets a phantom tool pass, which             *)
(* scripts/check_tlc.sh checks.                                            *)
(*                                                                         *)
(* The anomaly names follow arXiv:2606.17182; the definitions are Seigo's  *)
(* own operationalization (internal/linearize/anomalies.go).  The paper    *)
(* was not consulted.                                                      *)
(*                                                                         *)
(* Checking: TLC via scripts/check_tlc.sh (recorded run: evidence sec. 1). *)
(* A hand-written Go mirror, internal/linearize/multiagent_model_test.go   *)
(* (TestMultiAgentModelExhaustive), explores the same model and removes    *)
(* each gate condition in turn, requiring the matching invariant to fail;  *)
(* with SEIGO_MODEL_FULL=1 it uses the bound in SeigoMultiAgent.cfg.       *)
(***************************************************************************)
(*                                                                         *)
(* v0.8 Phase C3 (trace validation) generalized three actions so that     *)
(* runtime traces of the real server project onto this module:            *)
(*   - ToolRuns: only Runs that call the MCP tool pin a contract; REST    *)
(*     Runs are not affected by a tool redefinition;                       *)
(*   - Rollback(from) abandons every epoch from..epoch (the old Abandon is *)
(*     Rollback(epoch));                                                   *)
(*   - TargetFail(r): the target rejects a dispatched effect; nothing is   *)
(*     applied and the fence is released;                                  *)
(*   - RefuseRetain(r): a refusal that leaves the run admitted (the server *)
(*     answers 409 and the run stays AWAITING_APPROVAL);                   *)
(*   - policy / Repolicy: the semantic snapshot also pins the target     *)
(*     policy revision, for every run (internal/server/semantic.go);       *)
(*   - StrictEpochGuard: the v0.6 guard kernel's epoch check at dispatch   *)
(*     (only the session's current epoch may dispatch).  The model check   *)
(*     runs with FALSE so the v0.8 gates are shown sufficient on their     *)
(*     own; runtime traces are checked with TRUE, the deployed behaviour.  *)
(* internal/conformance replays exported traces against these actions and *)
(* scripts/check_tlc.sh replays them under TLC (MultiAgentTrace.tla).     *)
(*                                                                         *)
(* The second half (FifoSpec) is about the locks themselves: calls that    *)
(* wait in line for them (concurrency_mode: fifo) and need one or two      *)
(* each.  It has its own variables and its own .cfg, and shares nothing    *)
(* with Spec, where the fence is one step.                                 *)
EXTENDS Naturals, Sequences

CONSTANTS Runs, ToolRuns, MaxEpoch, MaxContract, MaxPolicy, StrictEpochGuard

ASSUME ToolRuns \subseteq Runs
ASSUME StrictEpochGuard \in BOOLEAN

VARIABLES
    epoch,        \* the session's current epoch
    abandoned,    \* epochs abandoned by a rollback
    contract,     \* the tool's current contract (0 = tool absent)
    policy,       \* the target's current policy revision
    phase,        \* Run -> "idle" | "admitted" | "inflight" | "applied" | "refused"
    runEpoch,     \* Run -> epoch it was planned in (0 = not admitted)
    runContract,  \* Run -> contract pinned at admission
    runPolicy,    \* Run -> policy revision pinned at admission
    frontier,     \* newest epoch claimed on the resource
    fenceHolder,  \* the Run holding the resource fence, or "none"
    applied,      \* Run -> number of times the target applied its effect
    lastEpoch,    \* epoch of the last effect applied on the resource (ghost)
    \* ghost flags set when an anomaly happens
    staleGen, phantom, cascade, reordered

VARIABLES         \* FifoSpec: calls in line for locks
    line,         \* key -> the calls that wait for it, first come first
    holder,       \* key -> the call that has the lock, or 0
    fence,        \* key -> epoch of the last lock given
    token,        \* call -> key -> epoch of the lock it was given (0 = none)
    stage,        \* call -> "new" | "waiting" | "sending" | "shed"
    landed,       \* key -> epoch of the last commit that was accepted
    overtaken, outdated    \* ghost flags

lockVars == <<line, holder, fence, token, stage, landed, overtaken, outdated>>

vars == <<epoch, abandoned, contract, policy, phase, runEpoch, runContract, runPolicy, frontier,
          fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered, lockVars>>

LockKeys  == 1..3    \* numbered in the order of their names
LockCalls == 1..4
\* The locks of a call, as the call names them. Together they make a ring.
Names(q) == CASE q = 1 -> <<1, 2>> [] q = 2 -> <<2, 1>> [] q = 3 -> <<2, 3>> [] q = 4 -> <<3, 1>>

Phases == {"idle", "admitted", "inflight", "applied", "refused"}

TypeOK ==
    /\ epoch \in 1..MaxEpoch
    /\ abandoned \subseteq 1..MaxEpoch
    /\ contract \in 0..MaxContract
    /\ policy \in 0..MaxPolicy
    /\ runPolicy \in [Runs -> 0..MaxPolicy]
    /\ phase \in [Runs -> Phases]
    /\ runEpoch \in [Runs -> 0..MaxEpoch]
    /\ runContract \in [Runs -> 0..MaxContract]
    /\ frontier \in 0..MaxEpoch
    /\ fenceHolder \in Runs \cup {"none"}
    /\ applied \in [Runs -> 0..2]
    /\ lastEpoch \in 0..MaxEpoch
    /\ staleGen \in BOOLEAN /\ phantom \in BOOLEAN
    /\ cascade \in BOOLEAN /\ reordered \in BOOLEAN

Init ==
    /\ epoch = 1
    /\ abandoned = {}
    /\ contract = 1
    /\ policy = 0
    /\ runPolicy = [r \in Runs |-> 0]
    /\ phase = [r \in Runs |-> "idle"]
    /\ runEpoch = [r \in Runs |-> 0]
    /\ runContract = [r \in Runs |-> 0]
    /\ frontier = 0
    /\ fenceHolder = "none"
    /\ applied = [r \in Runs |-> 0]
    /\ lastEpoch = 0
    /\ staleGen = FALSE /\ phantom = FALSE /\ cascade = FALSE /\ reordered = FALSE
    /\ line = [k \in LockKeys |-> <<>>]
    /\ holder = [k \in LockKeys |-> 0]
    /\ fence = [k \in LockKeys |-> 0]
    /\ token = [q \in LockCalls |-> [k \in LockKeys |-> 0]]
    /\ stage = [q \in LockCalls |-> "new"]
    /\ landed = [k \in LockKeys |-> 0]
    /\ overtaken = FALSE /\ outdated = FALSE

\* An agent plans and admits Run r in the current epoch, pinning the contract.
Admit(r) ==
    /\ phase[r] = "idle"
    /\ epoch \notin abandoned
    /\ phase' = [phase EXCEPT ![r] = "admitted"]
    /\ runEpoch' = [runEpoch EXCEPT ![r] = epoch]
    /\ runContract' = [runContract EXCEPT ![r] = contract]
    /\ runPolicy' = [runPolicy EXCEPT ![r] = policy]
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, policy, frontier, fenceHolder, applied,
                   lastEpoch, staleGen, phantom, cascade, reordered>>

Advance ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<lockVars, abandoned, contract, policy, phase, runEpoch, runContract, runPolicy, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* Rollback: epochs from..epoch are abandoned and a successor begins.  Runs
\* still waiting in an abandoned epoch are failed by a separate step
\* (FailCancelled: the rollback handler, or the maintenance sweep after a
\* crash), so the gate must refuse them in between.
Rollback(from) ==
    /\ epoch < MaxEpoch
    /\ from \in 1..epoch
    /\ abandoned' = abandoned \cup from..epoch
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<lockVars, contract, policy, phase, runEpoch, runContract, runPolicy, frontier, fenceHolder,
                   applied, lastEpoch, staleGen, phantom, cascade, reordered>>

FailCancelled(r) ==
    /\ phase[r] = "admitted"
    /\ runEpoch[r] \in abandoned
    /\ phase' = [phase EXCEPT ![r] = "refused"]
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, policy, runEpoch, runContract, runPolicy, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* The downstream tool is redefined or removed (and re-listed through Seigo).
Redefine ==
    /\ \E c \in 0..MaxContract \ {contract} : contract' = c
    /\ UNCHANGED <<lockVars, epoch, abandoned, policy, phase, runEpoch, runContract, runPolicy, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* The target policy changes (a new revision, or back to an earlier one).
Repolicy ==
    /\ \E p \in 0..MaxPolicy \ {policy} : policy' = p
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, phase, runEpoch, runContract, runPolicy, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* The version that a tool with this content announces. The contents 1 and 2 are
\* a tool that was changed in place.
Announced(c) == IF c = 2 THEN 1 ELSE c

SameContract(a, b) == a = b    \* the digests, never Announced(a) = Announced(b)

GateOK(r) ==
    /\ r \in ToolRuns => SameContract(runContract[r], contract)   \* semantic snapshot: tool
    /\ runPolicy[r] = policy                         \* semantic snapshot: policy
    /\ runEpoch[r] \notin abandoned       \* egress admission
    /\ runEpoch[r] >= frontier            \* resource frontier
    /\ StrictEpochGuard => runEpoch[r] = epoch   \* v0.6 guard kernel

\* Under the resource fence, the pre-dispatch gate admits Run r to egress:
\* the frontier is claimed and the bytes leave.  Ghost flags record what an
\* unguarded send would have violated.
Dispatch(r) ==
    /\ phase[r] = "admitted"
    /\ fenceHolder = "none"
    /\ GateOK(r)
    /\ phase' = [phase EXCEPT ![r] = "inflight"]
    /\ fenceHolder' = r
    /\ frontier' = runEpoch[r]
    /\ phantom' = (phantom \/ (r \in ToolRuns /\ runContract[r] # contract) \/ runPolicy[r] # policy)
    /\ cascade' = (cascade \/ runEpoch[r] \in abandoned)
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, policy, runEpoch, runContract, runPolicy, applied,
                   lastEpoch, staleGen, reordered>>

\* The gate refuses: the run fails closed, nothing is sent.
Refuse(r) ==
    /\ phase[r] = "admitted"
    /\ fenceHolder = "none"
    /\ ~GateOK(r)
    /\ phase' = [phase EXCEPT ![r] = "refused"]
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, policy, runEpoch, runContract, runPolicy, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* The gate refuses but the run stays admitted (a later dispatch is possible
\* once the gate holds again, e.g. the tool returns to the pinned contract).
RefuseRetain(r) ==
    /\ phase[r] = "admitted"
    /\ fenceHolder = "none"
    /\ ~GateOK(r)
    /\ UNCHANGED vars

\* The target applies the in-flight effect; the fence is released.
Apply(r) ==
    /\ phase[r] = "inflight"
    /\ fenceHolder = r
    /\ phase' = [phase EXCEPT ![r] = "applied"]
    /\ applied' = [applied EXCEPT ![r] = @ + 1]
    /\ staleGen' = (staleGen \/ applied[r] >= 1)
    /\ reordered' = (reordered \/ runEpoch[r] < lastEpoch)
    /\ lastEpoch' = runEpoch[r]
    /\ fenceHolder' = "none"
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, policy, runEpoch, runContract, runPolicy, frontier,
                   phantom, cascade>>

\* The target rejects the in-flight effect (for example an unknown tool):
\* nothing is applied, the run fails and the fence is released.
TargetFail(r) ==
    /\ phase[r] = "inflight"
    /\ fenceHolder = r
    /\ phase' = [phase EXCEPT ![r] = "refused"]
    /\ fenceHolder' = "none"
    /\ UNCHANGED <<lockVars, epoch, abandoned, contract, policy, runEpoch, runContract, runPolicy, frontier,
                   applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* Stale generation: a zombie worker holding a superseded lease cannot resend
\* Run r, because the lease CAS (SeigoKernel: ClaimLease) claims only from
\* claimable states and Dispatch is the only way into "inflight".  Here that
\* is the phase discipline: Dispatch requires "admitted".

Done ==
    /\ \A r \in Runs : phase[r] \in {"applied", "refused"}
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Runs : Admit(r) \/ Dispatch(r) \/ Refuse(r) \/ RefuseRetain(r) \/ Apply(r) \/ TargetFail(r) \/ FailCancelled(r)
    \/ \E f \in 1..MaxEpoch : Rollback(f)
    \/ Advance \/ Redefine \/ Repolicy
    \/ Done

Spec == Init /\ [][Next]_vars

(***************************************************************************)
(* Liveness (MA-L1).  Whoever may send either does or is told no, and the  *)
(* resource is free again after each effect.  A run that is refused for    *)
(* now (RefuseRetain) waits for as long as its epoch stands: it ends when  *)
(* somebody rolls the epoch back, or approves it in time.                  *)
(***************************************************************************)
Fairness ==
    \A r \in Runs :
        /\ WF_vars(Apply(r) \/ TargetFail(r))
        /\ WF_vars(FailCancelled(r))

FairSpec == Spec /\ Fairness

MA_L1 ==
    \A r \in Runs :
        /\ (fenceHolder = r) ~> (fenceHolder # r)
        /\ (phase[r] = "admitted" /\ runEpoch[r] \in abandoned) ~> (phase[r] = "refused")

(* The four anomaly invariants. *)
NoStaleGeneration == ~staleGen /\ \A r \in Runs : applied[r] <= 1
NoPhantomTool     == ~phantom
NoCausalCascade   == ~cascade
NoReordering      == ~reordered

(***************************************************************************)
(* Locks with a line (internal/concurrency/queue.go).  Whoever is first in *)
(* the line of a key takes its lock when it is free, with the next epoch.  *)
(* A call that needs two takes them in the order of the keys, whatever     *)
(* order it names them in.  A lock can end at any time (Expire): its       *)
(* holder crashed, or is slow and tries to commit later all the same.      *)
(***************************************************************************)
Order(ks) == IF ks[1] > ks[2] THEN <<ks[2], ks[1]>> ELSE ks    \* AcquireAll sorts

Seqs(q) == Order(Names(q))
\* The key that a waiting call needs next. A token stays when its lock ends.
Needs(q) == IF token[q][Seqs(q)[1]] = 0 THEN Seqs(q)[1] ELSE Seqs(q)[2]
InLine(q, k) == \E i \in 1..Len(line[k]) : line[k][i] = q
Without(s, q) == SelectSeq(s, LAMBDA x : x # q)

Enter(q) ==
    /\ stage[q] = "new"
    /\ stage' = [stage EXCEPT ![q] = "waiting"]
    /\ line' = [line EXCEPT ![Seqs(q)[1]] = Append(@, q)]
    /\ UNCHANGED <<holder, fence, token, landed, overtaken, outdated>>

Take(q) ==
    LET k == Needs(q)
        last == k = Seqs(q)[2]
        rest == [line EXCEPT ![k] = Without(@, q)]
    IN  /\ stage[q] = "waiting"
        /\ InLine(q, k)
        /\ holder[k] = 0
        /\ Head(line[k]) = q                 \* the first in line
        /\ holder' = [holder EXCEPT ![k] = q]
        /\ fence' = [fence EXCEPT ![k] = @ + 1]
        /\ token' = [token EXCEPT ![q][k] = fence'[k]]
        /\ overtaken' = (overtaken \/ Head(line[k]) # q)
        /\ stage' = IF last THEN [stage EXCEPT ![q] = "sending"] ELSE stage
        /\ line' = IF last THEN rest ELSE [rest EXCEPT ![Seqs(q)[2]] = Append(@, q)]
        /\ UNCHANGED <<landed, outdated>>

\* The line is full, the wait was too long, CoDel cuts, or the caller left: the
\* call leaves the line and gives back what it has.
Shed(q) ==
    /\ stage[q] = "waiting"
    /\ stage' = [stage EXCEPT ![q] = "shed"]
    /\ line' = [k \in LockKeys |-> Without(line[k], q)]
    /\ holder' = [k \in LockKeys |-> IF holder[k] = q THEN 0 ELSE holder[k]]
    /\ UNCHANGED <<fence, token, landed, overtaken, outdated>>

Holds(q, k) == holder[k] = q /\ fence[k] = token[q][k]    \* the fence of a commit

\* The call is over and commits, if it still has the lock.
Commit(q, k) ==
    /\ stage[q] = "sending"
    /\ token[q][k] # 0
    /\ token' = [token EXCEPT ![q][k] = 0]
    /\ IF Holds(q, k)
       THEN /\ landed' = [landed EXCEPT ![k] = token[q][k]]
            /\ outdated' = (outdated \/ token[q][k] <= landed[k] \/ token[q][k] # fence[k])
            /\ holder' = [holder EXCEPT ![k] = 0]
       ELSE UNCHANGED <<landed, outdated, holder>>
    /\ UNCHANGED <<line, fence, stage, overtaken>>

Expire(k) ==
    /\ holder[k] # 0
    /\ holder' = [holder EXCEPT ![k] = 0]
    /\ UNCHANGED <<line, fence, token, stage, landed, overtaken, outdated>>

AllOver ==
    /\ \A q \in LockCalls : stage[q] = "shed" \/ (stage[q] = "sending" /\ \A k \in LockKeys : token[q][k] = 0)
    /\ UNCHANGED lockVars

FifoNext ==
    /\ \/ \E q \in LockCalls : Enter(q) \/ Take(q) \/ Shed(q) \/ (\E k \in LockKeys : Commit(q, k))
       \/ \E k \in LockKeys : Expire(k)
       \/ AllOver
    /\ UNCHANGED <<epoch, abandoned, contract, policy, phase, runEpoch, runContract, runPolicy, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

FifoSpec == Init /\ [][FifoNext]_vars

FifoTypeOK ==
    /\ \A k \in LockKeys, n \in LockCalls : n <= Len(line[k]) => line[k][n] \in LockCalls /\ Needs(line[k][n]) = k
    /\ \A k \in LockKeys, m, n \in LockCalls : (m < n /\ n <= Len(line[k])) => line[k][m] # line[k][n]
    /\ \A q \in LockCalls : stage[q] = "waiting" <=> \E k \in LockKeys : InLine(q, k)
    /\ \A k \in LockKeys : holder[k] # 0 => token[holder[k]][k] = fence[k]

\* q goes on only after p: p has the lock, or is before q in the line.
WaitsFor(q, p) ==
    \E k \in LockKeys :
        /\ InLine(q, k)
        /\ \/ holder[k] = p
           \/ \E i, j \in 1..Len(line[k]) : i < j /\ line[k][i] = p /\ line[k][j] = q

\* No calls wait for each other in a ring. Shed and Expire would break such a ring
\* in time, so that TLC's own deadlock check does not see it.
NoDeadlock == \A S \in (SUBSET LockCalls) \ {{}} : \E q \in S : \A p \in S : ~WaitsFor(q, p)

\* Each commit that is accepted has the newest epoch, and a higher one than the last.
StrictFenceMonotonicity == ~outdated /\ \A k \in LockKeys : landed[k] <= fence[k]

\* Epochs go up one at a time.
FenceStep == [][\A k \in LockKeys : fence'[k] \in {fence[k], fence[k] + 1}]_vars

FirstComeFirstServed == ~overtaken

=============================================================================
