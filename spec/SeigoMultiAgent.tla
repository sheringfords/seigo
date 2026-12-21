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
(* The anomaly names follow arXiv:2606.17182; the definitions are Seigo's  *)
(* own operationalization (internal/linearize/anomalies.go).  The paper    *)
(* was not consulted.                                                      *)
(*                                                                         *)
(* Checking: no JVM is assumed.  The same bounded model is explored        *)
(* exhaustively in Go by internal/linearize/multiagent_model_test.go       *)
(* (TestMultiAgentModelExhaustive), which also removes each gate condition *)
(* in turn and requires the matching invariant to fail.                    *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS Runs, MaxEpoch, MaxContract

VARIABLES
    epoch,        \* the session's current epoch
    abandoned,    \* epochs abandoned by a rollback
    contract,     \* the tool's current contract (0 = tool absent)
    phase,        \* Run -> "idle" | "admitted" | "inflight" | "applied" | "refused"
    runEpoch,     \* Run -> epoch it was planned in (0 = not admitted)
    runContract,  \* Run -> contract pinned at admission
    frontier,     \* newest epoch claimed on the resource
    fenceHolder,  \* the Run holding the resource fence, or "none"
    applied,      \* Run -> number of times the target applied its effect
    lastEpoch,    \* epoch of the last effect applied on the resource (ghost)
    \* ghost flags set when an anomaly happens
    staleGen, phantom, cascade, reordered

vars == <<epoch, abandoned, contract, phase, runEpoch, runContract, frontier,
          fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

Phases == {"idle", "admitted", "inflight", "applied", "refused"}

TypeOK ==
    /\ epoch \in 1..MaxEpoch
    /\ abandoned \subseteq 1..MaxEpoch
    /\ contract \in 0..MaxContract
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
    /\ phase = [r \in Runs |-> "idle"]
    /\ runEpoch = [r \in Runs |-> 0]
    /\ runContract = [r \in Runs |-> 0]
    /\ frontier = 0
    /\ fenceHolder = "none"
    /\ applied = [r \in Runs |-> 0]
    /\ lastEpoch = 0
    /\ staleGen = FALSE /\ phantom = FALSE /\ cascade = FALSE /\ reordered = FALSE

\* An agent plans and admits Run r in the current epoch, pinning the contract.
Admit(r) ==
    /\ phase[r] = "idle"
    /\ epoch \notin abandoned
    /\ phase' = [phase EXCEPT ![r] = "admitted"]
    /\ runEpoch' = [runEpoch EXCEPT ![r] = epoch]
    /\ runContract' = [runContract EXCEPT ![r] = contract]
    /\ UNCHANGED <<epoch, abandoned, contract, frontier, fenceHolder, applied,
                   lastEpoch, staleGen, phantom, cascade, reordered>>

Advance ==
    /\ epoch < MaxEpoch
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<abandoned, contract, phase, runEpoch, runContract, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* Rollback: the current epoch is abandoned and a successor begins.  Runs
\* still waiting in the abandoned epoch are failed by a separate step
\* (FailCancelled: the rollback handler, or the maintenance sweep after a
\* crash), so the gate must refuse them in between.
Abandon ==
    /\ epoch < MaxEpoch
    /\ abandoned' = abandoned \cup {epoch}
    /\ epoch' = epoch + 1
    /\ UNCHANGED <<contract, phase, runEpoch, runContract, frontier, fenceHolder,
                   applied, lastEpoch, staleGen, phantom, cascade, reordered>>

FailCancelled(r) ==
    /\ phase[r] = "admitted"
    /\ runEpoch[r] \in abandoned
    /\ phase' = [phase EXCEPT ![r] = "refused"]
    /\ UNCHANGED <<epoch, abandoned, contract, runEpoch, runContract, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

\* The downstream tool is redefined or removed (and re-listed through Seigo).
Redefine ==
    /\ \E c \in 0..MaxContract \ {contract} : contract' = c
    /\ UNCHANGED <<epoch, abandoned, phase, runEpoch, runContract, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

GateOK(r) ==
    /\ runContract[r] = contract          \* semantic snapshot
    /\ runEpoch[r] \notin abandoned       \* egress admission
    /\ runEpoch[r] >= frontier            \* resource frontier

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
    /\ phantom' = (phantom \/ runContract[r] # contract)
    /\ cascade' = (cascade \/ runEpoch[r] \in abandoned)
    /\ UNCHANGED <<epoch, abandoned, contract, runEpoch, runContract, applied,
                   lastEpoch, staleGen, reordered>>

\* The gate refuses: the run fails closed, nothing is sent.
Refuse(r) ==
    /\ phase[r] = "admitted"
    /\ fenceHolder = "none"
    /\ ~GateOK(r)
    /\ phase' = [phase EXCEPT ![r] = "refused"]
    /\ UNCHANGED <<epoch, abandoned, contract, runEpoch, runContract, frontier,
                   fenceHolder, applied, lastEpoch, staleGen, phantom, cascade, reordered>>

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
    /\ UNCHANGED <<epoch, abandoned, contract, runEpoch, runContract, frontier,
                   phantom, cascade>>

\* Stale generation: a zombie worker holding a superseded lease cannot resend
\* Run r, because the lease CAS (SeigoKernel: ClaimLease) claims only from
\* claimable states and Dispatch is the only way into "inflight".  Here that
\* is the phase discipline: Dispatch requires "admitted".

Done ==
    /\ \A r \in Runs : phase[r] \in {"applied", "refused"}
    /\ UNCHANGED vars

Next ==
    \/ \E r \in Runs : Admit(r) \/ Dispatch(r) \/ Refuse(r) \/ Apply(r) \/ FailCancelled(r)
    \/ Advance \/ Abandon \/ Redefine
    \/ Done

Spec == Init /\ [][Next]_vars

(* The four anomaly invariants. *)
NoStaleGeneration == ~staleGen /\ \A r \in Runs : applied[r] <= 1
NoPhantomTool     == ~phantom
NoCausalCascade   == ~cascade
NoReordering      == ~reordered

=============================================================================
