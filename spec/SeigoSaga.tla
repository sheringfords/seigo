----------------------------- MODULE SeigoSaga -----------------------------
(***************************************************************************)
(* Formal model of one saga (internal/tx): a DAG of steps, each backed by  *)
(* one Run, and the two ways to go back.                                   *)
(*                                                                         *)
(*   - Undo:   the whole saga is compensated (FailStepAndCompensate).      *)
(*   - Repair: only the region of one failed step is, that is the step and *)
(*     all that depends on it (RepairStep).  A step with the policy        *)
(*     "retain" keeps its effect.                                          *)
(*                                                                         *)
(* SeigoKernel.tla says what a Run may do.  Here a Run is only as much as  *)
(* a saga can see of it: it is claimed, it may have an effect, and its     *)
(* outcome may be unknown for a while.  A request that seemed lost can     *)
(* still land, both of a step and of its inverse ("late inverse").         *)
(*                                                                         *)
(* Whoever undoes a step that did not commit reads the Run of that step    *)
(* and closes its operation key in one transaction, and a claim reads the  *)
(* key in its own (internal/tx/runs.go).  So the model has these as single *)
(* actions: StartRun, BeginRepair, BeginUndo.                              *)
(*                                                                         *)
(* Assumptions.                                                            *)
(*   S1. Every step names its Run or its operation key.  Seigo reports the *)
(*       steps that do not (`unlinked_steps`) and cannot do more.          *)
(*   S2. Whoever says that an inverse was not applied has waited until it  *)
(*       cannot land any more (A2 of SeigoKernel.tla).                     *)
(*                                                                         *)
(* The two transition tables are parsed by TestSagaTablesMatchTLASpec and  *)
(* compared with internal/tx/statemachine.go.                              *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Steps,       \* the steps of the saga
    Deps,        \* Deps[s]: the steps that s depends on directly
    Pivots,      \* steps that cannot be undone
    Retain,      \* steps whose effect a repair keeps
    MaxRuns,     \* how many Runs a step may use, one after the other
    MaxUndos,    \* how many attempts an inverse may use
    KeepsOrder   \* TRUE: an agent runs a step only when its dependencies committed

ASSUME Deps \in [Steps -> SUBSET Steps]
ASSUME Pivots \subseteq Steps /\ Retain \subseteq Steps
ASSUME KeepsOrder \in BOOLEAN

\* BEGIN-SAGA-TRANSITIONS
SagaTransitions == {
    <<"OPEN", "COMMITTED">>,
    <<"OPEN", "COMPENSATING">>,
    <<"COMPENSATING", "COMPENSATED">>,
    <<"COMPENSATING", "COMPENSATION_UNCERTAIN">>,
    <<"COMPENSATING", "ABORTED">>,
    <<"COMPENSATION_UNCERTAIN", "COMPENSATING">>,
    <<"ABORTED", "COMPENSATING">>
}
\* END-SAGA-TRANSITIONS

\* BEGIN-STEP-TRANSITIONS
StepTransitions == {
    <<"PENDING", "COMMITTED">>,
    <<"PENDING", "FAILED">>,
    <<"COMMITTED", "COMPENSATING">>,
    <<"COMPENSATING", "COMPENSATED">>,
    <<"COMPENSATING", "COMPENSATION_UNCERTAIN">>,
    <<"COMPENSATING", "COMPENSATION_FAILED">>,
    <<"COMPENSATION_UNCERTAIN", "COMPENSATING">>,
    <<"COMPENSATION_UNCERTAIN", "COMPENSATED">>,
    <<"COMPENSATION_UNCERTAIN", "COMPENSATION_FAILED">>,
    <<"COMPENSATION_FAILED", "COMPENSATING">>
}
\* END-STEP-TRANSITIONS

SagaStates == {"OPEN", "COMMITTED", "COMPENSATING", "COMPENSATED",
               "COMPENSATION_UNCERTAIN", "ABORTED"}
StepStates == {"PENDING", "COMMITTED", "FAILED", "COMPENSATING", "COMPENSATED",
               "COMPENSATION_UNCERTAIN", "COMPENSATION_FAILED"}
RunStates  == {"none", "dispatched", "uncertain", "succeeded", "failed"}

VARIABLES
    saga,        \* state of the saga
    step,        \* step[s]: state of the step
    run,         \* run[s]: what is recorded about the Run of the step
    runs,        \* runs[s]: how many Runs the step used
    onItsWay,    \* onItsWay[s]: the request of the Run may still land
    effect,      \* effect[s]: how often the target applied the step
    closed,      \* steps whose operation key is closed
    plan,        \* the open repair: [region, undo] or NoPlan
    settled,     \* steps that a repair is done with (Step.Repaired)
    accepted,    \* somebody accepted that a retained step loses what it was built on
    undos,       \* undos[s]: how many attempts the inverse used
    undoOnWay,   \* undoOnWay[s]: a request of the inverse may still land
    undone       \* undone[s]: how often the target applied the inverse

runVars  == <<run, runs, onItsWay, effect>>
planVars == <<closed, plan, settled, accepted>>
undoVars == <<undos, undoOnWay, undone>>
vars     == <<saga, step, runVars, planVars, undoVars>>

NoPlan == [region |-> {}, undo |-> {}]

-----------------------------------------------------------------------------
(* The DAG *)

RECURSIVE Region(_)
\* The steps S and all that depends on one of them.
Region(S) ==
    LET more == S \cup {d \in Steps : Deps[d] \cap S # {}}
    IN IF more = S THEN S ELSE Region(more)

Dependents(s) == Region({s}) \ {s}

ASSUME Acyclic == \A s \in Steps : s \notin Region({d \in Steps : s \in Deps[d]})

-----------------------------------------------------------------------------
TypeOK ==
    /\ saga \in SagaStates
    /\ step \in [Steps -> StepStates]
    /\ run \in [Steps -> RunStates]
    /\ runs \in [Steps -> 0..MaxRuns]
    /\ onItsWay \in [Steps -> BOOLEAN]
    /\ effect \in [Steps -> 0..MaxRuns]
    /\ closed \subseteq Steps
    /\ plan \in [region : SUBSET Steps, undo : SUBSET Steps]
    /\ settled \subseteq Steps
    /\ accepted \in BOOLEAN
    /\ undos \in [Steps -> 0..MaxUndos]
    /\ undoOnWay \in [Steps -> BOOLEAN]
    /\ undone \in [Steps -> 0..MaxUndos]

Init ==
    /\ saga = "OPEN"
    /\ step = [s \in Steps |-> "PENDING"]
    /\ run = [s \in Steps |-> "none"]
    /\ runs = [s \in Steps |-> 0]
    /\ onItsWay = [s \in Steps |-> FALSE]
    /\ effect = [s \in Steps |-> 0]
    /\ closed = {}
    /\ plan = NoPlan
    /\ settled = {}
    /\ accepted = FALSE
    /\ undos = [s \in Steps |-> 0]
    /\ undoOnWay = [s \in Steps |-> FALSE]
    /\ undone = [s \in Steps |-> 0]

MoveSaga(to) ==
    /\ <<saga, to>> \in SagaTransitions
    /\ saga' = to

MoveStep(s, to) ==
    /\ <<step[s], to>> \in StepTransitions
    /\ step' = [step EXCEPT ![s] = to]

-----------------------------------------------------------------------------
(* Forward: the Runs of the steps *)

\* Claim the Run of s and send it.  An agent may do that whatever became of the
\* saga meanwhile: only the closed key stops it.
StartRun(s) ==
    /\ run[s] \in {"none", "failed"}
    /\ runs[s] < MaxRuns
    /\ s \notin closed                       \* read by the claim
    /\ KeepsOrder => \A d \in Deps[s] : step[d] = "COMMITTED"
    /\ run' = [run EXCEPT ![s] = "dispatched"]
    /\ runs' = [runs EXCEPT ![s] = @ + 1]
    /\ onItsWay' = [onItsWay EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<saga, step, effect, planVars, undoVars>>

RunLands(s) ==
    /\ onItsWay[s]
    /\ onItsWay' = [onItsWay EXCEPT ![s] = FALSE]
    /\ effect' = [effect EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<saga, step, run, runs, planVars, undoVars>>

RunIsLost(s) ==
    /\ onItsWay[s]
    /\ onItsWay' = [onItsWay EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<saga, step, run, runs, effect, planVars, undoVars>>

\* The outcome is recorded: what happened, or that nobody knows.
RunEnds(s) ==
    /\ run[s] \in {"dispatched", "uncertain"}
    /\ \/ /\ ~onItsWay[s]
          /\ run' = [run EXCEPT ![s] = IF effect[s] > 0 THEN "succeeded" ELSE "failed"]
       \/ /\ run[s] = "dispatched"
          /\ run' = [run EXCEPT ![s] = "uncertain"]
    /\ UNCHANGED <<saga, step, runs, onItsWay, effect, planVars, undoVars>>

CommitStep(s) ==
    /\ saga = "OPEN"
    /\ run[s] = "succeeded"
    /\ \A d \in Deps[s] : step[d] = "COMMITTED"
    /\ MoveStep(s, "COMMITTED")
    /\ UNCHANGED <<saga, runVars, planVars, undoVars>>

CommitSaga ==
    /\ plan = NoPlan
    /\ \A s \in Steps : step[s] = "COMMITTED" \/ s \in settled
    /\ saga = "OPEN"
    /\ MoveSaga("COMMITTED")
    /\ UNCHANGED <<step, runVars, planVars, undoVars>>

-----------------------------------------------------------------------------
(* Back: which steps may be given up *)

Open(s) == step[s] \in {"PENDING", "FAILED"}

\* The Run of a step that did not commit has, or may still get, an effect.
MayHaveActed(s) == Open(s) /\ run[s] \in {"dispatched", "uncertain", "succeeded"}

\* A pivot that stands blocks itself and all that it was built on
\* (tx.orderAroundPivot makes each earlier step with an effect a dependency).
PivotStands(s) ==
    \E p \in Pivots : p \in Region({s}) /\ (~Open(p) \/ MayHaveActed(p))

Blocked(s) == MayHaveActed(s) \/ PivotStands(s)

Undoable(s) == step[s] \in {"COMMITTED", "COMPENSATING", "COMPENSATION_UNCERTAIN", "COMPENSATION_FAILED"}

CloseSteps(S) == step' = [s \in Steps |-> IF s \in S /\ step[s] = "PENDING" THEN "FAILED" ELSE step[s]]

\* The facts about the Runs are read, the plan is made and the keys are closed
\* in one transaction.
BeginRepair(f, accept) ==
    LET region == Region({f})
        undo   == {s \in region : Undoable(s) /\ s \notin Retain}
        orphan == {s \in region \cap Retain : Undoable(s) /\ \E u \in undo : s \in Dependents(u)}
    IN /\ saga = "OPEN"
       /\ plan = NoPlan
       /\ f \notin settled
       /\ \A s \in region : ~Blocked(s)
       /\ orphan # {} => accept
       /\ plan' = [region |-> region, undo |-> undo]
       /\ accepted' = (accepted \/ (orphan # {} /\ accept))
       /\ closed' = closed \cup {s \in region : Open(s)}
       /\ CloseSteps(region)
       /\ UNCHANGED <<saga, settled, runVars, undoVars>>

EndRepair ==
    /\ saga = "OPEN"
    /\ plan # NoPlan
    /\ \A s \in plan.undo : step[s] = "COMPENSATED"
    /\ settled' = settled \cup plan.region
    /\ plan' = NoPlan
    /\ UNCHANGED <<saga, step, closed, accepted, runVars, undoVars>>

\* Compensate the whole saga, or go on with that.  It replaces an open repair.
BeginUndo ==
    /\ saga \in {"OPEN", "COMPENSATION_UNCERTAIN", "ABORTED"}
    /\ \A s \in Steps : ~Blocked(s)
    /\ MoveSaga("COMPENSATING")
    /\ plan' = NoPlan
    /\ closed' = closed \cup {s \in Steps : Open(s)}
    /\ CloseSteps(Steps)
    /\ UNCHANGED <<settled, accepted, runVars, undoVars>>

\* Compensation stops at the first inverse that did not work.
HaltUndo ==
    /\ \E s \in Steps :
          \/ step[s] = "COMPENSATION_UNCERTAIN" /\ MoveSaga("COMPENSATION_UNCERTAIN")
          \/ step[s] = "COMPENSATION_FAILED" /\ MoveSaga("ABORTED")
    /\ UNCHANGED <<step, runVars, planVars, undoVars>>

EndUndo ==
    /\ saga = "COMPENSATING"
    /\ \A s \in Steps : ~Undoable(s)
    /\ MoveSaga("COMPENSATED")
    /\ UNCHANGED <<step, runVars, planVars, undoVars>>

-----------------------------------------------------------------------------
(* Back: the inverse of one step *)

\* What the open repair or the compensation has to undo.
ToUndo == IF saga = "COMPENSATING" THEN {s \in Steps : Undoable(s)}
          ELSE IF saga = "OPEN" THEN plan.undo ELSE {}

\* The inverse of s is claimed and sent.  Whatever depends on s comes first.
StartInverse(s) ==
    /\ s \in ToUndo
    /\ step[s] \in {"COMMITTED", "COMPENSATION_FAILED"}   \* never while an attempt has no outcome
    /\ undos[s] < MaxUndos
    /\ \A d \in Dependents(s) \cap ToUndo : step[d] = "COMPENSATED"
    /\ MoveStep(s, "COMPENSATING")
    /\ undos' = [undos EXCEPT ![s] = @ + 1]
    /\ undoOnWay' = [undoOnWay EXCEPT ![s] = TRUE]
    /\ UNCHANGED <<saga, runVars, planVars, undone>>

InverseLands(s) ==
    /\ undoOnWay[s]
    /\ undoOnWay' = [undoOnWay EXCEPT ![s] = FALSE]
    /\ undone' = [undone EXCEPT ![s] = @ + 1]
    /\ UNCHANGED <<saga, step, runVars, planVars, undos>>

InverseIsLost(s) ==
    /\ undoOnWay[s]
    /\ undoOnWay' = [undoOnWay EXCEPT ![s] = FALSE]
    /\ UNCHANGED <<saga, step, runVars, planVars, undos, undone>>

\* The outcome of the attempt: applied, certainly not applied, or unknown.
\* An operator or a probe ends the last one (ResolveStep).
InverseEnds(s) ==
    /\ \/ /\ step[s] \in {"COMPENSATING", "COMPENSATION_UNCERTAIN"}
          /\ ~undoOnWay[s]                   \* S2: a late inverse can still land
          /\ MoveStep(s, IF undone[s] > 0 THEN "COMPENSATED" ELSE "COMPENSATION_FAILED")
       \/ /\ step[s] = "COMPENSATING"
          /\ MoveStep(s, "COMPENSATION_UNCERTAIN")
    /\ UNCHANGED <<saga, runVars, planVars, undoVars>>

-----------------------------------------------------------------------------
\* The saga is over, or an agent left it at a point where it may stay: nothing
\* is on its way and the next move is up to a person.
Idle ==
    /\ \A s \in Steps : ~onItsWay[s] /\ ~undoOnWay[s]
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Steps :
          \/ StartRun(s) \/ RunLands(s) \/ RunIsLost(s) \/ RunEnds(s) \/ CommitStep(s)
          \/ StartInverse(s) \/ InverseLands(s) \/ InverseIsLost(s) \/ InverseEnds(s)
          \/ \E accept \in BOOLEAN : BeginRepair(s, accept)
    \/ CommitSaga \/ EndRepair \/ BeginUndo \/ HaltUndo \/ EndUndo
    \/ Idle

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
(* Safety *)

\* Each effect happens once and is undone at most once, also when an inverse
\* lands late.
EffectOnce == \A s \in Steps : effect[s] <= 1
UndoneOnce == \A s \in Steps : undone[s] <= effect[s]

\* The effect is gone, or never was, and nothing of it can still land.
Gone(s) == effect[s] = undone[s] /\ ~onItsWay[s] /\ ~undoOnWay[s]

\* While s is undone, nothing stands that was built on it, unless somebody
\* accepted that for a retained step.
DependentsGoFirst ==
    \A s \in Steps :
        undos[s] > 0 => \A d \in Dependents(s) : Gone(d) \/ (accepted /\ d \in Retain)

\* What a pivot was built on stays.
PivotIsKept ==
    \A p \in Pivots, s \in Steps : (effect[p] > 0 /\ p \in Region({s})) => undos[s] = 0

\* A step that was given up never gets an effect: the claim of its Run and the
\* change of the saga cannot miss each other (B4).
GivenUpStaysGone ==
    \A s \in Steps : step[s] = "FAILED" => effect[s] = 0 /\ ~onItsWay[s]

\* The two ways to end say the truth.
CompensatedIsGone == saga = "COMPENSATED" => \A s \in Steps : Gone(s)
CommittedIsWhole  ==
    saga = "COMMITTED" =>
        \A s \in Steps : (step[s] = "COMMITTED" /\ effect[s] = 1 /\ undos[s] = 0) \/ Gone(s)

\* An end is an end.
Over == saga \in {"COMMITTED", "COMPENSATED"}
EndsStay == [][~Over]_vars

-----------------------------------------------------------------------------
(***************************************************************************)
(* Liveness: a repair or a compensation that was started comes to its end, *)
(* if an inverse that is repeated is applied in the end.  With a bound on  *)
(* the attempts the last one has to be.                                    *)
(***************************************************************************)

Fairness ==
    /\ \A s \in Steps :
          /\ SF_vars(StartInverse(s))  \* each round tries an inverse before it stops at one
          /\ WF_vars(InverseLands(s) \/ InverseIsLost(s))
          /\ WF_vars(~undoOnWay[s] /\ InverseEnds(s))
    /\ WF_vars(EndRepair)
    /\ WF_vars(BeginUndo /\ saga # "OPEN")
    /\ WF_vars(EndUndo)

LastInverseLands ==
    \A s \in Steps : (undos[s] = MaxUndos /\ undoOnWay[s] /\ ~undoOnWay'[s]) => undone'[s] = undone[s] + 1

FairSpec == Init /\ [][Next /\ LastInverseLands]_vars /\ Fairness

UndoEnds   == (saga = "COMPENSATING") ~> (saga = "COMPENSATED")
RepairEnds == (plan # NoPlan) ~> (plan = NoPlan)

-----------------------------------------------------------------------------
(* The shapes that the configurations use *)

\* b and c were built on a, and d on c.  A repair keeps c.
FanSteps == {"a", "b", "c", "d"}
FanDeps  == [s \in FanSteps |-> CASE s = "a" -> {} [] s \in {"b", "c"} -> {"a"} [] s = "d" -> {"c"}]

\* b was built on a, and c on b.
ChainSteps == {"a", "b", "c"}
ChainDeps  == [s \in ChainSteps |-> CASE s = "a" -> {} [] s = "b" -> {"a"} [] s = "c" -> {"b"}]

\* p cannot be undone; d comes after it and can only go forward.
PivotSteps == {"a", "b", "p", "d"}
PivotDeps  == [s \in PivotSteps |->
                  CASE s = "a" -> {} [] s = "b" -> {"a"} [] s = "p" -> {"a", "b"} [] s = "d" -> {"p"}]
=============================================================================
