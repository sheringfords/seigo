----------------------------- MODULE APPALedger -----------------------------
(***************************************************************************)
(* The per-principal bit ledger of disposable child scopes (RFC-004,       *)
(* internal/ifc/ledger.go).                                                *)
(*                                                                         *)
(* A child scope returns one outcome to its parent: a value of its exit    *)
(* shape, "refused" or "expired".  With N possible outcomes that is at     *)
(* most log2(N) bits.  The ledger charges that cost before the child       *)
(* exists, in the same atomic write that enters it in the index of active  *)
(* scopes, and never gives it back.  Only an operator's grant adds to it.  *)
(*                                                                         *)
(* `leaked` is a history variable: the cost of every scope whose outcome   *)
(* the parent has seen.  That one outcome is worth at most its cost is the *)
(* counting argument, which the Go property tests check against the code;  *)
(* this model checks that the costs compose.  The model is one pool: the   *)
(* allowance, or one declassifying grant.  A crash between the charge and  *)
(* the creation of the scope is a scope that stays "charged".              *)
(***************************************************************************)
EXTENDS Naturals

CONSTANTS
    Scopes,      \* scope identifiers
    Costs,       \* possible costs of a fork (units: thousandths of a bit)
    Allowance,   \* what may be spent without a grant
    GrantSizes,  \* sizes of operator grants
    MaxGranted   \* bound on the total granted (keeps the state space finite)

VARIABLES
    granted,  \* allowance plus grants
    spent,    \* sum of all charges
    st,       \* st[s] \in ScopeStates
    cost,     \* cost[s]: what the fork of s was charged
    leaked    \* history: cost of the scopes whose outcome was seen

vars == <<granted, spent, st, cost, leaked>>

ClosedStates == {"exited", "refused", "expired"}
ScopeStates  == {"none", "charged", "active"} \cup ClosedStates

TypeOK ==
    /\ granted \in 0..MaxGranted
    /\ spent \in Nat
    /\ st \in [Scopes -> ScopeStates]
    /\ cost \in [Scopes -> Costs \cup {0}]
    /\ leaked \in Nat

Init ==
    /\ granted = Allowance
    /\ spent = 0
    /\ st = [s \in Scopes |-> "none"]
    /\ cost = [s \in Scopes |-> 0]
    /\ leaked = 0

\* Fork, first write: check, charge and index in one UpdateKV.
Charge(s, c) ==
    /\ st[s] = "none"
    /\ c <= granted - spent
    /\ spent' = spent + c
    /\ cost' = [cost EXCEPT ![s] = c]
    /\ st' = [st EXCEPT ![s] = "charged"]
    /\ UNCHANGED <<granted, leaked>>

\* Fork, second write: the scope record.  It may never happen (crash).
Create(s) ==
    /\ st[s] = "charged"
    /\ st' = [st EXCEPT ![s] = "active"]
    /\ UNCHANGED <<granted, spent, cost, leaked>>

\* Every way to close a scope shows the parent one outcome, once.
Close(s, how) ==
    /\ st[s] = "active"
    /\ st' = [st EXCEPT ![s] = how]
    /\ leaked' = leaked + cost[s]
    /\ UNCHANGED spent \* no refund
    /\ UNCHANGED <<granted, cost>>

\* An operator's signed ifc_budget_grant.
Grant(g) ==
    /\ granted + g <= MaxGranted
    /\ granted' = granted + g
    /\ UNCHANGED <<spent, st, cost, leaked>>

Next ==
    \/ \E s \in Scopes :
          \/ \E c \in Costs : Charge(s, c)
          \/ Create(s)
          \/ \E how \in ClosedStates : Close(s, how)
    \/ \E g \in GrantSizes : Grant(g)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* A principal never spends more than it was granted.
SpentLeqGranted == spent <= granted

\* What the parent learned from all its children is within what was charged,
\* and so within what was granted, for any interleaving of forks and exits.
LeakedLeqSpent == leaked <= spent

\* Charges are never given back, and grants are never taken back.
SpentMonotone   == [][spent' >= spent]_vars
GrantedMonotone == [][granted' >= granted]_vars

\* Only a grant raises what may be spent.
OnlyGrantsAdd == [][granted' # granted => \E g \in GrantSizes : Grant(g)]_vars

=============================================================================
