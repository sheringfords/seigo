----------------------------- MODULE APPALedger -----------------------------
(***************************************************************************)
(* The per-principal bit ledger of disposable child scopes (RFC-004,       *)
(* internal/ifc/ledger.go).                                                *)
(*                                                                         *)
(* A child scope returns one outcome to its parent: a value of its exit    *)
(* shape, "refused", "expired" or the answer that a label was above the    *)
(* ceiling.  With N possible outcomes that is at most log2(N) bits: the    *)
(* min-entropy leakage of a channel is at most the logarithm of the number *)
(* of its outputs (Smith, FOSSACS 2009), and the leakage of channels that  *)
(* are used one after the other adds up at most (Alvim et al., CSF 2012).  *)
(* The ledger charges the cost before the child exists, in the same atomic *)
(* write that enters it in the index of active scopes, and never gives it  *)
(* back.  Only an operator's grant adds to it.                             *)
(*                                                                         *)
(* The cost is booked twice: for the principal, and for every secret label *)
(* that the child may carry.  Each label has a budget of its own.          *)
(*                                                                         *)
(* A fork needs one of MaxActive slots.  Whether one is free depends on    *)
(* the children as soon as the parent has forked that many, so from then   *)
(* on each answer ("forked" and "too many") costs SlotCost more.           *)
(*                                                                         *)
(* `leaked` and `labelLeaked` are history variables: the cost of every     *)
(* scope whose outcome the parent has seen.  That one outcome is worth at  *)
(* most its cost is the counting argument, which the Go property tests     *)
(* check against the code; this model checks that the costs compose.  The  *)
(* model is one pool, the allowance.  A crash between the charge and the   *)
(* creation of the scope is a scope that stays "charged" and keeps its     *)
(* slot.                                                                   *)
(***************************************************************************)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Scopes,        \* scope identifiers
    Labels,        \* secret labels
    Costs,         \* possible costs of a fork (units: thousandths of a bit)
    SlotCost,      \* cost of an answer that depends on the slots
    MaxActive,     \* number of slots
    Allowance,     \* what may be spent without a grant
    LabelBudget,   \* what may be spent about one label
    GrantSizes,    \* sizes of operator grants
    MaxGranted     \* bound on the total granted (keeps the state space finite)

VARIABLES
    granted,      \* allowance plus grants
    spent,        \* sum of all charges
    labelSpent,   \* labelSpent[l]: sum of the charges booked for label l
    st,           \* st[s] \in ScopeStates
    cost,         \* cost[s]: what the fork of s was charged
    about,        \* about[s]: labels that s may carry
    leaked,       \* history: cost of what the parent has seen
    labelLeaked,  \* history: the same for the outcomes that can be about l
    slotAnswers   \* history: answers that depended on the slots

vars == <<granted, spent, labelSpent, st, cost, about, leaked, labelLeaked, slotAnswers>>

ClosedStates == {"exited", "refused", "expired", "ceiling"}
ScopeStates  == {"none", "charged", "active"} \cup ClosedStates

\* The scopes that hold a slot, and all that the parent has forked.
Open      == {s \in Scopes : st[s] \in {"charged", "active"}}
Forked    == {s \in Scopes : st[s] # "none"}
Contended == Cardinality(Forked) >= MaxActive
SlotDue   == IF Contended THEN SlotCost ELSE 0

RECURSIVE Sum(_, _)
Sum(f, S) == IF S = {} THEN 0 ELSE LET s == CHOOSE x \in S : TRUE IN f[s] + Sum(f, S \ {s})

TypeOK ==
    /\ granted \in 0..MaxGranted
    /\ spent \in Nat
    /\ labelSpent \in [Labels -> Nat]
    /\ st \in [Scopes -> ScopeStates]
    /\ cost \in [Scopes -> Nat]
    /\ about \in [Scopes -> SUBSET Labels]
    /\ leaked \in Nat
    /\ labelLeaked \in [Labels -> Nat]
    /\ slotAnswers \in Nat

Init ==
    /\ granted = Allowance
    /\ spent = 0
    /\ labelSpent = [l \in Labels |-> 0]
    /\ st = [s \in Scopes |-> "none"]
    /\ cost = [s \in Scopes |-> 0]
    /\ about = [s \in Scopes |-> {}]
    /\ leaked = 0
    /\ labelLeaked = [l \in Labels |-> 0]
    /\ slotAnswers = 0

\* The ledger can pay c for a child that may carry the labels ls.
CanPay(c, ls) ==
    /\ c <= granted - spent
    /\ \A l \in ls : c <= LabelBudget - labelSpent[l] \* the budget of the label

Book(c, ls) ==
    /\ spent' = spent + c
    /\ labelSpent' = [l \in Labels |-> IF l \in ls THEN labelSpent[l] + c ELSE labelSpent[l]] \* only these

SeeSlots ==
    /\ leaked' = leaked + SlotDue
    /\ slotAnswers' = slotAnswers + (IF Contended THEN 1 ELSE 0)

\* Fork, first write: check, charge and index in one UpdateKV.
Charge(s, c, ls) ==
    /\ st[s] = "none"
    /\ CanPay(c + SlotDue, ls)
    /\ Cardinality(Open) < MaxActive
    /\ Book(c + SlotDue, ls) \* the fork and its answer
    /\ SeeSlots
    /\ cost' = [cost EXCEPT ![s] = c]
    /\ about' = [about EXCEPT ![s] = ls]
    /\ st' = [st EXCEPT ![s] = "charged"]
    /\ labelLeaked' = [l \in Labels |-> IF l \in ls THEN labelLeaked[l] + SlotDue ELSE labelLeaked[l]]
    /\ UNCHANGED granted

\* 409 too_many_active_scopes.  The budget is checked first, for the whole
\* fork, so that a refusal by the budget tells nothing about the slots.
TooMany(c, ls) ==
    /\ CanPay(c + SlotDue, ls)
    /\ Cardinality(Open) >= MaxActive
    /\ Book(SlotDue, ls) \* the answer alone
    /\ SeeSlots
    /\ labelLeaked' = [l \in Labels |-> IF l \in ls THEN labelLeaked[l] + SlotDue ELSE labelLeaked[l]]
    /\ UNCHANGED <<granted, st, cost, about>>

\* Fork, second write: the scope record.  It may never happen (crash).
Create(s) ==
    /\ st[s] = "charged"
    /\ st' = [st EXCEPT ![s] = "active"]
    /\ UNCHANGED <<granted, spent, labelSpent, cost, about, leaked, labelLeaked, slotAnswers>>

\* Every way to close a scope shows the parent one outcome, once.
Close(s, how) ==
    /\ st[s] = "active"
    /\ st' = [st EXCEPT ![s] = how]
    /\ leaked' = leaked + cost[s]
    /\ labelLeaked' = [l \in Labels |-> IF l \in about[s] THEN labelLeaked[l] + cost[s] ELSE labelLeaked[l]]
    /\ UNCHANGED spent \* no refund
    /\ UNCHANGED <<granted, labelSpent, cost, about, slotAnswers>>

\* An operator's signed ifc_budget_grant. It names no label.
Grant(g) ==
    /\ granted + g <= MaxGranted
    /\ granted' = granted + g
    /\ UNCHANGED <<spent, labelSpent, st, cost, about, leaked, labelLeaked, slotAnswers>>

Next ==
    \/ \E s \in Scopes :
          \/ \E c \in Costs, ls \in SUBSET Labels : Charge(s, c, ls)
          \/ Create(s)
          \/ \E how \in ClosedStates : Close(s, how)
    \/ \E c \in Costs, ls \in SUBSET Labels : TooMany(c, ls)
    \/ \E g \in GrantSizes : Grant(g)

Spec == Init /\ [][Next]_vars

-----------------------------------------------------------------------------
\* A principal never spends more than it was granted.
SpentLeqGranted == spent <= granted

\* What the parent learned from all its children is within what was charged,
\* and so within what was granted, for any interleaving of forks and exits.
LeakedLeqSpent == leaked <= spent

\* No label is spent beyond its own budget, however much the principal was
\* granted.
LabelSpentLeqBudget == \A l \in Labels : labelSpent[l] <= LabelBudget

\* The same bound for each secret: what was learned that can be about it is
\* within what was charged to it.
LabelLeakedLeqLabelSpent == \A l \in Labels : labelLeaked[l] <= labelSpent[l]

\* Isolation: a label pays for the forks that may carry it and for answers about
\* slots, and for nothing else.
LabelIsolation ==
    \A l \in Labels :
        LET own == Sum(cost, {s \in Scopes : l \in about[s]})
        IN  /\ labelSpent[l] >= own
            /\ labelSpent[l] <= own + SlotCost * slotAnswers

\* Every fork and every answer about the slots was paid for, exactly once.
AnswersCharged == spent = Sum(cost, Scopes) + SlotCost * slotAnswers

\* Charges are never given back, and grants are never taken back.
SpentMonotone   == [][spent' >= spent /\ \A l \in Labels : labelSpent'[l] >= labelSpent[l]]_vars
GrantedMonotone == [][granted' >= granted]_vars

\* Only a grant raises what may be spent.
OnlyGrantsAdd == [][granted' # granted => \E g \in GrantSizes : Grant(g)]_vars

\* The answer about the slots changes only when the ledger pays for it.
SlotAnswersArePaid == [][slotAnswers' # slotAnswers => spent' > spent]_vars

=============================================================================
