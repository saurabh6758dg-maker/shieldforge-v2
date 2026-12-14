--------------------------- MODULE ShieldForgeCap ---------------------------
EXTENDS Naturals, FiniteSets

CONSTANTS Tokens, Subjects

VARIABLES burned, frozen, executions, tampered

TypeOK ==
    /\ burned \subseteq Tokens
    /\ frozen \subseteq Subjects
    /\ tampered \subseteq Tokens
    /\ executions \in [Tokens -> Nat]

Init ==
    /\ burned = {}
    /\ frozen = {}
    /\ tampered = {}
    /\ executions = [t \in Tokens |-> 0]

AuthorizeValid(t, s) ==
    /\ t \in Tokens /\ s \in Subjects
    /\ s \notin frozen
    /\ t \notin burned
    /\ burned' = burned \cup {t}
    /\ executions' = [executions EXCEPT ![t] = @ + 1]
    /\ UNCHANGED <<frozen, tampered>>

TamperAttempt(t) ==
    /\ t \in Tokens
    /\ t \notin burned
    /\ burned' = burned \cup {t}
    /\ tampered' = tampered \cup {t}
    /\ UNCHANGED <<frozen, executions>>

TriggerCanary(t, s) ==
    /\ t \in Tokens /\ s \in Subjects
    /\ frozen' = frozen \cup {s}
    /\ burned' = burned \cup {t}
    /\ UNCHANGED <<executions, tampered>>

Next ==
    \/ \E t \in Tokens, s \in Subjects : AuthorizeValid(t, s)
    \/ \E t \in Tokens : TamperAttempt(t)
    \/ \E t \in Tokens, s \in Subjects : TriggerCanary(t, s)

InvNoDoubleUse == \A t \in Tokens : executions[t] <= 1
InvBurnOnTamper == \A t \in tampered : executions[t] = 0
=============================================================================
