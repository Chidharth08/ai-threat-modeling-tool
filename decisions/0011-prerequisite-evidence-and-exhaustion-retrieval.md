# ADR 0011: Require prerequisite evidence and recover application exhaustion

Status: accepted for Checkpoint D, 2026-12-02

Amended by ADR 0023 (the application-exhaustion supplement is replaced).

## Context

A frozen 19-case GPT-5.4 replay passed structural validation but still marked
techniques yes when its own explanation identified a prerequisite absent from
the scenario. In case 11, repeated Logic Apps executions exhausted quotas,
but the vector shortlist omitted ATT&CK Application Exhaustion Flood. A
read-only lexical search of the active snapshot returned that technique first.

## Decision

Each mapping judgment now includes `prerequisite_quote`. A yes judgment with
a nontrivial prerequisite must quote an exact scenario excerpt supporting it;
`none required` uses an empty quote. The application verifies quote presence
and source membership. It also checks explicit capability qualifiers in the
opening technique definition, including theft, compromise, forgery, data
alteration in transit, and remote service exploitation,
against the scenario evidence. An unsupported yes is deterministically changed
to no; a provider fallback is not triggered. The prompt distinguishes token use from
token theft, cloud resource use from compromise, and repeated requests from
resource-intensive feature use. This remains the same mapping call and does
not add a second model reviewer.

For denial-of-service scenarios that mention repeated work and quotas or
execution resources, Checkpoint D adds one lexical ATT&CK search for
"Application Exhaustion Flood" using the shared Checkpoint C retrieval
engine. Only the exact active graph record with that name may supplement the
shortlist. One of twelve slots is reserved, with the displaced vector result
restored when the lexical result duplicates an existing vector result or is
absent. The graph remains the authority for IDs and descriptions.

## Limits

Exact quote membership catches absent or invented evidence. The qualifier
check catches a narrow class of contradictions; it cannot prove every semantic
prerequisite, and its conservative wording may reject paraphrases not covered
by the tests. The transit check is limited to definitions that explicitly say
"en route" or "in transit" so a general technique mentioning a possible
follow-on data manipulation behavior is not wrongly rejected.

The supplement addresses the observed case 11 retrieval miss. A read-only
combined retrieval and mapping replay on 2026-12-02 surfaced and selected
T1499.003 for that case. The final deterministic guard was applied offline to
the saved 19-case model judgments: no provisional label conflicts remained.
These labels have not received human review, and this is not a benchmark score.
