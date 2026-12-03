# ADR 0009: Account for every offered technique during mapping

Status: accepted for Checkpoint D, 2026-12-01

## Context

The scenario-focused ATT&CK retrieval in ADR 0008 supplies a defensible
technique in all four provisionally clear positive cases from the saved
19-threat set. It also returns irrelevant options. The prior mapper explained
selected IDs but could ignore the remaining shortlist without a decision.
Case 15 selected an exhaustion technique and an unrelated Cloud Service
Hijacking technique even though the latter's compromised SaaS prerequisite
was absent from the scenario.

## Decision

The existing `technique_map` stage must account for every offered technique:
The mapper now returns one `judgments` entry per supplied technique ID, with
`fit=yes|no`, a scenario quote, a technique-description quote, a prerequisite,
and a reason. For yes decisions, both quotes must be nonempty verbatim
substrings of the corresponding source texts. The application checks that
each offered ID occurs exactly once, then derives `technique_ids`, `mapped`
or `no_defensible_mapping`, and the published reason. It retains all graph ID
checks. Shared words and imagined follow-on actions remain insufficient.

This is one mapping stage, not an independent review model call. Intermediate
yes/no accounting is not added to the published threat schema. Exact quotes
make invented evidence detectable but do not prove semantic fit.

The first approved frozen replay asked one response to judge all 19 scenarios
and about 228 offered IDs. The model omitted a decision for case 1, invented
an attacker action for case 10, and retained several weak selections. The
application rejected that response. The same mapping stage now processes at
most three candidates per request, using the same provider and schema rules.
This increases mapping requests and cost but reduces response size and
cross-scenario interference.

## Evaluation boundary

The saved 19 scenarios, 11 provisional labels, eight unresolved labels, and
the 12-technique production shortlists have been frozen locally in ignored
`.data/mapping-frozen.json`, including the exact catalog descriptions. The
frozen replay must not publish a threat set. The user approved one live
OpenRouter replay, which returned raw proposals but failed the application's
completeness check. The batching change has fake-backed tests but has not
been live-replayed. Semantic improvement cannot be claimed until the batched
replay and manual review are completed. Deterministic partition checks prove
that every ID received a yes/no decision; they cannot prove the model's
decision is semantically true.

The read-only replay accepts an explicit `--model` choice between
`openai/gpt-5.4-mini` and `openai/gpt-5.4`. It uses the same frozen scenarios,
shortlists, descriptions, prompt, and schema for both, and saves separate
ignored reports by model. The replay uses model-specific token prices for
its local per-request spend estimate. Production model selection is unchanged.
