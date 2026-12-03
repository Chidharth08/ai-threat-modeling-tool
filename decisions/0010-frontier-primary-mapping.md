# ADR 0010: Use GPT-5.4 as the primary generation model

Status: accepted for Checkpoint D, 2026-12-02

## Context

The same frozen 19-scenario ATT&CK mapping input was replayed through
`openai/gpt-5.4-mini` and `openai/gpt-5.4`. GPT-5.4 completed the mapping
schema and deterministic checks; mini omitted or duplicated technique
judgments. On 11 provisional clear cases, both found four available positive
matches, while GPT-5.4 selected zero explicitly excluded IDs and mini one.
Eight additional cases have provisional, not independently reviewed, labels.

## Decision

The user approved GPT-5.4 as the primary model for the Checkpoint D workflow.
Because a published threat set must use one generation model, the configured
primary model changes for all generation stages, including DFD generation.
DeepSeek remains the operational fallback. Update the model-specific default
price estimates and local development configuration to the published
GPT-5.4 rates; retain the per-request spend limit. Keep the replay comparator
able to run either model independently.

For mapping, prefer a selected child technique over its parent when both
appear in the same decision. The prompt requires attention to the full
technique definition and its prerequisites, not isolated examples. The
application still checks identity and exact source quotes; neither can prove
semantic fit.

Batch `mitigate_and_review` across at most three candidates, as mapping
already does. The unbatched stage includes every evidence description in one
prompt and would exceed the GPT-5.4 per-request cost estimate on the frozen
19-candidate example. Batching preserves the same candidate/evidence contract.
The configurable per-request ceiling is set to $0.30 to allow headroom for
the broader CAPEC/CWE review context while retaining a spend guard.

## Limits

GPT-5.4 still made a questionable Cloud Service Hijacking selection in case
11, whose shortlist lacks an exhaustion technique. The graph is currently
unavailable, so the proposed retrieval improvement cannot be measured. This
remains a known retrieval/mapping quality issue, not a claim of complete
mapping accuracy. The frozen comparison is diagnostic, not the Checkpoint G
expert-reviewed benchmark.
