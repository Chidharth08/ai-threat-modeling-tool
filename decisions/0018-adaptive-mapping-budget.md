# ADR 0018: Adaptive mapping budget and independent technique judgments

Status: Accepted (2026-12-06)

This supersedes ADR 0017's fresh-run mapping defaults.

## Context

The diagnostic for candidate-5 used the production mapping settings (high effort, 8,192 completion tokens) and returned empty content at `finish_reason=length`. All 8,192 completion tokens were reasoning tokens. The current checkpoint has completed enumeration and four mapping batches.

## Decision

Fresh mapping runs provisionally use low effort and a 32,768 token cap. A reasoning-budget exhaustion retries once with lower effort and a larger cap, subject to the per-run cost ceiling. A candidate that exhausts the retry remains unpublished as `mapping_incomplete`; the 20% excluded-candidate gate and a configurable consecutive-failure limit still apply. Each response attempt records its settings and cost; run reports record total cost and whether any cost was estimated.

The new mapping prompt asks for an independent verdict for every technique ID. Application code retains the specific child when both parent and child fit. New checkpoints bind the new prompt version. Existing checkpoints retain the original prompt and can apply an explicit one-stage override to the first uncached mapping batch; the override is recorded.

A local comparison diagnostic can run three checkpointed candidates at low and medium effort, repeat one pair, and report content presence, keyed-verdict validity, reasoning tokens, cost, and IDs judged yes. The diagnostic does not publish or modify the production checkpoint. OpenRouter may report the selected provider without the reason earlier providers were skipped; unknown routing reasons are recorded as such.
The comparison saves each completed row locally and resumes matching settings
without repeating previously paid calls.

## Consequences

The current failed batch can resume at lower effort and a larger cap without replaying completed model calls. Baseline runs must use one frozen prompt version and comparable stage settings.
