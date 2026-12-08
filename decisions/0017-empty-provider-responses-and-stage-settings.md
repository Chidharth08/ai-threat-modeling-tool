# ADR 0017: Preserve provider attempts and bind stage settings

Status: Accepted (2026-12-05)

## Context

A threat run completed enumeration and four mapping batches, then received two empty `technique_map` responses. The adapter classified these as retryable but discarded their response metadata. The saved low-effort enumeration checkpoint must remain resumable after changing the fresh-run default to medium.

## Decision

Retain the raw response body and provider metadata for every attempt in local run records. Classify empty content separately from schema errors, retry it with backoff, and select the next configured provider for that retry. Keep automatic provider fallback disabled on the request. Record requested effort, token cap, provider order, served provider, finish reason, usage, and reasoning tokens for each call.

Configure enumeration, mapping, and review effort and caps independently. Fresh enumeration defaults to medium effort with a 32,768 cap. Mapping and review retain high effort and an 8,192 cap. New checkpoints bind all three stage settings. Existing checkpoints retain their stored enumeration setting and historical mapping/review settings when resumed. Report the effective settings and empty-response rate with each run.

Provide an explicit single-call diagnostic for one enumeration batch or one checkpointed mapping candidate. It uses the production prompt and schema, displays the raw response, and never publishes a threat set.

## Consequences

The current low-effort checkpoint can resume its first failed mapping batch. The diagnostic makes one paid call only when explicitly run. Raw responses may contain sensitive data and remain in local ignored artifacts rather than source control.
