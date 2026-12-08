# ADR 0016: Batch and validate threat enumeration candidates

Status: Accepted (2026-12-05)

## Context

An enumeration call using DeepSeek V4.1 Flash returned a candidate without `target_id` while its 8,192 completion tokens exactly met the configured cap. The provider response did not preserve finish reason or raw output, so the cause could not be established from the capture. Repeating the whole run would incur unnecessary model cost.

## Decision

Enumerate related DFD targets in small batches with the full approved DFD as a stable prompt prefix. Request a 32,768 token cap and low reasoning effort for enumeration, while retaining high effort for later threat stages. Require strict JSON schema and a configured OpenRouter provider order with parameter support. Record the serving provider, finish reason, reasoning tokens, and raw enumeration response.

Validate each candidate separately against the schema and the approved DFD. Repair only invalid candidates with an allowed target ID enum. Exclude candidates that remain invalid after bounded repairs as unpublished `enumeration_incomplete` records. Continue to apply the combined exclusion gate and report enumeration and mapping exclusion rates separately.

When a response ends for length or reaches the cap, treat it as truncated and split the target batch. Never repair a truncated response as a field error. Checkpoint successful batches and truncation split decisions; checkpoint reuse remains opt-in and bound to the DFD, graph snapshot, model, provider order, prompt/schema version, temperature, effort, output cap, and batch sizes. Perform deterministic cross-batch duplicate removal before mapping.

## Consequences

More enumeration calls may be made, but each is smaller and failed batches can be retried without repeating completed work. Strict schema support and serving provider identity remain visible in the persisted call record. Candidate repair can use model calls, but cannot invent a DFD target identifier.
