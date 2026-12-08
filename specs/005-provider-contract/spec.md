# Feature: interchangeable AI providers

Status: accepted PoC baseline  
Primary requirements: `FR-SET-01`, `NFR-02`, `NFR-03`; `FR-EVA-04` is deferred by the 2026-12-04 user decision

## What and why

This feature keeps OpenRouter details behind one small interface. Feature code asks for structured output and does not know provider-specific HTTP details.

## Configured models

| Role | Provider | Model |
| --- | --- | --- |
| Threat generation | OpenRouter | `deepseek/deepseek-v4.1-flash` |
| DFD generation | OpenRouter | `qwen/qwen3.8-flash` |
| Operational threat fallback | OpenRouter | Disabled by default; optionally configured to a distinct model |

The DeepSeek threat-generation provider requests `reasoning.effort: high` and
`provider.require_parameters: true` by default. DFD generation and evaluation
judging do not inherit this threat-only setting. The output-token ceiling and
per-operation cost guard still apply.
Enumeration defaults to medium reasoning effort and a 32,768 output-token ceiling; the gap-check call (ADR 0023) uses the same settings.
Mapping defaults to high effort and 32,768 tokens; review defaults to medium
effort and 8,192 tokens (ADR 0022). The provider timeout defaults to 240 seconds
so a long high-effort call completes. Each stage's
effort and cap are bound to the run checkpoint and recorded in the run report.
An existing checkpoint retains the stage settings with which it was created.
Threat requests use an ordered, configurable provider allowlist and require
supported parameters. The default order is DeepInfra, Fireworks, Together. Each call records its serving provider, finish reason,
and reasoning-token usage when reported by OpenRouter.
Every HTTP response attempt, including empty and invalid responses, retains its
raw body, response ID, finish reason, serving provider, and usage in local run
records. Empty content is a retryable provider-response error, not a schema
error. Bounded retries use backoff and the next configured provider when one
is available, with routing fallback disabled for each retry request.
For a mapping response with finish reason `length`, whether its content is
empty or partial, discard the content and retry once with a lower effort and a
higher cap, within the configured per-run cost ceiling. A cut-off mapping or
mapping-repair response is never parsed, repaired, or checkpointed; a cut-off
repair leaves its technique IDs unresolved. A second reasoning-budget exhaustion excludes that candidate as
`mapping_incomplete`; the existing exclusion gate and a consecutive-exhaustion
limit still protect publication. An explicit resume override applies only to
the first uncached mapping batch and is recorded with the run.
Mapping and review calls for different candidates may run concurrently, up to a configured limit (default 4). Each call reserves its estimated maximum cost before it starts, so concurrent calls cannot jointly exceed the per-run cost ceiling. Results are applied in candidate order, so exclusions, gates, and the published order do not depend on timing. Checkpoint stages for these calls are keyed by candidate, so a resumed run repeats only unfinished calls. Retrieval query embeddings for all candidates are requested together in one batched call.

Model names are configuration, not scattered constants. Local/Ollama adapters are not part of this PoC.
ADR 0014 supersedes ADR 0010's active model selection; model IDs remain configurable.

## Minimal interface

```text
generate_structured(task, messages, response_schema, settings) -> ProviderResult
embed(texts, task_type) -> vectors
```

`ProviderResult` contains success/failure, parsed output, provider, model, latency, available usage totals, and a safe error code/message. The adapter returns parsed JSON only after provider response parsing; the application then validates it against the authoritative schema and business rules.

Before DFD schema validation, the application may perform only lossless structural normalization: `null` optional descriptions/protocols become empty strings and a `null` optional quote is omitted. It does not repair names, IDs, endpoints, evidence locators, relationships, mappings, or other semantic content.

## Tasks

The PoC may use one call or a few sequential calls for:

- `dfd_extract`
- `threat_enumerate`
- `technique_map`
- `mitigate_and_review`

This preserves the SRS multistep behavior without requiring a reusable orchestration framework. A published threat set uses one generation provider throughout; GraphRAG evidence is application-supplied.

## Retry and fallback

- On timeout, rate limit, temporary provider failure, or malformed JSON: retry once.
- If the configured threat model still fails for one of those operational reasons and a distinct fallback is configured, restart that logical generation with the fallback using the same inputs.
- Do not automatically fallback on missing credentials, explicit safety refusal, invalid user input, privacy/consent failure, or spend-limit failure.
- If fallback also fails, return an error and preserve the previous successful state.
- One malformed response never crashes the application.

## Privacy and cost controls

- API keys remain server-side and come from environment/configuration, never source control.
- The user acknowledges that document/DFD content is sent to cloud providers.
- OpenRouter calls require a configured maximum cost per operation. A simple pre-call estimate and refusal above the limit are sufficient for the PoC.
- Normal tests use fake/recorded adapters; live tests are explicitly marked.

## Later, not required for the PoC

Side-by-side model comparison is deferred by the 2026-12-04 user decision.

Budget reservation ledgers, daily atomic spend accounting, provider capability negotiation, prompt hashing, raw-response hashing, token-perfect equivalence, multi-stage retry lineage, and generic plugin providers.

## Acceptance checks

- The same feature service can call either provider from configuration.
- A malformed primary-model response retries and can fall back without crashing.
- A safety refusal is shown and does not silently route elsewhere.
- Generated threat sets identify the provider/model and approved DFD version, including when operational fallback is used.
