# Feature: interchangeable AI providers

Status: accepted PoC baseline  
Primary requirements: `FR-SET-01`, `FR-EVA-04`, `NFR-02`, `NFR-03`

## What and why

This feature keeps OpenRouter details behind one small interface. Feature code asks for structured output and does not know provider-specific HTTP details.

## Configured models

| Role | Provider | Model |
| --- | --- | --- |
| Primary | OpenRouter | `openai/gpt-5.4` |
| Fallback and comparator | OpenRouter | `deepseek/deepseek-v4.1-flash-1017` |

Model names are configuration, not scattered constants. Local/Ollama adapters are not part of this PoC.
The primary-model change is recorded in ADR 0010; the model remains configurable.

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
- If the configured primary model still fails for one of those operational reasons and fallback is enabled, restart that logical generation with DeepSeek using the same inputs.
- Do not automatically fallback on missing credentials, explicit safety refusal, invalid user input, privacy/consent failure, or spend-limit failure.
- If fallback also fails, return an error and preserve the previous successful state.
- One malformed response never crashes the application.

## Comparison

For comparison, call the configured primary model and DeepSeek independently with the same approved DFD, retrieved evidence, selected frameworks, prompt template, and generation settings as far as the APIs allow. Store separate results. One successful side is a partial comparison, not a completed comparison.

## Privacy and cost controls

- API keys remain server-side and come from environment/configuration, never source control.
- The user acknowledges that document/DFD content is sent to cloud providers.
- OpenRouter calls require a configured maximum cost per operation. A simple pre-call estimate and refusal above the limit are sufficient for the PoC.
- Normal tests use fake/recorded adapters; live tests are explicitly marked.

## Later, not required for the PoC

Budget reservation ledgers, daily atomic spend accounting, provider capability negotiation, prompt hashing, raw-response hashing, token-perfect equivalence, multi-stage retry lineage, and generic plugin providers.

## Acceptance checks

- The same feature service can call either provider from configuration.
- A malformed primary-model response retries and can fall back without crashing.
- A safety refusal is shown and does not silently route elsewhere.
- Comparison results identify provider/model and use the same DFD version.
