# ADR 0002: DFD generation boundary

Status: accepted for Checkpoint B; provider revised 2026-11-13  
Date: 2026-11-12; revised 2026-11-13

## Decision

- Use the OpenRouter chat-completions API behind a provider-neutral interface.
- Use configurable `openai/gpt-5.4-mini` as primary with schema-shaped required tool arguments and inline PNG/JPEG input. The tool is a structured-output envelope only and is never executed.
- Keep `deepseek/deepseek-v4.1-flash-1017` as the later operational fallback and independent comparator.
- Give the provider a simplified DFD extraction schema with local node keys, not application IDs.
- Assign UUIDs and approval/version metadata in application code.
- Validate provider output, then validate the assembled authoritative DFD with JSON Schema and deterministic cross-record checks.
- Store semantic DFD JSON and React Flow layout JSON separately in SQLite.
- Store only one current DFD per project for the PoC.

## Rationale

The provider-facing schema stays within a portable JSON Schema subset supported by both configured OpenRouter models, while the application retains control of identity, approval, and referential integrity. Separate layout avoids making a drag operation a semantic edit. A single current DFD matches the simplified PoC domain model.

## Consequences

Checkpoint B calls the configured OpenRouter primary model only. Automatic DeepSeek fallback remains behind the same provider boundary but is added in Checkpoint D. Automated tests inject a fake provider and do not need an API key or network call.
