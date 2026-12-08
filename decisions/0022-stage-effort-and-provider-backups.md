# ADR 0022: High-effort mapping, medium-effort review, backup providers

Status: Accepted (2026-12-06)

Supersedes ADR 0018's provisional low-effort mapping default and ADR 0017's review default.

## Context

The first complete run under ADR 0021 (32 candidates) used low-effort mapping and high-effort
review. Technique mapping is the hardest judgement in the pipeline. ADR 0018 chose low effort
because high effort exhausted an 8,192-token cap, not because of mapping quality. With a 32,768
cap and an adaptive retry up to 65,536, high effort has room to finish.

Review produces short, structured output and completed every call at high effort.

DeepSeek's own endpoint is no longer listed for `deepseek/deepseek-v4.1-flash`. With order
`DeepSeek,DeepInfra` and fallbacks disabled, DeepInfra was the only eligible host. A brief
OpenRouter "no endpoints found" response stopped a run before ADR 0021's routing retry existed.

## Decision

- Mapping defaults to **high** effort with a 32,768-token cap. The existing budget-exhaustion
  retry still lowers effort and doubles the cap.
- Review defaults to **medium** effort with an 8,192-token cap.
- `OPENROUTER_TIMEOUT_MS` defaults to 240,000. A high-effort call near the cap takes about
  3 minutes at the observed ~165 tokens/second.
- `OPENROUTER_THREAT_PROVIDER_ORDER` defaults to `DeepInfra,Fireworks,Together`. All three list
  structured outputs and reasoning effort for this model. Fallbacks outside the list stay
  disabled, and every attempt records the serving host.

## Consequences

Mapping calls are slower and cost more per run: about $0.3–0.6 instead of about $0.15, still well
under the $5 ceiling. Hosts may differ in quantization (DeepInfra serves fp8). Runs compared in
an evaluation should report which host served each call. A host change can explain small
differences in verdicts. The checkpoint binds stage settings and provider order, so runs under
these defaults start fresh.
