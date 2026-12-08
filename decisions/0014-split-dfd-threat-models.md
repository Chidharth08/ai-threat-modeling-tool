# ADR 0014: Separate DFD and threat generation models

Status: Accepted (2026-12-05)

## Context

The prior default used GPT-5.4 for both DFD and threat generation, with DeepSeek as an operational fallback. The user chose lower-cost models for the two generation tasks.

## Decision

Use `qwen/qwen3.8-flash` for DFD generation and `deepseek/deepseek-v4.1-flash` for threat generation through the existing OpenRouter provider interface. Keep both model IDs configurable. Disable automatic threat fallback by default; a separately configured, distinct fallback remains possible. Use model-specific default cost estimates for the provider's existing pre-call limit. The evaluation matcher continues to use DeepSeek V4.1 Flash and the embedding model remains unchanged.

This supersedes ADR 0010's active primary-model selection and ADR 0002's active DFD-model selection. Historical replay artifacts and tests remain archival.

## Consequences

DFD and threat generation no longer share one model setting. New threat checkpoints are bound to the DeepSeek model ID; older GPT checkpoints cannot be reused. Previous runs retain their recorded model IDs and do not enter the new primary-model aggregate.
