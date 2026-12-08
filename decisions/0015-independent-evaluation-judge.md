# ADR 0015: Use an independent model for evaluation matching

Status: Accepted (2026-12-05)

## Context

DeepSeek V4.1 Flash now generates threats. Using the same model to propose golden-threat matches could introduce correlated judgment errors.

## Decision

Use `anthropic/claude-haiku-5.5` through OpenRouter for the evaluation match judge. Keep `deepseek/deepseek-v4.1-flash` for threat generation. The matcher still prefilters by target overlap and embedding similarity, evaluates at most three golden candidates per generated threat, saves proposals, and leaves final adjudication to a human. The offline scorer makes no model calls.

This supersedes the evaluation-judge choice in ADR 0014.
