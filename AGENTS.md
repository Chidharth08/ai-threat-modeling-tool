# Project instructions

## Purpose

Build a proof-of-concept AI-assisted threat-modeling tool.

## Sources of truth

1. Accepted specifications under `specs/`
2. JSON schemas under `specs/schemas/`
3. Approved phase plan under `plans/`
4. Architecture decisions under `decisions/`

If implementation and specification disagree, stop and report the
difference. Do not silently change either one.

## Development workflow

- Work on one approved phase at a time.
- Before editing, identify the relevant requirements and acceptance criteria.
- Write or update tests before implementation.
- Make the smallest change that satisfies the tests.
- Run the validation commands specified by the phase.
- Do not begin the next phase automatically.
- Do not add requirements that are absent from the specifications.
- Record significant architectural choices in an ADR.

## AI-specific rules

- Treat model output as untrusted input.
- Validate all model output against a schema.
- Never allow a model to invent knowledge-base identifiers.
- Keep provider-specific code behind the provider interface.
- Tests must not require live paid API calls unless explicitly marked.
- Never commit API keys, uploaded documents or model responses containing
  sensitive information.
