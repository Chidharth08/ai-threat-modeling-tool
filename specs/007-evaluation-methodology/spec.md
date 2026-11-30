# Feature: PoC evaluation and model comparison

Status: accepted PoC baseline  
Primary requirements: `FR-EVA-01` through `FR-EVA-04`

## What and why

Evaluation answers a practical question: does the PoC find useful threats and produce valid mappings? It should provide credible evidence without turning a 2–3 week build into a research project.

## Reference fixtures

Create three small, version-controlled, synthetic or public fixtures:

1. a web application;
2. a mobile application with an API; and
3. an LLM-based application.

Each fixture contains an input design, an approved DFD, and an expert-reviewed golden list of important threats and expected technique mappings. One knowledgeable reviewer is acceptable for the PoC; note this limitation in the report.

## Evaluation run

For each fixture:

1. Use the same approved DFD for both providers.
2. Use the same GraphRAG evidence, frameworks, and prompt version.
3. Generate one successful raw threat set from `openai/gpt-5.4-mini` and one from DeepSeek.
4. Match generated threats to golden threats by target, attack scenario, and security outcome—not title wording alone.
5. Record ambiguous matches for human review.
6. Produce per-fixture and overall results.

One run per model/fixture is the required PoC baseline. If time and quota permit, repeat runs to discuss variability, but repeated trials and statistical tests are not required.

## Required metrics

- Threat precision = matched generated threats / generated threats.
- Threat recall = matched golden threats / golden threats.
- F1 may be reported as a useful summary.
- Invalid technique ID rate = invalid mapped IDs / mapped IDs; target is zero.
- Technique mapping accuracy = correct mapping decisions / reviewed mapping decisions, including correct `no_defensible_mapping` decisions.
- Operational notes: failures, retries, fallback use, latency, and available token/cost totals.

Report raw model results separately from results after human editing. Do not count a fallback run as the missing side of an `openai/gpt-5.4-mini`-vs-DeepSeek comparison.

## Matching rules

- One generated threat matches at most one golden threat and vice versa.
- A match requires substantially the same target/context, attack action, and adverse outcome.
- A vague overlap or only matching STRIDE category is not a match.
- Duplicate generated threats count as unmatched extras.
- A small CSV/JSON adjudication file is enough; an automated semantic judge is not required.

## Targets

Run the baseline before choosing precision/recall targets, then document proposed targets and mentor agreement as the SRS requests. Zero invalid technique IDs is a gate from the start.

## Reproducibility

Save sanitized fixture inputs, approved DFDs, goldens, generated structured outputs, adjudication, and metric results. Metric calculation must be runnable from saved outputs without another paid/live model call.

## Later, not required for the PoC

Three-plus repetitions per cell, confidence intervals, statistical significance tests, multiple blinded experts, LLM-as-judge, a web evaluation dashboard, and a generalized benchmark service.

## Acceptance checks

- All three fixture types produce a metric report.
- `openai/gpt-5.4-mini` and DeepSeek use the same approved DFD and evidence per comparison.
- Hand-calculated sample metrics match the harness.
- Any invalid technique ID causes the zero-invalid-ID gate to fail.
