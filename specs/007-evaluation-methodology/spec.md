# Feature: PoC threat evaluation

Status: accepted PoC baseline  
Primary requirements: `FR-EVA-01` through `FR-EVA-03`; `FR-EVA-04` is deferred by the 2026-12-04 user decision

## What and why

Evaluation answers a practical question: does the PoC find useful threats and produce valid mappings? It should provide credible evidence without turning a 2–3 week build into a research project.

## Reference fixtures

Create three small, version-controlled, synthetic or public fixtures:

1. a web application;
2. a mobile application with an API; and
3. an LLM-based application.

Each fixture contains an input design, an approved DFD, and a golden list of important threats and expected technique mappings. Load the supplied `evaluation/golden_dataset/systems/*/golden.json` format, including primary and acceptable IDs and `no_defensible_mapping_ok`. Record its review status; labels marked as needing human review cannot be presented as expert-adjudicated accuracy.

## Evaluation run

For each fixture:

1. Use the fixture's approved DFD, selected frameworks, and a recorded prompt version.
2. Attempt generation with the configured primary model and obtain one successful raw threat set per fixture. If operational fallback is needed, record the actual provider/model and fallback use.
3. Save an evaluation trace per generated threat: retrieved technique shortlist, each model candidate judgment, raw proposed IDs, and final published IDs. Keep raw proposals outside the published threat schema. A published set still fails on invalid IDs.
4. Preserve every raw per-technique yes/no attempt, including targeted repairs, in local run evidence. Report the count of candidates excluded after incomplete mapping separately from published threat metrics. Excluded records are not scored as published threats.
4. In a separate match step, prefilter by aligned DFD target overlap and embedding similarity, then ask `anthropic/claude-haiku-5.5` to judge the top three golden candidates for each generated threat. A judge answer that fails its decision schema is requested again, at most twice. Validate and save proposals. Human adjudication may override them and produces the final match file. Target alignment maps a flow to its endpoints, a trust zone to its members, and an actor or data store that no golden threat names to the labelled components it exchanges data flows with.
5. Score only the final match file and produce per-fixture and eligible aggregate results. Mark systems and runs as dev or test; never mix fallback-model runs into the primary-model aggregate.

One successful run per fixture is the required PoC baseline. If time and quota permit, repeat runs to discuss variability, but repeated trials and statistical tests are not required.

## Required metrics

- Threat precision = matched generated threats / generated threats.
- Threat recall = matched golden threats / golden threats.
- F1 may be reported as a useful summary.
- Invalid technique ID rate = invalid mapped IDs / mapped IDs; target is zero.
- Report the raw model-proposed invalid-ID rate separately from the zero-invalid-ID gate on published sets.
- Technique mapping accuracy = correct mapping decisions / reviewed mapping decisions, including correct `no_defensible_mapping` decisions.
- Report retrieval recall@12, judge proposal accuracy against human adjudication, correct no-mapping rate, duplicate rate, threats per run, and run-to-run ranges where repeated runs exist.
- Operational notes: failures, retries, fallback use, latency, and available token/cost totals.

Report raw model results separately from results after human editing. Record operational fallback without treating it as a second required evaluation run.

## Matching rules

- A golden threat is covered when at least one generated threat matches it. A generated threat may match more than one golden threat, and multiple distinct generated threats may cover one golden threat.
- A match requires substantially the same target/context, attack action, and adverse outcome.
- A vague overlap or only matching STRIDE category is not a match.
- A human-marked semantic duplicate remains in the precision denominator but does not add to its numerator; report duplicate rate separately.
- Save judge proposals and final human adjudication separately. The scorer makes no model calls.

## Targets

Run the baseline before choosing precision/recall targets, then document proposed targets and mentor agreement as the SRS requests. Zero invalid technique IDs is a gate from the start.

## Reproducibility

Save sanitized fixture inputs, approved DFDs, goldens, generated structured outputs, evaluation traces, judge proposals, final adjudication, and metric results. Metric calculation must be runnable from saved outputs without another paid/live model call.

## Later, not required for the PoC

Side-by-side generation-model comparison, confidence intervals, statistical significance tests, multiple blinded experts, a web evaluation dashboard, and a generalized benchmark service.

## Acceptance checks

- All three fixture types produce a metric report.
- Each scored run identifies its approved DFD, provider/model, frameworks, prompt version, and fallback status.
- Hand-calculated sample metrics match the harness.
- Any invalid technique ID causes the zero-invalid-ID gate to fail.
- Human overrides change final scores without changing saved judge proposals.
- Raw invalid IDs remain observable even when publication rejects them.

Stage settings for threat enumeration, mapping, and review are part of each
scored run. Runs with different reasoning effort or output-token caps must
be scored in separate aggregate suites. Per-run reports include empty-response,
enumeration-exclusion, and mapping-exclusion rates.
Per-attempt and per-run model costs, prompt version, and any resume-stage
override are reported. The prompt version is frozen when baseline runs begin;
mixed prompt versions are not pooled in one aggregate.
