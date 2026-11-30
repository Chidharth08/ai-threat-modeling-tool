# Evaluating a security GraphRAG system before letting it generate threats

Building a GraphRAG pipeline is only half the job. The other half is proving
that it retrieves the right security knowledge, preserves the graph structure
that justified the retrieval, and provides enough provenance for somebody else
to audit the result.

This chapter describes the small retrieval-evaluation harness built for the
Threat Modelling PoC. It explains the problem we are evaluating, why the
harness uses several metrics instead of one score, how the gold cases are
constructed, how the implementation works, and how to interpret its output.

The scope is deliberately narrow. We are evaluating Checkpoint C retrieval,
not asking an LLM to generate threats and not judging Checkpoint D mappings.
This distinction matters because a retrieval failure and a generation failure
are different problems and require different fixes.

## The system being evaluated

The knowledge base contains four pinned security catalogs:

- Enterprise ATT&CK 20.1;
- ATLAS 2026.10;
- CAPEC 3.9; and
- CWE 5.0.

Their records and selected relationships are stored in a published Neo4j
snapshot. Each record has searchable text, an embedding, a stable logical ID,
its dataset and source version, active/revoked status, and a reference to its
upstream source object.

For a threat context, the retrieval pipeline performs the following work:

```text
Threat and DFD context
        |
        v
Full-text search -------- Vector similarity search
        |                           |
        +---- Reciprocal-rank ------+
                  fusion
                    |
                    v
              Ranked seeds
                    |
                    v
       Allowlisted one-hop expansion
                    |
                    v
       Cap and freeze the final node set
                    |
                    v
       Complete allowlisted edges whose
       endpoints are both already returned
                    |
                    v
       Bounded evidence bundle with
       nodes, directed edges and provenance
```

The ranked seeds answer “which records directly matched the query?” Graph
expansion answers a different question: “which connected records add useful
context around those seeds?” Mixing these two stages would make the evaluation
misleading. A relevant neighbor should improve evidence coverage, but it must
not pretend that the search engine ranked that record in its top five.

Inactive and revoked records are removed by both the Neo4j queries and the
application boundary. For dense one-hop neighborhoods, candidates are selected
deterministically across seed, relationship, and direction buckets, with
cross-dataset links considered first. This prevents one highly connected seed
from consuming the bounded node budget.

Edge completion is a third, non-expanding step. Once the final nodes are fixed,
the retriever returns the directed allowlisted relationships among those nodes,
up to a separate edge cap. It can reveal a neighbor-to-neighbor relationship,
but it cannot introduce another neighbor or create a second-hop node.

## Why retrieval is evaluated separately

Eventually the system will generate threat scenarios and select ATT&CK or
ATLAS technique mappings. A weak final result could then have at least three
different causes:

1. retrieval failed to provide the relevant knowledge;
2. retrieval provided it, but the generation model ignored or misused it; or
3. the final deterministic validator rejected an invented, inactive, or
   out-of-evidence identifier.

If all three stages are scored together, we cannot tell where to improve the
system. This harness therefore stops at the evidence bundle. It evaluates
whether Neo4j retrieval supplied the expected records, relationships, and
provenance. A documented extension point is left for mapping-level scoring
after Checkpoint D exists.

This is also why the harness does not use an LLM as a judge. The gold labels
are selected by a human from the pinned catalogs. The system under evaluation
does not get to define its own correct answer.

## There is no single “GraphRAG quality” metric

Seed Recall@5 is important, but it is only one view of retrieval quality. The
harness measures five distinct dimensions:

1. ranked seed retrieval;
2. evidence and graph coverage;
3. precision over reviewed evidence;
4. provenance completeness; and
5. structural and snapshot validity.

These are reported separately. Combining them into one number would hide the
difference between, for example, finding the correct technique at rank one but
losing its supporting edge, and returning a complete graph neighborhood whose
main technique was ranked poorly.

### 1. Seed Recall@5

Seed Recall@5 asks whether mandatory expected IDs occur in the first five
ranked search seeds:

```text
mandatory expected seed IDs found in the first five seeds
---------------------------------------------------------
total mandatory expected seed IDs
```

Only lexical or vector seeds count. A record returned solely through one-hop
expansion is excluded from this metric.

Why `@5`? The later generation stage should not need to search through a large
bundle to find the primary grounding record. Five is small enough to reward
useful ranking while still allowing more than one valid security concept.

If a case has no mandatory seed IDs, the denominator is zero and the result is
`N/A`. The harness never divides by zero and never calls an empty gold set a
successful retrieval.

### 2. Mean Reciprocal Rank

Recall tells us whether the expected record was found, but it does not tell us
where it appeared. Reciprocal rank gives more credit to earlier results:

```text
RR = 1 / rank of the first mandatory or acceptable seed
```

A correct result at rank one scores `1.0`; rank two scores `0.5`; rank five
scores `0.2`; and a complete miss scores `0.0`. MRR is the macro average of
those reciprocal ranks across eligible cases.

Mandatory and acceptable IDs play different roles. Missing a mandatory ID
still harms recall. An acceptable alternative can nevertheless demonstrate
that the ranker found a defensible concept, so it may satisfy the reciprocal
rank calculation.

### 3. Required-node and required-edge coverage

GraphRAG is expected to return more than a flat list. Required-node coverage
checks whether labeled supporting records occur anywhere in the final evidence
bundle:

```text
required evidence nodes returned
--------------------------------
total required evidence nodes
```

Required-edge coverage checks the graph structure:

```text
required typed, directed edges returned
---------------------------------------
total required typed, directed edges
```

An edge match requires all three values:

```text
(source logical ID, relationship type, target logical ID)
```

Returning both endpoint nodes is not enough. For example, these are different
claims:

```text
atlas:AML.T0051.001 --subtechnique-of--> atlas:AML.T0051
atlas:AML.T0051 --subtechnique-of--> atlas:AML.T0051.001
```

Only the first direction exists in the pinned ATLAS data. This strict matching
prevents the evaluation from claiming graph support that the evidence bundle
did not actually carry.

Expansion is mainly judged here. It is allowed to improve node and edge
coverage, but not Seed Recall@5.

### 4. Adjudicated evidence precision

The fixture is intentionally small and does not label every possible relevant
record in four large security catalogs. Treating every unlabeled record as a
false positive would therefore be dishonest.

Instead, cases contain positive labels and, where useful, a small list of
explicitly excluded tempting IDs. Precision is calculated only over records
that have actually been adjudicated:

```text
                  labeled relevant records
precision = -----------------------------------------
            labeled relevant + explicitly irrelevant
```

The report calls this **adjudicated evidence precision**, not ordinary corpus
precision. It is accompanied by evidence label coverage:

```text
                 relevant + explicitly irrelevant
label coverage = ----------------------------------
                       total evidence records
```

These two values must be read together. A precision of `1.0` with label
coverage of `0.10` means that the reviewed records were correct, but 90% of the
bundle remains unjudged. It does not prove 100% precision over the whole
bundle.

The raw counts of labeled relevant, explicitly irrelevant, and unlabeled
records are also retained in both the per-case result and aggregate report.

### 5. Provenance completeness

Correct-looking evidence is insufficient if it cannot be traced back to the
published graph generation and its upstream source.

Node provenance is complete only when a returned record contains:

- the active graph `import_id`;
- the pinned `source_version`;
- the upstream `source_object_id`; and
- a retrieval trace showing lexical, vector, and/or neighbor participation.

Node provenance completeness is:

```text
nodes with every required provenance field
-------------------------------------------
total returned nodes
```

Edge provenance is complete only when relationship context contains:

- the seed that caused expansion;
- relationship type;
- traversal direction; and
- explicit source and target logical IDs.

Edge provenance completeness uses the same complete-items-over-total-items
form. When a mode returns no relationship context, edge provenance is `N/A`
rather than an invented perfect score.

The percentage is not the only output. Every missing field is listed under its
case. This preserves diagnostic value: `75%` alone would not tell us whether
the missing information was an import identity, an upstream reference, or an
edge endpoint.

Required-edge coverage and returned-edge provenance are deliberately separate.
An expected edge may exist in the active graph but be absent from the bounded
expansion response, producing zero required-edge coverage while every edge that
was actually returned still has complete provenance.

### 6. Active-graph and structural validity

The harness additionally flags evidence that is:

- inactive or revoked;
- associated with an import other than the requested active generation;
- from a source version different from the case's pinned version; or
- part of an edge whose endpoint is absent from the evidence bundle.

These checks do not prove that a security mapping is semantically appropriate.
They prove the narrower structural statement that the evidence came from the
expected published graph and is internally inspectable.

## A worked example

Consider an indirect prompt-injection case with the following labels:

```text
Mandatory seed:
  atlas:AML.T0051

Acceptable alternatives:
  atlas:AML.T0051.001
  attack:T1698

Required evidence nodes:
  atlas:AML.T0051
  atlas:AML.T0051.001

Required edge:
  atlas:AML.T0051.001 --subtechnique-of--> atlas:AML.T0051

Explicitly excluded tempting ID:
  attack:T1190
```

Suppose hybrid search ranks `attack:T1698` first and `atlas:AML.T0051` third,
then expansion adds `atlas:AML.T0051.001` with the correct directed edge.

The interpretation is:

- Seed Recall@5 is `1/1 = 1.0` because the mandatory parent appears in the top
  five seeds.
- Reciprocal rank is `1.0` because an acceptable alternative appears at rank
  one.
- Required-node coverage is `2/2 = 1.0`.
- Required-edge coverage is `1/1 = 1.0`.
- The expanded child does not improve Seed Recall@5 because it was not a ranked
  seed.
- If `attack:T1190` is absent, there is no explicit negative hit.
- Any other returned record remains unlabeled unless a reviewer has judged it.

This example shows why one score cannot describe the run. Ranking, context
coverage, precision, and provenance answer different questions.

## Designing independent gold cases

The versioned fixture is stored at
`evaluation/graphrag/cases.v1.json`. Each case contains:

- `case_id` and `system_type`;
- an approved-DFD reference or concise DFD context;
- a threat scenario;
- typed seed and dataset filters;
- mandatory and acceptable seed IDs;
- required evidence nodes;
- required typed, directed edges;
- explicitly excluded IDs where a tempting error is known;
- `expected_no_mapping`;
- rationale, reviewer, and review status; and
- source dataset versions.

All cases are marked `illustrative_pending_review`. That label is important.
The suite currently contains 21 cases: three original examples plus 18 adapted
candidate cases covering ATT&CK, ATLAS, CAPEC/CWE, CWE-only, and no-mapping
scenarios. Their proposed IDs were checked for active, non-revoked records in
the pinned source parsers, and every proposed directed edge matched the
normalized pinned relationship set. They must not be described as an
authoritative benchmark until a human reviewer accepts the security judgment
behind each case. The local evaluation report separately confirms required
edges against the active Neo4j import.

Two example relationships were verified directly from the pinned catalogs:

```text
atlas:AML.T0051.001 --subtechnique-of--> atlas:AML.T0051
capec:CAPEC-66 --related-to--> cwe:CWE-89
```

This verification checks existence and direction. It does not use the current
retrieval output to decide what “correct” means.

### Handling no-mapping cases

A no-mapping case has no mandatory or acceptable seed IDs. Its recall and MRR
are `N/A`. Retrieval may still return loosely related knowledge, so the harness
reports evidence composition and any explicitly excluded hits, but it does not
declare success merely because the gold mapping list is empty.

The later mapping evaluator will judge whether a model correctly selected
`no_defensible_mapping`. That decision is outside this retrieval harness.

## Comparing five retrieval modes fairly

Every case runs through five modes:

1. full-text seeds only;
2. vector seeds only;
3. vector seeds plus one-hop expansion and induced-edge completion;
4. hybrid seeds using reciprocal-rank fusion; and
5. the same hybrid seeds plus one-hop expansion and induced-edge completion.

For the Checkpoint C stopping point, the two expanded modes are the retained
baselines: `vector_seeds_plus_one_hop` is the semantic-search baseline and
`hybrid_seeds_plus_one_hop` is its lexical-plus-vector comparison. The three
seed-only modes remain useful diagnostics, but they are not competing final
GraphRAG configurations because they omit graph context.

The modes use the same query template, dataset filters, seed limit, and final
evidence budget. This keeps the comparison meaningful.

Full-text search reveals how far exact words and catalog terminology can take
us. Vector search measures semantic matching. Comparing vector-plus-expansion
with hybrid-plus-expansion isolates fusion value while holding graph use
constant. Hybrid search tests whether rank fusion combines channel strengths;
the two expanded modes separately measure context supplied by the graph.

Raw lexical and vector similarity scores are not added together because their
scales have different meanings. Reciprocal-rank fusion combines rank positions
instead:

```text
RRF score(record) = sum(1 / (constant + rank_in_list))
```

The production retrieval implementation remains the implementation under test;
the harness selects a mode rather than creating a second retrieval engine.

## Reproducibility controls

An evaluation result is useful only when another run can explain why it differs.
The machine-readable output records:

- active Neo4j import ID;
- all four source dataset versions;
- embedding provider, exact model ID, and dimensions;
- full-text and vector index names;
- lexical and vector candidate limits;
- seed and final evidence limits;
- induced-edge limit;
- reciprocal-rank-fusion constant;
- relationship allowlist; and
- query-template version.

For each case and mode it also records the exact query, dataset filters, raw
lexical and vector ranks/scores, fused ranks/scores, and the selected-seed
cutoff. Required gold edges are checked directly against the active import so a
graph-import problem can be distinguished from an expansion-output problem.

The runner refuses to continue if the requested import ID is not the active
published snapshot or if a case's source versions differ from the manifest.

The query template is also versioned. It builds a stable query from system type,
DFD context, and threat scenario. Changing its wording changes retrieval and
therefore requires an explicit version change.

The result contains no current timestamp, so scoring the same saved evidence
and settings remains byte-for-byte deterministic.

## Implementation structure

The harness is intentionally small:

- `backend/app/knowledge/retrieval.py` exposes the five retrieval modes while
  preserving hybrid-plus-expansion as the normal application default.
- `backend/app/knowledge/runtime_graph.py` returns import identity, upstream
  source references, and explicit relationship endpoints.
- `backend/app/knowledge/evaluation.py` validates fixtures, calculates metrics,
  aggregates macro results, and renders reports.
- `backend/app/knowledge/evaluation_cli.py` verifies the active snapshot and
  runs the suite against local Neo4j.
- `backend/tests/test_graphrag_evaluation.py` uses synthetic evidence and fake
  retrieval behavior with no API calls.

The output reserves `mapping_evaluation: null`, and the code defines a
`FutureMappingScorer` protocol. This is the extension seam for model-selected
IDs, invalid-ID rate, no-mapping decisions, and reviewer-rated scenario
faithfulness after Checkpoint D. No mapping score is fabricated before those
outputs exist.

## Testing the evaluator itself

An evaluation tool can contain bugs just like the system it measures. The unit
suite therefore checks:

- seeds and neighbor-only records are separated;
- edge direction is significant;
- empty gold sets do not divide by zero;
- acceptable alternatives affect MRR without erasing mandatory misses;
- a missed expected seed contributes zero, not a missing denominator;
- unlabeled evidence is excluded from adjudicated precision;
- label coverage remains visible;
- missing node and edge provenance is detected;
- wrong imports, inactive nodes, and revoked nodes are reported; and
- repeated scoring produces identical results.

These tests use synthetic records and fake retrievers. They make no embedding
API, generation-model, or Neo4j calls.

## Running the harness

Run the fake-backed tests first:

```powershell
.\.venv\Scripts\python.exe -m pytest `
  backend\tests\test_graphrag_evaluation.py `
  backend\tests\test_retrieval.py `
  backend\tests\test_runtime_graph.py -v
```

Then start the local Neo4j instance containing the pinned completed import. In
the PowerShell session containing the Neo4j credentials and OpenRouter API key,
run:

```powershell
$env:PYTHONPATH = "backend"
$importId = (Get-Content ".data\knowledge-import-manifest.json" -Raw |
  ConvertFrom-Json).import_id

.\.venv\Scripts\python.exe -m app.knowledge.evaluation_cli `
  --cases "evaluation\graphrag\cases.v1.json" `
  --import-id $importId `
  --json-output ".data\graphrag-evaluation\results.json" `
  --markdown-output ".data\graphrag-evaluation\report.md"
```

The full-text mode makes no embedding request. Vector and hybrid modes create
query embeddings using the same pinned
`openai/text-embedding-3-small`, 1536-dimensional contract used to build the
index. The runner does not call a threat-generation model.

The two outputs are:

- `.data/graphrag-evaluation/results.json` for machines, regression comparison,
  or later analysis; and
- `.data/graphrag-evaluation/report.md` for human review.

They remain under `.data` and are not committed automatically.

## Reading the report

Start with the per-mode comparison, but do not stop there.

- Low full-text recall with stronger vector recall suggests vocabulary mismatch.
- Strong full-text and vector results but weaker hybrid ranking suggests the RRF
  settings or candidate limits need examination.
- Equal hybrid seed metrics with better expanded node/edge coverage shows that
  graph expansion is adding the intended context.
- High adjudicated precision with low label coverage is encouraging but weak
  evidence; more results need human labels.
- The report blocks an evidence-precision conclusion until the case is marked
  independently reviewed and all expansion-only records are adjudicated.
- Missing provenance is a contract defect even when relevance scores are high.
- An unsupported required edge means the final bundle did not carry the graph
  claim, even if both nodes were present.

The per-case diagnostics list missing seeds, missing nodes, unsupported edges,
excluded hits, missing provenance fields, and invalid graph records. These are
usually more actionable than the aggregate averages.

### Recorded Checkpoint C illustrative run

The stopping-point run is recorded locally as
`.data/graphrag-evaluation/results-expanded-v3.json` and
`.data/graphrag-evaluation/report-expanded-v3.md`. It used import
`be4759c6-3751-4bc8-a792-2ae0b9745149`, ATT&CK 20.1, ATLAS 2026.10, CAPEC 3.9,
and CWE 5.0 with `openai/text-embedding-3-small` at 1536 dimensions. Retrieval
used seed limit 8, lexical and vector candidate limits 20, evidence limit 40,
edge limit 80, RRF constant 60, and one-hop expansion.

This is an **illustrative result with all labels pending independent review**,
not an accuracy benchmark. The 21 cases produce 18 positive-case recall/MRR
denominators because the three no-mapping cases are excluded from those
metrics. Unlabeled evidence is not counted as wrong, and the aggregate values
must not be used as a headline accuracy claim.

The two retained expanded-mode results were:

| Baseline | Seed Recall@5 | MRR | Required-node coverage | Required-edge coverage |
| --- | ---: | ---: | ---: | ---: |
| Vector seeds + one hop | 11/18 (0.6111) | 0.3329 | 15/18 (0.8333) | 5/6 (0.8333) |
| Hybrid seeds + one hop | 8/18 (0.4444) | 0.3981 | 16/18 (0.8889) | 6/6 (1.0000) |

The run also records two known misses that are intentionally left for later
investigation rather than tuned away at this checkpoint:

- `attack:T1698` is active, non-revoked, has source text and a 1536-dimensional
  embedding in the active ATT&CK 20.1 import, but is absent from the final
  evidence for `attack-indirect-agent-instruction` in both retained baselines.
- `cwe:CWE-918` is likewise active, non-revoked, has source text and a
  1536-dimensional embedding in CWE 5.0. Vector retrieval finds it for
  `cwe-internal-fetch-by-url`, while the hybrid plus one-hop result still misses
  it; this remains a fusion/ranking comparison issue rather than an import or
  index-membership failure.

## Reviewing and extending the gold set

A reviewer should follow this sequence:

1. Read the DFD context and scenario without looking at current retrieval output.
2. Inspect candidate IDs and relationships in the pinned upstream catalogs.
3. Decide which IDs are mandatory and which are acceptable alternatives.
4. Add an explicitly excluded ID only when its irrelevance is defensible.
5. Record the rationale, reviewer, and status.
6. Run fixture validation and the fake-backed suite.
7. Run the local integration evaluation.
8. Investigate misses before changing labels. Never change gold labels merely
   to make the current retriever score better.

To add a case, copy one object in `cases.v1.json`, assign a unique `case_id`,
and keep source versions explicit. When the meaning of the fixture format or
query construction changes, create a new schema or template version rather than
silently rewriting historical results.

## Limitations

This remains a small PoC evaluation, not a statistically representative
benchmark.

- Twenty-one illustrative, pending-review cases cannot represent every
  security domain.
- One reviewer introduces judgment bias.
- Partial relevance labels cannot produce conventional full-corpus precision.
- Required graph membership proves structure, not semantic suitability of a
  future threat mapping.
- Retrieval metrics do not measure whether generated threat wording is useful,
  faithful to the DFD, or actionable for an analyst.
- Cost, latency, and decision-usefulness metrics are intentionally excluded.

These limitations are why the report keeps denominators and unlabeled counts
visible and avoids a single headline quality score.

## What comes later

After Checkpoint D produces structured threat mappings, the same cases can be
extended with mapping outputs and human adjudication. That later layer can
measure:

- whether model-selected IDs were present in the supplied evidence;
- invalid-ID rate;
- mapping accuracy;
- correct `no_defensible_mapping` decisions; and
- reviewer-rated faithfulness of the threat scenario to the approved DFD.

Those are downstream generation and decision metrics. They should reuse this
retrieval evidence, not replace or blur the retrieval evaluation described
here. Checkpoint G remains incomplete until the broader model-comparison and
threat-quality requirements are implemented.

## Final takeaway

The harness is designed around a simple principle: evaluate each claim at the
stage where it is made.

- Search ranking is measured with Recall@5 and MRR.
- Graph context is measured with required-node and directed-edge coverage.
- Reviewed relevance is measured with adjudicated precision and label coverage.
- Auditability is measured with node and edge provenance completeness.
- Snapshot integrity is checked with import, version, activity, and endpoint
  validation.

Together these metrics provide a much stronger picture than Seed Recall@5
alone, while staying small enough for a proof-of-concept project and honest
about what has not yet been evaluated.
