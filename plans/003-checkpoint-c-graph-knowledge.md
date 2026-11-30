# Checkpoint C: Graph knowledge

Status: complete on 2026-11-21  
Requirements: `FR-THR-04`, the identifier-validation part of `FR-THR-06`, `NFR-06`  
Related specs: `004`, `005`, `006`, `008`, `009`

## Outcome

The application can load normalized security knowledge from MITRE ATT&CK,
MITRE ATLAS, CAPEC, and CWE into Neo4j, build the required full-text and vector
indexes, retrieve a bounded evidence bundle with hybrid search and one-hop
expansion, and deterministically reject identifiers that are unknown, inactive,
from the wrong framework, or absent from the evidence supplied for the current
request.

This checkpoint establishes the trusted retrieval and validation boundary used
by Checkpoint D. It does not generate or persist threats and does not add a new
frontend workflow.

## Deliverables

### Knowledge-source import

- Add a manual import command for the following pinned local source artifacts.
  An upgrade to any pin is a deliberate plan/configuration change followed by a
  complete re-import and retrieval regression run:

  | Dataset | Pinned release and artifact |
  | --- | --- |
  | ATT&CK | Enterprise ATT&CK 20.1, official STIX 2.1 `enterprise-attack-20.1.json` |
  | ATLAS | Content release 2026.10 / format 6.1.0, official ATLAS-only STIX 2.1 release asset `stix-atlas.json` |
  | CAPEC | CAPEC 3.9, Comprehensive CAPEC Dictionary XML |
  | CWE | CWE 5.0, Comprehensive CWE Dictionary XML |

  The combined ATLAS-plus-Enterprise-ATT&CK artifact
  `stix-atlas-attack-enterprise.json` is explicitly not accepted because it
  would duplicate and potentially mismatch the separately pinned ATT&CK input.
- Parse only the fields needed by the accepted GraphRAG contract:
  `dataset`, `external_id`, `name`, `description`, `record_type`, active/revoked
  state, and source version.
- Import a small, documented allowlist of useful source relationships when
  present. Do not attempt to reproduce every upstream relationship.
- Use stable logical identity based on `dataset` plus `external_id`. Snapshot
  staging may additionally use an import ID, but publication must leave at most
  one current record for each logical identity.
- Reject malformed input, duplicate conflicting identifiers, unsupported source
  shapes, and records without the required identity or descriptive fields
  before publishing them to the graph.
- Generate embeddings through the pinned embedding contract below and store
  them on knowledge nodes before publication.
- Create or verify the Neo4j uniqueness constraint, full-text index, and vector
  index required by retrieval.
- Write a machine-readable import manifest containing dataset name, upstream
  version, source filename, source URL, retrieval date, license name/URL,
  imported record count, relationship count, embedding model, embedding
  dimensions, and import completion time.
- Keep downloaded catalogs, generated embeddings, and imported database data
  out of Git. Commit only importer code, tests/fixtures, and the repository
  license register.

### Import completion and publication

- Give every import attempt a unique import ID and stage all normalized nodes,
  relationships, embeddings, counts, source metadata, and manifest data under
  that ID. Staged records are never visible to runtime retrieval.
- Validate all four inputs, embedding dimensions, relationship endpoints,
  expected index configuration, and manifest completeness before publication.
- Publish all four datasets as one completed knowledge snapshot by changing one
  application-owned active-snapshot pointer in a single Neo4j transaction.
  Runtime queries always filter through that pointer; they never select an
  incomplete import merely because its nodes exist.
- Write `status = completed` and `completed_at` only in the publication
  transaction. A failed/interrupted attempt remains `staging` or `failed`, the
  preceding completed snapshot remains active, and a later import may remove
  abandoned staging data.
- Treat a source record absent from a later completed import as absent from the
  new snapshot. Preserve it only in the preceding snapshot for provenance; do
  not return it from current search or mapping validation and do not infer that
  the upstream source marked it revoked. Explicit upstream revoked/deprecated
  state remains a separate source field.
- Re-importing identical pinned inputs may create an import-attempt record, but
  it must not create duplicate logical identities or publish a semantically
  different snapshot.

### Embedding contract

- Extend the provider boundary with
  `embed(texts: list[str], task_type: Literal["search_document", "search_query"]) -> EmbeddingResult`.
- `EmbeddingResult` contains the ordered vectors, provider name, exact model ID,
  dimensions, and available usage totals. It must contain exactly one finite
  vector per input in input order, and every vector must have the configured
  dimension.
- Pin Checkpoint C to OpenRouter model ID `openai/text-embedding-3-small` with
  1536 dimensions. Index manifests store both values, and the OpenRouter
  response model must resolve to that configured model ID.
- Import uses `search_document`; retrieval uses `search_query`. Text
  normalization and the record-text template are versioned in the manifest.
- The vector index is created only after the embedding model ID and dimensions
  are known. Changing model ID, dimensions, or normalization/template version
  requires a complete re-embedding and a new published snapshot; mixed vectors
  are rejected.

### Graph access boundary

- Add a narrow graph-store interface used by application services and a Neo4j
  implementation behind it.
- Keep all runtime Cypher application-owned, predefined, parameterized, and
  read-only in behavior: runtime code exposes no generic query method and
  contains no write, schema, procedure, or administration statements. User text
  and document text are values only and are never interpolated into a query.
- Target Neo4j Community Edition. Community Edition users have implied
  administrator privileges and cannot be constrained to a database-enforced
  reader role. A separate runtime username may be configured for operational
  separation, but it is not a security boundary and must not be described as
  read-only. Read-only behavior is enforced and tested at the application query
  boundary. Deployment documentation must state this limitation; installations
  needing database-enforced least privilege require Neo4j Enterprise or an
  external control outside this PoC.
- Return a clear unavailable/index-not-ready error when Neo4j, the full-text
  index, or the vector index cannot serve the request.
- Do not silently fall back to model memory, lexical-only retrieval, or a local
  in-process knowledge store.

### Hybrid retrieval

- Accept a typed `SearchRequest` containing plain text, one `SearchSeedType`,
  and optional dataset filters. Seed types are `threat_context`,
  `attack_technique`, `atlas_technique`, `attack_pattern`, and `weakness`.
- Enforce seed-compatible datasets before querying:
  `attack_technique -> attack`, `atlas_technique -> atlas`,
  `attack_pattern -> capec`, `weakness -> cwe`; `threat_context` may search all
  four. An optional filter may narrow this set but never widen it.
- Embed the query through the provider abstraction.
- Run full-text and vector searches independently with configurable result
  limits.
- Merge the ranked lists with documented reciprocal-rank fusion. Use record
  identity as the deduplication key; do not combine raw full-text and vector
  scores as though they share a scale.
- Exclude inactive and revoked records in the graph queries and defensively at
  the application retrieval boundary before fusion or expansion.
- Select a configurable seed set, defaulting to 8 records.
- Expand only one hop over an application-owned relationship-type allowlist.
- Select expansion nodes deterministically across seed, relationship-type, and
  direction buckets, considering cross-dataset links first, so a dense seed
  cannot consume the complete evidence-node budget.
- Deduplicate seeds and neighbors and cap the final evidence bundle, defaulting
  to 40 records.
- After the final node cap, retrieve all allowlisted directed relationships
  whose endpoints are both already in that final node set. Apply a separate
  deterministic edge cap, defaulting to 80. Completing this induced edge set
  must not add nodes or traverse a second hop.
- Return each record's ID, name, description, dataset, active status, source
  version, retrieval provenance, fused rank/score, and relationship context.
- Keep ordering deterministic when ranks tie.

Search evidence is typed as `KnowledgeEvidence`, including `record_type`. CAPEC
and CWE records can ground rationale and can be one-hop neighbors, but their
types are never mapping targets.

### Deterministic identifier validation

- Accept a typed `MappingTarget` whose framework is exactly `mitre_attack` or
  `mitre_atlas`. The framework determines the only valid dataset and record
  type: ATT&CK `attack-pattern` technique records or ATLAS `attack-pattern`
  technique records, respectively.
- Validate ATT&CK and ATLAS identifier syntax before graph lookup.
- Require every mapped technique ID to appear in the evidence bundle supplied
  for that specific threat candidate.
- Resolve every mapped ID through the read-only graph interface and require the
  expected dataset/framework, technique record type, current published
  snapshot, and active, non-revoked state. CAPEC and CWE identifiers therefore
  cannot pass as ATT&CK/ATLAS mappings even when present in the same evidence
  bundle.
- Reject the complete candidate validation operation on the first invalid ID;
  never silently remove, replace, or repair an identifier.
- Preserve `no_defensible_mapping` as a valid decision when it has a reason and
  contains no technique IDs.
- Expose this logic as an application service callable by Checkpoint D; do not
  add the Checkpoint D orchestration or threat API behavior here.

## Configuration

Add environment-backed settings for:

- Neo4j URI, database, application runtime username/password, and import
  username/password, while documenting that Community Edition cannot enforce a
  permission difference between them;
- pinned embedding model `openai/text-embedding-3-small`, fixed dimension 1536,
  and embedding request limits;
- full-text and vector index names;
- lexical result count, vector result count, seed count, final evidence cap,
  induced-edge cap, reciprocal-rank-fusion constant, and relationship allowlist.

Secrets stay in `.env` or the process environment. `.env.example` may list
placeholder variable names and safe defaults but must not contain credentials.

## Test-first implementation sequence

1. Add failing unit tests for source normalization using minimal public-shaped
   ATT&CK, ATLAS, CAPEC, and CWE fixtures.
2. Implement the parsers and normalized knowledge-record model.
3. Add failing tests for manifest content, repeat-import identity, malformed
   source rejection, and embedding dimension consistency.
4. Implement the import service and Neo4j schema/index setup.
5. Add failing retrieval tests proving that lexical and vector results both
   participate, rank fusion is deterministic, expansion is at most one hop,
   relationship types are allowlisted, and the final cap is honored.
6. Implement the read-only graph store and hybrid retrieval service.
7. Add failing validation tests for valid mappings, invented IDs,
   out-of-evidence IDs, wrong-framework IDs, revoked/inactive IDs, malformed
   formats, and valid no-mapping decisions.
8. Implement deterministic identifier validation.
9. Run the complete Checkpoint A-C validation suite and record completion
   evidence only after all checks pass.

Unit tests use fake embedding and graph-store implementations and make no live
API calls. In addition, Checkpoint C requires a separately run, marked local
Neo4j Community Edition integration demonstration using synthetic records. It
must exercise schema/index creation, staged publication, a re-import where one
record disappears, full-text plus vector retrieval, one-hop expansion, typed
mapping validation, and preservation of the preceding snapshot after an
intentionally failed import. The command is:

```text
.\.venv\Scripts\python.exe -m pytest -m neo4j_integration backend\tests\test_neo4j_integration.py
```

It runs against an explicitly configured disposable/local Neo4j Community
Edition database, is excluded from the default fake-backed suite, performs no
paid model calls, and cleans up only its own generated test namespace.

## Acceptance criteria

1. One import run accepts local ATT&CK, ATLAS, CAPEC, and CWE source files and
   produces a completed manifest covering the pinned releases/artifacts above,
   their licenses, and the embedding/index contract.
2. Re-importing the same fixtures does not duplicate knowledge nodes or
   relationships.
3. Every imported node used by the application has the required normalized
   fields, source version, active/revoked state, and an embedding of the
   configured dimension.
4. The required uniqueness constraint, full-text index, and vector index are
   created or verified before an import is reported complete.
5. Runtime retrieval observes only one atomically published completed snapshot;
   a failed import leaves the preceding snapshot active, and records absent from
   a successful re-import are not returned from the new snapshot.
6. A known query returns evidence contributed by both full-text and vector
   retrieval when both produce matches.
7. Retrieval expands no more than one relationship hop, traverses only
   allowlisted relationships, deduplicates records, respects the configured
   evidence cap, and returns the separately capped induced allowlisted edge set
   without adding nodes.
8. Retrieval order is reproducible for the same graph, embedding, query, and
   settings.
9. All runtime Cypher is predefined, parameterized, and contains no writes;
   tests demonstrate that query text containing Cypher-like input is treated
   only as a parameter. Documentation accurately states that this is an
   application guarantee, not a Community Edition database permission.
10. Missing Neo4j service or either required index stops retrieval with a clear
   error and no ungrounded fallback.
11. A known active ATT&CK or ATLAS technique present in the request evidence
    passes deterministic validation.
12. An invented, malformed, revoked/inactive, wrong-framework,
    out-of-evidence, CAPEC/CWE, or non-technique ATT&CK/ATLAS ID fails the
    complete validation operation.
13. A `no_defensible_mapping` decision with a reason and no IDs passes without
    inventing a mapping.
14. Automated tests do not require paid model calls, live upstream downloads,
    or a shared Neo4j instance.
15. The required local Neo4j Community Edition integration demonstration passes
    separately with synthetic records and no live embedding call.
16. Existing Checkpoint A and B tests and frontend build remain green.

## Validation commands

```text
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend audit
```

The required marked local-Neo4j command above supplements and does not replace
the fake-backed automated tests.

## Documentation updates at completion

- Change Checkpoint C to complete in `plans/000-implementation-roadmap.md` and
  add its test/import evidence.
- Add Checkpoint C evidence to `specs/009-traceability/spec.md`.
- Update the existing root `README.md` with Neo4j configuration, import, and
  local run instructions.
- Add or update one repository dependency/data-source license register covering
  Python/JavaScript dependencies and ATT&CK, ATLAS, CAPEC, and CWE.
- Record a new ADR only if implementation settles a significant choice not
  already accepted by this plan.

## Explicit non-goals

- Threat enumeration, technique-mapping prompts, mitigation generation,
  self-review, risk scoring, threat persistence, or provider fallback
  orchestration (Checkpoint D).
- Threat review UI, export, DFD change handling, or model/threat comparison.
- Full Checkpoint G evaluation remains out of scope. A narrow retrieval-only
  evaluation addendum was approved on 2026-11-19: versioned illustrative gold
  cases, five retrieval-mode comparisons, seed/node/edge/provenance metrics,
  fake-backed unit tests, and a separately invoked run against the pinned local
  Neo4j snapshot. It does not score generated threats or complete Checkpoint G.
- Model-generated Cypher or graph writes from any model-facing path.
- Full fidelity for every upstream field and relationship.
- Automated upstream downloading, scheduled refresh, snapshot promotion,
  cryptographic manifests, zero-downtime graph replacement, or concurrent graph
  versions.
- Production secret management, high availability, clustering, or remote Neo4j
  provisioning.

## Approval

This plan is approved. Implementation still begins only on an explicit user
request and proceeds step by step without starting Checkpoint D.

## Closure record

The final retrieval comparison retains `vector_seeds_plus_one_hop` as the
semantic baseline and `hybrid_seeds_plus_one_hop` as its fusion comparison.
Seed-only modes remain diagnostic. The pinned local report is explicitly
illustrative with labels pending independent review; it is not a claimed
accuracy benchmark. See `docs/graphrag-retrieval-evaluation.md` for the import
identity, source versions, retrieval settings, results, and the known T1698 and
CWE-918 misses.

On 2026-11-21 the final backend suite passed with 100 tests passed and the
separately marked Neo4j test skipped as designed. The frontend suite passed 9
tests, the TypeScript/esbuild production build passed, `pip check` reported no
broken requirements, and `npm audit` reported zero vulnerabilities. The
required credentialed local Neo4j integration test was then run separately by
the user and passed against the final code. These results complete Checkpoint C;
Checkpoint D remains not started.
