# Feature: Neo4j GraphRAG grounding

Status: accepted PoC baseline  
Primary requirements: `FR-THR-02`, `FR-THR-03`, `FR-THR-04`, `FR-THR-06`

## What and why

GraphRAG supplies relevant security knowledge and constrains which ATT&CK/ATLAS mappings the model may return. This is the main defense against invented technique identifiers.

## Knowledge graph

Import ATT&CK, ATLAS, CAPEC, and CWE into Neo4j. Every node used by the app has:

- `dataset` (`attack`, `atlas`, `capec`, or `cwe`);
- `external_id`;
- `name` and `description`;
- record type and active/revoked status where available; and
- source version.

Relationships from the source datasets or importer may connect relevant records. Keep the importer understandable; reproducing every upstream relationship is unnecessary for the PoC. Record dataset version and license in a simple manifest.

## Retrieval flow

For each DFD target or threat query:

1. Run full-text search.
2. Run vector similarity search using the configured embedding model/index.
3. Merge both ranked lists with a simple documented rank-fusion function.
4. Take a small seed set (default 8).
5. Expand one hop over an allowlist of useful relationships.
6. Deduplicate and cap the final evidence bundle (default 40 records).
7. Send IDs, names, descriptions, dataset, and relationship context to the generation model.

These defaults are configuration values, not acceptance-critical magic numbers.

## Query safety

- The model never writes or generates Cypher.
- The application uses predefined parameterized read-only queries.
- Runtime Neo4j credentials are read-only.
- User/document text is passed only as query parameters.

## Deterministic mapping validation

After model output:

1. Check ID format.
2. Check that the ID appears in the evidence bundle supplied for that threat.
3. Resolve it in Neo4j and confirm dataset/framework and active status.
4. Reject the whole candidate/set if validation fails.

`no_defensible_mapping` is valid when the evidence does not justify a technique. The model is not allowed to fill gaps from memory.

## Availability behavior

If Neo4j or either required search index is unavailable, grounded threat generation stops with a clear error. The PoC does not silently use model-only mappings. Import runs may be repeated manually; atomic snapshot promotion and zero-downtime swaps are not required.

## Later, not required for the PoC

Cryptographic snapshot manifests, deterministic import hashes, multiple concurrent graph versions, fine-grained provenance on every edge, retrieval-learning pipelines, and production index lifecycle management.

## Acceptance checks

- A known query returns lexical and vector results plus at most one-hop neighbors.
- Every accepted mapping resolves to an evidence record from the same request.
- An invented or revoked technique ID is rejected.
- A no-mapping decision succeeds with a reason and no IDs.
