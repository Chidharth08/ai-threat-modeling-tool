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
3. Exclude inactive and revoked records before fusion and again before adding
   expanded evidence.
4. Merge both ranked lists with a simple documented rank-fusion function.
5. Take a small seed set (default 8).
6. Expand one hop over an allowlist of useful relationships. When the bounded
   candidate set is dense, select neighbors deterministically across
   seed/relationship/direction buckets rather than allowing one dense seed to
   consume the node budget; cross-dataset links are considered first. When the
   request has a query vector, neighbors are ordered by cosine similarity to it,
   with the logical ID breaking ties; otherwise by logical ID (ADR 0023).
7. Deduplicate and cap the final evidence bundle (default 40 records).
8. After the final node set is fixed, retrieve a deterministically ordered,
   separately capped induced edge set: every allowlisted directed relationship
   whose source and target are both in that node set. This edge-completion step
   never adds nodes and therefore does not expand beyond one hop.
9. Send IDs, names, descriptions, dataset, and relationship context to the generation model.

For a threat candidate's ATT&CK shortlist (ADR 0023), vector-plus-one-hop
searches run on the candidate's `attack_behavior` and on its scenario. A
denial-of-service candidate adds a lexical search for "denial of service" whose
first four results join and whose first two are always kept. The ranked lists
are merged by reciprocal-rank fusion and capped at 12 techniques.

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
