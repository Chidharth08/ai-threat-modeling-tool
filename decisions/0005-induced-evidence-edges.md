# ADR 0005: Complete the induced edge set after one-hop node retrieval

Status: accepted  
Date: 2026-11-20

## Context

Checkpoint C originally specified one-hop expansion and relationship context,
but did not say whether returned relationships were limited to edges traversed
from seeds. The SQL-injection evaluation exposed the ambiguity: CAPEC-66 and
CWE-89 were both valid one-hop evidence nodes, and their directed related-to
edge existed in the active graph, but the edge was absent because neither
endpoint was an original hybrid seed.

A model asked to explain why two returned records support one another needs the
actual graph relationship. Merely returning both endpoints is insufficient,
and describing their relationship from model memory would weaken grounding.

## Decision

Node discovery remains strictly bounded to ranked seeds plus one allowlisted
hop. After deduplication and the final node cap, retrieval queries a directed
induced edge set containing every allowlisted relationship whose source and
target are both already in that final node set.

The induced-edge query:

- is predefined, parameterized, and application-read-only;
- cannot add nodes;
- uses deterministic ordering by source ID, relationship type, and target ID;
- has a separate configurable cap, defaulting to 80; and
- returns explicit directed endpoints and an evidence_induced discovery stage.

Required-edge coverage evaluates whether a labeled edge is present in this
bounded returned set. Edge-provenance completeness separately evaluates whether
the edges that were returned have their promised fields.

## Consequences

Defensible mapping explanations can cite relationships among any returned
records, including two expansion-only nodes, without a second graph traversal
or model-invented edge. Node breadth and edge density remain independently
bounded. A dense evidence subgraph may exceed the edge cap, so truncation is
still possible and must remain visible through settings and edge-coverage
diagnostics.
