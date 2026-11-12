# Feature: grounded threat generation and review

Status: accepted PoC baseline  
Primary requirements: `FR-THR-*`, `FR-REV-*`, `FR-OUT-01`, `FR-OUT-02`, `FR-OUT-04`, `FR-OUT-06`

## What and why

This feature defines the usable result of the application: threats tied to DFD elements, with clear reasoning, mitigation, risk, graph evidence, mappings, and review state. The schema prevents free-form model text from becoming trusted application data.

## Required threat content

The authoritative schema is [threat.schema.json](../schemas/threat.schema.json). A threat set records the project, approved DFD ID/version, provider/model, selected frameworks, generation time, and threats.

Each threat contains:

- a target DFD element ID and target type;
- one STRIDE category;
- title, scenario, impact, and rationale;
- at least one mitigation;
- likelihood and impact values from 1–5, with `score = likelihood × impact`;
- at least one retrieved knowledge reference;
- one ATT&CK mapping decision;
- an ATLAS mapping decision when the target is an AI component; and
- a review status plus optional reviewer notes.

Optional OWASP LLM, CVSS, DREAD, custom-risk, NIST, and ASVS values may be stored as simple extension fields. They should not complicate the required likelihood/impact path.

## Mapping decision

For each required framework, the model must return exactly one of:

- `mapped`: one or more technique IDs plus a rationale; or
- `no_defensible_mapping`: no technique IDs plus a reason.

After schema validation, the backend confirms every mapped ID was present in the GraphRAG evidence supplied to the model and still resolves in Neo4j. Invalid IDs reject the generated set; they are never silently removed or corrected from model memory.

## Review behavior

For the PoC, review status is current mutable state:

- `unreviewed`
- `accepted`
- `rejected`
- `edited`

Editing can change title, scenario, impact, rationale, mitigation, risk, or mappings. Edited mappings are subject to the same graph validation. [threat-review.schema.json](../schemas/threat-review.schema.json) defines a small review request payload; a review-history ledger is not required.

## Deterministic checks beyond JSON Schema

1. The DFD is approved and its ID/version match the threat set.
2. Every target exists in that DFD and its declared type matches.
3. Risk score equals likelihood times impact.
4. ATT&CK is present once; ATLAS is present once for an AI target.
5. `mapped` has IDs; `no_defensible_mapping` has none.
6. Every knowledge and technique ID belongs to the retrieved evidence bundle.
7. Duplicate threats with the same target, STRIDE category, and materially identical scenario are flagged for review.

## Later, not required for the PoC

Immutable raw candidates, append-only review records, carried-forward entry lineage, multiple simultaneous risk objects, elaborate control catalogs, and automated semantic deduplication.

## Acceptance checks

- A valid `no_defensible_mapping` threat passes.
- A mapped but unknown technique ID fails.
- An AI-target threat without an ATLAS decision fails.
- Accept, reject, edit, and bulk review persist across reopen.
