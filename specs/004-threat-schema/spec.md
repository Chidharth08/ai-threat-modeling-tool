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

The mapper must judge every offered technique exactly once. A provider-enforced keyed schema requires one verdict per offered ID; an ordered-array fallback checks every position and ID. Missing or conflicting verdicts trigger at most two targeted repairs for those IDs. A candidate still incomplete after repair is stored outside the published threat set with a reason. The default maximum excluded fraction is 20% of enumerated candidates; exceeding it rejects publication. Published-set metadata records the excluded count. `mapping_incomplete` is an unpublished candidate state, never a mapping-decision status in a published threat.

Enumeration candidates are validated individually. A candidate with missing or invalid fields is repaired using only the allowed DFD target IDs for its related-target batch. If bounded repair fails, it becomes an unpublished `enumeration_incomplete` record with a reason. The 20% publication gate counts both enumeration and mapping exclusions against all enumerated candidates. Report the two exclusion rates separately. A truncated enumeration response is retried with fewer targets and is not treated as a candidate field error.
Enumeration is one call over every target of the approved DFD and asks only for threats a reviewer would raise for this system, each following from a described component, data item, flow, or trust-zone crossing. The model works component by component, considers each STRIDE category, and includes threats that defeat the system's stated security purpose; an important component may receive several threats, categories may be empty, and a flow or trust boundary receives a threat only when it concerns data in transit or the crossing itself (ADR 0023). Each candidate also states `attack_behavior`, a short attacker-technique phrase without DFD names; it steers technique retrieval only, is recorded in the evaluation trace, and is neither sent to mapping or review nor published. A configurable system-wide ceiling, default 40, limits candidates; the prompt states that it is a ceiling, not a target, and the response schema enforces it. A truncated response is split into two halves of related targets, each with half the ceiling rounded up; the application keeps the first candidates up to the ceiling. Candidates over it are recorded as unpublished `over_candidate_budget` records, are never mapped, and do not count toward the excluded-fraction gate; evaluation output reports their count.
After enumeration, one gap-check call receives the DFD and the targets, STRIDE categories, and titles already found, and may add significant missing threats that are clearly distinct from them: at most a configurable number (default 5, `0` disables it) and never above the remaining ceiling. Enumeration's own ceiling is reduced by that number, up to a fifth of the overall ceiling (default 35 of 40). It uses the enumeration effort and token cap, and its candidates are validated, repaired, and excluded like enumerated ones.
After exact-duplicate removal, a later candidate on a related target (the same node, a flow touching it, or a boundary containing it) whose title and scenario embedding has at least a configurable cosine similarity (default 0.80) to a kept candidate is recorded as an unpublished `near_duplicate` with the candidate it duplicates. It is never mapped and does not count toward the excluded-fraction gate. The decision is checkpointed and reused on resume. Evaluation output reports the near-duplicate count and how many candidates the gap check added.
The published run metadata also reports the fraction of model response attempts
that were empty and the effective effort and token cap for enumeration,
mapping, and review.
An exhausted mapping reasoning budget after bounded retry creates an unpublished
`mapping_incomplete` candidate with reason `reasoning_budget_exhausted`. It counts
toward the combined 20% gate; several consecutive exhausted candidates fail the
run. Each technique receives an independent judgment. Parent/child selection is
collapsed after judgment, keeping the child if both fit and the parent if only
the parent fits.
A yes verdict whose scenario quote or technique quote is not an exact excerpt of
the candidate scenario or the supplied technique description creates an
unpublished `mapping_incomplete` candidate with reason `unverifiable_quote` and a
detail naming the framework, technique ID, and failed quote. It receives no
extra repair call and counts toward the combined 20% gate. Invalid technique IDs
still reject the generated set. Evaluation output counts exclusions separately
by reason: `enumeration_incomplete`, `incomplete_verdicts`,
`reasoning_budget_exhausted`, and `unverifiable_quote`.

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
7. Duplicate threats with the same target, STRIDE category, and materially identical scenario are flagged for review; embedding near-duplicates on related targets are removed before mapping and recorded as described above.

## Later, not required for the PoC

Immutable raw candidates, append-only review records, carried-forward entry lineage, multiple simultaneous risk objects, elaborate control catalogs, and semantic deduplication beyond the embedding near-duplicate check (for example, model-judged merging).

## Acceptance checks

- A valid `no_defensible_mapping` threat passes.
- A mapped but unknown technique ID fails.
- An AI-target threat without an ATLAS decision fails.
- Accept, reject, edit, and bulk review persist across reopen.
