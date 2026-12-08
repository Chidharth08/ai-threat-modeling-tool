# PoC traceability and implementation map

Status: accepted PoC baseline; implementation evidence in progress

## What and why

This document proves that simplifying the engineering approach did not remove the requested product capabilities. It groups requirements by feature slice instead of creating dozens of premature test IDs.

## Requirement map

| Feature slice | Requirements covered | Primary spec | Minimum evidence |
| --- | --- | --- | --- |
| Project/upload | `FR-ING-01`–`04`, `FR-SET-02` | `000`, `001`, `008` | Parser tests plus create/save/reopen demo. PNG/JPEG upload, safe storage, and preview are included; multimodal interpretation occurs in the DFD slice. |
| DFD workspace | `FR-DFD-01`–`05`, `NFR-04` | `002`, `003` | Schema/cross-reference tests and editable-canvas approval demo. |
| Grounded threats | `FR-THR-01`–`07`, `NFR-03`, `NFR-05` | `004`, `005`, `006` | Provider fakes, schema tests, graph retrieval test, zero invented-ID test. |
| Human review | `FR-REV-01`–`03` | `002`, `004` | Accept/reject/edit and bulk-review UI/API demo. |
| Output | `FR-OUT-01`–`06` | `004` | Mitigation/risk assertions and export demo. PDF and DOCX are required by the 2026-12-03 user decision; JSON is Should. Optional risk/control mapping follows the original tier. |
| Change handling | `FR-CHG-01` | `002` | Demo regenerate all, update affected, and keep existing. |
| Provider switch | `FR-SET-01`, `NFR-02` | `005`, `008` | Configuration switch, disclosure gate, and fallback test. Local provider remains explicitly deferred by user decision. |
| Evaluation | `FR-EVA-01`–`03`; `FR-EVA-04` deferred | `007` | Three-fixture threat and mapping metrics from saved outputs. Side-by-side model comparison is outside the current PoC evaluation scope by the 2026-12-04 user decision. |
| Packaging/quality | `NFR-01`, `NFR-06`, `NFR-07` | `000`, `007`, `008` | Baseline timing, license register, and clean install in under 15 minutes. Local timing is deferred with local inference. |

All 32 functional and 7 nonfunctional requirement IDs remain present in [requirements.md](../000-product-scope/requirements.md). Must items drive the end-to-end path; Should and Could items are implemented after that path unless changed by an explicit user decision. `FR-EVA-04` remains in the historical catalog but its model-comparison work is deferred; the three-way change handling remains included.

## Feature completion rule

A slice is complete when:

1. its Must behavior works through the UI/API;
2. model output is schema-validated;
3. its acceptance checks pass using fakes or local services;
4. any live-provider demo is separately marked;
5. no disagreement exists between code and the relevant spec; and
6. its evidence is linked in this file or a future machine-readable test map.

## Recommended delivery checkpoints

| Checkpoint | Demonstrable result |
| --- | --- |
| A | Upload → extracted text → saved project. |
| B | Generated/editable DFD → explicit approval. |
| C | Imported graph knowledge → bounded retrieval and mapping validation. |
| D | Approved DFD → grounded, validated, persisted threats. |
| E | Threat review → risk/mitigation display → PDF/DOCX export. |
| F | DFD-change choices → retained or regenerated threat sets. |
| G | Three-fixture threat evaluation → replayable metric report. |
| H | Packaging, security checks, licenses, and final demo. |

## Deferred design, not deferred scope

The following are not requirements in the SRS and are therefore postponed: immutable history, idempotency keys, semantic hashing, formal carry-forward lineage, concurrency control, exact replay, multi-run statistics, and production graph snapshot management. Their absence must not be misreported as a missing product feature.

## Final acceptance evidence still needed

- Test command and result for each completed slice.
- Screenshot or scripted steps for the uninterrupted demo.
- Exported example report.
- Evaluation output for all three fixtures.
- Proof of zero invalid technique IDs.
- Clean-machine installation timing and license register.

## Implementation evidence

Checkpoint C graph-knowledge implementation and validation are complete.
Evidence includes pinned four-source
normalization, versioned embeddings, staged Neo4j snapshots, atomic publication,
hybrid retrieval, one-hop expansion, typed evidence, deterministic mapping
validation, a manual import command, fake-backed tests, and a separately marked
synthetic local-Neo4j demonstration. The final fake-backed backend suite passed
100 tests on 2026-11-21; frontend tests and the production build passed;
dependency checks passed; and the credentialed synthetic local Neo4j integration
test was run separately and passed. The completed pinned-source import and the
v3 evaluation report record the import identity, versions, and retrieval
settings. The report remains illustrative with labels pending independent
review, not an accuracy benchmark, and records the known T1698 and CWE-918
retrieval misses.

| Checkpoint | Status | Evidence |
| --- | --- | --- |
| A — project and input | Complete, 2026-11-12 | 10 backend tests passed; frontend workflow test passed; TypeScript/esbuild production build passed; `pip check` clean; full `npm audit` reported zero vulnerabilities. Supports PDF, DOCX, Markdown, text, PNG, and JPEG with local persistence and deletion. |
| B — DFD workspace | Complete, model updated 2026-12-05 | Provider-neutral OpenRouter adapter with configurable `qwen/qwen3.8-flash` DFD model, structured multimodal extraction, authoritative DFD validation, settings/consent persistence, editable React Flow canvas, explicit approval, and server-side threat gate. Automated provider/API/UI tests and production build pass without live API use. |
| C — graph knowledge | Complete, 2026-11-21 | Pinned ATT&CK 20.1, ATLAS 2026.10, CAPEC 3.9, and CWE 5.0 import; completed snapshot publication; typed bounded retrieval; deterministic mapping validation; 100 backend tests, 9 frontend tests, production build and dependency checks passed; separate synthetic local Neo4j integration passed. The 21-case v3 retrieval report is illustrative and pending independent label review; T1698 and CWE-918 misses are documented. |
| D — threat generation | Implemented, post-change publication demo pending, 2026-12-03 | Multistep STRIDE enumeration, candidate-specific graph retrieval, ATT&CK and conditional ATLAS mapping, mitigation, risk, and model self-review are implemented with strict schema, graph-ID, and DFD publication checks. The primary generation model is GPT-5.4 with DeepSeek operational fallback. ADR 0011 records the prerequisite-evidence rule and bounded application-exhaustion retrieval supplement; the combined read-only replay retrieved and selected T1499.003 for case 11. Automated validation passed 159 backend tests and 10 frontend tests; the production build and `pip check` passed, and `npm audit` found zero vulnerabilities. The 19 mapping labels remain provisional and none is human-reviewed. Diagnostic scripts are isolated under `backend/utils/`; a full threat-set publication with the latest mapping code has not been rerun. |
| E — review and export | Complete, 2026-12-03 | Individual and bulk review persist across reopen; edits enforce schema, risk arithmetic, stored-evidence membership, and current graph validation for changed mappings. Historical/stale sets, filters, manual supplementary risk choices, PDF/DOCX reviewed reports, and full JSON downloads are implemented. 167 backend tests passed, 1 marked integration test skipped; 12 frontend tests, production build, `pip check`, and `npm audit` passed. Synthetic PDF/DOCX/JSON samples under `docs/samples/` were reopened and inspected. Automatic NIST/ASVS control mapping remains a Could item deferred by the approved E plan. ADR 0024 (2026-12-06, user decision) adds a `draft` PDF/DOCX scope that lists every threat with its review status, a summary table in both scopes, and technique names taken from stored evidence; 275 backend tests passed, 1 skipped; 13 frontend tests passed. |
| F — DFD change handling | Complete, 2026-12-03 | A saved strategy and prior approved DFD snapshot gate semantic edits and replacement generation when threats exist. Fake-backed tests cover regenerate-all, affected-target carry-forward, removed-only updates, keep-existing, failure preservation, model-mismatch full regeneration, global-context fallback, and reopen. The three-choice UI and pending Apply action are implemented; ADR 0012 records the reconciliation boundary. Full validation: 177 backend passed, 1 marked integration skipped, 13 frontend passed, production build and `pip check` passed, and `npm audit` found zero vulnerabilities. |
| G — threat evaluation | Harness implemented; baseline pending, 2026-12-04 | The three supplied reference systems (32 threats) are versioned with their licenses and provisional review labels. Generation can save opt-in raw mapping traces; a separate DeepSeek judge proposes top-three target-aligned matches; final human adjudication drives the offline scorer. Metrics include threat recall/precision, duplicate rate, mapping and no-mapping accuracy, retrieval recall@12, judge accuracy, raw and published invalid IDs, and eligible run ranges. Backend tests passed without paid calls. ADR 0019 (2026-12-06) excludes candidates with unverifiable mapping quotes, discards cut-off mapping responses, and freezes mapping prompt `independent-verbatim-v3` for new runs. ADR 0020 (2026-12-06) replaced mechanical STRIDE-per-element enumeration with focused candidates; ADR 0021 (2026-12-06) replaces its per-target cap with one system-wide enumeration call under a 40-candidate ceiling, runs mapping and review calls in parallel (default 4), and batches query embeddings; ADR 0022 sets mapping to high effort, review to medium, a 240-second timeout, and the DeepInfra, Fireworks, Together provider order. ADR 0023 (2026-12-06) adds component-led enumeration with an `attack_behavior` retrieval phrase, a gap-check call that may add up to 5 threats (reserved from the 40 ceiling), embedding near-duplicate removal at 0.80, fused behavior and scenario ATT&CK searches with a denial-of-service lexical hint, similarity-ordered one-hop neighbors, mapping prompt `independent-verbatim-role-v4`, judge retries, and flow-neighbor target alignment; 270 backend tests passed, 1 skipped; 13 frontend tests passed. Provisional judge-only results on the web system (no human adjudication): golden recall 8/11 before and 8/11, 9/11, and 7/11 in three runs after (the final run also covers two more golden threats that the judge or target alignment did not credit); acceptable technique in shortlist 8/11 before and 11/13, 9/13, and 11/11 after. Three live generation runs, human label review/adjudication, and the baseline metric report remain pending. |
