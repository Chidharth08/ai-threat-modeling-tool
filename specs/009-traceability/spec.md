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
| Output | `FR-OUT-01`–`06` | `004` | Mitigation/risk assertions and export demo. PDF or DOCX is required; JSON is Should. Optional risk/control mapping follows the original tier. |
| Change handling | `FR-CHG-01` | `002` | Demo regenerate all, update affected, and keep existing. |
| Provider switch | `FR-SET-01`, `NFR-02` | `005`, `008` | Configuration switch, disclosure gate, and fallback test. Local provider remains explicitly deferred by user decision. |
| Evaluation/comparison | `FR-EVA-01`–`04` | `007` | Three-fixture metrics and same-DFD `openai/gpt-5.4-mini`/DeepSeek comparison. |
| Packaging/quality | `NFR-01`, `NFR-06`, `NFR-07` | `000`, `007`, `008` | Baseline timing, license register, and clean install in under 15 minutes. Local timing is deferred with local inference. |

All 32 functional and 7 nonfunctional requirement IDs remain present in [requirements.md](../000-product-scope/requirements.md). Must items drive the end-to-end path; Should and Could items are implemented after that path unless needed by an explicit user decision (notably model comparison and three-way change handling).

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
| C | Approved DFD → Neo4j evidence → validated threats. |
| D | Review → risk/mitigation → PDF/DOCX export. |
| E | DFD-change options → persistence → model comparison. |
| F | Three-fixture evaluation, README, licenses, final demo. |

## Deferred design, not deferred scope

The following are not requirements in the SRS and are therefore postponed: immutable history, idempotency keys, semantic hashing, formal carry-forward lineage, concurrency control, exact replay, multi-run statistics, and production graph snapshot management. Their absence must not be misreported as a missing product feature.

## Final acceptance evidence still needed

- Test command and result for each completed slice.
- Screenshot or scripted steps for the uninterrupted demo.
- Exported example report.
- Evaluation output for all three fixtures.
- Proof of zero invalid technique IDs.
- `openai/gpt-5.4-mini`/DeepSeek comparison from the same approved DFD.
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
| B — DFD workspace | Complete, updated 2026-11-13 | Provider-neutral OpenRouter adapter with configurable `openai/gpt-5.4-mini` primary, structured multimodal extraction, authoritative DFD validation, settings/consent persistence, editable React Flow canvas, explicit approval, and server-side threat gate. Automated provider/API/UI tests and production build pass without live API use. |
| C — graph knowledge | Complete, 2026-11-21 | Pinned ATT&CK 20.1, ATLAS 2026.10, CAPEC 3.9, and CWE 5.0 import; completed snapshot publication; typed bounded retrieval; deterministic mapping validation; 100 backend tests, 9 frontend tests, production build and dependency checks passed; separate synthetic local Neo4j integration passed. The 21-case v3 retrieval report is illustrative and pending independent label review; T1698 and CWE-918 misses are documented. |
