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
| Evaluation/comparison | `FR-EVA-01`–`04` | `007` | Three-fixture metrics and same-DFD Qwen/DeepSeek comparison. |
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
- Qwen/DeepSeek comparison from the same approved DFD.
- Clean-machine installation timing and license register.

## Implementation evidence

| Checkpoint | Status | Evidence |
| --- | --- | --- |
| A — project and input | Complete, 2026-11-12 | 10 backend tests passed; frontend workflow test passed; TypeScript/esbuild production build passed; `pip check` clean; full `npm audit` reported zero vulnerabilities. Supports PDF, DOCX, Markdown, text, PNG, and JPEG with local persistence and deletion. |
| B — DFD workspace | Complete, updated 2026-11-13 | Provider-neutral OpenRouter adapter with configurable Qwen primary, structured multimodal extraction, authoritative DFD validation, settings/consent persistence, editable React Flow canvas, explicit approval, and server-side threat gate. Automated provider/API/UI tests and production build pass without live API use. |
