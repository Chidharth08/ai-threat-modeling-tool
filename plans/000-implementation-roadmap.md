# PoC implementation roadmap

Status: approved by user request on 2026-11-12  
Scope source: `specs/000-product-scope/requirements.md`

## Purpose

This roadmap turns the specifications into small feature checkpoints. Work stops after each checkpoint for review; later checkpoints must not be started automatically.

## Engineering approach

- Build a thin end-to-end path before optional depth.
- Use schema validation and deterministic checks at every AI boundary.
- Use fake providers in automated tests; live calls are explicit demos.
- Keep the local app single-user and loopback-only.
- Prefer understandable code over generic frameworks.

## Checkpoints

| Checkpoint | Status | Deliverable | Main requirements | Exit evidence |
| --- | --- | --- | --- | --- |
| A. Project and input | Complete | Create/list/open/delete projects; upload and preview supported inputs; persist locally. | `FR-ING-01`, `FR-ING-04`, `FR-SET-02`, `NFR-05` | Backend and frontend tests, build, restart/reopen demonstration. |
| B. DFD workspace | Complete | Generate, edit, validate, save, and explicitly approve a DFD. | `FR-ING-02`, `FR-ING-03`, `FR-DFD-01` to `FR-DFD-05`, `NFR-04` | Schema and approval-gate tests, editable canvas, build. |
| C. Graph knowledge | Complete | Import ATT&CK, ATLAS, CAPEC, CWE; hybrid search and bounded graph expansion. | `FR-THR-04`, part of `FR-THR-06`, `NFR-06` | Pinned import, retrieval evaluation, backend/frontend validation, synthetic Neo4j demonstration. |
| D. Threat generation | Implemented; live demo pending | Enumerate, map, mitigate, review, validate, and persist grounded STRIDE threats. | `FR-THR-01` to `FR-THR-07`, `FR-OUT-01`, `FR-OUT-02`, `FR-SET-01`, `NFR-03` | Fake-provider tests and read-only mapping replay passed; latest mapping path's full-publication demo is deferred to the final demo. |
| E. Review and export | Complete | Review, edit, filter, and export threats as JSON, PDF, and DOCX. | `FR-REV-01` to `FR-REV-03`, `FR-OUT-03` to `FR-OUT-06` | Review/export API and UI tests; inspected synthetic PDF, DOCX, and JSON samples. |
| F. Change handling | Complete | Offer regenerate all, update affected, or keep existing after approved DFD changes. | `FR-CHG-01` | Three-path fake-backed integration tests and UI choice test. |
| G. Evaluation | Harness implemented; baseline pending | Score generated threats against three golden threat models after human review of provisional labels. | `FR-EVA-01` to `FR-EVA-03`, `NFR-01` | Replayable per-fixture and overall metric report and zero-invalid-ID gate. The three live system runs and final adjudications are pending. `FR-EVA-04` model comparison is deferred by the 2026-12-04 user decision. |
| H. Packaging/final demo | Not started | Clean setup, licenses, security checks, and uninterrupted demo. | `NFR-02`, `NFR-05` to `NFR-07` | Clean-machine setup under 15 minutes and final traceability evidence. |

## Dependency order

`A → B → C → D → E → F → G → H`

Checkpoint C may be prototyped after B, but threat generation must not bypass it. Optional Should/Could depth should follow the Must path inside each checkpoint.

## Global definition of done

A checkpoint is complete only when its plan's tests pass, its visible behavior can be demonstrated, documentation matches the implementation, and no secrets or user uploads are tracked by Git.
