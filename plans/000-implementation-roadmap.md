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

| Checkpoint               | Status      | Deliverable                                                                                                                                                       | Main requirements                                                 | Exit evidence                                                                                                                                                                                                                                                   |
| ------------------------ | ----------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A. Project and input     | Complete    | Create/list/open/delete projects; upload PDF, DOCX, Markdown, text, PNG, and JPEG; extract text where applicable; store/preview images; persist locally.          | `FR-ING-01`, `FR-ING-04`, `FR-SET-02`, `NFR-05`                   | Backend tests, frontend test/build, restart/reopen demonstration.                                                                                                                                                                                               |
| B. DFD workspace         | Complete    | Select/confirm system type and frameworks; generate structured DFD through provider interface; show evidence and confidence; edit canvas; approve explicitly.     | `FR-ING-02`, `FR-ING-03`, `FR-DFD-01`–`05`, `NFR-04`              | Schema tests, approval-gate test, editable canvas and production build.                                                                                                                                                                                         |
| C. Graph knowledge       | Complete    | Import ATT&CK, ATLAS, CAPEC, CWE; create text/vector indexes; hybrid search; one-hop expansion; application-read-only deterministic lookup.                       | `FR-THR-04`, part of `FR-THR-06`, `NFR-06`                        | Completed pinned import manifest; 100 backend tests passed; frontend tests/build passed; dependency checks passed; separately run synthetic local Neo4j integration demonstration passed; illustrative v3 retrieval report recorded with labels pending review. |
| D. Threat generation     | Not started | Multistep enumerate/map/mitigate/self-review flow; STRIDE; ATT&CK and conditional ATLAS; risk; schema validation; `openai/gpt-5.4-mini` with DeepSeek fallback through OpenRouter. | `FR-THR-01`–`07`, `FR-OUT-01`, `FR-OUT-02`, `FR-SET-01`, `NFR-03` | Fake-provider integration tests and one approved live demo.                                                                                                                                                                                                     |
| E. Review and export     | Not started | Threat detail, evidence, filters, accept/reject/edit/bulk review, optional risk methods, JSON and PDF/DOCX report.                                                | `FR-REV-01`–`03`, `FR-OUT-03`–`06`                                | UI/API tests and exported sample report.                                                                                                                                                                                                                        |
| F. Change handling       | Not started | Detect element changes; regenerate all, update affected, or keep stale threats.                                                                                   | `FR-CHG-01`                                                       | Three-path integration demonstration.                                                                                                                                                                                                                           |
| G. Comparison/evaluation | Not started | Independent `openai/gpt-5.4-mini`/DeepSeek sets from same DFD/evidence; three goldens; precision, recall, mapping accuracy, invalid-ID rate.                       | `FR-EVA-01`–`04`, `NFR-01`                                        | Replayable metric report and zero-invalid-ID gate.                                                                                                                                                                                                              |
| H. Packaging/final demo  | Not started | Clean setup, licenses, security checks, uninterrupted demo, documentation.                                                                                        | `NFR-02`, `NFR-05`–`07`                                           | Clean-machine setup under 15 minutes and final traceability evidence.                                                                                                                                                                                           |

## Dependency order

`A → B → C → D → E → F → G → H`

Checkpoint C may be prototyped after B, but threat generation must not bypass it. Optional Should/Could depth should follow the Must path inside each checkpoint.

## Global definition of done

A checkpoint is complete only when its plan's tests pass, its visible behavior can be demonstrated, documentation matches the implementation, and no secrets or user uploads are tracked by Git.
