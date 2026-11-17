# Checkpoint B: DFD workspace

Status: complete on 2026-11-12  
Requirements: `FR-ING-02`, `FR-ING-03`, `FR-DFD-01`–`05`, `NFR-02`, `NFR-04`, `NFR-05`  
Related specs: `002`, `003`, `005`, `008`

## Outcome

A user selects system types and threat frameworks, acknowledges the OpenRouter cloud disclosure, generates a source-linked draft DFD from text and/or images, edits it on a canvas, saves it, and explicitly approves it. This checkpoint does not generate threats or query Neo4j.

## Backend work

- Persist project system types, framework choices, and OpenRouter consent time.
- Define a provider-neutral structured-generation request/result interface.
- Implement the OpenRouter adapter for configurable `openai/gpt-5.4-mini` using structured output and inline uploaded or Docling-extracted PNG/JPEG parts.
- Use a smaller provider-facing DFD schema; add application-owned IDs and metadata after validation.
- Retry once for a transient provider error or malformed/invalid output.
- Validate the assembled DFD against `dfd.schema.json` and deterministic cross-reference/evidence rules.
- Persist one current DFD and separate canvas layout per project.
- Add settings, consent, generate, get, save, and approve endpoints.
- Reset an approved DFD to a new draft version when semantic content is edited.
- Keep a threat-generation endpoint that rejects drafts and returns not-implemented after approval.

## Frontend work

- Project settings for system types and frameworks.
- Cloud disclosure and explicit OpenRouter acknowledgement.
- Generate/regenerate DFD action with clear errors and progress state.
- React Flow canvas for processes, stores, external entities, flows, and trust boundaries.
- Add, delete, rename, reconnect, and reposition elements.
- Inspector showing description, AI flag, confidence, rationale, and source evidence.
- Left-to-right automatic layout for new drafts, routed labeled flows, member-fitted trust boundaries, fit-to-diagram and explicit re-layout controls, and a collapsible inspector. Saved manual positions reopen unchanged.
- Save-draft and explicit approve actions.
- Low-confidence visual flags and approved/draft status.

## Rules

- System types and frameworks must be saved before DFD generation.
- `stride` and `mitre_attack` are always selected; AI systems also require `mitre_atlas`.
- No document text, uploaded images, or Docling-generated page/picture images leave the laptop until OpenRouter consent is recorded.
- Document text is delimited as untrusted data and cannot alter system behavior.
- The model does not create application IDs or approval metadata.
- A model citation must name an uploaded document; text quotes must occur in extracted text when supplied.
- Saving cannot approve a DFD. Only the approve endpoint can do so.
- Editing an approved DFD creates the next draft version.

## Acceptance criteria

1. Settings persist across application restart and enforce framework rules.
2. Generation without documents, settings, consent, or a configured/injected provider fails safely.
3. Structured text, direct image uploads, and bounded Docling page/picture assets reach the provider request in the correct form.
4. Malformed output is retried once; persist only a fully valid assembled DFD.
5. Unknown document citations, duplicate keys, missing flow endpoints, self-flows, and invalid boundaries are rejected.
6. Generated DFD is a draft with source evidence and confidence.
7. Canvas edits and layout survive save/reopen.
8. User can add/delete/rename/reconnect nodes, flows, and trust boundaries.
9. Approval is explicit and records `approved_at`.
10. Draft threat generation is rejected at API level; approved requests remain unimplemented until Checkpoint D.
11. Automated tests use a fake provider and make no live model call.

## Validation commands

```text
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend audit
```

## Explicit non-goals

Neo4j, GraphRAG, ATT&CK/ATLAS technique validation, threat generation, automatic DeepSeek fallback, model comparison, OCR, export, and change-strategy execution.

## Completion evidence

- Backend provider, validation, persistence, workflow, and approval tests pass without live calls.
- Frontend workspace and DFD editing utility tests pass.
- TypeScript check and production esbuild bundle pass.
- Python dependency integrity and npm advisory audit pass.
- OpenRouter integration follows the official structured-output and inline-image interfaces; a real API key is intentionally not used in automated validation.
