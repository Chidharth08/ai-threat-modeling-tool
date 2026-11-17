# Checkpoint A: project and design-document input

Status: complete on 2026-11-12  
Requirements: `FR-ING-01`, `FR-ING-04`, `FR-SET-02`, `NFR-05`  
Related specs: `000`, `001`, `008`

## Outcome

A user can create a local project, upload supported design documents, inspect extraction/preview status, close the application, reopen the project, and delete it. This checkpoint makes no model calls.

## Supported inputs

| Type | Detection | Checkpoint behavior |
| --- | --- | --- |
| PDF | `%PDF-` signature | Use local Docling conversion for structured Markdown, page renders, and detected picture crops. |
| DOCX | ZIP structure containing Word document entries | Use local Docling conversion for structured Markdown and embedded pictures. |
| Markdown | UTF-8 text plus `.md` extension | Store normalized text. |
| Plain text | UTF-8 text plus `.txt` extension | Store normalized text. |
| PNG | PNG signature | Store safely; expose preview; mark `pending_vision`. |
| JPEG | JPEG signature | Store safely; expose preview; mark `pending_vision`. |

Docling performs local layout analysis and OCR when needed. Extracted visual assets are stored under generated filenames with a bounded manifest; remote Docling services and picture-description models are disabled. Images are interpreted later by the consent-gated multimodal DFD-generation model.

## Backend work

- FastAPI application factory and loopback development command.
- SQLite schema for projects and documents.
- Generated IDs and generated storage filenames.
- Project create/list/detail/delete endpoints.
- Multipart upload endpoint and document metadata/preview endpoints.
- Maximum upload size of 10 MiB per file.
- Extension/signature/type checks; no archive extraction or external fetch.
- PDF/DOCX structured extraction through Docling with bounded pages, text, image count, image bytes, and processing time.
- Store Docling page/picture assets with source page and asset-kind metadata.
- Project deletion removes database rows and stored files.
- Safe error responses without document contents.

## Frontend work

- React/TypeScript project list and creation form.
- Project detail view with upload control.
- Supported-format guidance including PNG/JPEG.
- Document list showing filename, type, size, and extraction status.
- Text excerpt for extracted documents and image preview for images.
- Delete-project action with confirmation.

## Acceptance criteria

1. Create a named project and retrieve it after constructing a new app instance over the same database.
2. Upload and extract valid TXT and Markdown inputs; PDF/DOCX produce structured text and bounded visual assets through Docling.
3. Upload PNG/JPEG and receive `pending_vision` with a working project-scoped preview endpoint.
4. Reject unsupported extensions, mismatched signatures, binary-as-text content, and files larger than 10 MiB.
5. Store files under generated names, never user paths.
6. Deleting a project removes its stored files and records.
7. The frontend production build succeeds and its primary project workflow test passes.
8. Automated tests require no provider key or network model call.

## Validation commands

```text
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
```

## Explicit non-goals

DFD generation, OpenRouter calls, Neo4j, framework selection, threat generation, authentication, and public hosting.

## Completion evidence

- Backend: 10 tests passed.
- Frontend: 1 workflow smoke test passed.
- Production bundle: TypeScript check and esbuild completed successfully.
- Dependency integrity: `pip check` passed; `npm audit` found zero vulnerabilities.
- No live provider calls or API keys were used.
