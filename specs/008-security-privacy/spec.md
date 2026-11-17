# Cross-cutting feature: minimum PoC security and privacy

Status: accepted PoC baseline  
Primary requirements: `NFR-02`, `NFR-03`, `NFR-05`, `NFR-06`, `NFR-07`

## What and why

The application parses untrusted files and sends selected content to cloud AI services. This spec sets the minimum controls needed for a responsible local demo; it does not claim enterprise hardening.

## Operating boundary

- Single user on one laptop.
- Bind the web server to loopback by default.
- No authentication or public hosting in the PoC.
- Use only synthetic, public, or explicitly approved non-sensitive documents with free-tier cloud services.

## Upload safety

- Allow only PDF, DOCX, Markdown, plain text, PNG, and JPEG.
- Check extension plus detected type; reject mismatches and unsupported archives/macros.
- Configure reasonable file-size, page-count, and extracted-text limits.
- Bound Docling processing time, rendered/extracted image count, and total image bytes; keep remote services and external plugins disabled.
- Generate server-side filenames/IDs; never trust upload paths.
- Do not follow document links or execute embedded instructions, scripts, or macros.
- Treat document text as data in prompts. It cannot change providers, tools, approval state, or validation rules.
- Store Docling assets under generated filenames inside the owning project directory; never accept model- or document-supplied asset paths.

## Cloud disclosure and secrets

- Before the first cloud call in a project, tell the user which provider receives document/DFD content and require acknowledgement.
- One OpenRouter acknowledgement covers the configured primary, fallback, and comparison models; the UI names the gateway and current primary model.
- Read the OpenRouter key from an environment variable or a local ignored settings file.
- Never place keys in browser code, logs, exported reports, fixtures, or commits.

## Model and GraphRAG safety

- Treat all model output as untrusted and validate it before persistence/use.
- Never execute model-produced code, URLs, paths, or Cypher.
- Validate mapped technique IDs against the retrieved read-only Neo4j evidence.
- Return safe errors to the UI; detailed provider payloads remain out of normal logs.

## Storage and logs

- Store project data locally and document its location.
- Provide project deletion for local records and uploaded files.
- Logs include operation, provider/model, timing, status, and safe error code; avoid document text, prompts, model responses, keys, and sensitive excerpts.
- Keep dependency and dataset licenses in a repository register before distribution.

## Minimum verification

- reject a renamed unsupported upload;
- reject an oversized upload;
- prove prompt-injection text cannot approve a DFD or invoke tools;
- prove browser clients cannot read provider keys;
- prove invalid model JSON and invented technique IDs are rejected;
- check that a normal log contains no uploaded content or secrets; and
- follow a clean-machine README install/run test.

## Later, not required for the PoC

Parser containers, malware scanning, OS key vault integration, encrypted local database, multi-user authorization, CSRF for public deployment, security monitoring, formal retention automation, and compliance certification.

## Acceptance checks

- No cloud request occurs before the relevant acknowledgement.
- Uploaded content cannot override system behavior.
- Deleting a project removes its locally stored documents and results.
- The app starts on loopback and keys remain server-side.
