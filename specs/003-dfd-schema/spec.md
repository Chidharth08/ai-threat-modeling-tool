# Feature: document-to-DFD workspace

Status: accepted PoC baseline  
Primary requirements: `FR-ING-*`, `FR-DFD-*`, `NFR-04`, `NFR-05`

## What and why

This feature turns uploaded design text or images into a predictable JSON DFD that can be rendered and edited. The schema is the boundary between untrusted model output and application state. PNG and JPEG inputs are stored and previewed in the upload slice, then interpreted by the multimodal model during DFD generation; standalone OCR is not required.

## Required DFD content

The authoritative schema is [dfd.schema.json](../schemas/dfd.schema.json). A DFD contains:

- project and DFD IDs, a positive version, and `draft` or `approved` status;
- selected system types and source documents;
- nodes of type `process`, `data_store`, or `external_entity`;
- directed data flows with source and target node IDs;
- trust boundaries containing node IDs;
- assumptions made because the document was incomplete; and
- optional approval time when status is `approved`.

Every AI-extracted element includes a short rationale and at least one evidence item with a source-document ID, a human-readable locator such as “page 3” or “paragraph 12,” and an optional quote. User-created elements may have empty evidence and are marked `user_added`.

Canvas geometry is stored separately from semantic DFD content. It may contain node positions and deterministic edge-routing points. Changing layout geometry does not change flow endpoints, boundary membership, evidence, approval state, or DFD version. Generated drafts receive an automatic left-to-right layout; saved manual positions are restored unchanged until the analyst explicitly requests re-layout.

## Application validation

JSON Schema validates shape and types. The backend additionally checks:

1. IDs are unique within the DFD.
2. Every flow endpoint and boundary member names an existing node.
3. Source references name an uploaded document.
4. AI-extracted elements contain evidence and rationale.
5. An approved DFD has `approved_at`; a draft does not.
6. Empty names and self-referential flows are rejected.

## Editing and rendering

The canvas may store positions and waypoints separately because they do not affect threat meaning. Saving a semantic edit to an approved DFD changes its status to `draft`. Element IDs should be preserved for edits to the same element so `update affected` can use a simple ID/field comparison.

Low-confidence output is represented by `confidence: low` and shown to the user before approval. Confidence is a review hint, not a probability guarantee.

## Failure behavior

- Malformed model JSON receives one repair/retry through the provider contract.
- Output that still fails schema or cross-reference checks is not saved as a usable DFD.
- Parser/model errors are shown without deleting an existing valid draft.

## Later, not required for the PoC

Canonical semantic hashes, document content hashes, typed PDF/DOCX offset objects, nested boundaries, historical revision graphs, image-region citations, and collaborative canvas conflict handling.

## Acceptance checks

- A valid document can produce a renderable draft DFD.
- A flow referencing a missing node is rejected.
- An AI-extracted node without evidence is rejected.
- User edits survive save/reopen, and approval is an explicit action.
