# Feature: end-to-end workflow and approval gate

Status: accepted PoC baseline  
Primary requirements: `FR-DFD-06`, `FR-THR-01`, `FR-REV-*`, `FR-CHG-01`, `NFR-03`

## What and why

This spec defines what the user can do at each point in the application. Its most important rule is simple: **threats may only be generated from an explicitly approved DFD**. The contract keeps the UI and backend consistent without requiring a generic workflow engine.

## Project stages

| Stage | User can do |
| --- | --- |
| `empty` | Upload documents or open a saved project. |
| `documents_ready` | Review extracted text and request DFD generation. |
| `dfd_draft` | View, add, edit, delete, and connect DFD elements; save; approve. |
| `dfd_approved` | Generate threats. |
| `threats_ready` | Review/filter threats, export, evaluate saved results, or edit the DFD. |

The stage may be computed from stored records rather than persisted as a separate state machine.

## Approval gate

- DFD generation creates a draft.
- Only the user can approve it through an explicit UI action.
- The backend checks `status == approved` before any threat-generation call.
- Approval records `approved_at` and increments/sets `dfd_version`.
- Editing an approved DFD returns it to `draft`. Existing threats remain viewable but are labeled stale.
- A failed model call does not delete the last successful DFD or threat set.

## Normal workflow

1. Upload and parse documents.
2. Generate a draft DFD with source references.
3. Let the user edit and validate it.
4. Approve the DFD.
5. Retrieve graph evidence and generate threats.
6. Validate model output and technique IDs.
7. Display threats for accept/reject/edit review.
8. Export the reviewed view.

## DFD changes after threats exist

When the user edits an approved DFD, show the three SRS choices:

| Choice | PoC behavior |
| --- | --- |
| Regenerate all | After re-approval, generate a new complete threat set. Keep the old set only as stale history. |
| Update affected | Compare element IDs and their fields. Regenerate threats for added/changed elements and retain threats for unchanged elements. Removed-element threats are omitted. Mark retained threats as `retained`. If the diff is uncertain, regenerate all. |
| Keep existing | Do not call a model. Continue showing the old threat set with a prominent stale warning and its source DFD version. |

This implements the feature without semantic hashing, dependency closure, or immutable carry-forward records.

## Review and evaluation

- Each threat has a mutable PoC review state: `unreviewed`, `accepted`, `rejected`, or `edited`.
- Edited content is stored in the current threat record; retaining the raw response is optional for debugging/evaluation.
- Bulk accept/reject may update several records in one action.
- Checkpoint G scores generated threat sets against golden threat models. It does not require a side-by-side model comparison.
- A run from an explicitly configured distinct fallback model is recorded as operational fallback; the default threat configuration has no fallback.

## Failure behavior

- Invalid uploads, parser failures, provider errors, malformed model JSON, unavailable Neo4j, and invalid technique IDs produce clear errors and no partial published result. The narrow exceptions are enumeration candidates with incomplete fields after bounded targeted repair mapping candidates with incomplete technique verdicts after bounded targeted repair, and mapping candidates whose yes verdict has a scenario or technique quote that is not an exact excerpt of its source. These candidates are stored as unpublished records with reasons, excluded from the threat set, and counted against the combined maximum excluded fraction. An incomplete candidate is never published.
- Retrying is a user action or the bounded provider retry in `005`; idempotency keys are not required. Generation checkpoints are written per run; reuse requires an explicit resume request for a matching failed run. A fresh request never reads prior checkpoints.
- The app is single-user. Concurrent-edit conflict handling is not required.

## Later, not required for the PoC

Command logs, idempotency keys, optimistic concurrency, immutable approvals, semantic hashes, cancellation/resume, exact carry-forward lineage, and automatic affected-neighborhood analysis.

## Acceptance checks

- API-level threat generation against a draft DFD fails even if the UI is bypassed.
- Editing an approved DFD marks existing threats stale.
- Each of the three change choices produces the behavior in the table.
- A provider failure leaves the last successful result accessible.
