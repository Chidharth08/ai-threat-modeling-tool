# ADR 0012: Reconcile threats after an approved DFD changes

Status: accepted with Checkpoint F implementation on 2026-12-03

## Context

`FR-CHG-01` offers regenerate all, update affected, or keep existing when an
approved DFD changes. The application previously stored only the current DFD,
so the old approved fields disappeared on save. Existing threat sets retain
their DFD ID/version and can be shown as stale, but cannot by themselves prove
which element fields changed.

## Decision

- On the approved-to-draft transition, store the prior approved DFD JSON,
  source threat-set ID, selected choice, and draft version in one local SQLite
  transaction with the new draft. A direct API save or replacement generation
  requires the choice when threats exist.
- Reapproval remains a separate user action. An explicit Apply action then
  publishes a new set for regenerate-all or update-affected. Keep-existing
  makes no model call and leaves the source set stale.
- Update-affected compares stable element IDs and fields. It also compares
  derived AI-target classification for flows and boundaries. A project-wide
  context change, missing old baseline, or changed element type triggers full
  regeneration. Removed targets are omitted; unchanged threats are copied
  with `origin = retained` and their current review state intact.
- The generation service receives an application-owned allowed target-ID set.
  Model output outside that set is rejected. A combined set is published only
  if its source and new threats have the same provider/model; a model mismatch
  triggers a complete run with the final generation model.
- Publication checks the approved DFD and pending choice in the SQLite
  transaction. A failed run leaves the last successful set accessible and the
  choice pending for retry.

## Consequences

The PoC needs one small pending-change record per project, but no generic
workflow engine or event ledger. The field-and-ID diff does not infer broader
dependency effects beyond a target's derived AI classification. Older draft
projects without an approved baseline can still choose update-affected, which
falls back to full regeneration.
