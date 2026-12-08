# Checkpoint E: Threat review and export

Status: complete on 2026-12-03
Depends on: Checkpoint D implementation; its live full-publication demo is deferred to the final demonstration by user decision
Requirements: `FR-REV-01`–`03`, `FR-OUT-03`–`05`; `FR-OUT-06` is a Could item deferred below
Related contracts: `specs/002-workflow-contract/spec.md`, `specs/004-threat-schema/spec.md`, `specs/schemas/threat.schema.json`, `specs/schemas/threat-review.schema.json`

## Outcome

A user opens a generated threat set, filters its threats, accepts or rejects
them individually or in bulk, edits one threat at a time, and reopens the
project with those decisions intact. The user can download PDF and DOCX reports of
the reviewed view and JSON copies of the selected threat set and current DFD.
No model call is part of review or export.

Both PDF and DOCX are required report formats for this checkpoint by the
2026-12-03 user decision. `python-docx`, already present in the local
environment, becomes an explicit pinned application dependency; use a pinned
PDF renderer as well. The user decision supersedes the older
JSON-plus-Markdown/HTML example in the product-scope narrative, which is
aligned during this checkpoint.

## Review workflow and rules

1. The UI displays the latest set by default and offers a selector for older
   sets. It shows model, generation time, source DFD version, review counts,
   and a prominent stale warning when applicable.
2. The user can filter by review status, STRIDE category, target, and risk
   score range. Filters change only the displayed list. They never change the
   stored set or the export selection.
3. An individual accept or reject action updates that threat's current
   `review_status` and optional `review_notes`. Bulk accept or reject updates
   the selected threat IDs from the displayed list in one atomic transaction.
   No bulk edit is offered.
4. Edit opens the current title, scenario, impact, rationale, mitigations,
   likelihood/impact risk, and mapping decisions. Saving an edit sets
   `review_status = edited`; an edited threat counts as reviewed and is
   included in the report. A later accept or reject changes the status but
   keeps the edited content. There is no review-history ledger.
5. The API validates the request against `threat-review.schema.json`, checks
   that all distinct threat IDs belong to the selected set, and applies the
   change atomically to its SQLite JSON record. A missing ID or invalid edit
   rejects the entire request. Reopen returns the saved current state.
6. An edited threat must still pass the authoritative threat schema and
   deterministic rules: nonempty content and mitigations, risk score equal to
   likelihood times impact, exactly one ATT&CK decision, and exactly one ATLAS
   decision for an AI target. IDs, target, STRIDE category, origin, evidence,
   model, and DFD provenance remain application-owned and uneditable here.
7. If mappings change, candidate technique IDs must already occur in that
   threat's stored cited knowledge evidence or its previously validated
   mapping decisions. Revalidate every mapped ID against the active Neo4j
   snapshot, framework, record type, and active/revoked state. An unavailable
   graph or invalid ID rejects that mapping edit; text-only edits and status
   changes do not require graph access. The UI offers existing eligible IDs
   instead of free-form knowledge identifiers. A valid
   `no_defensible_mapping` decision remains available.
8. Stale sets remain reviewable and exportable with a clear stale label and
   source DFD version. DFD change choices and threat regeneration belong to
   Checkpoint F.

## Risk options

Keep the required 1–5 likelihood/impact method and its 1–25 product as the
canonical `risk` field. After the core review/report path works, add the
Should-level `FR-OUT-04` option as supplementary, manually entered assessment
data in `threat.extensions`. The reviewer may choose a CVSS score, five DREAD
factor values, or a named custom scale and value. Label manual CVSS entry as
reviewer supplied rather than a calculated CVSS vector. Validate bounded
numeric values and compute a DREAD mean in application code; never overwrite
the canonical risk score. Show the selected supplement in the threat detail
and report. This adds no model task or automatic risk decision.

## Export workflow and rules

- Export operates on the selected persisted threat set, not on the currently
  visible filter result. Both reports include accepted and edited threats
  only (amended by ADR 0024: a separate `draft` scope lists every threat with
  its review status, for expert review). It lists counts of accepted, edited, rejected, and unreviewed threats,
  so exclusions are visible. Export is allowed before every threat is
  reviewed; the UI states which threats will be included.
- The report contains project name, source DFD ID/version, generation time,
  provider/model, stale status, and for each included threat its target ID/type
  (and name only when the current DFD matches the set version), STRIDE category,
  scenario, impact, rationale, mitigations, risk, knowledge citations, mapping
  decisions including no-mapping reasons, review status, and reviewer notes.
  It is a point-in-time download; later edits do not alter an older file.
- JSON export offers two separate downloads: the full selected threat set,
  including all statuses and threats excluded from the reports, and the current DFD.
  Each file carries its own DFD identity/version so a stale pair is apparent.
- Export uses server-held persisted data and sends no provider or graph
  request. Return a download with a safe generated filename and the correct
  content type. Do not include secrets, prompts, raw model responses, upload
  paths, or local filesystem paths. Escape/render user and model text as plain
  document text; never execute or fetch embedded links.

## Proposed API

- `POST /api/projects/{project_id}/threats/{threat_set_id}/review` with the
  existing review-request schema; returns the updated threat set.
- `GET /api/projects/{project_id}/threats/{threat_set_id}/export.docx`.
- `GET /api/projects/{project_id}/threats/{threat_set_id}/export.pdf`.
- `GET /api/projects/{project_id}/threats/{threat_set_id}/export.json`.
- `GET /api/projects/{project_id}/dfd/export.json`.

All endpoints check project ownership by path. Review and export of a missing
set return 404. Invalid payloads return 422; graph unavailability for a mapping
edit returns a clear 503 without changing the stored set.

## Test-first implementation order

1. Add failing backend tests for individual/bulk review, atomic unknown-ID
   rejection, edit validation, persistence across reopen, stale-set review,
   valid no-mapping, invalid/invented mapping IDs, and graph unavailability.
2. Implement the review service, request validation, and transactional SQLite
   update using the existing schemas and graph validator.
3. Add failing export tests for PDF and DOCX inclusion/exclusion counts, content, version and
   stale labels, safe filenames, JSON round-trip, and no provider/graph calls.
4. Implement PDF and DOCX rendering and JSON downloads; pin/register the
   report dependencies.
5. Add failing frontend tests for set selection, filters, individual/bulk
   review, edit validation/error feedback, and export actions. Implement the UI.
6. Add the supplementary risk method fields and tests after the required
   likelihood/impact, review, and report path passes.
7. Update the README, roadmap, traceability, and the product-scope export
   example to match the approved PDF and DOCX choice. Record an ADR only if a significant
   architectural choice arises beyond this plan.
8. Run the validation commands and produce synthetic sample PDF, DOCX, and JSON
   export as the checkpoint demonstration. Stop before Checkpoint F.

## Acceptance criteria

1. Accept, reject, and edit each persist after project reopen; bulk accept and
   reject update only the chosen IDs and are all-or-nothing.
2. Invalid risk scores, empty required fields, unknown threat IDs, duplicate
   request IDs, malformed mappings, and invented or inactive technique IDs
   leave the stored set unchanged.
3. Mapping edits use only previously grounded IDs and pass current graph
   validation. Text-only edits and status updates work without Neo4j.
4. The UI shows rationale, target, citations, risk, mappings, mitigations,
   notes, status, and stale/source-version context for the selected set.
5. Filters do not mutate records or silently narrow exports.
6. Both PDF and DOCX contain exactly accepted and edited threats, report all review
   counts and source metadata, and clearly marks a stale set.
7. JSON downloads parse and preserve the selected threat set and current DFD
   with their respective versions. Exports make no paid API call.
8. Optional risk data, when entered, is validated and displayed without
   changing the canonical likelihood/impact score.
9. Default tests use fake graph data and no live paid calls. A synthetic
   exported sample reports are opened/inspected as part of the E demonstration.

## Validation commands

```text
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend audit
```

## Explicit non-goals

- Report templates, charts, or a full audit/history ledger.
- New model generation, AI scoring, graph retrieval, or model comparison.
- Checkpoint F's three DFD change strategies and Checkpoint G evaluation.
- Automatic NIST SP 800-53 or OWASP ASVS control mapping (`FR-OUT-06`, Could).
  No control catalog or validation contract is accepted yet; do not create
  control IDs from model memory or free text.

## Approval

The user approved this plan on 2026-12-03 with PDF and DOCX both required,
and explicitly requested implementation. Stop after Checkpoint E.

## Completion evidence

On 2026-12-03, the full fake-backed backend suite passed 167 tests with one
separately marked Neo4j integration test skipped. The frontend suite passed
12 tests and the TypeScript/esbuild production build passed. `pip check`
reported no broken requirements, and `npm audit` reported zero vulnerabilities.
Synthetic PDF and DOCX reports and JSON exports were generated under
`docs/samples/`; both reports were reopened and inspected for reviewed-threat
inclusion, exclusion counts, and source metadata. No live model or graph call
was required for E validation. The Checkpoint D full-publication demo remains
deferred to the final demonstration by user decision. Checkpoint F was not
started.
