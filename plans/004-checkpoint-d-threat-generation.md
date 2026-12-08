# Checkpoint D: Threat generation

Status: approved by user request on 2026-11-30  
Depends on: Checkpoints A, B, and C complete

## Demonstrable outcome

A user can generate, persist, reopen, and view an unreviewed threat set from an
explicitly approved DFD. Generation uses a multistep enumerate, retrieve, map,
mitigate, and self-review flow grounded in the active Neo4j knowledge snapshot.
The primary generation model was `openai/gpt-5.4` (ADR 0010). The 2026-12-05
model decision (ADR 0014) sets `deepseek/deepseek-v4.1-flash` as the current
primary and disables operational fallback by default. This checkpoint does not
add human review or export behavior.

## Requirements and contracts

- `FR-THR-01` through `FR-THR-07`
- `FR-OUT-01`, `FR-OUT-02`, `FR-SET-01`, and `NFR-03`
- `specs/002-workflow-contract/spec.md`
- `specs/004-threat-schema/spec.md`
- `specs/005-provider-contract/spec.md`
- `specs/006-graphrag-contract/spec.md`
- `specs/008-security-privacy/spec.md`
- `specs/schemas/threat.schema.json`

## Generation boundary

1. Capture the approved DFD ID, version, and approval timestamp and verify
   project settings, cloud consent, provider configuration, and graph
   availability.
2. Call `threat_enumerate` with the approved DFD as untrusted data. Validate the
   intermediate response and confirm every target ID and type against the DFD.
3. For every candidate, retrieve bounded threat context plus ATT&CK technique
   evidence and, for an AI target, ATLAS technique evidence. Merge evidence
   deterministically and keep canonical graph identifiers and names. ATT&CK
   retrieval uses the candidate's scenario with vector seeds plus one hop and
   prioritizes a 12-technique shortlist; broader threat context remains hybrid.
   Repeated application work exhausting quotas gets one bounded lexical
   supplement from the same graph retrieval engine (ADR 0011). The retrieval
   choice and its provisional evaluation are in ADR 0008.
4. Call `technique_map` with each candidate's own evidence bundle. Require one
   ATT&CK decision and one ATLAS decision for an AI target.
   The intermediate response judges every supplied technique yes or no,
   quoting scenario and technique-description text for each yes. A yes with a
   prerequisite also quotes the scenario excerpt supporting that condition;
   the application verifies source quotes and derives selected IDs and mapping
   status. Shared keywords and unstated follow-on actions are insufficient;
   explicit no-mapping remains valid. These intermediate judgments are not
   stored in the authoritative threat-set schema. See ADRs 0009 and 0011. The frozen
   19-case replay returned incomplete and semantically weak proposals, so
   mapping now processes at most three candidates per request. GPT-5.4 mini
   and GPT-5.4 were replayed on the same frozen shortlist; the 11 initial
   clear-case labels and eight new first-pass labels remain provisional. The local
   comparison can now be manually adjudicated without another model call.
   The review file records a verdict for each offered ID and separate missing
   acceptable IDs; pending and provisional labels do not count as reviewed.
   See `docs/checkpoint-d-mapping-adjudication.md`. This diagnostic does not
   start the broader Checkpoint G evaluation.
   ADR 0011 records the 2026-12-02 combined replay and the final offline
   check of its model judgments; human review of the labels remains pending.
5. Call `mitigate_and_review` in batches of at most three candidates to add
   mitigations, likelihood/impact risk, and a keep, revise, or drop self-review
   decision. This keeps GPT-5.4 evidence prompts smaller and within the
   configured per-request cost estimate without changing the published
   threat-set contract.
6. Assemble application-owned threat and threat-set IDs, initialize review
   state to `unreviewed`, validate the authoritative threat schema, and run all
   deterministic cross-record checks.
7. Immediately before publication, reload the DFD and require the same approved
   DFD ID, version, and approval timestamp captured at the start. Reject the
   result if approval or version changed while generation was running.
8. Persist the complete set atomically. A failed run never replaces or deletes
   an earlier successful set.

## AI-target derivation

- A node is an AI target when `is_ai_component` is true.
- A data flow is an AI target when either endpoint is an AI component.
- A trust boundary is an AI target when any member node is an AI component.

This deterministic interpretation is recorded in an ADR because it controls
when an ATLAS mapping decision is mandatory.

## Evidence and mapping rules

- Every published threat cites at least one retrieved ATT&CK, ATLAS, CAPEC, or
  CWE record from its own supplied evidence bundle.
- A `mapped` decision contains technique IDs supplied in that bundle and still
  resolving as active current technique records in Neo4j.
- A `no_defensible_mapping` decision contains a non-empty reason and no
  technique IDs. The threat must still cite relevant retrieved evidence, but it
  is not forced to cite a technique that the decision rejected.
- Invented, malformed, inactive, revoked, wrong-framework, non-technique, or
  out-of-bundle mapping IDs reject the complete run.
- Evidence references absent from the candidate's retrieved bundle reject the
  complete run.
- Validation failures are application failures, not provider-availability
  failures, and never trigger DeepSeek fallback.

## Retry and fallback

- A malformed or intermediate-schema-invalid response receives one correction
  retry with the same provider.
- Retryable timeout, rate-limit, temporary provider failure, or malformed JSON
  receives one provider retry.
- If the primary still fails for an eligible operational reason, restart the
  complete logical generation with DeepSeek from enumeration.
- Do not fallback for validation failures, invalid mapping/evidence IDs,
  missing credentials, consent/privacy failure, invalid user input, explicit
  safety refusal, or spend-limit failure.
- One published threat set contains results from one generation model only.
- Embeddings remain pinned independently to
  `openai/text-embedding-3-small` at 1536 dimensions.

## Persistence and API

Persist validated threat sets and safe model-run metadata in SQLite. Model-run
records contain task, provider/model, timing, status, safe error code, and
available usage totals. They never contain prompts, document content, keys, or
raw responses.

Expose:

- `POST /api/projects/{project_id}/threats/generate`
- `GET /api/projects/{project_id}/threats`
- `GET /api/projects/{project_id}/threats/{threat_set_id}`

The UI enables generation only for an approved DFD and displays the latest
successful set with target, STRIDE category, scenario, rationale, mitigation,
risk, evidence, mappings, provider/model, DFD version, explicit no-mapping
decisions, and a stale warning when its DFD version is no longer current.

## Test-first implementation order

1. Add failing intermediate-schema and deterministic threat-validation tests.
2. Align structured generation with the provider contract's metadata-bearing
   `ProviderResult`, then implement threat assembly and validation.
3. Add failing persistence and reopen tests; implement threat-set and safe
   model-run persistence.
4. Add failing fake-provider/fake-graph orchestration tests covering stage
   order, retrieval, correction retry, operational fallback, validation
   non-fallback, and publication-time DFD revalidation.
5. Implement the multistep application service and provider orchestration.
6. Add failing API integration tests and replace the Checkpoint D `501` gate.
7. Add failing frontend tests and implement the minimal generation/results UI.
8. Run the complete Checkpoint A-D validation suite and separately run one
   explicitly approved live OpenRouter/Neo4j demonstration.
9. Record completion evidence without beginning Checkpoint E.

## Acceptance criteria

1. Draft or missing DFD generation fails before provider or graph access.
2. All three model stages execute in order and every stage output is schema
   validated.
3. Every threat targets an existing DFD element of the declared type and has a
   STRIDE category, rationale, mitigation, retrieved evidence, and valid risk.
4. Risk score equals likelihood multiplied by impact.
5. ATT&CK is present exactly once; ATLAS is present exactly once for AI targets.
6. Valid no-mapping decisions pass while still requiring relevant nonempty
   evidence on the threat.
7. Invalid mapping or evidence identifiers reject the run and never trigger
   fallback.
8. Eligible operational primary failure restarts the full flow with DeepSeek;
   published output never mixes model results.
9. Changing or unapproving the DFD during generation rejects publication.
10. Failed generation preserves the last successful set.
11. Generated threats persist across application reopen and are shown as
    unreviewed.
12. Default automated tests use fakes and make no paid API calls.
13. Existing Checkpoint A-C tests and frontend build remain green.

## Validation commands

```text
.\.venv\Scripts\python.exe -m pytest backend\tests
npm --prefix frontend test
npm --prefix frontend run build
.\.venv\Scripts\python.exe -m pip check
npm --prefix frontend audit
```

The local Neo4j integration and live generation demo are separately marked and
never run in the default suite.

## Explicit non-goals

- Accept, reject, edit, or bulk-review behavior.
- PDF, DOCX, or JSON export.
- Optional CVSS, DREAD, or custom-risk workflows.
- NIST or ASVS control mapping.
- Three-way DFD change handling.
- Side-by-side model comparison or golden-model evaluation.
- Append-only audit history or production job infrastructure.

## Approval

This plan incorporates the three requested review changes and was approved by
the user on 2026-11-30. Implementation may proceed test-first and must stop
after Checkpoint D.

## Implementation record

The implementation and UI are in place. On 2026-12-03 the full backend suite
passed 159 tests with one separately marked Neo4j integration test skipped;
the frontend suite passed 10 tests, the production build passed, `pip check`
reported no broken requirements, and `npm audit` reported zero vulnerabilities.
The Checkpoint D diagnostic scripts are isolated under `backend/utils/` and
are not imported by the running application. Structured generation records
safe provider/model, latency, usage, and failure metadata through
`ProviderResult`. Read-only OpenRouter/Neo4j mapping and retrieval replays
covered the saved 19 cases; the final deterministic guard was checked against
the saved responses. All labels remain provisional. A full published run after
the latest mapping changes has not been repeated, so live publication
verification remains pending at the point this checkpoint is stopped.
