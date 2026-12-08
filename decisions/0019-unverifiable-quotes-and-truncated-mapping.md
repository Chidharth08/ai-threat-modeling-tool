# ADR 0019: Exclude unverifiable mapping quotes and discard cut-off mapping responses

Status: Accepted (2026-12-06)

This extends ADR 0013 (candidate exclusion) and ADR 0018 (adaptive mapping budget).

## Context

A resumed run failed at candidate-11 with HTTP 422, "mapping technique quote is absent".
The first mapping call (high effort, 8,192 tokens) stopped at `finish_reason=length`
after 7,781 reasoning tokens. Its content was not empty: it held a cut-off answer with
about 8 of 13 verdicts, the last being `T1531 yes` with no technique quote. ADR 0018's
adaptive retry handled only empty content, so the partial answer went to targeted repair.
The repair call returned `"Accounts may be deleted, locked, or manipulated ... to remove
access to accounts."`. Both fragments appear in the T1531 description, but the joined
string is not an exact excerpt. The final quote check raised a run-level error instead
of excluding the candidate.

The comparison diagnostic also labelled its rows `independent-v2`, but the checkpoint
had no stored prompt version, so the calls used `parent-preference-v1`.

## Decision

- A mapping or mapping-repair response with `finish_reason=length` is discarded whether
  its content is empty or partial. A mapping call follows ADR 0018's single lower-effort,
  larger-cap retry; a repair call leaves its IDs unresolved.
- A yes verdict whose scenario or technique quote is not an exact excerpt excludes the
  candidate as `mapping_incomplete` with reason `unverifiable_quote` and a detail naming
  the framework, technique ID, and quote. No extra repair call is made. It counts toward
  the combined 20% gate. Invalid technique IDs still reject the run.
- Mapping prompt `independent-verbatim-v3` adds: "Each quote must be one continuous
  verbatim excerpt; do not abbreviate, paraphrase, or join fragments with an ellipsis."
  It is the default for new checkpoints and is frozen for baseline runs. Existing
  checkpoints keep their stored prompt so cached stages remain valid.
- Evaluation output counts exclusions by reason.
- Diagnostics record the prompt version actually used.

## Consequences

A single abbreviated quote no longer discards a whole paid run, but a model that often
abbreviates will reach the 20% gate, and the gate message lists each reason. Comparison
results recorded before this change used `parent-preference-v1`, not
`independent-v2`. Fresh mapping runs keep the provisional low effort and 32,768 cap;
medium or high effort can be compared later, and higher effort may need a longer
provider timeout than 75 seconds.
