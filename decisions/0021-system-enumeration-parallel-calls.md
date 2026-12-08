# ADR 0021: System-wide enumeration ceiling, parallel candidate calls, batched query embeddings

Status: Accepted (2026-12-06)

Amended by ADR 0023.

Supersedes ADR 0020. Amends ADR 0016 (enumeration batching) and ADR 0013 (checkpoint stages).

## Context

With ADR 0020's cap of 3 per target, the web ephemeral browser run produced 106 candidates.
That is about 2.9 for each of 36 targets: the model treated the per-target limit as a quota. The
STRIDE balance did improve (repudiation fell from 36 to 3). Total candidates still scaled with
DFD size rather than with the threats in the system; the golden set has 11.

Each candidate made one mapping call (about 17 seconds) and one high-effort review call, run
one after another. Retrieval also embedded one query at a time, 1–3 per candidate, taking about
3 minutes before mapping began. The run would have taken over an hour.

Enumeration batching (ADR 0016) existed only to avoid output truncation. No requirement asks
for per-target coverage.

## Decision

- **One enumeration call** covers every target in the approved DFD. The prompt asks only for
  threats a reviewer would raise for this system, each following from a described component,
  data item, flow, or trust-zone crossing. It says categories may be empty, forbids templates and
  restating a threat across related targets, and asks for threats sharing an attacker action and
  asset to be merged.
- **`THREAT_MAX_CANDIDATES` (default 40)** is a system-wide ceiling, stated in the prompt as a
  ceiling and not a target, and enforced by the schema's `maxItems`. A truncated response splits
  into two halves of related targets, each with half the ceiling rounded up. The application keeps
  the first candidates up to the ceiling. The rest are recorded as `over_candidate_budget`, are
  never mapped, and stay outside the excluded-fraction gate.
- **`THREAT_PARALLEL_CALLS` (default 4)** runs mapping (with its targeted repairs) and review
  calls for different candidates concurrently. Results are applied in candidate order, so
  exclusions, gates, and published order are independent of timing. On a gate failure, unstarted
  calls are cancelled; calls already running finish and are checkpointed.
- **Cost ceiling:** each call reserves its estimated maximum cost before starting, so concurrent
  calls cannot jointly exceed `THREAT_MAX_RUN_COST_USD`.
- **Checkpoint:** mapping, repair, and review stages are keyed by candidate, for example
  `technique_map-candidate-7`, so resume repeats only unfinished work. Writes are serialized and
  compact. The identity records `generation_format: 2` and `max_candidates`. Resuming an older
  checkpoint is refused with 409; those runs must be started fresh. A resume mapping override
  applies to the first uncached mapping batch in candidate order.
- **Query embeddings** for all uncached candidates are requested in batched calls (64 texts each)
  before retrieval. Retrieval then reads them from a cache.

## Consequences

The number of candidates depends on the threats the model judges specific, up to 40, rather than
on target count. If the model still fills the ceiling, the `over_candidate_budget` count and the
candidate total will show it. Wall-clock time for mapping and review falls by about the parallel
factor at the same per-call cost. Retrieval drops from minutes to seconds. Earlier checkpoints
cannot be resumed. The diagnostic tool runs calls one at a time and refuses older checkpoints.
Recall against the golden set is measured on the first run under this format.

On Windows, replacing the checkpoint file fails while another process, such as OneDrive sync or a progress reader, holds it open. The first run under this format failed this way after enumeration. Checkpoint writes now retry the replacement for about 6 seconds before failing.
