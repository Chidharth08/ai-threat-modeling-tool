# ADR 0020: Focused enumeration with a per-target candidate cap

Status: Superseded by ADR 0021 (2026-12-06)

## Context

The first fresh run after ADR 0019 enumerated 220 candidates for the web ephemeral
browser: 36 targets (15 nodes, 16 flows and 4 trust zones) with almost exactly one
candidate per STRIDE category on each target (spoofing 40, every other category 36).
The earlier low-effort run had the same six-per-target pattern on 20 targets (120
candidates). The golden set for this system has 11 threats. Many candidates were
category templates ("This threat involves ... Fortify ... on this process"). Flow and
zone candidates restated threats on their endpoint or member nodes.

Each candidate costs one mapping call (about 12 seconds at low effort) and one review
call. 220 candidates meant over an hour of mapping before review began. The run was
stopped after 50 mappings ($0.18).

The enumeration prompt said only "Enumerate concrete STRIDE threats". Nothing
permitted empty categories or asked for system-specific threats.

## Decision

- The enumeration prompt asks only for plausible threats specific to the system's
  described components, data and behavior. It states that STRIDE categories are not
  filled mechanically and may be empty, forbids generic templates, and asks for each
  threat on its most specific target without repeating it across related flows,
  boundaries and nodes.
- `THREAT_MAX_CANDIDATES_PER_TARGET` (default 3) caps candidates per target. The
  provider-enforced schema limits each batch to the cap times its target count. The
  application keeps the first candidates per target in response order.
- Candidates over the cap are recorded as `over_target_cap` in the evaluation capture.
  They are never mapped and do not count toward the 20% excluded-fraction gate, which
  measures failures of examined candidates. The evaluation report shows their count.
- Trust boundaries remain enumeration targets, under the no-repetition rule.
- The checkpoint identity binds the cap. A checkpoint without it resumes with the
  legacy uncapped prompt, so its cached enumeration stages still match.

## Consequences

Expected candidates fall from about 220 to roughly 40–70, with mapping and review time
and cost falling in proportion. Fewer candidates can lower threat recall against the
golden set; the first baseline run measures this, and the cap is configurable. A high
`over_target_cap` count means the model still produces more than the cap per target.
Semantic (non-exact) duplicate detection before mapping is not added; the existing
exact-duplicate filter remains.
