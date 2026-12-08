# ADR 0023: Component-led enumeration, gap check, near-duplicates, behavior retrieval

Status: Accepted (2026-12-06)

Amends ADR 0021 (enumeration prompt), ADR 0008 (ATT&CK query), and ADR 0011 (exhaustion
supplement). Supersedes the application-exhaustion lexical search in ADR 0011.

## Context

The first high-effort run under ADR 0022 on the web ephemeral browser system published 34
threats for $0.21 with no exclusions. Judge matching against the 11 golden threats proposed
recall of 7/11. Diagnosis of that run:

- **Enumeration followed the target list.** The DFD has 34 targets, and the model returned
  exactly one threat for each, in list order. Browser Instance, which has four golden threats,
  received one. Denial of service appeared once in 34. Flows and zones restated their component's
  threat, giving near-duplicates such as c13/c34, c11/c24, and c9/c21.
- **Neighbor slots were filled in identifier order.** 131 of 408 ATT&CK shortlist slots (32%)
  came from one-hop expansion. After the 8 seeds, neighbors were ordered by logical ID, so a TTL
  tampering threat received T1134.001–.004 in four of its twelve slots.
- **The scenario query is dominated by system nouns.** T1185 Browser Session Hijacking appeared
  in 19 of 34 shortlists. Stream interception never received T1557 or T1040, and the DoS threats
  never received T1499. On the active graph, a short system-agnostic behavior phrase retrieved
  T1557 and T1040 for interception and the T1499 family for encoder exhaustion. A lexical search
  on such a phrase returned T1071 noise, which agrees with ADR 0008, while a lexical search for
  "denial of service" returned T1498, T1499, T1499.002, and T1499.003 first.
- **The mapper matched nouns.** "Steals an End User session token and replays it" was rejected
  for T1550.004 and T1539 because "token" is not "cookie".
- **Two harness gaps.** One malformed judge answer stopped the whole match step. Actors and data
  stores that no golden threat names aligned to no golden component, so their threats could not
  be matched.

## Decision

1. **Component-led enumeration.** The prompt asks the model to work component by component and
   consider each STRIDE category. An important component may receive several threats. A flow or
   trust boundary receives a threat only when the threat concerns data in transit or the
   crossing itself. The prompt says not to write one threat per target. The ceiling, schema, and
   truncation split from ADR 0021 are unchanged.
2. **`attack_behavior`.** Each enumerated candidate states its attacker technique as one short
   phrase without names from the DFD. It steers retrieval only. It is recorded in the evaluation
   trace, removed before mapping and review, and never published.
3. **Gap check.** After enumeration, one `threat_gap_check` call receives the DFD and the titles,
   targets, and STRIDE categories already found. It may return missing, clearly distinct threats,
   at most `THREAT_GAP_CHECK_MAX` (default 5) and never above the remaining candidate ceiling. It
   uses the enumeration effort and token cap. Its candidates follow the same validation, repair,
   and exclusion rules. `0` disables it. Enumeration's own ceiling is reduced by the gap-check
   maximum, up to a fifth of the overall ceiling (default 35 of 40): in the first run under this
   decision enumeration filled all 40 slots, which left the gap check no room.
4. **Near-duplicates.** After exact-duplicate removal, candidate title and scenario are embedded
   in one call. A later candidate on a related target (the same node, a flow touching it, or a
   boundary containing it) is removed when its cosine similarity to a kept candidate is at least
   `THREAT_NEAR_DUPLICATE_SIMILARITY` (default 0.80). Removed candidates are recorded as
   `near_duplicate`, are never mapped, and stay outside the excluded-fraction gate. The decision
   is checkpointed and reused on resume. On the diagnosed run, the three duplicate pairs scored
   0.83–0.90 and the next related pair, which is distinct, scored 0.74.
5. **ATT&CK shortlist.** Vector-plus-one-hop searches run on `attack_behavior` and on the
   scenario. A denial-of-service candidate also runs a lexical search for "denial of service";
   its first four results join the fusion, and its first two are always kept. The ranked lists
   are merged by reciprocal-rank fusion; ties prefer the better rank, then the behavior list. The
   shortlist stays at 12. This replaces the application-exhaustion regex and its reserved slot.
6. **Relevance-ordered neighbors.** The graph returns each one-hop neighbor's cosine similarity
   to the query vector. Neighbors are ordered by that similarity, with logical ID breaking ties,
   within and after the round-robin buckets. Without a query vector the order is unchanged.
7. **Mapping prompt `independent-verbatim-role-v4`.** It adds one rule: judge an artifact by its
   role, so a session token or identifier that authenticates a client to a web application is
   web session material. Theft, compromise, and every other prerequisite must still be stated in
   the scenario. The quote checks are unchanged.
8. **Harness.** The judge is asked again, at most twice, when its answer fails the decision
   schema. Target alignment maps an actor or data store that no golden threat names to the
   labelled components it exchanges data flows with.

The checkpoint format becomes 3 and binds the gap-check ceiling and similarity threshold. Older
checkpoints must be started fresh.

## Consequences

A run makes one more enumeration-sized call (about 20–40 seconds and well under a cent) and one
small embedding call. Added candidates cost about one mapping and review round. The similarity
threshold was calibrated on one run of one system and may need adjusting for other systems; the
`near_duplicate` records keep every removal reviewable. The role rule could admit false
positives; mapping results must be checked against the golden labels, which remain provisional.
Target alignment for unlabelled nodes broadens what the judge may match; the human adjudication
remains authoritative.

## Tuning from three evaluation runs (2026-12-06)

Provisional, judge-only results on the web ephemeral browser system, all re-matched with the
flow-neighbor alignment. Run 2 is the ADR 0022 baseline; runs 3 and 4 use this decision.

| | Run 2 | Run 3 (gap check had no room) | Run 4 (gap check 8) |
|---|---|---|---|
| Golden recall | 8/11 | 8/11 | 9/11 |
| Acceptable technique in shortlist (matched pairs) | 8/11 | 11/13 | 9/13 |
| Mapping acceptable, same family, or correct no-mapping | 4/12 | 11/16 | 7/14 |
| Threats mapped | 17/34 | 23/35 | 23/38 |
| Denial-of-service threats | 1 | 3 | 8 |
| Cost, model wall-clock | $0.207, 6.2 min | $0.208, 5.8 min | $0.218, 6.6 min |

Behavior-led retrieval and the role rule improved retrieval and mapping in both runs; the role
rule produced T1550.004 and T1550.001 for token-replay threats with no observed misuse. Near-
duplicate removal dropped five and two candidates, all genuine pairs. The gap check returned
its full ceiling of 8, and four were filler denial-of-service threats after a prompt line
pointing it at STRIDE categories with no threat. Cross-session tracking (WEB-T01), a threat
against the system's privacy purpose, was missed in every run.

Therefore the gap check defaults to 5, its prompt points at components with no threat,
uncovered attacker goals, and the system's stated security purpose, and it forbids adding a
threat only to fill a STRIDE category or reach the limit. The enumeration prompt also asks for
threats that defeat a stated isolation, privacy, data-retention, or availability guarantee.
Single runs vary noticeably, and the judge itself varies between runs; these figures indicate
direction, not a benchmark.

### Final run under the tuned defaults

Run 5 published 37 threats (34 enumerated, 3 from the gap check, which returned 4 of its 5
allowed; 2 near-duplicates removed; no exclusions) for $0.230 in 6.1 minutes of model time. The
judge credited 7/11 golden threats. Reading the threats, WEB-T05 is covered by "Authenticate as
another user with stolen credentials" (mapped to T1078 and T1110, both acceptable labels), and
WEB-T10 by "Leak residual session data from ephemeral storage", which alignment cannot credit
because ephemeral storage aligns only with Browser Instance. WEB-T01 and WEB-T03 are absent. An
acceptable technique was in the shortlist for 11 of 11 matched pairs, and no matched pair was
mapped outside its labels (8 of 12 acceptable, same family, or correct no-mapping; 4 unmapped).
The gap check added no filler denial-of-service threats.

