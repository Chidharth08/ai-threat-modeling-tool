# ADR 0008: ATT&CK retrieval keyed to attacker behavior

Status: accepted for Checkpoint D, 2026-12-01

Amended by ADR 0023.

## Context

The initial Checkpoint D retrieval used one combined target, STRIDE, title,
and scenario query with hybrid search and one-hop expansion for both broad
context and ATT&CK techniques. A frozen 19-scenario local comparison found
that the current hybrid shortlist omitted T1565.002 for transmitted request
data manipulation and T1499 for developer-portal denial of service. The
Checkpoint C retrieval report used vector plus one hop as its semantic
baseline; it did not measure these specific scenarios.

## Decision

Search ATT&CK techniques using the candidate's scenario alone with vector
seeds plus one hop. Keep at most 12 ATT&CK techniques, in retrieval order, and
give them priority in the candidate evidence bundle. Continue the hybrid
threat-context retrieval for CAPEC, CWE, and other non-technique evidence, and
retain the existing ATLAS path for AI targets. Mapping and identifier
validation remain separate; retrieved techniques are candidates, not verified
matches.

## Evidence and limits

On 11 provisionally labeled clear cases, four had a defensible ATT&CK mapping.
With the same maximum of 12 ATT&CK techniques, the previous broad hybrid
query surfaced a defensible option in 2/4; the revised production-shaped
retrieval surfaced one in 4/4. Appearances of specifically labeled
unacceptable IDs fell from 23 to 15 across the 11 cases. Eight of the 19
cases remain unresolved and are not included in those counts. The same active
graph snapshot was used for both retrieval runs. Reports and scenario text
remain under ignored `.data/` and must not be committed.

This is a small diagnostic set, not a general accuracy claim. Mapping still
requires separate semantic evaluation; the revised shortlist can contain
unrelated techniques.
