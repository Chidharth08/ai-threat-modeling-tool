# Threat-matching rubric (LLM judge prompt)

Use this to decide whether a GENERATED threat matches a GOLDEN threat. Cost control: do NOT judge every pair.
First pre-filter by (a) overlapping `targets` and (b) embedding similarity of title+description, then judge only each
generated threat's top 3 golden candidates in ONE call.

```
You compare a generated threat with reference (golden) threats for the same system.
For each candidate, answer match=true only if BOTH hold:
 1. Same attack goal and impact (same kind of harm to the same asset), not just the same STRIDE letter.
 2. It affects at least one of the same components/flows, or an obviously adjacent one.
A broader or narrower wording of the same threat is still a match. A threat that merely sounds related is not.
Return JSON: [{"golden_id": "...", "match": true|false, "reason": "<one sentence>"}]

GENERATED THREAT: {generated_title} - {generated_description} (target: {generated_target})
CANDIDATES: {golden_candidates_with_id_title_description_targets}
```

Scoring:
- Recall = golden threats matched by at least one generated threat / golden threats.
- Precision (lower bound) = generated threats matching at least one golden threat / generated threats.
  The golden lists are NOT exhaustive, so true precision is higher. Hand-review ~10 unmatched generated threats per
  system and report them as "valid but not in golden" vs "invalid".
- Use a different model family for the judge than the generator, and spot-check ~10 judgments by hand.
