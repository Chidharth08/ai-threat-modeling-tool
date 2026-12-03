# Checkpoint D frozen mapping adjudication

This is a local diagnostic for the saved 19-scenario set, not the separate
Checkpoint G threat-quality benchmark. Files under `.data/` may contain
project scenarios and model responses; they are ignored by Git.

From the repository root in PowerShell, run the two read-only replays if fresh
model outputs are needed. Neo4j and the OpenRouter key in `.env` are required.
No backend server is needed. Each replay stops before saving a threat set.

```powershell
.\.venv\Scripts\python.exe backend\utils\replay_mapping.py --frozen --model openai/gpt-5.4-mini 2>&1 | Tee-Object -FilePath .data\mapping-frozen-gpt-5.4-mini-console.txt
.\.venv\Scripts\python.exe backend\utils\replay_mapping.py --frozen --model openai/gpt-5.4 2>&1 | Tee-Object -FilePath .data\mapping-frozen-gpt-5.4-console.txt
```

Prepare the human review file once. This command refuses to overwrite edits.

```powershell
.\.venv\Scripts\python.exe backend\utils\adjudicate_mapping.py --prepare
```

The review file is `.data/mapping-adjudication.json`. Cases 4, 5, 6, 7, 9,
10, 14, 15, 16, 17, and 18 contain provisional partial labels. A local
first-pass review has also drafted cases 1, 2, 3, 8, 11, 12, 13, and 19 as
provisional with reasons and per-technique verdicts. Case 11 records the
absent T1499.003 as a miss in the frozen shortlist; the later live retrieval
supplement recovered it (ADR 0011). No case is automatically
marked human-reviewed; verify all draft judgments before accepting them.
Inspect a case with:

```powershell
.\.venv\Scripts\python.exe backend\utils\adjudicate_mapping.py --show 11
```

For each case, review the scenario and every frozen technique description.
Set each `verdicts` value to `acceptable` or `unacceptable`. An absent correct
technique belongs in `missing_acceptable_ids`, which is reported as a
retrieval miss; do not add it to the frozen shortlist. Set
`expected_no_mapping` to `true` only when no ATT&CK technique is defensible
for the scenario. Record the reasoning in `rationale`, name the reviewer in
`reviewer`, and set `status` to `reviewed` last. Merely setting `status` to
`reviewed` without judging every offered technique is rejected. Review model
selections as evidence to inspect, not as the source of truth for a label.

Score the saved replays without another paid API call:

```powershell
.\.venv\Scripts\python.exe backend\utils\adjudicate_mapping.py --score
```

The report is `.data/mapping-adjudication-report.json`. It states how many
cases were actually reviewed, lists pending cases and retrieval misses, and
reports model validation errors separately. Cases with only missing correct
techniques are excluded from the mapping-correct denominator because the
mapper could not select an absent ID. A passing quote/ID check does not prove
semantic fit; human verdicts supply that assessment.
