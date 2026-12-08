# Golden threat-model set for the evaluation harness (v0.1.0)

Three small reference systems for FR-EVA-03: **web**, **mobile app with API**, **LLM-based application**.
32 golden threats in total, so one pipeline run per system stays cheap.

| System | Folder | Golden threats | Frameworks | Unmappable by design |
|---|---|---|---|---|
| Web: Ephemeral Browser Isolation Platform | `systems/web_ephemeral_browser` | 11 | ATT&CK Enterprise | 3 |
| Mobile + API: App-y-ness | `systems/mobile_appyness` | 10 | ATT&CK Enterprise + Mobile | 3 |
| LLM app: Acme Knowledge Assistant (RAG + tools) | `systems/llm_knowledge_assistant` | 11 | ATLAS + ATT&CK Enterprise | 0 |

Each folder has `design_doc.md` (feed this to your tool as the uploaded design; it contains no threats) and
`golden.json` (reference DFD, golden threats, acceptable technique IDs).

## How much of this is expert-written? (please read)

| System | Design | Threat text | STRIDE + technique labels |
|---|---|---|---|
| Web | Generated from an OWASP expert model | **Expert** (OWASP Threat Model Library) | Authored by me |
| Mobile | DFD from OWASP Cookbook; prose written by me | Authored by me (OWASP Mobile Top 10 / API themes) | Authored by me |
| LLM | Written by me | Authored by me, each grounded in real ATLAS case studies (`source_refs`) | Authored by me, checked against case-study procedure steps |

I found no public expert threat model for a mobile app or an LLM/RAG assistant, and none of the public models carry
ATT&CK technique IDs (they use CAPEC/CWE). So the technique labels are curated judgments, marked
`technique_labels_need_human_review`. Please review them, especially `technique_label_confidence: low`, before quoting
numbers. IDs themselves are validated (`harness/validate.py`), but validity is not the same as correctness.

## Fields in each golden threat
`targets` (DFD ids), `stride`, `capec`/`cwe` (web only, from the source), `attack_techniques` and `atlas_techniques`
(`primary` = best mapping, `acceptable` = any defensible mapping), `no_defensible_mapping_ok` (true when a good mapper
should answer "no defensible mapping"; these test your refusal path), `technique_label_confidence`, `source_refs`.

## Using it in the harness
1. Run your pipeline on each `design_doc.md` (one run per system; stop after approving the generated DFD).
   Optional bonus: compare the generated DFD with `golden.json -> dfd` for component recall.
2. Match generated threats to golden ones with `harness/match_rubric.md` (pre-filter, then one judge call per
   generated threat over its top 3 candidates).
3. Write the matched pairs as `[{"golden_id":..., "predicted_ids":[...]}]` and run
   `python harness/score_mapping.py matches.json` (add `--atlas` for ATLAS labels).
4. Report recall, precision, mapping accuracy, correct-no-mapping rate and invalid-ID rate (FR-EVA-02).

## Caveats that affect your numbers
- **Golden lists are not exhaustive.** Precision is a lower bound; hand-review ~10 unmatched generated threats per system.
- **Invalid-ID rate** must be measured on raw model output before your application rejects bad IDs, otherwise it is always 0.
- **Contamination:** the web model and the ATLAS case studies are public and may be in model training data. Do not tune prompts
  against these three systems; keep them as a held-out test and build a separate dev system for tuning.
- **Versions:** ATT&CK Enterprise v20.1 and ATLAS 5.6.0 snapshots are in `reference/`. If your Neo4j snapshot differs, replace
  those files with an export of your graph's IDs and re-run `validate.py`.
- **Small n:** 10 to 11 threats per system gives wide error bars. Use it to find failure modes, not to claim precise percentages.

See `LICENSES.md` for sources and terms (feed into your NFR-06 license register).
