#!/usr/bin/env python3
"""Reference scorer for technique-mapping metrics (FR-EVA-02), given threats ALREADY matched to golden ones.
Input JSON: [{"golden_id":"WEB-T02","predicted_ids":["T1539"]}, ...]   (predicted_ids = [] means no_defensible_mapping)
Usage: python harness/score_mapping.py matches.json [--atlas]
Metrics: mapping accuracy (non-empty prediction fully inside the acceptable set), primary-hit rate,
correct no-mapping rate, wrong-mapping-on-unmappable rate, invalid-ID rate (IDs absent from the reference snapshot).
Invalid-ID rate should be measured on RAW model output BEFORE your application rejects bad IDs."""
import json, glob, sys
atlas = '--atlas' in sys.argv
key = 'atlas_techniques' if atlas else 'attack_techniques'
gold = {t['id']: t for f in glob.glob('systems/*/golden.json') for t in json.load(open(f))['golden_threats']}
atk = json.load(open('reference/attack_ids.json')); known = set(atk['enterprise']) | set(atk['mobile'])
if atlas: known = set(json.load(open('reference/atlas_ids.json'))['techniques'])
rows = json.load(open(sys.argv[1]))
n = acc = prim = 0; unm = unm_ok = unm_wrong = 0; ids = bad = 0
for r in rows:
    g = gold[r['golden_id']][key]; pred = r['predicted_ids']
    ids += len(pred); bad += sum(p not in known for p in pred)
    mappable = bool(g['acceptable']) and not gold[r['golden_id']]['no_defensible_mapping_ok']
    if mappable:
        n += 1
        if pred and set(pred) <= set(g['acceptable']): acc += 1
        if pred and set(pred) & set(g['primary']): prim += 1
    elif gold[r['golden_id']]['no_defensible_mapping_ok']:
        unm += 1; unm_ok += (not pred); unm_wrong += bool(pred and not set(pred) <= set(g['acceptable']))
pct = lambda a, b: round(100 * a / b, 1) if b else None
print(json.dumps({"mappable_threats": n, "mapping_accuracy_%": pct(acc, n), "primary_hit_%": pct(prim, n),
  "unmappable_threats": unm, "correct_no_mapping_%": pct(unm_ok, unm), "wrong_mapping_on_unmappable_%": pct(unm_wrong, unm),
  "invalid_id_rate_%": pct(bad, ids)}, indent=2))
