#!/usr/bin/env python3
"""Sanity-check the golden dataset. Run from the dataset root: python harness/validate.py
Checks: every technique ID exists in the reference snapshots, every threat target exists in the system's DFD,
STRIDE letters are valid, threat IDs are unique. Swap reference/*.json for exports of YOUR graph snapshot
to catch version drift (IDs renamed/deprecated between ATT&CK releases)."""
import json, glob, sys
atk = json.load(open('reference/attack_ids.json')); atk_ids = set(atk['enterprise']) | set(atk['mobile'])
atl = set(json.load(open('reference/atlas_ids.json'))['techniques'])
bad = 0; total = 0
for f in sorted(glob.glob('systems/*/golden.json')):
    g = json.load(open(f)); d = g['dfd']
    nodes = {x['id'] for k in ('actors', 'components', 'data_stores') for x in d[k]}
    seen = set()
    for t in g['golden_threats']:
        total += 1
        if t['id'] in seen: print('DUP', t['id']); bad += 1
        seen.add(t['id'])
        for x in t['targets']:
            if x not in nodes: print(f"{t['id']}: unknown target {x}"); bad += 1
        if not set(t['stride']) <= set('STRIDE'): print(t['id'], 'bad STRIDE'); bad += 1
        for i in t['attack_techniques']['acceptable']:
            if i not in atk_ids: print(f"{t['id']}: ATT&CK id not found {i}"); bad += 1
        for i in t['atlas_techniques']['acceptable']:
            if i not in atl: print(f"{t['id']}: ATLAS id not found {i}"); bad += 1
        if not set(t['attack_techniques']['primary']) <= set(t['attack_techniques']['acceptable']): print(t['id'], 'primary not in acceptable'); bad += 1
print(f"{total} threats checked, {bad} problems"); sys.exit(1 if bad else 0)
