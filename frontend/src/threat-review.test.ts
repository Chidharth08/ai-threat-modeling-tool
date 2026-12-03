import assert from "node:assert/strict";
import test from "node:test";

import { eligibleMappingIds, filterThreats, reviewCounts } from "./threat-review";
import type { Threat } from "./types";

const threat = {
  threat_id: "one", target_id: "p1", target_type: "process", stride_category: "spoofing",
  review_status: "accepted", risk: { score: 8 },
  knowledge_evidence: [{ dataset: "attack", external_id: "T1001", name: "One" }],
  mapping_decisions: [{ framework: "mitre_attack", status: "mapped", technique_ids: ["T1002"], reason: "R" }],
} as Threat;

test("review filters change only the visible threats", () => {
  const other = { ...threat, threat_id: "two", review_status: "rejected", risk: { ...threat.risk, score: 20 } } as Threat;
  const source = [threat, other];
  assert.deepEqual(filterThreats(source, { status: "accepted", stride: "", target: "", minRisk: 0 }), [threat]);
  assert.deepEqual(filterThreats(source, { status: "", stride: "", target: "", minRisk: 15 }), [other]);
  assert.equal(source.length, 2);
  assert.deepEqual(reviewCounts(source), { accepted: 1, edited: 0, rejected: 1, unreviewed: 0 });
});

test("mapping choices come from stored evidence or existing validated mappings", () => {
  assert.deepEqual(eligibleMappingIds(threat, "mitre_attack"), ["T1001", "T1002"]);
  assert.deepEqual(eligibleMappingIds(threat, "mitre_atlas"), []);
});
