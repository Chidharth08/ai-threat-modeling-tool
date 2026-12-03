import assert from "node:assert/strict";
import test from "node:test";

import { requiresDfdChangeChoice } from "./dfd-change";
import type { DFD, ThreatSet } from "./types";

const approved = { status: "approved", dfd_version: 1, title: "API", nodes: [] } as unknown as DFD;
const threatSets = [{ threat_set_id: "set-1" }] as ThreatSet[];

test("change choice is required for semantic edits and DFD replacement", () => {
  assert.equal(requiresDfdChangeChoice(approved, { ...approved, title: "Changed" }, threatSets, "save"), true);
  assert.equal(requiresDfdChangeChoice(approved, approved, threatSets, "generate"), true);
  assert.equal(requiresDfdChangeChoice(approved, approved, threatSets, "save"), false);
  assert.equal(requiresDfdChangeChoice(approved, { ...approved, title: "Changed" }, [], "save"), false);
  assert.equal(requiresDfdChangeChoice({ ...approved, status: "draft" }, approved, threatSets, "save"), false);
});
