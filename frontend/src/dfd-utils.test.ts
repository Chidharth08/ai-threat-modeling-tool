import assert from "node:assert/strict";
import test from "node:test";

import {
  addFlow,
  addNode,
  applyCanvasNodeChanges,
  reconnectFlow,
  removeElement,
} from "./dfd-utils";
import { CanvasLayout, DFD } from "./types";

const emptyDfd = (): DFD => ({
  schema_version: "0.2.0",
  project_id: "p1",
  dfd_id: "d1",
  dfd_version: 1,
  status: "draft",
  title: "Example",
  system_types: ["web"],
  source_documents: [],
  nodes: [],
  data_flows: [],
  trust_boundaries: [],
  assumptions: [],
});

test("adding, reconnecting, and removing canvas elements preserves references", () => {
  let dfd = emptyDfd();
  let layout: CanvasLayout = { positions: {} };
  ({ dfd, layout } = addNode(dfd, layout, "process", "n1"));
  ({ dfd, layout } = addNode(dfd, layout, "external_entity", "n2"));
  dfd = addFlow(dfd, "f1", "n1", "n2");
  dfd = {
    ...dfd,
    trust_boundaries: [{
      id: "b1",
      name: "Boundary",
      description: "",
      member_node_ids: ["n1", "n2"],
      provenance: {
        origin: "user_added",
        rationale: "Added by the analyst.",
        evidence: [],
        confidence: "not_applicable",
      },
    }],
  };
  dfd = reconnectFlow(dfd, "f1", "n2", "n1");
  assert.equal(dfd.data_flows[0].source_node_id, "n2");

  ({ dfd, layout } = removeElement(dfd, layout, "n1"));
  assert.equal(dfd.nodes.length, 1);
  assert.equal(dfd.data_flows.length, 0);
  assert.deepEqual(dfd.trust_boundaries[0].member_node_ids, ["n2"]);
  assert.equal(layout.positions.n1, undefined);
});

test("canvas selection and measurement events do not create unsaved changes", () => {
  let dfd = emptyDfd();
  let layout: CanvasLayout = { positions: {} };
  ({ dfd, layout } = addNode(dfd, layout, "process", "n1"));

  assert.equal(
    applyCanvasNodeChanges(dfd, layout, [
      { id: "n1", type: "select" },
      { id: "n1", type: "dimensions" },
      { id: "n1", type: "position", position: layout.positions.n1 },
    ]),
    null,
  );

  const moved = applyCanvasNodeChanges(dfd, layout, [
    { id: "n1", type: "position", position: { x: 400, y: 250 } },
  ]);
  assert.deepEqual(moved?.layout.positions.n1, { x: 400, y: 250 });
});

test("moving a node invalidates only routes connected to that node", () => {
  let dfd = emptyDfd();
  let layout: CanvasLayout = { positions: {} };
  ({ dfd, layout } = addNode(dfd, layout, "process", "n1"));
  ({ dfd, layout } = addNode(dfd, layout, "process", "n2"));
  ({ dfd, layout } = addNode(dfd, layout, "process", "n3"));
  dfd = addFlow(dfd, "f1", "n1", "n2");
  dfd = addFlow(dfd, "f2", "n2", "n3");
  layout.edge_routes = {
    f1: { points: [{ x: 1, y: 1 }, { x: 2, y: 2 }] },
    f2: { points: [{ x: 3, y: 3 }, { x: 4, y: 4 }] },
  };

  const moved = applyCanvasNodeChanges(dfd, layout, [
    { id: "n1", type: "position", position: { x: 500, y: 300 } },
  ]);

  assert.equal(moved?.dfd.dfd_version, 1);
  assert.equal(moved?.dfd.status, "draft");
  assert.equal(moved?.layout.edge_routes?.f1, undefined);
  assert.deepEqual(moved?.layout.edge_routes?.f2, layout.edge_routes.f2);
});
