import assert from "node:assert/strict";
import test from "node:test";

import { boundaryRect, layoutDfd, NODE_HEIGHT, NODE_WIDTH } from "./dfd-layout";
import { DFD } from "./types";

const provenance = {
  origin: "ai_extracted" as const,
  rationale: "Test evidence.",
  evidence: [{ document_id: "doc-1", locator: "page 1" }],
  confidence: "high" as const,
};

const graph = (): DFD => ({
  schema_version: "0.2.0",
  project_id: "project-1",
  dfd_id: "dfd-1",
  dfd_version: 4,
  status: "approved",
  approved_at: "2026-11-17T00:00:00Z",
  title: "Enterprise integration",
  system_types: ["web"],
  source_documents: [],
  nodes: [
    { id: "client", kind: "external_entity", name: "Application", description: "", is_ai_component: false, provenance },
    { id: "identity", kind: "external_entity", name: "Microsoft Entra ID", description: "", is_ai_component: false, provenance },
    { id: "gateway", kind: "process", name: "API gateway", description: "", is_ai_component: false, provenance },
    { id: "logic", kind: "process", name: "Logic Apps", description: "", is_ai_component: false, provenance },
    { id: "backend", kind: "external_entity", name: "Back-end systems", description: "", is_ai_component: false, provenance },
    { id: "portal", kind: "process", name: "Developer portal", description: "", is_ai_component: false, provenance },
  ],
  data_flows: [
    { id: "auth", name: "Authentication request", description: "", source_node_id: "client", target_node_id: "identity", data_items: [], provenance },
    { id: "token", name: "Access token", description: "", source_node_id: "identity", target_node_id: "client", data_items: [], provenance },
    { id: "request", name: "HTTP call", description: "", source_node_id: "client", target_node_id: "gateway", data_items: [], provenance },
    { id: "forward", name: "Forward request", description: "", source_node_id: "gateway", target_node_id: "logic", data_items: [], provenance },
    { id: "invoke", name: "Service invocation", description: "", source_node_id: "logic", target_node_id: "backend", data_items: [], provenance },
    { id: "publish", name: "Publish interfaces", description: "", source_node_id: "gateway", target_node_id: "portal", data_items: [], provenance },
  ],
  trust_boundaries: [
    { id: "resource", name: "Resource group", description: "", member_node_ids: ["gateway", "logic", "portal"], provenance },
  ],
  assumptions: [],
});

test("ELK lays out the main flow left to right and returns routed labeled edges", async () => {
  const dfd = graph();
  const layout = await layoutDfd(dfd);

  assert.deepEqual(Object.keys(layout.positions).sort(), dfd.nodes.map((node) => node.id).sort());
  assert.ok(layout.positions.client.x < layout.positions.gateway.x);
  assert.ok(Math.abs(layout.positions.client.x - layout.positions.identity.x) < 2);
  assert.ok(layout.positions.identity.y < layout.positions.client.y);
  assert.ok(layout.positions.gateway.x < layout.positions.logic.x);
  assert.ok(layout.positions.logic.x < layout.positions.backend.x);
  for (const flow of dfd.data_flows) {
    assert.ok((layout.edge_routes?.[flow.id].points.length || 0) >= 2);
    assert.ok(layout.edge_routes?.[flow.id].label);
  }
  assert.equal(dfd.status, "approved");
  assert.equal(dfd.dfd_version, 4);
  assert.equal(dfd.data_flows[0].source_node_id, "client");
});

test("boundary rectangle fits its actual members with padding", () => {
  const positions = {
    gateway: { x: 300, y: 100 },
    logic: { x: 700, y: 140 },
    portal: { x: 320, y: 360 },
  };

  const rect = boundaryRect(["gateway", "logic", "portal"], positions);

  assert.ok(rect.x < positions.gateway.x);
  assert.ok(rect.y < positions.gateway.y);
  assert.ok(rect.x + rect.width > positions.logic.x + NODE_WIDTH);
  assert.ok(rect.y + rect.height > positions.portal.y + NODE_HEIGHT);
});

test("a denser graph lays out every node without node collisions", async () => {
  const dfd = graph();
  dfd.nodes = Array.from({ length: 12 }, (_, index) => ({
    id: `node-${index}`,
    kind: index === 0 || index === 11 ? "external_entity" : "process",
    name: `Component ${index}`,
    description: "",
    is_ai_component: false,
    provenance,
  }));
  dfd.data_flows = Array.from({ length: 11 }, (_, index) => ({
    id: `flow-${index}`,
    name: `Flow from ${index} to ${index + 1}`,
    description: "",
    source_node_id: `node-${index}`,
    target_node_id: `node-${index + 1}`,
    data_items: [],
    provenance,
  }));
  dfd.trust_boundaries = [];

  const layout = await layoutDfd(dfd);
  const positions = Object.entries(layout.positions);

  assert.equal(positions.length, 12);
  assert.equal(Object.keys(layout.edge_routes || {}).length, 11);
  for (let left = 0; left < positions.length; left += 1) {
    for (let right = left + 1; right < positions.length; right += 1) {
      const [, a] = positions[left];
      const [, b] = positions[right];
      const overlaps = a.x < b.x + NODE_WIDTH && a.x + NODE_WIDTH > b.x &&
        a.y < b.y + NODE_HEIGHT && a.y + NODE_HEIGHT > b.y;
      assert.equal(overlaps, false);
    }
  }
});
