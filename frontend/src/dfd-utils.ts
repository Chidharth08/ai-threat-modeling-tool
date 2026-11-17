import { CanvasLayout, DFD, DataFlow, NodeKind, Provenance } from "./types";

export const userProvenance = (): Provenance => ({
  origin: "user_added",
  rationale: "Added by the analyst.",
  evidence: [],
  confidence: "not_applicable",
});

type CanvasNodeChange = {
  id?: string;
  type: string;
  position?: { x: number; y: number };
};

export function applyCanvasNodeChanges(
  dfd: DFD,
  layout: CanvasLayout,
  changes: CanvasNodeChange[],
): { dfd: DFD; layout: CanvasLayout } | null {
  let nextDfd = dfd;
  let nextLayout = layout;
  let changed = false;
  for (const change of changes) {
    if (!change.id) continue;
    if (change.type === "position" && change.position) {
      const current = nextLayout.positions[change.id];
      if (!current || current.x !== change.position.x || current.y !== change.position.y) {
        const connectedFlowIds = new Set(
          nextDfd.data_flows
            .filter((flow) => flow.source_node_id === change.id || flow.target_node_id === change.id)
            .map((flow) => flow.id),
        );
        nextLayout = {
          ...nextLayout,
          positions: { ...nextLayout.positions, [change.id]: change.position },
          edge_routes: Object.fromEntries(
            Object.entries(nextLayout.edge_routes || {}).filter(([flowId]) => !connectedFlowIds.has(flowId)),
          ),
        };
        changed = true;
      }
    }
    if (change.type === "remove") {
      ({ dfd: nextDfd, layout: nextLayout } = removeElement(nextDfd, nextLayout, change.id));
      changed = true;
    }
  }
  return changed ? { dfd: nextDfd, layout: nextLayout } : null;
}

export function addNode(
  dfd: DFD,
  layout: CanvasLayout,
  kind: NodeKind,
  id: string,
): { dfd: DFD; layout: CanvasLayout } {
  const names: Record<NodeKind, string> = {
    process: "New process",
    data_store: "New data store",
    external_entity: "New external entity",
  };
  const index = dfd.nodes.length;
  return {
    dfd: {
      ...dfd,
      status: "draft",
      approved_at: undefined,
      nodes: [
        ...dfd.nodes,
        {
          id,
          kind,
          name: names[kind],
          description: "",
          is_ai_component: false,
          provenance: userProvenance(),
        },
      ],
    },
    layout: {
      ...layout,
      positions: {
        ...layout.positions,
        [id]: { x: (index % 3) * 240 + 60, y: Math.floor(index / 3) * 160 + 80 },
      },
    },
  };
}

export function addBoundary(
  dfd: DFD,
  layout: CanvasLayout,
  id: string,
): { dfd: DFD; layout: CanvasLayout } {
  return {
    dfd: {
      ...dfd,
      status: "draft",
      approved_at: undefined,
      trust_boundaries: [
        ...dfd.trust_boundaries,
        {
          id,
          name: "New trust boundary",
          description: "",
          member_node_ids: [],
          provenance: userProvenance(),
        },
      ],
    },
    layout: {
      ...layout,
      positions: {
        ...layout.positions,
        [id]: { x: 25, y: dfd.trust_boundaries.length * 190 + 25 },
      },
    },
  };
}

export function addFlow(dfd: DFD, id: string, source: string, target: string): DFD {
  if (source === target) return dfd;
  const flow: DataFlow = {
    id,
    name: "New data flow",
    description: "",
    source_node_id: source,
    target_node_id: target,
    data_items: [],
    protocol: "",
    provenance: userProvenance(),
  };
  return {
    ...dfd,
    status: "draft",
    approved_at: undefined,
    data_flows: [...dfd.data_flows, flow],
  };
}

export function reconnectFlow(dfd: DFD, flowId: string, source: string, target: string): DFD {
  if (source === target) return dfd;
  return {
    ...dfd,
    status: "draft",
    approved_at: undefined,
    data_flows: dfd.data_flows.map((flow) =>
      flow.id === flowId
        ? { ...flow, source_node_id: source, target_node_id: target }
        : flow,
    ),
  };
}

export function removeElement(
  dfd: DFD,
  layout: CanvasLayout,
  id: string,
): { dfd: DFD; layout: CanvasLayout } {
  const positions = { ...layout.positions };
  delete positions[id];
  const removedFlowIds = new Set(
    dfd.data_flows
      .filter((flow) => flow.id === id || flow.source_node_id === id || flow.target_node_id === id)
      .map((flow) => flow.id),
  );
  return {
    dfd: {
      ...dfd,
      status: "draft",
      approved_at: undefined,
      nodes: dfd.nodes.filter((node) => node.id !== id),
      data_flows: dfd.data_flows.filter(
        (flow) =>
          flow.id !== id && flow.source_node_id !== id && flow.target_node_id !== id,
      ),
      trust_boundaries: dfd.trust_boundaries
        .filter((boundary) => boundary.id !== id)
        .map((boundary) => ({
          ...boundary,
          member_node_ids: boundary.member_node_ids.filter((nodeId) => nodeId !== id),
        })),
    },
    layout: {
      ...layout,
      positions,
      edge_routes: Object.fromEntries(
        Object.entries(layout.edge_routes || {}).filter(([flowId]) => !removedFlowIds.has(flowId)),
      ),
    },
  };
}
