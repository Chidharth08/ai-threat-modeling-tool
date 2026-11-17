import ELK from "elkjs/lib/elk.bundled.js";

import { CanvasLayout, DFD } from "./types";

export const NODE_WIDTH = 170;
export const NODE_HEIGHT = 82;
export const BOUNDARY_PADDING = 38;

const elk = new ELK();

type Point = { x: number; y: number };

const midpoint = (points: Point[]): Point => {
  const index = Math.max(0, Math.floor((points.length - 1) / 2));
  const start = points[index] || { x: 0, y: 0 };
  const end = points[index + 1] || start;
  return { x: (start.x + end.x) / 2, y: (start.y + end.y) / 2 };
};

export async function layoutDfd(dfd: DFD): Promise<CanvasLayout> {
  const neighbors = new Map<string, Set<string>>(
    dfd.nodes.map((node) => [node.id, new Set<string>()]),
  );
  const directedPairs = new Set(
    dfd.data_flows.map((flow) => `${flow.source_node_id}\u0000${flow.target_node_id}`),
  );
  for (const flow of dfd.data_flows) {
    neighbors.get(flow.source_node_id)?.add(flow.target_node_id);
    neighbors.get(flow.target_node_id)?.add(flow.source_node_id);
  }
  const satelliteAnchors = new Map<string, string>();
  for (const [nodeId, nodeNeighbors] of neighbors) {
    if (nodeNeighbors.size !== 1) continue;
    const [anchorId] = [...nodeNeighbors];
    if ((neighbors.get(anchorId)?.size || 0) <= 1) continue;
    if (
      directedPairs.has(`${nodeId}\u0000${anchorId}`) &&
      directedPairs.has(`${anchorId}\u0000${nodeId}`)
    ) {
      satelliteAnchors.set(nodeId, anchorId);
    }
  }
  const satelliteFlowIds = new Set(
    dfd.data_flows
      .filter((flow) => (
        satelliteAnchors.get(flow.source_node_id) === flow.target_node_id ||
        satelliteAnchors.get(flow.target_node_id) === flow.source_node_id
      ))
      .map((flow) => flow.id),
  );

  const graph: any = await elk.layout({
    id: "root",
    layoutOptions: {
      "elk.algorithm": "layered",
      "elk.direction": "RIGHT",
      "elk.edgeRouting": "ORTHOGONAL",
      "elk.spacing.nodeNode": "100",
      "elk.spacing.edgeNode": "46",
      "elk.spacing.edgeEdge": "28",
      "elk.layered.spacing.nodeNodeBetweenLayers": "145",
      "elk.layered.spacing.edgeNodeBetweenLayers": "56",
      "elk.layered.nodePlacement.strategy": "NETWORK_SIMPLEX",
      "elk.layered.considerModelOrder.strategy": "NODES_AND_EDGES",
      "elk.padding": "[top=70,left=70,bottom=70,right=70]",
    },
    children: dfd.nodes.map((node) => ({
      id: node.id,
      width: NODE_WIDTH,
      height: NODE_HEIGHT,
    })),
    edges: dfd.data_flows.filter((flow) => !satelliteFlowIds.has(flow.id)).map((flow) => ({
      id: flow.id,
      sources: [flow.source_node_id],
      targets: [flow.target_node_id],
    })),
  });

  const rawPositions: Record<string, Point> = Object.fromEntries(
    (graph.children || []).map((node: any) => [
      node.id,
      { x: node.x || 0, y: node.y || 0 },
    ]),
  );
  for (const [satelliteId, anchorId] of satelliteAnchors) {
    const anchor = rawPositions[anchorId];
    if (anchor) rawPositions[satelliteId] = { x: anchor.x, y: anchor.y - NODE_HEIGHT - 105 };
  }
  const minX = Math.min(...Object.values(rawPositions).map((point) => point.x));
  const minY = Math.min(...Object.values(rawPositions).map((point) => point.y));
  const shift = { x: 70 - minX, y: 70 - minY };
  const positions = Object.fromEntries(
    Object.entries(rawPositions).map(([nodeId, point]) => [
      nodeId,
      { x: point.x + shift.x, y: point.y + shift.y },
    ]),
  );
  const edge_routes: NonNullable<CanvasLayout["edge_routes"]> = Object.fromEntries(
    (graph.edges || []).map((edge: any) => {
      const section = edge.sections?.[0];
      const points: Point[] = section
        ? [section.startPoint, ...(section.bendPoints || []), section.endPoint]
        : [];
      const shiftedPoints = points.map((point) => ({ x: point.x + shift.x, y: point.y + shift.y }));
      return [edge.id, { points: shiftedPoints, label: midpoint(shiftedPoints) }];
    }),
  );

  for (const flow of dfd.data_flows.filter((item) => satelliteFlowIds.has(item.id))) {
    const source = positions[flow.source_node_id];
    const target = positions[flow.target_node_id];
    const sourceIsSatellite = satelliteAnchors.has(flow.source_node_id);
    const gutterX = sourceIsSatellite
      ? Math.min(source.x, target.x) - 105
      : Math.max(source.x, target.x) + NODE_WIDTH + 105;
    const start = sourceIsSatellite
      ? { x: source.x, y: source.y + NODE_HEIGHT / 2 }
      : { x: source.x + NODE_WIDTH, y: source.y + NODE_HEIGHT / 2 };
    const end = sourceIsSatellite
      ? { x: target.x, y: target.y + NODE_HEIGHT / 2 }
      : { x: target.x + NODE_WIDTH, y: target.y + NODE_HEIGHT / 2 };
    const points = [start, { x: gutterX, y: start.y }, { x: gutterX, y: end.y }, end];
    edge_routes[flow.id] = { points, label: midpoint(points) };
  }

  return { positions, edge_routes };
}

export function boundaryRect(
  memberIds: string[],
  positions: CanvasLayout["positions"],
): { x: number; y: number; width: number; height: number } {
  const members = memberIds.map((id) => positions[id]).filter(Boolean);
  if (!members.length) {
    return { x: 20, y: 20, width: NODE_WIDTH + BOUNDARY_PADDING * 2, height: NODE_HEIGHT + BOUNDARY_PADDING * 2 };
  }
  const minX = Math.min(...members.map((point) => point.x));
  const minY = Math.min(...members.map((point) => point.y));
  const maxX = Math.max(...members.map((point) => point.x + NODE_WIDTH));
  const maxY = Math.max(...members.map((point) => point.y + NODE_HEIGHT));
  return {
    x: minX - BOUNDARY_PADDING,
    y: minY - BOUNDARY_PADDING,
    width: maxX - minX + BOUNDARY_PADDING * 2,
    height: maxY - minY + BOUNDARY_PADDING * 2,
  };
}
