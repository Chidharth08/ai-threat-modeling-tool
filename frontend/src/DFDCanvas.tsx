import { useEffect, useMemo, useRef, useState } from "react";
import {
  Background,
  BaseEdge,
  Connection,
  Controls,
  EdgeChange,
  EdgeLabelRenderer,
  EdgeProps,
  getSmoothStepPath,
  MarkerType,
  MiniMap,
  NodeChange,
  Position,
  ReactFlow,
  ReactFlowInstance,
} from "@xyflow/react";

import {
  addBoundary,
  addFlow,
  addNode,
  applyCanvasNodeChanges,
  reconnectFlow,
  removeElement,
} from "./dfd-utils";
import { boundaryRect, layoutDfd, NODE_HEIGHT, NODE_WIDTH } from "./dfd-layout";
import { CanvasLayout, DFD, DataFlow, DFDNode, TrustBoundary } from "./types";

type Props = {
  dfd: DFD;
  layout: CanvasLayout;
  onChange: (dfd: DFD, layout: CanvasLayout) => void;
};

const id = () => crypto.randomUUID();

type RoutedEdgeData = {
  label: string;
  route?: NonNullable<CanvasLayout["edge_routes"]>[string];
};

function RoutedEdge({
  id: edgeId,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  markerEnd,
  data,
}: EdgeProps) {
  const edgeData = data as RoutedEdgeData | undefined;
  const points = edgeData?.route?.points || [];
  const [fallbackPath, fallbackLabelX, fallbackLabelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 14,
    offset: 34,
  });
  const path = points.length >= 2
    ? points.map((point, index) => `${index ? "L" : "M"} ${point.x} ${point.y}`).join(" ")
    : fallbackPath;
  const labelX = edgeData?.route?.label?.x ?? fallbackLabelX;
  const labelY = edgeData?.route?.label?.y ?? fallbackLabelY;

  return (
    <>
      <BaseEdge id={edgeId} path={path} markerEnd={markerEnd} />
      <EdgeLabelRenderer>
        <div
          className="dfd-edge-label nodrag nopan"
          style={{ transform: `translate(-50%, -50%) translate(${labelX}px, ${labelY}px)` }}
        >
          {edgeData?.label}
        </div>
      </EdgeLabelRenderer>
    </>
  );
}

const edgeTypes = { routed: RoutedEdge };

export default function DFDCanvas({ dfd, layout, onChange }: Props) {
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const [layoutBusy, setLayoutBusy] = useState(false);
  const flowRef = useRef<ReactFlowInstance<any, any> | null>(null);
  const fitAfterLayout = useRef(false);

  const displayPositions = useMemo(
    () => Object.fromEntries(dfd.nodes.map((node, index) => [
      node.id,
      layout.positions[node.id] || {
        x: (index % 3) * 320 + 70,
        y: Math.floor(index / 3) * 210 + 70,
      },
    ])),
    [dfd.nodes, layout.positions],
  );

  const flowNodes = useMemo(() => {
    const boundaries = dfd.trust_boundaries.map((boundary, index) => {
      const rect = boundaryRect(boundary.member_node_ids, displayPositions);
      return {
        id: boundary.id,
        position: { x: rect.x - index * 8, y: rect.y - index * 8 },
        data: {
          label: (
            <div className="boundary-label">
              <strong>{boundary.name}</strong>
              <small>{boundary.member_node_ids.length} members</small>
            </div>
          ),
        },
        className: "boundary-flow-node",
        style: { width: rect.width + index * 16, height: rect.height + index * 16 },
        connectable: false,
        selectable: true,
        draggable: false,
        deletable: false,
        zIndex: -2 - index,
      };
    });
    const nodes = dfd.nodes.map((node) => ({
      id: node.id,
      position: displayPositions[node.id],
      data: {
        label: (
          <div className="dfd-node-label">
            <span>{node.kind.replace("_", " ")}</span>
            <strong>{node.name}</strong>
            {node.is_ai_component && <em>AI</em>}
            {node.provenance.confidence === "low" && <b>Review evidence</b>}
          </div>
        ),
      },
      className: `dfd-flow-node kind-${node.kind} confidence-${node.provenance.confidence}`,
      style: { width: NODE_WIDTH, minHeight: NODE_HEIGHT },
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
      zIndex: 2,
    }));
    return [...boundaries, ...nodes];
  }, [dfd.nodes, dfd.trust_boundaries, displayPositions]);

  const flowEdges = useMemo(
    () =>
      dfd.data_flows.map((flow) => ({
        id: flow.id,
        source: flow.source_node_id,
        target: flow.target_node_id,
        type: "routed",
        data: { label: flow.name, route: layout.edge_routes?.[flow.id] },
        markerEnd: { type: MarkerType.ArrowClosed },
        reconnectable: true,
        className: "dfd-edge",
        zIndex: 1,
      })),
    [dfd.data_flows, layout.edge_routes],
  );

  const selectedNode = dfd.nodes.find((node) => node.id === selectedId);
  const selectedFlow = dfd.data_flows.find((flow) => flow.id === selectedId);
  const selectedBoundary = dfd.trust_boundaries.find((boundary) => boundary.id === selectedId);
  const selected = selectedNode || selectedFlow || selectedBoundary;

  const semanticDraft = (next: DFD): DFD => ({
    ...next,
    status: "draft",
    approved_at: undefined,
  });

  const updateSelected = (patch: Record<string, unknown>) => {
    if (!selectedId) return;
    const next = semanticDraft({
      ...dfd,
      nodes: dfd.nodes.map((node) => node.id === selectedId ? { ...node, ...patch } as DFDNode : node),
      data_flows: dfd.data_flows.map((flow) => flow.id === selectedId ? { ...flow, ...patch } as DataFlow : flow),
      trust_boundaries: dfd.trust_boundaries.map((boundary) =>
        boundary.id === selectedId ? { ...boundary, ...patch } as TrustBoundary : boundary,
      ),
    });
    onChange(next, layout);
  };

  const handleNodeChanges = (changes: NodeChange[]) => {
    const result = applyCanvasNodeChanges(dfd, layout, changes);
    if (!result) return;
    if (selectedId && changes.some((change) => change.type === "remove" && change.id === selectedId)) {
      setSelectedId(null);
    }
    onChange(result.dfd, result.layout);
  };

  const handleEdgeChanges = (changes: EdgeChange[]) => {
    const removed = new Set(changes.filter((change) => change.type === "remove").map((change) => change.id));
    if (!removed.size) return;
    onChange(
      semanticDraft({ ...dfd, data_flows: dfd.data_flows.filter((flow) => !removed.has(flow.id)) }),
      layout,
    );
    if (selectedId && removed.has(selectedId)) setSelectedId(null);
  };

  const add = (kind: DFDNode["kind"]) => {
    const result = addNode(dfd, layout, kind, id());
    onChange(result.dfd, result.layout);
  };

  const removeSelected = () => {
    if (!selectedId) return;
    const result = removeElement(dfd, layout, selectedId);
    setSelectedId(null);
    onChange(result.dfd, result.layout);
  };

  const fitDiagram = () => {
    void flowRef.current?.fitView({ padding: 0.18, duration: 300, maxZoom: 1.15 });
  };

  useEffect(() => {
    if (!fitAfterLayout.current) return;
    fitAfterLayout.current = false;
    const timer = window.setTimeout(fitDiagram, 120);
    return () => window.clearTimeout(timer);
  }, [layout.positions, layout.edge_routes]);

  const relayout = async () => {
    setLayoutBusy(true);
    try {
      const nextLayout = await layoutDfd(dfd);
      fitAfterLayout.current = true;
      onChange(dfd, nextLayout);
    } finally {
      setLayoutBusy(false);
    }
  };

  const evidence = selected?.provenance.evidence || [];

  return (
    <div className="dfd-editor">
      <div className="canvas-toolbar">
        <button onClick={() => add("process")}>+ Process</button>
        <button onClick={() => add("data_store")}>+ Data store</button>
        <button onClick={() => add("external_entity")}>+ External entity</button>
        <button
          onClick={() => {
            const result = addBoundary(dfd, layout, id());
            onChange(result.dfd, result.layout);
          }}
        >+ Trust boundary</button>
        <span className="toolbar-divider" />
        <button onClick={fitDiagram}>Fit to diagram</button>
        <button disabled={layoutBusy} onClick={() => void relayout()}>
          {layoutBusy ? "Laying out…" : "Re-layout"}
        </button>
        <button onClick={() => setInspectorOpen((open) => !open)}>
          {inspectorOpen ? "Hide inspector" : "Show inspector"}
        </button>
        <span>Drag between handles to add a data flow.</span>
      </div>

      <div className={`canvas-and-inspector ${inspectorOpen ? "" : "inspector-collapsed"}`}>
        <div className="flow-canvas">
          <ReactFlow
            nodes={flowNodes}
            edges={flowEdges}
            edgeTypes={edgeTypes}
            onInit={(instance) => { flowRef.current = instance; }}
            onNodesChange={handleNodeChanges}
            onEdgesChange={handleEdgeChanges}
            onConnect={(connection: Connection) => {
              if (connection.source && connection.target) {
                onChange(addFlow(dfd, id(), connection.source, connection.target), layout);
              }
            }}
            onReconnect={(oldEdge, connection) => {
              onChange(reconnectFlow(dfd, oldEdge.id, connection.source, connection.target), layout);
            }}
            onNodeClick={(_, node) => {
              setSelectedId(node.id);
              setInspectorOpen(true);
            }}
            onEdgeClick={(_, edge) => {
              setSelectedId(edge.id);
              setInspectorOpen(true);
            }}
            onPaneClick={() => setSelectedId(null)}
            fitView
            fitViewOptions={{ padding: 0.18, maxZoom: 1.15 }}
            minZoom={0.25}
            deleteKeyCode={["Backspace", "Delete"]}
          >
            <Background gap={18} size={1} />
            <MiniMap pannable zoomable />
            <Controls />
          </ReactFlow>
        </div>

        {inspectorOpen && <aside className="inspector">
          {!selected ? (
            <div className="inspector-empty">
              <h3>Element inspector</h3>
              <p>Select a node, flow, or trust boundary to edit it and review its evidence.</p>
            </div>
          ) : (
            <>
              <div className="inspector-title">
                <div>
                  <p className="eyebrow">Selected element</p>
                  <h3>{selected.name}</h3>
                </div>
                <button className="danger compact" onClick={removeSelected}>Delete</button>
              </div>
              <label>
                Name
                <input value={selected.name} onChange={(event) => updateSelected({ name: event.target.value })} />
              </label>
              <label>
                Description
                <textarea value={selected.description} onChange={(event) => updateSelected({ description: event.target.value })} />
              </label>
              {selectedNode && (
                <label className="check-row">
                  <input
                    type="checkbox"
                    checked={selectedNode.is_ai_component}
                    onChange={(event) => updateSelected({ is_ai_component: event.target.checked })}
                  />
                  AI component
                </label>
              )}
              {selectedFlow && (
                <>
                  <label>
                    Protocol
                    <input value={selectedFlow.protocol || ""} onChange={(event) => updateSelected({ protocol: event.target.value })} />
                  </label>
                  <label>
                    Data items (one per line)
                    <textarea
                      value={selectedFlow.data_items.join("\n")}
                      onChange={(event) => updateSelected({ data_items: event.target.value.split("\n").filter(Boolean) })}
                    />
                  </label>
                </>
              )}
              {selectedBoundary && (
                <fieldset>
                  <legend>Boundary members</legend>
                  {dfd.nodes.map((node) => (
                    <label className="check-row" key={node.id}>
                      <input
                        type="checkbox"
                        checked={selectedBoundary.member_node_ids.includes(node.id)}
                        onChange={(event) => {
                          const members = event.target.checked
                            ? [...selectedBoundary.member_node_ids, node.id]
                            : selectedBoundary.member_node_ids.filter((member) => member !== node.id);
                          updateSelected({ member_node_ids: members });
                        }}
                      />
                      {node.name}
                    </label>
                  ))}
                </fieldset>
              )}
              <div className={`evidence-card confidence-${selected.provenance.confidence}`}>
                <div className="evidence-heading">
                  <strong>Source and rationale</strong>
                  <span>{selected.provenance.confidence.replace("_", " ")}</span>
                </div>
                <p>{selected.provenance.rationale || "Added by the analyst."}</p>
                {evidence.length === 0 && <small>User-added element; no model citation.</small>}
                {evidence.map((item, index) => (
                  <blockquote key={`${item.document_id}-${index}`}>
                    <strong>{item.locator}</strong>
                    {item.quote && <span>“{item.quote}”</span>}
                    <small>Document {item.document_id.slice(0, 8)}</small>
                  </blockquote>
                ))}
              </div>
            </>
          )}
        </aside>}
      </div>
    </div>
  );
}
