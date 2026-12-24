import { useEffect, useMemo, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import dagre from "@dagrejs/dagre";
import "@xyflow/react/dist/style.css";

const NODE_WIDTH = 210;
const NODE_HEIGHT = 72;
const EDGE_COLORS = {
  succeeded: "#1f8a4c",
  failed: "#b42318",
  blocked: "#a86400",
  skipped: "#667085",
  running: "#0b6bcb",
  proposed: "#98a2b3",
  partial: "#a86400",
};

function statusTone(status) {
  if (status === "succeeded" || status === "success") return "succeeded";
  if (status === "failed" || status === "error") return "failed";
  if (status === "blocked" || status === "partial") return "blocked";
  if (status === "running") return "running";
  if (status === "skipped" || status === "cancelled") return "skipped";
  return "proposed";
}

function flowLayout(nodes, edges) {
  const graph = new dagre.graphlib.Graph();
  graph.setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: "LR", nodesep: 28, ranksep: 92, marginx: 20, marginy: 20 });
  for (const node of nodes) graph.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  for (const edge of edges) graph.setEdge(edge.source, edge.target);
  dagre.layout(graph);
  return nodes.map((node) => {
    const position = graph.node(node.id);
    return {
      ...node,
      position: position
        ? { x: position.x - NODE_WIDTH / 2, y: position.y - NODE_HEIGHT / 2 }
        : { x: 0, y: 0 },
    };
  });
}

function AttackStepNode({ data, selected }) {
  return (
    <div className={`attack-flow-node ${data.tone}${selected ? " selected" : ""}`}>
      <Handle type="target" position={Position.Left} className="attack-flow-handle" />
      <Handle type="source" position={Position.Right} className="attack-flow-handle" />
      <div className="attack-flow-node-head">
        <span>{data.kind}</span>
        <em>{data.status || "proposed"}</em>
      </div>
      <strong>{data.label}</strong>
      {data.detail && <small>{data.detail}</small>}
    </div>
  );
}

const nodeTypes = { attackStep: AttackStepNode };

function detailFor(step) {
  return step?.reason || step?.error || step?.expected_evidence || step?.action || "";
}

function shortText(value, max = 110) {
  const text = String(value || "").replace(/\s+/g, " ").trim();
  return text.length > max ? `${text.slice(0, max - 1).trimEnd()}…` : text;
}

function AttackPathGraph({ path, steps = [], status = "proposed" }) {
  const [selectedIndex, setSelectedIndex] = useState(0);
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const tone = statusTone(status);

  const selected = steps[selectedIndex] || steps[0] || null;

  useEffect(() => {
    if (!path) return;
    const graphNodes = [{
      id: "path-start",
      type: "attackStep",
      data: {
        kind: "path",
        label: path.title || "Attack path",
        detail: `${path.severity_if_successful || "high"} · ${path.confidence || "medium"} confidence`,
        status,
        tone,
      },
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
    }];
    const graphEdges = [];
    steps.forEach((step, index) => {
      const stepTone = statusTone(step.status);
      graphNodes.push({
        id: `step-${index}`,
        type: "attackStep",
        data: {
          kind: step.kind || "step",
          label: shortText(step.target || step.action || `Step ${index + 1}`, 80),
          detail: shortText(step.action || step.expected_evidence || "", 110),
          status: step.status || "proposed",
          tone: stepTone,
        },
        sourcePosition: Position.Right,
        targetPosition: Position.Left,
      });
      graphEdges.push({
        id: `edge-start-${index}`,
        source: index === 0 ? "path-start" : `step-${index - 1}`,
        target: `step-${index}`,
        type: "smoothstep",
        markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14 },
        style: { stroke: EDGE_COLORS[stepTone] || EDGE_COLORS.proposed, strokeWidth: 2 },
      });
    });
    const succeededCount = steps.filter((step) => step.status === "succeeded").length;
    const failedCount = steps.filter((step) => ["failed", "blocked"].includes(step.status)).length;
    const startedSteps = steps.filter((step) => step.status && !["proposed", "queued", "not_run"].includes(step.status));
    // The result node must not show "running" while every step is still queued.
    const resultStatus = ["succeeded", "partial", "failed", "cancelled"].includes(status)
      ? status
      : status === "running" && !startedSteps.length
        ? "proposed"
        : status;
    const resultTone = statusTone(resultStatus);
    const resultLabel = resultStatus === "succeeded"
      ? "Path succeeded"
      : resultStatus === "partial"
        ? "Path incomplete"
        : resultStatus === "failed"
          ? "Path failed"
          : resultStatus === "running"
            ? "Path running"
            : "Not yet run";
    const resultDetail = resultStatus === "partial"
      ? `${succeededCount} of ${steps.length} steps succeeded${failedCount ? `; ${failedCount} failed or blocked` : ""}. ${path.success_criteria || ""}`.trim()
      : resultStatus === "running"
        ? `${startedSteps.length} of ${steps.length} steps started. ${path.success_criteria || ""}`.trim()
        : path.success_criteria || "Run the path to populate step results.";
    graphNodes.push({
      id: "path-result",
      type: "attackStep",
      data: {
        kind: "result",
        label: resultLabel,
        detail: shortText(resultDetail, 120),
        status: resultStatus,
        tone: resultTone,
      },
      sourcePosition: Position.Right,
      targetPosition: Position.Left,
    });
    graphEdges.push({
      id: "edge-result",
      source: steps.length ? `step-${steps.length - 1}` : "path-start",
      target: "path-result",
      type: "smoothstep",
      markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14 },
      style: { stroke: EDGE_COLORS[resultTone] || EDGE_COLORS.proposed, strokeWidth: 2.4 },
    });
    const laidOut = flowLayout(graphNodes, graphEdges);
    setNodes(laidOut);
    setEdges(graphEdges.map((edge) => ({
      ...edge,
      className: "attack-flow-edge",
    })));
  }, [path, steps, status, tone, setNodes, setEdges]);

  const legend = useMemo(() => ([
    ["succeeded", "success"],
    ["failed", "failed"],
    ["blocked", "blocked"],
    ["running", "running"],
    ["proposed", "not run"],
  ]), []);

  if (!path) return null;

  return (
    <div className="attack-flow-shell">
      <div className="attack-flow-legend">
        {legend.map(([item, label]) => <span key={item} className={`attack-flow-legend-item ${item}`}>{label}</span>)}
      </div>
      <div className="attack-flow-graph">
        <ReactFlow
          nodes={nodes}
          edges={edges}
          nodeTypes={nodeTypes}
          onNodesChange={onNodesChange}
          onEdgesChange={onEdgesChange}
          onNodeClick={(_event, node) => {
            const match = /^step-(\d+)$/.exec(node.id);
            if (match) setSelectedIndex(Number(match[1]));
          }}
          fitView
          fitViewOptions={{ padding: 0.18 }}
          minZoom={0.2}
          maxZoom={1.6}
          nodesConnectable={false}
          elementsSelectable
          proOptions={{ hideAttribution: true }}
        >
          <Background gap={18} size={1} />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
      {selected && (
        <div className="attack-flow-detail">
          <div>
            <strong>Step {selectedIndex + 1}: {selected.kind || "step"}</strong>
            <span>{selected.status || "proposed"}</span>
          </div>
          <p>{detailFor(selected) || "No result recorded for this step yet."}</p>
          {selected.target && <code>{selected.target}</code>}
        </div>
      )}
    </div>
  );
}

export default AttackPathGraph;
