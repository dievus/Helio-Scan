import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  MiniMap,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import dagre from "@dagrejs/dagre";
import "@xyflow/react/dist/style.css";

import { getRequestMap, sourceViewerUrl } from "./api";

const NODE_WIDTH = 220;
const NODE_HEIGHT = 76;
const MAX_RENDERED_NODES = 420;
const NODE_PRIORITY = {
  route: 0,
  input: 1,
  header: 2,
  cookie: 3,
  sink: 4,
  transform: 5,
  destination: 6,
  deeplink: 7,
  provider: 8,
  endpoint: 9,
};

function minimapColor(node) {
  const type = node.data?.nodeType;
  if (type === "route") return "#0b6bcb";
  if (type === "sink") return "#b42318";
  if (type === "input") return "#a86400";
  if (type === "header" || type === "cookie") return "#1f8a4c";
  if (type === "destination") return "#0f766e";
  return "#7c3aed";
}

const EDGE_COLORS = {
  reads: "#0b6bcb",
  flows_to: "#b42318",
  uses: "#a86400",
  writes_to: "#1f8a4c",
  transforms: "#667085",
  sends: "#7c3aed",
  sets: "#0f766e",
};

const TYPE_META = {
  route: { label: "Routes", short: "route", tone: "blue" },
  input: { label: "Parameters", short: "parameter", tone: "amber" },
  header: { label: "Headers", short: "header", tone: "green" },
  cookie: { label: "Cookies", short: "cookie", tone: "violet" },
  sink: { label: "Sinks", short: "sink", tone: "red" },
  transform: { label: "Transforms", short: "transform", tone: "neutral" },
  destination: { label: "Destinations", short: "destination", tone: "teal" },
  deeplink: { label: "Deep links", short: "deep link", tone: "violet" },
  provider: { label: "Providers", short: "provider", tone: "violet" },
  endpoint: { label: "Endpoints", short: "endpoint", tone: "teal" },
};

const FILTER_TYPES = ["route", "input", "header", "cookie", "sink", "transform", "destination", "deeplink", "provider", "endpoint"];
const ROUTE_METHODS = ["ALL", "GET", "POST", "PUT", "PATCH", "DELETE", "ANY"];

function shortPath(file) {
  if (!file) return "";
  const parts = String(file).split("/");
  return parts.length > 2 ? `…/${parts.slice(-2).join("/")}` : file;
}

function layout(nodes, edges) {
  if (!nodes.length) return [];
  // Mobile maps are mostly disconnected entry points. Dagre stacks them into
  // one tall column, which fitView shrinks until the labels are unreadable.
  // Pack sparse maps into a component-aware grid instead.
  if (nodes.length <= 60 && edges.length < nodes.length / 2) {
    const adjacency = new Map(nodes.map((node) => [node.id, []]));
    for (const edge of edges) {
      const from = edge.source || edge.from;
      const to = edge.target || edge.to;
      if (!adjacency.has(from) || !adjacency.has(to)) continue;
      adjacency.get(from).push(to);
      adjacency.get(to).push(from);
    }
    const seen = new Set();
    const ordered = [];
    const walk = (id) => {
      if (seen.has(id)) return;
      seen.add(id);
      const node = nodes.find((item) => item.id === id);
      if (node) ordered.push(node);
      for (const next of adjacency.get(id) || []) walk(next);
    };
    for (const node of nodes) if ((adjacency.get(node.id) || []).length) walk(node.id);
    for (const node of nodes) walk(node.id);
    const columns = Math.min(4, Math.max(1, Math.ceil(Math.sqrt(ordered.length))));
    const cellWidth = NODE_WIDTH + 48;
    const cellHeight = NODE_HEIGHT + 36;
    return ordered.map((node, index) => ({
      ...node,
      position: { x: (index % columns) * cellWidth, y: Math.floor(index / columns) * cellHeight },
    }));
  }
  const graph = new dagre.graphlib.Graph();
  graph.setDefaultEdgeLabel(() => ({}));
  graph.setGraph({ rankdir: "LR", nodesep: 34, ranksep: 110, marginx: 24, marginy: 24 });
  for (const node of nodes) graph.setNode(node.id, { width: NODE_WIDTH, height: NODE_HEIGHT });
  for (const edge of edges) {
    const source = edge.source || edge.from;
    const target = edge.target || edge.to;
    if (nodes.some((node) => node.id === source) && nodes.some((node) => node.id === target)) {
      graph.setEdge(source, target);
    }
  }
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

function shortComponent(name) {
  const text = String(name || "");
  if (!text) return "";
  const parts = text.split(".");
  return parts[parts.length - 1] || text;
}

function routeDisplayLabel(node) {
  if (!node) return "";
  if (node.data?.component) return shortComponent(node.data.component);
  const path = String(node.data?.path || node.label || "");
  if (path.startsWith("android://")) return path.replace(/^android:\/\/[^/]+\//, "") || path;
  if (path.startsWith("content://") || /^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return path;
  const method = String(node.data?.method || "").toUpperCase();
  return method && method !== "ANY" ? `${method} ${path}` : path || node.label;
}

function RequestNode({ data, selected }) {
  const meta = TYPE_META[data.nodeType] || TYPE_META[data.kind] || { short: data.nodeType || "node", tone: "neutral" };
  const androidKind = /^android-/i.test(String(data.framework || "")) ? String(data.kind || "component") : null;
  const title = data.nodeType === "route"
    ? (data.component ? shortComponent(data.component) : data.label)
    : data.label;
  const detail = androidKind
    ? (data.path || data.uri || data.file || "")
    : data.method && data.path
      ? `${data.method} ${data.path}`
      : data.file
        ? `${shortPath(data.file)}${data.line ? `:${data.line}` : ""}`
        : data.expression || data.uri || data.url || "";
  return (
    <div className={`request-map-node ${meta.tone}${selected ? " selected" : ""}${data.observed ? " observed" : ""}`}>
      <Handle type="target" position={Position.Left} className="request-map-handle" />
      <Handle type="source" position={Position.Right} className="request-map-handle" />
      <div className="request-map-node-head">
        <span className="request-map-node-kind">{androidKind || meta.short}</span>
        {data.observed && <span className="request-map-node-badge">observed</span>}
      </div>
      <strong>{title}</strong>
      {detail && <small>{detail}</small>}
    </div>
  );
}

const nodeTypes = { requestMap: RequestNode };

function nodeMatches(node, query, types, observedOnly, unresolvedOnly, method = "ALL", methodNodeIds = null) {
  if (!types.has(node.type)) return false;
  if (observedOnly && !node.data?.observed) return false;
  if (unresolvedOnly && node.data?.observed) return false;
  if (method !== "ALL") {
    if (node.type === "route") {
      if (String(node.data?.method || "GET").toUpperCase() !== method) return false;
    } else if (methodNodeIds && !methodNodeIds.has(node.id)) {
      return false;
    }
  }
  if (!query) return true;
  const haystack = [
    node.label,
    node.type,
    node.data?.method,
    node.data?.path,
    node.data?.name,
    node.data?.file,
    node.data?.expression,
    node.data?.call,
    node.data?.destination,
    node.data?.uri,
    node.data?.url,
  ].filter(Boolean).join(" ").toLowerCase();
  return haystack.includes(query.toLowerCase());
}

function threadForNode(nodeId, edges) {
  if (!nodeId) return new Set();
  const forward = new Map();
  const backward = new Map();
  for (const edge of edges) {
    if (!forward.has(edge.from)) forward.set(edge.from, []);
    forward.get(edge.from).push(edge.to);
    if (!backward.has(edge.to)) backward.set(edge.to, []);
    backward.get(edge.to).push(edge.from);
  }
  const collect = (start, map) => {
    const seen = new Set([start]);
    const queue = [start];
    while (queue.length) {
      const current = queue.shift();
      for (const next of map.get(current) || []) {
        if (seen.has(next)) continue;
        seen.add(next);
        queue.push(next);
      }
    }
    return seen;
  };
  return new Set([...collect(nodeId, forward), ...collect(nodeId, backward)]);
}

function flowsForNode(nodeId, map) {
  if (!nodeId) return [];
  const descendants = new Set([nodeId]);
  const queue = [nodeId];
  const outgoing = new Map();
  for (const edge of map?.edges || []) {
    if (!outgoing.has(edge.from)) outgoing.set(edge.from, []);
    outgoing.get(edge.from).push(edge.to);
  }
  while (queue.length) {
    const current = queue.shift();
    for (const next of outgoing.get(current) || []) {
      if (descendants.has(next)) continue;
      descendants.add(next);
      queue.push(next);
    }
  }
  return (map?.flows || []).filter((flow) => (
    flow.from === nodeId
    || flow.to === nodeId
    || descendants.has(flow.from)
    || descendants.has(flow.to)
    || (flow.steps || []).some((step) => step.node === nodeId)
  ));
}

function DetailRow({ label, children }) {
  if (!children) return null;
  return (
    <div className="request-map-detail-row">
      <span>{label}</span>
      <strong>{children}</strong>
    </div>
  );
}


function exchangeHeadersText(headers) {
  const entries = Object.entries(headers || {});
  return entries.length ? entries.map(([name, value]) => `${name}: ${value}`).join("\n") : "(none)";
}

function TrafficPanel({ exchanges }) {
  const [activeId, setActiveId] = useState(null);
  useEffect(() => {
    if (!exchanges.length) return;
    if (!exchanges.some((exchange) => exchange.id === activeId)) setActiveId(exchanges[0].id);
  }, [exchanges, activeId]);
  const active = exchanges.find((exchange) => exchange.id === activeId) || exchanges[0];
  if (!active) return null;
  const statusTone = active.status >= 500 ? "high" : active.status >= 400 ? "medium" : "low";
  return (
    <div className="request-map-traffic">
      <div className="request-map-traffic-head">
        <h5>Captured traffic ({exchanges.length})</h5>
        {exchanges.length > 1 && (
          <select value={active.id} onChange={(event) => setActiveId(event.target.value)} aria-label="Captured exchange">
            {exchanges.map((exchange) => (
              <option key={exchange.id} value={exchange.id}>{exchange.method} {exchange.status ?? "—"} · {exchange.url}</option>
            ))}
          </select>
        )}
      </div>
      <div className="request-map-traffic-line">
        <span className={`mini-severity ${statusTone}`}>{active.method}</span>
        <code>{active.url}</code>
        <span className={`mini-severity ${statusTone}`}>{active.status ?? "no status"}</span>
      </div>
      <div className="request-map-traffic-grid">
        <section>
          <h6>Request headers</h6>
          <pre>{exchangeHeadersText(active.request_headers)}</pre>
          <h6>Request body</h6>
          <pre>{active.request_body || "(empty)"}</pre>
        </section>
        <section>
          <h6>Response headers</h6>
          <pre>{exchangeHeadersText(active.response_headers)}</pre>
          <h6>Response body</h6>
          <pre>{active.response_body || "(empty)"}</pre>
        </section>
      </div>
      <p className="note">Authorization, cookie, API-key headers and common token values are redacted. Bodies are truncated.</p>
    </div>
  );
}


const DOSSIER_SENSITIVE = /password|passwd|pwd|secret|token|api[_-]?key|authorization|cookie|session|otp|pin|ssn|credit|card/i;

function clampValue(value, max = 180) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  return String(text ?? "").slice(0, max);
}

function parseExchangeParams(exchange) {
  const params = [];
  const add = (kind, name, value, source) => {
    if (!name) return;
    params.push({ kind, name: String(name), value, source });
  };
  try {
    const url = new URL(exchange.url || "");
    for (const [name, value] of url.searchParams.entries()) add("query", name, value, "observed URL");
  } catch { /* ignore */ }
  const body = String(exchange.request_body || "");
  const contentType = String(
    exchange.request_headers?.["content-type"]
    || exchange.request_headers?.["Content-Type"]
    || "",
  );
  if (body) {
    if (/json/i.test(contentType) || /^[\[{]/.test(body.trim())) {
      try {
        const parsed = JSON.parse(body);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          for (const [name, value] of Object.entries(parsed)) {
            if (value && typeof value === "object") add("body", name, value, "observed JSON body");
            else add("body", name, value, "observed JSON body");
          }
        }
      } catch { /* ignore */ }
    } else if (/x-www-form-urlencoded/i.test(contentType)) {
      try {
        for (const [name, value] of new URLSearchParams(body).entries()) add("body", name, value, "observed form body");
      } catch { /* ignore */ }
    }
  }
  for (const [name, value] of Object.entries(exchange.request_headers || {})) {
    if (/^(host|content-length|connection|accept-encoding)$/i.test(name)) continue;
    add("header", name, value, "observed request header");
  }
  for (const [name, value] of Object.entries(exchange.response_headers || {})) {
    if (!/^set-cookie$/i.test(name)) continue;
    add("cookie", name, value, "observed response header");
  }
  return params;
}

function observedValueFor(input, exchanges) {
  for (const exchange of exchanges) {
    for (const param of parseExchangeParams(exchange)) {
      if (param.kind === input.kind && param.name.toLowerCase() === String(input.name || "").toLowerCase()) {
        return param;
      }
    }
  }
  return null;
}

function relatedRouteFor(node, map) {
  if (!node || !map) return null;
  const nodes = map.nodes || [];
  if (node.type === "route") return node;
  for (const edge of map.edges || []) {
    if (edge.from === node.id) {
      const target = nodes.find((item) => item.id === edge.to && item.type === "route");
      if (target) return target;
    }
    if (edge.to === node.id) {
      const source = nodes.find((item) => item.id === edge.from && item.type === "route");
      if (source) return source;
    }
  }
  if (node.data?.component) {
    const byComponent = nodes.find((item) => item.type === "route" && item.data?.component === node.data.component);
    if (byComponent) return byComponent;
  }
  let pathname = null;
  try {
    const url = new URL(node.data?.url || node.data?.uri || "");
    pathname = url.pathname || "/";
  } catch { /* not a URL */ }
  if (!pathname) return null;
  return nodes.find((item) => item.type === "route" && String(item.data?.path || "") === pathname) || null;
}

function inputsForRoute(route, map) {
  if (!route || !map) return [];
  const byId = new Map((map.nodes || []).map((node) => [node.id, node]));
  const inputs = [];
  for (const edge of map.edges || []) {
    if (edge.from !== route.id || edge.type !== "reads") continue;
    const node = byId.get(edge.to);
    if (node && ["input", "header", "cookie"].includes(node.type)) inputs.push({
      id: node.id,
      kind: node.data?.kind || node.type,
      name: node.data?.name || node.label,
      source: node.data?.source || node.data?.expression || null,
      observed: Boolean(node.data?.observed),
    });
  }
  return inputs;
}

function flowLabels(node, map) {
  const route = relatedRouteFor(node, map) || node;
  const flows = flowsForNode(route?.id, map);
  const destinations = [...new Set(flows.map((flow) => flow.destination).filter(Boolean))];
  const steps = flows.flatMap((flow) => Array.isArray(flow.steps) ? flow.steps : []);
  const sinks = [...new Set(steps.filter((step) => step.kind === "sink").map((step) => step.label).filter(Boolean))];
  const transforms = [...new Set(steps.filter((step) => step.kind === "transform").map((step) => step.label).filter(Boolean))];
  return { flows, destinations, sinks, transforms };
}

function flowInputsAndValues(node, map, exchanges) {
  const route = relatedRouteFor(node, map);
  const staticInputs = inputsForRoute(route, map);
  const observed = exchanges.flatMap((exchange) => parseExchangeParams(exchange));
  const merged = new Map();
  for (const input of staticInputs) merged.set(`${input.kind}:${input.name.toLowerCase()}`, { ...input, values: [] });
  for (const param of observed) {
    const key = `${param.kind}:${param.name.toLowerCase()}`;
    const current = merged.get(key) || { kind: param.kind, name: param.name, source: param.source, observed: true, values: [] };
    if (!current.values.some((item) => item.source === param.source && String(item.value) === String(param.value))) {
      current.values.push({ value: param.value, source: param.source });
    }
    current.observed = true;
    merged.set(key, current);
  }
  return [...merged.values()];
}

function FlowDossier({ node, map, exchanges }) {
  if (!node) return null;
  const route = relatedRouteFor(node, map);
  const method = String(route?.data?.method || node.data?.method || "REQUEST").toUpperCase();
  const path = route?.data?.path || node.data?.path || (() => {
    try { return new URL(node.data?.url || node.data?.uri || "").pathname; } catch { return node.label; }
  })();
  const framework = route?.data?.framework || node.data?.framework || (node.type === "endpoint" ? "package analysis" : "observed");
  const isAndroid = /^android-/i.test(String(framework)) || String(path || "").startsWith("android://") || String(path || "").startsWith("content://") || node.type === "deeplink" || node.type === "provider";
  const file = route?.data?.file || node.data?.file;
  const line = route?.data?.line || node.data?.line;
  const inputs = flowInputsAndValues(node, map, exchanges);
  const { flows, destinations, sinks, transforms } = flowLabels(node, map);
  const hasExchange = exchanges.length > 0;
  const confidence = hasExchange && (flows.length || inputs.length) ? "high" : hasExchange || flows.length || inputs.length ? "medium" : "low";
  const component = route?.data?.component || node.data?.component;
  const entryLabel = node.type === "deeplink"
    ? (node.data?.uri || node.label)
    : isAndroid
      ? `${route?.data?.kind || node.data?.kind || "component"} ${component ? shortComponent(component) : (path || node.label)}`
      : `${method} ${path || node.label}`;
  const inputSummary = inputs.length
    ? `${inputs.length} parameter${inputs.length === 1 ? "" : "s"} traced${inputs.filter((input) => input.observed).length ? `, ${inputs.filter((input) => input.observed).length} observed at runtime` : ""}`
    : isAndroid ? "No Intent extras or URI parameters were traced yet." : "No parameter extraction was traced.";
  const traceSummary = flows.length
    ? `${flows.length} static trace${flows.length === 1 ? "" : "s"} connect it to ${destinations.length || sinks.length || "downstream"} destination${(destinations.length || sinks.length) === 1 ? "" : "s"}.`
    : "No complete static source-to-sink trace was resolved.";
  const runtimeSummary = hasExchange
    ? `Runtime capture observed ${exchanges.length} exchange${exchanges.length === 1 ? "" : "s"}${exchanges[0]?.status != null ? `, latest status ${exchanges[exchanges.length - 1]?.status ?? exchanges[0].status}` : ""}.`
    : isAndroid ? "No runtime exchange was captured for this component." : "No runtime exchange was captured for this endpoint.";
  const narrative = [
    isAndroid
      ? `This is an Android ${route?.data?.kind || node.data?.kind || node.type} entry point${component ? ` (${shortComponent(component)})` : ""}${path ? ` at ${path}` : ""}.`
      : `This appears to be a ${framework} ${method} entry point${path ? ` at ${path}` : ""}.`,
    inputSummary,
    traceSummary,
    runtimeSummary,
  ].join(" ");
  const steps = [
    { label: "Entry", detail: `${entryLabel}${file ? ` · ${file}${line ? `:${line}` : ""}` : ""}`, tone: "blue" },
    { label: "Input handling", detail: inputSummary, tone: inputs.length ? "amber" : "neutral" },
    { label: "Static execution path", detail: traceSummary, tone: flows.length ? "red" : "neutral" },
    { label: "Sinks / destinations", detail: [...sinks, ...destinations, ...transforms].slice(0, 8).join(", ") || "None resolved", tone: sinks.length || destinations.length ? "red" : "neutral" },
    { label: "Runtime response", detail: runtimeSummary, tone: hasExchange ? "green" : "neutral" },
  ];
  return (
    <section className="flow-dossier">
      <div className="flow-dossier-head">
        <div>
          <h4>Flow hypothesis</h4>
          <span className={`flow-confidence ${confidence}`}>{confidence} confidence</span>
        </div>
        <span className="flow-dossier-note">Static hypothesis + runtime evidence</span>
      </div>
      <p className="flow-dossier-summary">{narrative}</p>
      <ol className="flow-steps">
        {steps.map((step, index) => (
          <li key={`${step.label}-${index}`} className={`flow-step ${step.tone}`}>
            <span className="flow-step-index">{index + 1}</span>
            <div>
              <strong>{step.label}</strong>
              <span>{step.detail}</span>
            </div>
          </li>
        ))}
      </ol>
      <div className="flow-params">
        <h5>Parameters and associated values</h5>
        {inputs.length ? (
          <div className="flow-param-table-wrap">
            <table className="flow-param-table">
              <thead><tr><th>Location</th><th>Name</th><th>Source</th><th>Observed value</th></tr></thead>
              <tbody>
                {inputs.map((input) => {
                  const value = input.values?.[0]?.value;
                  const hidden = DOSSIER_SENSITIVE.test(input.name) || /authorization|cookie/i.test(input.kind);
                  return (
                    <tr key={`${input.kind}:${input.name}`}>
                      <td>{input.kind}</td>
                      <td><code>{input.name}</code></td>
                      <td>{input.source || (input.observed ? "observed" : "static")}</td>
                      <td>{value === undefined ? "—" : hidden ? "[redacted]" : clampValue(value)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        ) : <p className="note">No parameters were extracted or observed for this entry point.</p>}
      </div>
    </section>
  );
}

function RequestMapPanel({ review }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  const [types, setTypes] = useState(new Set(FILTER_TYPES));
  const [observedOnly, setObservedOnly] = useState(false);
  const [unresolvedOnly, setUnresolvedOnly] = useState(false);
  const [methodFilter, setMethodFilter] = useState("ALL");
  const [showAll, setShowAll] = useState(false);
  const [selectedId, setSelectedId] = useState(null);
  const [nodes, setNodes, onNodesChange] = useNodesState([]);
  const [edges, setEdges, onEdgesChange] = useEdgesState([]);
  const [flowInstance, setFlowInstance] = useState(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError("");
    getRequestMap(review.id)
      .then((next) => {
        if (!active) return;
        setData(next);
        // Small maps (mobile apps and focused web routes) read better as a
        // complete graph. Large web maps keep the single-thread focus.
        const count = Array.isArray(next?.map?.nodes) ? next.map.nodes.length : 0;
        if (count > 0 && count <= 60) setShowAll(true);
      })
      .catch((nextError) => {
        if (active) setError(nextError.message || "The request map could not be loaded.");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => { active = false; };
  }, [review.id]);

  const map = data?.map || null;
  useEffect(() => {
    if (!map) return;
    const selectedNode = (map.nodes || []).find((node) => node.id === selectedId);
    // A parameter, deep link, provider, or endpoint is a valid selection.
    // Only fall back to a route when there is no selection, the selection
    // disappeared, or the selected route no longer matches the method filter.
    if (selectedNode) {
      if (selectedNode.type !== "route") return;
      if (methodFilter === "ALL" || String(selectedNode.data?.method || "GET").toUpperCase() === methodFilter) return;
    }
    const routes = (map.nodes || []).filter((node) => node.type === "route");
    const first = routes.find((node) => methodFilter === "ALL" || String(node.data?.method || "GET").toUpperCase() === methodFilter) || routes[0];
    if (first) setSelectedId(first.id);
  }, [map, selectedId, methodFilter]);
  const connectedIds = useMemo(() => new Set((map?.edges || []).flatMap((edge) => [edge.from, edge.to])), [map]);
  const methodNodeIds = useMemo(() => {
    if (!map || methodFilter === "ALL") return null;
    const routes = (map.nodes || []).filter((node) => node.type === "route" && String(node.data?.method || "GET").toUpperCase() === methodFilter);
    const allowed = new Set(routes.map((node) => node.id));
    const outgoing = new Map();
    for (const edge of map.edges || []) {
      if (!outgoing.has(edge.from)) outgoing.set(edge.from, []);
      outgoing.get(edge.from).push(edge.to);
    }
    const queue = [...allowed];
    while (queue.length) {
      const current = queue.shift();
      for (const next of outgoing.get(current) || []) {
        if (allowed.has(next)) continue;
        allowed.add(next);
        queue.push(next);
      }
    }
    return allowed;
  }, [map, methodFilter]);
  const sourceNodes = useMemo(() => (map?.nodes || [])
    .filter((node) => nodeMatches(node, query, types, observedOnly, unresolvedOnly, methodFilter, methodNodeIds))
    .sort((left, right) => (NODE_PRIORITY[left.type] ?? 99) - (NODE_PRIORITY[right.type] ?? 99) || left.label.localeCompare(right.label)), [map, query, types, observedOnly, unresolvedOnly, methodFilter, methodNodeIds]);
  const selected = useMemo(() => (map?.nodes || []).find((node) => node.id === selectedId) || null, [map, selectedId]);
  const thread = useMemo(() => (map ? threadForNode(selectedId, map.edges || []) : new Set()), [map, selectedId]);
  const flows = useMemo(() => flowsForNode(selectedId, map), [map, selectedId]);
  const exchanges = useMemo(() => {
    const ids = new Set(selected?.data?.exchange_ids || []);
    return ids.size ? (map?.exchanges || []).filter((exchange) => ids.has(exchange.id)) : [];
  }, [map, selected]);
  const selectedSummary = useMemo(() => {
    if (!selected || !map) return "";
    if (selected.type === "route") {
      const outgoing = (map.edges || []).filter((edge) => edge.from === selected.id);
      const inputs = outgoing.filter((edge) => edge.type === "reads").length;
      const sinks = outgoing.filter((edge) => edge.type === "uses" || edge.type === "flows_to" || edge.type === "sends").length;
      const set = outgoing.filter((edge) => edge.type === "sets").length;
      const android = /^android-/i.test(String(selected.data?.framework || ""));
      const label = android
        ? `Android ${selected.data?.kind || "component"} ${selected.data?.component ? shortComponent(selected.data.component) : selected.label}`
        : `${selected.data?.method || "request"} route`;
      if (!inputs && !sinks && !set && !flows.length) {
        return android
          ? `${label} is exported and reachable, but no Intent extra, URI parameter, or sink was traced from decompiled source yet.`
          : `This ${selected.data?.method || "request"} route was found in source, but no parameter, sink, header, or cookie use was traced yet.`;
      }
      const parts = [];
      if (inputs) parts.push(`reads ${inputs} input${inputs === 1 ? "" : "s"}`);
      if (sinks) parts.push(`reaches ${sinks} sink${sinks === 1 ? "" : "s"} / outbound surface${sinks === 1 ? "" : "s"}`);
      if (set) parts.push(`sets ${set} response surface${set === 1 ? "" : "s"}`);
      return `${label} ${parts.join(", ") || "is mapped"}. ${flows.length ? `${flows.length} trace${flows.length === 1 ? "" : "s"} connect it to a destination.` : "No end-to-end trace was resolved."}`;
    }
    if (selected.type === "input") {
      const destinations = [...new Set(flows.map((flow) => flow.destination).filter(Boolean))];
      const entry = selected.data?.file ? ` It enters at ${selected.data.file}${selected.data.line ? `:${selected.data.line}` : ""}.` : "";
      return `This ${selected.data?.kind || "input"} parameter${entry} ${destinations.length ? `Reaches: ${destinations.join(", ")}.` : "has no traced destination yet."}`;
    }
    if (selected.type === "sink") {
      return `This ${selected.data?.kind || "sink"} sink${selected.data?.destination ? ` writes to ${selected.data.destination}` : " was detected in the handler"}. ${selected.data?.call ? `Call: ${selected.data.call}` : ""}`;
    }
    if (selected.type === "header" || selected.type === "cookie") {
      return `This ${selected.type} is read by ${selected.data?.reads || 0} route${selected.data?.reads === 1 ? "" : "s"} and set by ${selected.data?.sets || 0} route${selected.data?.sets === 1 ? "" : "s"}.`;
    }
    if (selected.type === "deeplink") {
      return `Deep link ${selected.data?.uri || selected.label}${selected.data?.component ? ` handled by ${shortComponent(selected.data.component)}` : ""}. ${flows.length ? `${flows.length} traced flow${flows.length === 1 ? "" : "s"}.` : "Select the linked component route for handler detail."}`;
    }
    if (selected.type === "provider") {
      return `Content provider ${selected.data?.uri || selected.label}${selected.data?.component ? ` (${shortComponent(selected.data.component)})` : ""}.`;
    }
    if (selected.type === "endpoint") {
      return `Embedded URL ${selected.data?.url || selected.label}${selected.data?.source ? ` from ${selected.data.source}` : ""}.`;
    }
    if (selected.type === "destination") return `This is the final destination for one or more traced flows: ${selected.label}.`;
    return "";
  }, [selected, map, flows]);
  const fullMapNodes = useMemo(
    () => (sourceNodes.length <= 60 ? sourceNodes : sourceNodes.filter((node) => connectedIds.has(node.id))),
    [sourceNodes, connectedIds],
  );
  const fullMapAllowed = fullMapNodes.length > 0 && fullMapNodes.length <= 160;
  const focusNodes = useMemo(() => {
    if (!map) return [];
    if (showAll && fullMapAllowed) return fullMapNodes.slice(0, 160);
    if (selectedId) {
      return [...thread]
        .map((id) => (map.nodes || []).find((node) => node.id === id))
        .filter(Boolean);
    }
    return sourceNodes.slice(0, 30);
  }, [map, showAll, fullMapNodes, sourceNodes, selectedId, thread]);

  useEffect(() => {
    if (!map) return;
    const visible = focusNodes.slice(0, MAX_RENDERED_NODES);
    const visibleIds = new Set(visible.map((node) => node.id));
    if (selectedId && !visibleIds.has(selectedId)) {
      const selectedNode = (map.nodes || []).find((node) => node.id === selectedId);
      if (selectedNode) {
        visible.push(selectedNode);
        visibleIds.add(selectedNode.id);
      }
    }
    const graphEdges = (map.edges || []).filter((edge) => visibleIds.has(edge.from) && visibleIds.has(edge.to));
    const laidOut = layout(visible.map((node) => ({
      id: node.id,
      type: "requestMap",
      data: {
        ...node.data,
        label: node.label,
        nodeType: node.type,
      },
      sourcePosition: "right",
      targetPosition: "left",
    })), graphEdges);

    const nextEdges = graphEdges.map((edge) => {
      const highlighted = thread.has(edge.from) && thread.has(edge.to);
      const type = edge.type || "flow";
      return {
        id: edge.id,
        source: edge.from,
        target: edge.to,
        type: "smoothstep",
        markerEnd: { type: MarkerType.ArrowClosed, width: 14, height: 14 },
        className: `request-map-edge ${type}${highlighted ? " highlighted" : thread.size ? " dimmed" : ""}`,
        style: {
          stroke: EDGE_COLORS[type] || "#667085",
          strokeWidth: highlighted ? 3.2 : thread.size ? 1.4 : 1.8,
          opacity: highlighted ? 1 : thread.size ? 0.2 : 0.75,
        },
      };
    });
    setNodes(laidOut);
    setEdges(nextEdges);
  }, [map, focusNodes, selectedId, thread, setNodes, setEdges]);

  useEffect(() => {
    if (!flowInstance || !nodes.length) return undefined;
    const frame = window.requestAnimationFrame(() => {
      flowInstance.fitView({ padding: 0.2, duration: 180 });
    });
    return () => window.cancelAnimationFrame(frame);
  }, [flowInstance, nodes.length, selectedId]);

  const onNodeClick = useCallback((_event, node) => setSelectedId(node.id), []);
  const toggleType = (type) => {
    setTypes((current) => {
      const next = new Set(current);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  };

  const catalog = useMemo(() => {
    const groups = new Map();
    for (const node of map?.nodes || []) {
      if (!nodeMatches(node, query, types, observedOnly, unresolvedOnly, methodFilter, methodNodeIds)) continue;
      if (!groups.has(node.type)) groups.set(node.type, []);
      groups.get(node.type).push(node);
    }
    return FILTER_TYPES
      .filter((type) => groups.has(type))
      .map((type) => ({ type, label: TYPE_META[type]?.label || type, nodes: groups.get(type) }));
  }, [map, query, types, observedOnly, unresolvedOnly, methodFilter, methodNodeIds]);


  useEffect(() => {
    if (showAll && !fullMapAllowed) setShowAll(false);
  }, [showAll, fullMapAllowed]);
  if (loading) return <div className="panel"><p className="note">Building the request map…</p></div>;
  if (error) return <div className="panel"><div className="alert error">{error}</div></div>;
  if (!map) return <div className="panel"><p className="note">No request map is available for this review.</p></div>;

  const summary = map.summary || {};
  const mobileMap = Boolean(summary.mobile) || (map.nodes || []).some((node) => (
    node.type === "route" && (/^android-/i.test(String(node.data?.framework || "")) || String(node.data?.path || "").startsWith("android://"))
  ));
  const methodOptions = mobileMap ? ["ALL", "ANY", "GET", "POST"] : ROUTE_METHODS;
  const selectedMeta = selected ? (TYPE_META[selected.type] || { label: selected.type, short: selected.type }) : null;
  const routeLabels = (ids) => (ids || [])
    .map((id) => (map.nodes || []).find((node) => node.id === id)?.label)
    .filter(Boolean)
    .slice(0, 8)
    .join(", ");
  const truncated = showAll && fullMapAllowed && fullMapNodes.length > 160;

  return (
    <div className="request-map-shell">
      <div className="request-map-top">
        <div>
          <h3>Request map</h3>
          <p className="note">
            {mobileMap ? (
              <>
                {summary.routes || 0} components · {summary.deeplinks || 0} deep links · {summary.providers || 0} providers · {summary.endpoints || 0} endpoints · {summary.parameters || 0} parameters · {summary.sinks || 0} sinks · {summary.flows || 0} flows
                {summary.exchanges ? ` · ${summary.exchanges} captured exchanges` : ""}
                {summary.observed ? ` · ${summary.observed} observed` : ""}
              </>
            ) : (
              <>
                {summary.routes || 0} routes · {summary.parameters || 0} parameters · {summary.headers || 0} headers · {summary.cookies || 0} cookies · {summary.flows || 0} flows · {summary.exchanges || 0} captured exchanges
                {summary.observed ? ` · ${summary.observed} observed` : ""}
              </>
            )}
            {summary.truncated ? " · analysis limit reached" : ""}
          </p>
        </div>
        <div className="request-map-actions">
          <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder={mobileMap ? "Search components, extras, URLs…" : "Search routes, parameters, headers…"} aria-label="Search the request map" />
          <label className="request-map-check"><input type="checkbox" checked={observedOnly} onChange={(event) => setObservedOnly(event.target.checked)} /> Observed only</label>
          <label className="request-map-check"><input type="checkbox" checked={unresolvedOnly} onChange={(event) => setUnresolvedOnly(event.target.checked)} /> Static only</label>
          <label className="request-map-check" title={!fullMapAllowed ? "Filter to 160 nodes or fewer to use the full map." : "Show the full request graph"}>
            <input type="checkbox" checked={showAll && fullMapAllowed} disabled={!fullMapAllowed} onChange={(event) => setShowAll(event.target.checked)} /> Full map
          </label>
        </div>
      </div>

      <div className="request-map-methods" aria-label="Filter routes by method">
        {methodOptions.map((method) => (
          <button key={method} type="button" className={methodFilter === method ? "active" : ""} onClick={() => setMethodFilter(method)}>
            {method}
          </button>
        ))}
      </div>

      <div className="request-map-filters">
        {FILTER_TYPES.map((type) => (
          <button key={type} type="button" className={types.has(type) ? "active" : ""} onClick={() => toggleType(type)}>
            {TYPE_META[type]?.label || type}
          </button>
        ))}
      </div>

      {(map.note || truncated) && (
        <div className="alert warn">
          {map.note || `Showing the first ${MAX_RENDERED_NODES} matching nodes. Narrow the filters to see more.`}
        </div>
      )}

      <div className="request-map-layout">
        <aside className="request-map-catalog" aria-label="Request map catalog">
          {catalog.length ? catalog.map((group) => (
            <details key={group.type} open={group.type === "route" || group.type === "input"}>
              <summary>{group.label} <span>{group.nodes.length}</span></summary>
              <div className="request-map-catalog-list">
                {group.nodes.slice(0, 40).map((node) => (
                  <button
                    key={node.id}
                    type="button"
                    className={selectedId === node.id ? "active" : ""}
                    onClick={() => setSelectedId(node.id)}
                    title={node.label}
                  >
                    <span>{node.type === "route" ? routeDisplayLabel(node) : node.label}</span>
                    {node.data?.observed && <em>observed</em>}
                  </button>
                ))}
                {group.nodes.length > 40 && <p className="note">+{group.nodes.length - 40} more · use search to narrow</p>}
              </div>
            </details>
          )) : <p className="note">No nodes match the current filters.</p>}
        </aside>

        <div className="request-map-graph">
          <ReactFlow
            nodes={nodes}
            edges={edges}
            nodeTypes={nodeTypes}
            onNodesChange={onNodesChange}
            onEdgesChange={onEdgesChange}
            onNodeClick={onNodeClick}
            onPaneClick={() => setSelectedId(null)}
            onInit={setFlowInstance}
            fitView
            fitViewOptions={{ padding: 0.2 }}
            minZoom={0.08}
            maxZoom={1.8}
            nodesConnectable={false}
            elementsSelectable
            proOptions={{ hideAttribution: true }}
          >
            <Background gap={18} size={1} />
            <Controls showInteractive={false} />
            <MiniMap
              pannable
              zoomable
              nodeStrokeWidth={2}
              nodeColor={minimapColor}
              bgColor="var(--card)"
              maskColor="rgba(100, 116, 139, 0.18)"
            />
          </ReactFlow>
          {!nodes.length && <p className="request-map-empty">No graph nodes match the current filters.</p>}
          {!showAll && selected && <div className="request-map-focus-badge">Focused on {selected.label} · turn on Full map to browse everything</div>}
        </div>

        <aside className="request-map-detail" aria-label="Request map details">
          {!selected && <p className="note">Select a route, header, cookie, parameter, or sink to follow its thread.</p>}
          {selected && (
            <>
              <div className="request-map-detail-head">
                <span className={`request-map-node-kind ${selectedMeta?.short || "node"}`}>{selectedMeta?.short || selected.type}</span>
                <h4>{selected.label}</h4>
              </div>
              {selectedSummary && <p className="request-map-summary">{selectedSummary}</p>}
              <FlowDossier node={selected} map={map} exchanges={exchanges} />
              <div className="request-map-detail-meta">
                <DetailRow label="Type">{selected.type}</DetailRow>
                <DetailRow label="Kind">{selected.data?.kind && selected.data.kind !== selected.type ? selected.data.kind : null}</DetailRow>
                <DetailRow label="Component">{selected.data?.component ? shortComponent(selected.data.component) : null}</DetailRow>
                <DetailRow label="Exported">{selected.data?.exported == null ? null : (selected.data.exported ? "yes" : "no")}</DetailRow>
                <DetailRow label="Permission">{selected.data?.permission}</DetailRow>
                <DetailRow label="Method">{selected.data?.method}</DetailRow>
                <DetailRow label="Path">{selected.data?.path}</DetailRow>
                <DetailRow label="URI">{selected.data?.uri}</DetailRow>
                <DetailRow label="URL">{selected.data?.url}</DetailRow>
                <DetailRow label="Framework">{selected.data?.framework}</DetailRow>
                <DetailRow label="Source">{selected.data?.expression || selected.data?.source}</DetailRow>
                <DetailRow label="Call">{selected.data?.call}</DetailRow>
                <DetailRow label="Destination">{selected.data?.destination}</DetailRow>
                <DetailRow label="Reads">{selected.data?.reads}</DetailRow>
                <DetailRow label="Read by">{routeLabels(selected.data?.reads_by)}</DetailRow>
                <DetailRow label="Sets">{selected.data?.sets}</DetailRow>
                <DetailRow label="Set by">{routeLabels(selected.data?.sets_by)}</DetailRow>
                <DetailRow label="Files">{selected.data?.files?.length ? selected.data.files.join(", ") : null}</DetailRow>
                <DetailRow label="Observed">{selected.data?.observed ? "yes" : "no"}</DetailRow>
                {selected.data?.file && (
                  <div className="request-map-detail-row">
                    <span>Location</span>
                    <a href={sourceViewerUrl(review.id, selected.data.file, selected.data.line || 1)} target="_blank" rel="noreferrer">
                      {selected.data.file}{selected.data.line ? `:${selected.data.line}` : ""}
                    </a>
                  </div>
                )}
              </div>

              {exchanges.length ? (
                <TrafficPanel exchanges={exchanges} />
              ) : selected.data?.observed ? (
                <p className="note">This endpoint was observed at runtime, but no request/response body is available in the saved evidence.</p>
              ) : (
                <p className="note">No runtime request/response was captured for this endpoint.</p>
              )}

              <div className="request-map-thread">
                <h5>Thread{flows.length > 1 ? `s (${flows.length})` : ""}</h5>
                {flows.length ? flows.slice(0, 8).map((flow) => (
                  <div className="request-map-flow" key={flow.id}>
                    <div className="request-map-flow-head">
                      <span>{flow.confidence || "medium"} confidence</span>
                      {flow.destination && <strong>{flow.destination}</strong>}
                    </div>
                    <ol>
                      {(flow.steps || []).map((step, index) => (
                        <li key={`${flow.id}-${step.node}-${index}`} className={step.node === selectedId ? "active" : ""}>
                          <button type="button" onClick={() => setSelectedId(step.node)}>
                            <em>{step.kind}</em>
                            <span>{step.label}</span>
                          </button>
                          {step.file && (
                            <a href={sourceViewerUrl(review.id, step.file, step.line || 1)} target="_blank" rel="noreferrer">
                              {shortPath(step.file)}{step.line ? `:${step.line}` : ""}
                            </a>
                          )}
                        </li>
                      ))}
                    </ol>
                  </div>
                )) : (
                  <p className="note">No traced flow from this node yet. Expand the graph or select a connected sink.</p>
                )}
                {flows.length > 8 && <p className="note">+{flows.length - 8} more flow{flows.length - 8 === 1 ? "" : "s"} for this node.</p>}
              </div>
            </>
          )}
        </aside>
      </div>
    </div>
  );
}


function inventoryUrlCandidates(raw) {
  const text = String(raw || "");
  if (!/https?:\/\//i.test(text)) return [];
  // Hermes/JS string tables concatenate URLs without delimiters. Split at
  // every scheme and keep the leading URL-shaped token from each segment.
  return text
    .split(/(?=https?:\/\/)/i)
    .map((part) => (part.match(/^https?:\/\/[^\s"'<>\\]+/i) || [null])[0])
    .filter(Boolean);
}

function normalizeInventoryUrl(raw) {
  try {
    const url = new URL(String(raw || ""));
    if (!["http:", "https:"].includes(url.protocol)) return null;
    if (url.href.length > 2048) return null;
    const host = url.hostname;
    if (!host || host.length > 253) return null;
    const ipv6 = /^\[[0-9a-f:]+\]$/i.test(host);
    const ipv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
    if (!ipv6 && !ipv4 && !/^[a-z0-9.-]+$/i.test(host)) return null;
    if (!ipv6 && !ipv4 && host !== "localhost" && !host.includes(".")) return null;
    if ((url.pathname === "/" || url.pathname === "") && host.length > 40) return null;
    return url;
  } catch {
    return null;
  }
}

export function UrlInventoryPanel({ review }) {
  const [data, setData] = useState(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const [query, setQuery] = useState("");
  useEffect(() => {
    let active = true;
    setLoading(true);
    getRequestMap(review.id)
      .then((next) => { if (active) setData(next); })
      .catch((nextError) => { if (active) setError(nextError.message || "Could not load URLs."); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [review.id]);
  const items = useMemo(() => {
    const map = data?.map || {};
    const byUrl = new Map();
    const add = (raw, extra = {}) => {
      for (const candidate of inventoryUrlCandidates(raw)) {
      const url = normalizeInventoryUrl(candidate);
      if (!url) continue;
      const key = url.href;
      const current = byUrl.get(key) || {
        id: key,
        url: key,
        host: url.host,
        path: url.pathname || "/",
        kinds: new Set(),
        sources: new Set(),
        methods: new Set(),
        statuses: new Set(),
        exchangeIds: new Set(),
      };
      for (const kind of extra.kinds || []) current.kinds.add(kind);
      if (extra.source) current.sources.add(extra.source);
      if (extra.method) current.methods.add(String(extra.method).toUpperCase());
      if (extra.status !== undefined && extra.status !== null) current.statuses.add(String(extra.status));
      for (const id of extra.exchangeIds || []) current.exchangeIds.add(id);
      byUrl.set(key, current);
      }
    };
    for (const node of map.nodes || []) {
      if (node.type === "endpoint") add(node.data?.url, { kinds: ["endpoint"], source: "static package analysis", exchangeIds: node.data?.exchange_ids || [] });
      if (node.type === "deeplink") add(node.data?.uri, { kinds: ["deep link"], source: "static package analysis", exchangeIds: node.data?.exchange_ids || [] });
    }
    for (const exchange of map.exchanges || []) {
      add(exchange.url, {
        kinds: ["observed request"],
        source: exchange.source || "runtime capture",
        method: exchange.method,
        status: exchange.status,
        exchangeIds: [exchange.id],
      });
    }
    return [...byUrl.values()]
      .map((item) => ({
        ...item,
        kinds: [...item.kinds],
        sources: [...item.sources],
        methods: [...item.methods],
        statuses: [...item.statuses],
        exchangeIds: [...item.exchangeIds],
      }))
      .sort((left, right) => left.url.localeCompare(right.url));
  }, [data]);
  const filtered = items.filter((item) => !query.trim() || item.url.toLowerCase().includes(query.trim().toLowerCase()));
  if (loading) return <div className="panel"><p className="note">Loading URLs…</p></div>;
  if (error) return <div className="alert error">{error}</div>;
  return (
    <div className="panel url-inventory">
      <div className="url-inventory-head">
        <div>
          <h3>URLs and links</h3>
          <p className="note">Static URLs, deep links, and observed request endpoints. Query strings are shown from runtime captures only.</p>
        </div>
        <input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Filter URLs…" aria-label="Filter URLs" />
      </div>
      <p className="note">{filtered.length} of {items.length} URL{items.length === 1 ? "" : "s"}</p>
      <div className="url-inventory-table-wrap">
        <table className="url-inventory-table">
          <thead><tr><th>URL</th><th>Kind</th><th>Methods / status</th><th>Source</th></tr></thead>
          <tbody>
            {filtered.map((item) => (
              <tr key={item.id}>
                <td><code title={item.url}>{item.url.length > 180 ? `${item.url.slice(0, 180)}…` : item.url}</code></td>
                <td>{item.kinds.join(", ")}</td>
                <td>{[...item.methods, ...item.statuses].join(" · ") || "—"}</td>
                <td>{item.sources.join(", ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

export default RequestMapPanel;
