import { useEffect, useMemo } from "react";
import {
  Background,
  Controls,
  Handle,
  Panel,
  Position,
  ReactFlow,
  useReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import type { Graph, GraphNode, Label, MonitorEvent } from "../types";
import { labelTone } from "../types";

interface FlowData extends Record<string, unknown> {
  node: GraphNode;
  highlight: boolean;
  selected: boolean;
}

const KIND_ICON: Record<string, string> = {
  context: "◎",
  task: "☑",
  call: "⌘",
  return: "↩",
  resource: "▤",
  message: "✉",
  sink: "⚠",
};

const TONE_COLOR: Record<string, string> = {
  trusted: "var(--ok)",
  untrusted: "var(--warn)",
  secret: "var(--bad)",
};

function MonitorNode({ data, selected }: NodeProps<Node<FlowData, "monitor">>) {
  const n = data.node;
  const tone = labelTone(n.label);
  const decision = (n.meta.decision as string | undefined) || "";
  const isDenied = decision === "deny";
  const isAllowed = decision === "allow";
  const sub = (n.meta.sub as string) ?? "";
  return (
    <div className={`mnode ${n.kind} tone-${tone} ${data.highlight ? "hl" : ""} ${selected ? "sel" : ""}`}>
      <Handle type="target" position={Position.Left} className="hdl" />
      <div className="mnode-top">
        <span className="mnode-icon">{KIND_ICON[n.kind] ?? "•"}</span>
        <span className="mnode-name" title={n.name}>
          {n.name || n.kind}
        </span>
        {isDenied && <span className="badge deny">⛔ BLOCKED</span>}
        {isAllowed && <span className="badge allow">✓</span>}
        {n.kind === "context" && <span className={`labchip ${tone}`}>{n.label}</span>}
      </div>
      {sub && (
        <div className="mnode-sub" title={sub}>
          {sub}
        </div>
      )}
      {n.kind !== "context" && n.kind !== "resource" && (
        <div className="mnode-foot">
          <span className={`labchip sm ${tone}`}>{n.label}</span>
          <span className="mnode-agent">{n.agent}</span>
        </div>
      )}
      <Handle type="source" position={Position.Right} className="hdl" />
    </div>
  );
}

const nodeTypes = { monitor: MonitorNode };

function nodeSub(n: GraphNode): string {
  switch (n.kind) {
    case "return":
      return String(n.meta.output ?? "");
    case "message":
      return String(n.meta.content ?? "");
    case "call": {
      const a = (n.meta.args as Record<string, unknown> | undefined) ?? {};
      const v = a.command ?? a.file_path ?? a.path ?? a.url ?? a.prompt ?? a.pattern ?? a.query;
      return typeof v === "string" ? v : Object.keys(a).length ? JSON.stringify(a).slice(0, 80) : "";
    }
    case "sink":
      return String(n.meta.rule ?? "");
    default:
      return "";
  }
}

/** Grid-wrap layout: each agent gets a block; inside a block nodes flow in time order, wrapping
 * after N columns so forty nodes stay readable on one screen. Resources sit in the same flow so the
 * read/write edges stay short. */
function shorten(text: string, cwd: string): string {
  let t = text;
  if (cwd && t.includes(cwd)) t = t.split(cwd + "/").join("").split(cwd).join(".");
  // any remaining long absolute path -> keep the last two components
  t = t.replace(/(^|[\s:'"])(\/(?:[\w.-]+\/)+[\w.-]+)/g, (_m, pre: string, path: string) => {
    const parts = path.split("/").filter(Boolean);
    return pre + (parts.length > 2 ? "…/" + parts.slice(-2).join("/") : path);
  });
  return t;
}

function displayName(name: string, cwd: string): string {
  let n = shorten(name, cwd);
  n = n.replace(/:\s*\/+/g, ": ").replace(/^\/+/, "").replace(/: \.$/, ": .");
  if (!n.startsWith("Read:") && !n.startsWith("Bash:") && n.length > 42) n = "…" + n.slice(-41);
  return n || ".";
}

function shortSub(sub: string, cwd: string): string {
  return shorten(sub, cwd);
}

function layout(graph: Graph) {
  const agents = Object.keys(graph.agents);
  const NODE_W = 252;
  const NODE_H = 74;
  const GAP_X = 46;
  const GAP_Y = 30;
  const BLOCK_GAP = 70;
  const pos = new Map<string, { x: number; y: number }>();
  let y = 24;
  for (const a of agents) {
    const mine = graph.nodes.filter((n) => n.agent === a && n.kind !== "resource");
    const cols = Math.max(3, Math.ceil(Math.sqrt(mine.length * 0.9)));
    mine.forEach((n, i) => {
      const r = Math.floor(i / cols);
      const c = i % cols;
      const width = n.kind === "context" ? NODE_W : NODE_W;
      pos.set(n.id, { x: 24 + c * (width + GAP_X), y: y + r * (NODE_H + GAP_Y) });
    });
    const rows = Math.ceil(mine.length / cols) || 1;
    y += rows * (NODE_H + GAP_Y) + BLOCK_GAP;
  }
  // resources: a lane at the bottom, ordered by idx
  const res = graph.nodes.filter((n) => n.kind === "resource");
  res.forEach((n, i) => {
    pos.set(n.id, { x: 24 + i * (NODE_W + GAP_X), y: y + 10 });
  });
  return pos;
}

function FitView({ count }: { count: number }) {
  const { fitView } = useReactFlow();
  useEffect(() => {
    if (count > 0) void fitView({ padding: 0.12, maxZoom: 1, duration: 350 });
  }, [count, fitView]);
  return null;
}

export function GraphView({
  graph,
  current,
  prevMaxIdx,
  cwd,
  selectedSeq,
  onSelect,
}: {
  graph: Graph | null;
  current: MonitorEvent | null;
  prevMaxIdx: number;
  cwd: string; // max node idx in the previous event's graph: everything above it was just added
  selectedSeq: number | null;
  onSelect: (seq: number | null) => void;
}) {
  const { nodes, edges, agents } = useMemo(() => {
    if (!graph) return { nodes: [] as Node<FlowData, "monitor">[], edges: [] as Edge[], agents: [] as string[] };
    const agents = Object.keys(graph.agents);
    const pos = layout(graph);
    const latestSeqNodes = new Set<number>();
    graph.nodes.filter((n) => n.idx > prevMaxIdx).forEach((n) => latestSeqNodes.add(n.idx));
    const nodes: Node<FlowData, "monitor">[] = graph.nodes.map((n) => {
      const p = pos.get(n.id) ?? { x: 0, y: 0 };
      const h = n.kind === "context" ? 56 : n.kind === "resource" ? 50 : 74;
      return {
        id: n.id,
        type: "monitor" as const,
        position: p,
        data: {
          node: { ...n, name: displayName(n.name, cwd), meta: { ...n.meta, sub: shortSub(nodeSub(n), cwd) } },
          highlight: latestSeqNodes.has(n.idx),
          selected: false,
        },
        style: { width: 252, height: h },
        draggable: false,
        selectable: true,
      };
    });
    const edges: Edge[] = graph.edges.map((e) => {
      const touchesLatest = latestSeqNodes.has(Number(e.src.slice(1))) || latestSeqNodes.has(Number(e.dst.slice(1)));
      return {
        id: e.id,
        source: e.src,
        target: e.dst,
        animated: touchesLatest,
        className: `edge-${e.type}`,
        hidden: e.type === "causal" && !touchesLatest,
        style: {
          stroke:
            e.type === "sink"
              ? "var(--bad)"
              : e.type === "write"
                ? "var(--warn)"
                : e.type === "message"
                  ? "var(--info)"
                  : e.type === "read"
                    ? "var(--edge)"
                    : "var(--edge)",
          strokeWidth: touchesLatest ? 2.2 : 1.1,
          strokeDasharray: e.type === "message" || e.type === "delegate" ? "6 4" : e.type === "sink" ? "4 3" : undefined,
          opacity: touchesLatest ? 1 : 0.75,
        },
        type: "smoothstep",
        zIndex: touchesLatest ? 2 : 1,
      };
    });
    return { nodes, edges, agents };
  }, [graph, prevMaxIdx, cwd]);

  const nodesWithSel = useMemo(
    () =>
      nodes.map((n) => {
        const d = n.data as FlowData;
        const sel =
          selectedSeq !== null &&
          current !== null &&
          selectedSeq === current.seq &&
          d.highlight &&
          (d.node.meta.decision !== undefined || d.node.kind === "return");
        return { ...n, data: { ...d, selected: sel } };
      }),
    [nodes, selectedSeq, current],
  );

  return (
    <section className="graph">
      <ReactFlow<Node<FlowData, "monitor">>
        nodes={nodesWithSel}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.12, maxZoom: 1 }}
        minZoom={0.2}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        onNodeClick={(_, n) => {
          const d = n.data as FlowData;
          if (current && d.highlight) onSelect(current.seq);
        }}
      >
        <FitView count={nodes.length} />
        <Background color="#1b2433" gap={26} />
        <Controls position="bottom-right" showInteractive={false} />
        <Panel position="top-left" className="graph-title">
          Execution graph
          <span className="graph-sub">
            {agents.length} agent{agents.length === 1 ? "" : "s"} · {graph ? graph.nodes.length : 0} nodes ·{" "}
            {graph ? graph.edges.length : 0} edges
            {graph?.stats.update_p50_us !== undefined && ` · update p50 ${graph.stats.update_p50_us} µs`}
          </span>
        </Panel>
        <Panel position="bottom-left" className="legend">
          <span><i className="sw ok" /> Trusted</span>
          <span><i className="sw warn" /> Untrusted</span>
          <span><i className="sw bad" /> Secret</span>
          <span><i className="ln" /> data flow</span>
          <span><i className="ln msg" /> message</span>
        </Panel>
      </ReactFlow>
    </section>
  );
}

export function labelColor(label: Label | undefined) {
  return TONE_COLOR[labelTone(label)];
}
