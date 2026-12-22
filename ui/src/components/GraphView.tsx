import { useMemo } from "react";
import {
  Background, Handle, Panel, Position, ReactFlow, useReactFlow, type Edge, type Node, type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { agentName, decisionText, labelText, labelTone, type Graph, type GraphNode, type MonitorEvent } from "../types";
import { actionTitle, toolName } from "../walkthrough";
import { Icon } from "./Icon";

type FlowNode = Node<{
  eventIndex: number;
  title: string;
  detail: string;
  label: string;
  denied: boolean;
  highlight: boolean;
}, "monitor">;

function MonitorNode({ data }: NodeProps<FlowNode>) {
  return (
    <div className={`mnode ${data.denied ? "denied" : data.highlight ? "highlight" : ""}`}>
      <Handle type="target" position={Position.Left} />
      <strong title={data.title}>{data.title}</strong>
      <div><span className={`labchip ${labelTone(data.label)}`}>{labelText(data.label)}</span>{data.detail}</div>
      <Handle type="source" position={Position.Right} />
    </div>
  );
}
const nodeTypes = { monitor: MonitorNode };

function nodeTitle(n: GraphNode, event: MonitorEvent, graph: Graph) {
  switch (n.kind) {
    case "context": return agentName(n.agent, graph) + "掌握的信息";
    case "call": return event.hook === "PreToolUse" ? actionTitle(event) : toolName(String(n.meta.tool));
    case "return": return event.hook === "PostToolUseFailure" ? "执行失败" : "返回结果";
    case "resource": return n.name.split(/[\\/]/).at(-1) || "项目文件";
    case "message": return "助手间传递消息";
    case "task": return "分配协作任务";
    case "sink": return event.decision === "deny" ? "已拦截风险操作" : "检查操作目标";
  }
}

const fitOptions = { padding: 0.16, maxZoom: 1 };

function GraphButtons() {
  const { fitView, zoomIn, zoomOut } = useReactFlow();
  return (
    <Panel position="bottom-right" className="graph-buttons">
      <button aria-label="缩小" onClick={() => void zoomOut()}>−</button>
      <button aria-label="放大" onClick={() => void zoomIn()}>＋</button>
      <button onClick={() => void fitView(fitOptions)}><Icon name="fit" size={15} />适应视图</button>
    </Panel>
  );
}

export function GraphView({ graph, events, prevMaxIdx, onSelect }: {
  graph: Graph;
  events: MonitorEvent[];
  prevMaxIdx: number;
  onSelect: (index: number) => void;
}) {
  const { nodes, edges } = useMemo(() => {
    // Each snapshot appends nodes. Preserve their positions as new calls arrive.
    let index = 0;
    const latest = new Set<string>();
    const nodes: FlowNode[] = graph.nodes.map((node, i) => {
      while (index < events.length - 1 && events[index].graph.nodes.length <= i) index++;
      const event = events[index];
      const highlight = node.idx > prevMaxIdx;
      if (highlight) latest.add(node.id);
      const decision = node.kind === "call" ? node.meta.decision as MonitorEvent["decision"] : undefined;
      return {
        id: node.id, type: "monitor", position: { x: (i % 4) * 278, y: Math.floor(i / 4) * 116 },
        data: {
          eventIndex: index, title: nodeTitle(node, event, graph),
          detail: decision ? decisionText(decision) : agentName(event.agent, graph),
          label: node.label, highlight, denied: decision === "deny" || (node.kind === "sink" && event.decision === "deny"),
        },
        width: 234, height: 82,
      };
    });
    const edges: Edge[] = graph.edges.map(edge => {
      const highlight = latest.has(edge.src) || latest.has(edge.dst);
      return {
        id: edge.id, source: edge.src, target: edge.dst, type: "smoothstep",
        hidden: edge.type === "causal" && !highlight,
        style: {
          stroke: edge.type === "sink" ? "var(--red)" : highlight ? "var(--accent)" : "#8195ab",
          strokeWidth: highlight ? 2.2 : 1.6,
          strokeDasharray: ["message", "delegate", "causal"].includes(edge.type) ? "6 4" : undefined,
          opacity: highlight ? 0.95 : 0.55,
        },
      };
    });
    return { nodes, edges };
  }, [graph, events, prevMaxIdx]);

  return (
    <section className="card graph" aria-label="执行图">
      {nodes.length ? (
        <ReactFlow<FlowNode>
          nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView fitViewOptions={fitOptions}
          minZoom={0.08} proOptions={{ hideAttribution: true }} nodesConnectable={false} nodesDraggable={false}
          onNodeClick={(_, node) => onSelect(node.data.eventIndex)}
          ariaLabelConfig={{ "node.a11yDescription.default": "按回车键查看步骤", "edge.a11yDescription.default": "操作之间的关联" }}>
          <Background color="#bed0d9" gap={22} />
          <Panel className="graph-title" position="top-left">执行图 · {nodes.length} 个节点</Panel>
          <GraphButtons />
        </ReactFlow>
      ) : <p>等待执行记录…</p>}
    </section>
  );
}
