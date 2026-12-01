// Event / graph shapes mirror sgdemo/adapter.py and sgdemo/graph.py.

export type Label = string; // "PUBLIC/TRUSTED" | "PUBLIC/UNTRUSTED" | "SECRET/TRUSTED" | "SECRET/UNTRUSTED"

export interface GraphNode {
  id: string;
  idx: number;
  kind: "context" | "task" | "call" | "return" | "resource" | "message" | "sink";
  agent: string;
  name: string;
  label: Label;
  meta: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  src: string;
  dst: string;
  type: "delegate" | "message" | "data" | "read" | "write" | "causal" | "sink";
}

export interface Graph {
  nodes: GraphNode[];
  edges: GraphEdge[];
  gates: { gate: string; sender: string; receiver: string; removed: string[]; passed: boolean }[];
  stats: Record<string, number>;
  agents: Record<string, Label>;
}

export interface MonitorEvent {
  seq: number;
  t: number;
  hook: string;
  session: string;
  agent: string;
  latency_us: number | null;
  graph: Graph;
  // optional, by hook
  prompt?: string;
  cwd?: string;
  tool?: string;
  args?: Record<string, unknown>;
  decision?: "allow" | "deny" | "pass";
  rule?: string | null;
  reason?: string | null;
  tokens?: string[];
  kind?: string;
  result_label?: Label;
  preview?: string;
  label_before?: Label;
  label_after?: Label;
  agent_type?: string;
  task?: string;
  report?: string;
  removed?: string[];
}

export interface Session {
  id: string;
  started: number;
  prompt: string;
  cwd: string;
  events: number;
  denies: number;
  agents: string[];
  status: "running" | "done";
  labels: Record<string, Label>;
  last_t: number;
}

export function labelTone(label: string | undefined): "trusted" | "untrusted" | "secret" {
  if (!label) return "trusted";
  if (label.includes("SECRET")) return "secret";
  if (label.includes("UNTRUSTED")) return "untrusted";
  return "trusted";
}
