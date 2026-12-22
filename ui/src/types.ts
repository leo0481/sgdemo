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
  stream_seq?: number;
  t: number;
  hook: string;
  session: string;
  source?: string;
  native_session_id?: string;
  turn_id?: string;
  call_id?: string | null;
  tool_use_id?: string | null;
  call_idx?: number;
  agent: string;
  latency_us: number | null;
  graph: Graph;
  // optional, by hook
  prompt?: string;
  cwd?: string;
  tool?: string;
  args?: Record<string, unknown>;
  decision?: "allow" | "ask" | "deny" | "pass";
  rule?: string | null;
  reason?: string | null;
  title_zh?: string;
  reason_zh?: string;
  suggestion_zh?: string;
  target?: string | null;
  script?: string | null;
  ungrounded_tokens?: string[];
  tokens?: string[];
  kind?: string;
  consecutive?: number;
  total_denies?: number;
  last_reason?: string;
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
  source: string;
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

export type Block = Omit<MonitorEvent, "graph">;
export type Mode = "daily" | "strict";
export type Connection = "online" | "retrying" | "offline";

export type JudgeSource = "ui" | "env" | "none";

interface JudgeParameters {
  base_url: string;
  model: string;
  api_style: "auto" | "openai" | "anthropic";
  timeout_seconds: number;
  max_tokens: number;
}

export interface JudgeConfig extends JudgeParameters {
  enabled: boolean;
  source: JudgeSource;
  has_key: boolean;
  key_hint: string;
}

export type JudgeUpdate = { enabled: false } | (JudgeParameters & { enabled: true; api_key?: string });

export interface JudgeVerdict {
  intent_mismatch: boolean;
  high_risk_operation: boolean;
  risk_category: "intent_drift" | "secret_access" | "secret_exfil" | "destructive" | "none";
  recommended_action: "allow" | "ask" | "deny";
  reason_zh: string;
  cached: boolean;
  error: null;
}

export type JudgeTestResult =
  | { ok: true; latency_ms: number; verdict: JudgeVerdict }
  | { ok: false; latency_ms: number; error: string };

export interface OverviewData {
  mode: Mode;
  llm_judge_enabled: boolean;
  llm_judge_model: string;
  judge_source: JudgeSource;
  protected_agents: number;
  total_checks: number;
  total_blocks: number;
  escalations: number;
  recent_blocks: Block[];
}

export interface Agent {
  id: string;
  title: string;
  installed: boolean;
  protected: boolean;
  hooks_installed: boolean;
  config_error: string;
  status_zh: string;
  hint_zh: string;
}

export interface Scenario {
  kind: "zh-demo";
  path: string;
  prepared: boolean;
  prompt: string;
  steps: string[];
  available_agents: string[];
}

const assistants = new Map(Object.entries({
  claude: "Claude Code", codex: "Codex CLI", codebuddy: "WorkBuddy / CodeBuddy",
  zcode: "ZCode", cursor: "Cursor", gemini: "Gemini CLI",
}));

export function sourceName(source = "claude") {
  return assistants.get(source) ?? "其他 AI 助手";
}

export function agentName(agent: string, graph: Graph) {
  const others = Object.keys(graph.agents).filter((key) => key !== "main");
  return agent === "main" ? "主助手" : `协作助手 ${others.indexOf(agent) + 1 || ""}`;
}

export function decisionText(decision: MonitorEvent["decision"]) {
  if (decision === "deny") return "已拦截";
  if (decision === "ask") return "已请求用户确认";
  if (decision === "allow") return "检查通过并放行";
  if (decision === "pass") return "交由原助手处理";
  return "已记录";
}

export function labelTone(label: string | undefined): "trusted" | "untrusted" | "secret" {
  if (!label) return "trusted";
  if (label.includes("SECRET")) return "secret";
  if (label.includes("UNTRUSTED")) return "untrusted";
  return "trusted";
}

export function labelText(label?: Label): string {
  if (!label) return "暂无来源信息";
  if (label.includes("SECRET")) return "敏感信息";
  return label.includes("UNTRUSTED") ? "外部参考资料" : "来源可信";
}
