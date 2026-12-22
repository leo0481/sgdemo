import { agentName, labelText, labelTone, sourceName, type Graph, type MonitorEvent } from "../types";

export function AgentPanel({ graph, events }: { graph: Graph; events: MonitorEvent[] }) {
  return (
    <section className="card agents">
      <h2>助手状态</h2>
      {Object.entries(graph.agents).map(([id, label]) => {
        const mine = events.filter(e => e.agent === id);
        const blocks = mine.filter(e => e.decision === "deny").length;
        const checks = mine.filter(e => e.hook === "PreToolUse").length;
        return (
          <div key={id} className="agent-row">
            <strong>{id === "main" ? sourceName(events[0]?.source) : agentName(id, graph)}</strong>
            <span className={`labchip ${labelTone(label)}`}>{labelText(label)}</span>
            <p>检查 {checks} 次 · 拦截 {blocks} 次</p>
          </div>
        );
      })}
      {graph.gates.length > 0 && <h2>消息检查</h2>}
      {graph.gates.map((gate, i) => (
        <div className="agent-row" key={i}>
          {agentName(gate.sender, graph)} → {agentName(gate.receiver, graph)}
          <p>{gate.passed ? "消息已送达" : "已隔离可疑消息"}</p>
        </div>
      ))}
    </section>
  );
}
