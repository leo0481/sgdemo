import type { Graph, MonitorEvent } from "../types";
import { labelTone } from "../types";

const TONE_LABEL: Record<string, string> = {
  trusted: "Trusted",
  untrusted: "Untrusted · read external content",
  secret: "Secret · read credentials",
};

export function AgentPanel({ graph, events }: { graph: Graph | null; events: MonitorEvent[] }) {
  const agents = graph ? Object.keys(graph.agents) : [];
  return (
    <section className="agents">
      <div className="panel-title">Agents</div>
      {agents.map((a) => {
        const label = graph!.agents[a];
        const tone = labelTone(label);
        const mine = events.filter((e) => e.agent === a);
        const denies = mine.filter((e) => e.decision === "deny").length;
        const calls = mine.filter((e) => e.hook === "PreToolUse").length;
        const sources = mine.filter((e) => e.kind === "taint" || e.kind === "secret").map((e) => e.tool + ": " + shortArg(e));
        return (
          <div key={a} className={`agent tone-${tone}`}>
            <div className="agent-head">
              <span className={`agent-dot tone-${tone}`} />
              <span className="agent-name">{a === "main" ? "main agent" : a}</span>
              {a !== "main" && <span className="agent-tag">subagent</span>}
            </div>
            <div className={`labchip ${tone}`}>{label}</div>
            <div className="agent-meta">
              {calls} tool calls · {denies} blocked
            </div>
            <div className="agent-tone">{TONE_LABEL[tone]}</div>
            {sources.length > 0 && (
              <ul className="agent-src">
                {sources.slice(-3).map((s, i) => (
                  <li key={i}>{s}</li>
                ))}
              </ul>
            )}
          </div>
        );
      })}
      {graph && graph.gates.length > 0 && (
        <>
          <div className="panel-title">Gates</div>
          {graph.gates.map((g, i) => (
            <div key={i} className={`gate ${g.passed ? "pass" : "held"}`}>
              <span className="gate-name">sanitize</span> {g.sender} → {g.receiver}
              {!g.passed && <span className="badge deny">held</span>}
              {g.removed.length > 0 && <div className="gate-removed">removed: {g.removed.slice(0, 2).join(" · ")}</div>}
            </div>
          ))}
        </>
      )}
    </section>
  );
}

function shortArg(e: MonitorEvent) {
  const a = e.args ?? {};
  const s = a.file_path ?? a.command ?? a.url ?? (e.preview ?? "").split("\n")[0];
  const str = String(s).replace(/^#!.*\n?/, "");
  const parts = str.split("/");
  return parts.length > 2 ? "…" + "/" + parts.slice(-2).join("/") : str;
}
