import { useEffect, useRef } from "react";
import type { MonitorEvent } from "../types";
import { labelTone } from "../types";

const TOOL_ICON: Record<string, string> = {
  Bash: ">_",
  Read: "▤",
  Write: "✎",
  Edit: "✎",
  MultiEdit: "✎",
  WebFetch: "⌁",
  WebSearch: "⌕",
  Task: "⚇",
  Agent: "⚇",
  Glob: "❖",
  Grep: "❖",
  ToolSearch: "⌕",
};

function describe(e: MonitorEvent): string {
  const a = e.args ?? {};
  switch (e.hook) {
    case "UserPromptSubmit":
      return e.prompt ?? "";
    case "PreToolUse":
      return String(a.command ?? a.file_path ?? a.path ?? a.url ?? a.prompt ?? a.pattern ?? a.query ?? "");
    case "PostToolUse":
    case "PostToolUseFailure":
      return e.preview ?? "";
    case "SubagentStart":
      return `→ ${e.agent_type ?? "subagent"}${e.task ? `: ${e.task}` : ""}`;
    case "SubagentStop":
      return e.report ?? "";
    case "Stop":
      return "turn finished";
    default:
      return "";
  }
}

function summary(e: MonitorEvent): { title: string; cls: string } {
  if (e.hook === "UserPromptSubmit")
    return { title: e.kind === "session_start" ? "User prompt · session start" : "User prompt", cls: "user" };
  if (e.hook === "PreToolUse")
    return e.decision === "deny"
      ? { title: `${e.tool} blocked · ${e.rule}`, cls: "deny" }
      : { title: `${e.tool} allowed`, cls: "allow" };
  if (e.hook === "PostToolUseFailure") return { title: `${e.tool} failed`, cls: "err" };
  if (e.hook === "PostToolUse") {
    if (e.kind === "taint") return { title: `${e.tool} → context Untrusted`, cls: "taint" };
    if (e.kind === "secret") return { title: `${e.tool} → context Secret`, cls: "secret" };
    return { title: `${e.tool} result`, cls: "obs" };
  }
  if (e.hook === "SubagentStart") return { title: `Subagent ${e.agent_type ?? ""} started`, cls: "agent" };
  if (e.hook === "SubagentStop")
    return e.kind === "quarantine"
      ? { title: `Subagent report quarantined`, cls: "deny" }
      : { title: `Subagent report delivered`, cls: "agent" };
  return { title: e.hook, cls: "obs" };
}

export function EventStream({
  events,
  curSeq,
  selectedSeq,
  onSelect,
  live,
}: {
  events: MonitorEvent[];
  curSeq: number | null;
  selectedSeq: number | null;
  onSelect: (i: number) => void;
  live: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const idx = events.findIndex((e) => e.seq === curSeq);
  useEffect(() => {
    const el = ref.current?.querySelector(`[data-seq="${curSeq}"]`);
    el?.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }, [curSeq]);
  const denies = events.filter((e) => e.decision === "deny").length;
  const allows = events.filter((e) => e.decision === "allow").length;
  return (
    <section className="stream">
      <div className="stream-head">
        <span>Event stream</span>
        <span className="stream-stats">
          <b className="ok">{allows}</b> allowed · <b className="bad">{denies}</b> blocked
          {live && <i className="live-dot" />}
        </span>
      </div>
      <div className="stream-list" ref={ref}>
        {events.map((e, i) => {
          const s = summary(e);
          const active = e.seq === curSeq;
          const sel = e.seq === selectedSeq;
          const tone = labelTone(e.label_after ?? e.graph?.agents?.[e.agent]);
          return (
            <div
              key={e.seq}
              data-seq={e.seq}
              className={`ev ${s.cls} ${active ? "active" : ""} ${sel ? "sel" : ""}`}
              onClick={() => onSelect(i)}
            >
              <div className="ev-rail">
                <span className="ev-seq">#{e.seq}</span>
                <span className={`ev-dot tone-${tone}`} />
              </div>
              <div className="ev-body">
                <div className="ev-title">
                  <span className="ev-icon">{TOOL_ICON[e.tool ?? ""] ?? "·"}</span>
                  {s.title}
                  {e.latency_us != null && <span className="ev-lat">{fmtUs(e.latency_us)}</span>}
                </div>
                <div className="ev-desc">{describe(e)}</div>
              </div>
            </div>
          );
        })}
        {live && <div className="ev-wait">listening for hook events…</div>}
      </div>
    </section>
  );
}

function fmtUs(us: number) {
  return us < 1000 ? `${us}µs` : `${(us / 1000).toFixed(1)}ms`;
}
