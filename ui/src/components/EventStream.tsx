import { useEffect, useRef } from "react";
import { decisionText, labelText, type MonitorEvent } from "../types";
import { actionTitle, displayPrompt, eventTitle, toolName } from "../walkthrough";

function description(event: MonitorEvent) {
  if (event.decision === "deny") return event.title_zh || "已拦截";
  if (event.hook === "UserPromptSubmit") return displayPrompt(event.prompt);
  if (event.hook === "PreToolUse") return actionTitle(event) + " · " + decisionText(event.decision);
  if (event.hook === "PostToolUse") return toolName(event.tool) + " · " + labelText(event.result_label);
  if (event.hook === "PostToolUseFailure") return toolName(event.tool);
  if (event.kind === "quarantine") return "报告已隔离";
  return "";
}

export function EventStream({ events, index, onSelect, live }: {
  events: MonitorEvent[];
  index: number;
  onSelect: (index: number) => void;
  live: boolean;
}) {
  const list = useRef<HTMLDivElement>(null);
  const active = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    const parent = list.current;
    const row = active.current;
    if (!parent || !row) return;
    if (row.offsetTop < parent.scrollTop) parent.scrollTop = row.offsetTop;
    const end = row.offsetTop + row.offsetHeight;
    if (end > parent.scrollTop + parent.clientHeight) parent.scrollTop = end - parent.clientHeight;
  }, [index, events]);

  return (
    <section className="card stream">
      <h2>操作记录 <small>{live ? "正在记录" : `共 ${events.length} 条`}</small></h2>
      <div className="stream-list" ref={list}>
        {events.map((event, i) => (
          <button key={event.seq} onClick={() => onSelect(i)} aria-current={index === i ? "step" : undefined}
            ref={index === i ? active : undefined} className={event.decision === "deny" ? "blocked" : ""}>
            <span>{i + 1}</span>
            <div>{eventTitle(event)}<small>{description(event)}</small></div>
          </button>
        ))}
      </div>
    </section>
  );
}
