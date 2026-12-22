import { agentName, decisionText, labelText, sourceName, type MonitorEvent } from "../types";
import { actionTitle, eventTitle, explanation } from "../walkthrough";

export function Inspector({ event }: { event: MonitorEvent }) {
  const { graph, ...details } = event;
  const title = event.hook === "PreToolUse" ? actionTitle(event) : eventTitle(event);
  const reason = explanation(event);
  return (
    <section className="card inspector">
      <div className="inspector-heading">
        <span>{sourceName(event.source)} · {agentName(event.agent, graph)}</span>
        <strong>{title}</strong>
        {event.decision && <b className={event.decision}>{decisionText(event.decision)}</b>}
      </div>
      {reason && <p>{reason}</p>}
      {event.suggestion_zh && <p>建议　{event.suggestion_zh}</p>}
      {event.label_before && event.label_after && <p>信息来源　{labelText(event.label_before)} → {labelText(event.label_after)}</p>}
      <details className="technical-details" key={event.seq}>
        <summary>技术详情</summary>
        <pre>{JSON.stringify(details, null, 2)}</pre>
      </details>
    </section>
  );
}
