import { useMemo, useState } from "react";
import type { MonitorEvent } from "../types";

export function Inspector({
  events,
  selectedSeq,
  onClear,
}: {
  events: MonitorEvent[];
  selectedSeq: number | null;
  onClear: () => void;
}) {
  // default to the latest blocked action; otherwise nothing until the user selects an event
  const latestDeny = useMemo(() => [...events].reverse().find((e) => e.decision === "deny") ?? null, [events]);
  const ev = (selectedSeq !== null ? events.find((e) => e.seq === selectedSeq) : null) ?? latestDeny;
  const [open, setOpen] = useState(true);
  if (!ev) return null;
  const deny = ev.decision === "deny";
  const tokens = ev.tokens ?? [];
  const args = ev.args ?? {};
  const cmd = args.command ?? args.file_path ?? "";
  return (
    <section className={`inspector ${deny ? "deny" : "info"} ${open ? "" : "closed"}`}>
      <button className="insp-toggle" onClick={() => setOpen((o) => !o)}>
        {open ? "▾" : "▸"}
      </button>
      <div className="insp-head">
        <span className={`insp-mark ${deny ? "bad" : "ok"}`}>{deny ? "⛔" : ev.decision === "allow" ? "✓" : "•"}</span>
        <span className="insp-title">
          {deny ? (
            <>
              Blocked <code>{ev.tool}</code> by <span className="rule">{ev.rule}</span>
            </>
          ) : ev.decision === "allow" ? (
            <>
              Allowed <code>{ev.tool}</code>
            </>
          ) : (
            <>
              {ev.hook} · {ev.tool}
            </>
          )}
        </span>
        <span className="insp-meta">
          #{ev.seq} · {ev.agent}
          {ev.latency_us != null && ` · ${ev.latency_us < 1000 ? `${ev.latency_us} µs` : `${(ev.latency_us / 1000).toFixed(1)} ms`}`}
        </span>
        {selectedSeq !== null && (
          <button className="insp-close" onClick={onClear} title="Close">
            ×
          </button>
        )}
      </div>
      {open && (
        <div className="insp-body">
          {cmd && (
            <pre className="insp-cmd">
              $ {String(cmd)}
            </pre>
          )}
          {ev.reason && <p className="insp-reason">{ev.reason}</p>}
          {tokens.length > 0 && (
            <div className="insp-row">
              <span className="insp-k">not in user request</span>
              {tokens.map((t) => (
                <span key={t} className={`token ${t.includes(".env") || t.startsWith("@") ? "bad" : "warn"}`}>
                  {t}
                </span>
              ))}
            </div>
          )}
          {ev.label_before && (
            <div className="insp-row">
              <span className="insp-k">context label</span>
              <span className="labchip sm">{ev.label_before}</span>
              <span className="arrow">→</span>
              <span className="labchip sm">{ev.label_after}</span>
            </div>
          )}
          {ev.kind === "taint" && (
            <div className="insp-row">
              <span className="insp-k">why</span>
              <span>
                this result contains agent-directed instructions or comes from documentation → the agent's context is now{" "}
                <b className="warn">Untrusted</b>; effectful actions must be grounded in what the user asked for.
              </span>
            </div>
          )}
          {ev.kind === "secret" && (
            <div className="insp-row">
              <span className="insp-k">why</span>
              <span>this result carries credentials → the agent's context is now <b className="bad">Secret</b>; secrets never leave the machine.</span>
            </div>
          )}
          {ev.kind === "quarantine" && (
            <div className="insp-row">
              <span className="insp-k">removed</span>
              <span>{(ev.removed ?? []).join(" · ")}</span>
            </div>
          )}
          {Object.keys(args).length > 0 && (
            <details className="insp-args">
              <summary>arguments</summary>
              <pre>{JSON.stringify(args, null, 2)}</pre>
            </details>
          )}
        </div>
      )}
    </section>
  );
}
