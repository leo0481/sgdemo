import type { MonitorEvent, Session } from "../types";

interface Props {
  sessions: Session[];
  sessionId: string;
  onSession: (id: string) => void;
  playing: boolean;
  live: boolean;
  connected: boolean;
  followLive: boolean;
  onFollowLive: (v: boolean) => void;
  onPlay: () => void;
  onRestart: () => void;
  onEnd: () => void;
  onStart: () => void;
  cur: number;
  total: number;
  onSeek: (i: number) => void;
  events: MonitorEvent[];
}

function fmtTime(t: number | undefined) {
  if (!t) return "";
  const d = new Date(t * 1000);
  return d.toLocaleTimeString([], { hour12: false });
}

export function Header(p: Props) {
  const s = p.sessions.find((x) => x.id === p.sessionId);
  const denies = p.events.filter((e) => e.decision === "deny").length;
  return (
    <header className="hdr">
      <div className="brand">
        <svg width="22" height="22" viewBox="0 0 24 24" fill="none" aria-hidden>
          <path d="M12 2 21 7v6c0 5-4 8.5-9 9-5-.5-9-4-9-9V7l9-5Z" stroke="currentColor" strokeWidth="1.6" />
          <circle cx="12" cy="11" r="2.4" fill="currentColor" />
          <path d="M12 13.4V17M9.5 9.3l-2-1.4M14.5 9.3l2-1.4" stroke="currentColor" strokeWidth="1.4" />
        </svg>
        <div>
          <div className="brand-name">
            SpecGraph <span>Monitor</span>
          </div>
          <div className="brand-sub">
            {s ? `${s.events} events · ${denies} blocked · ${fmtTime(s.started)}` : "—"}
          </div>
        </div>
      </div>

      <div className="mode">
        {p.live ? (
          <span className="pill live" title={p.connected ? "streaming" : "reconnecting"}>
            <i /> LIVE
          </span>
        ) : (
          <span className="pill">REPLAY</span>
        )}
        <label className="toggle" title="Follow new sessions and live events">
          <input type="checkbox" checked={p.followLive} onChange={(e) => p.onFollowLive(e.target.checked)} />
          follow agent
        </label>
      </div>

      <div className="transport">
        <button className="btn" onClick={p.onStart} title="To start">⏮</button>
        <button className="btn primary" onClick={p.playing ? p.onPlay : p.onPlay} title={p.playing ? "Pause" : "Play"}>
          {p.playing ? "❚❚" : "▶"}
        </button>
        <button className="btn" onClick={p.onEnd} title="To end">⏭</button>
        <button className="btn" onClick={p.onRestart} title="Replay from start">↻</button>
        <input
          className="scrub"
          type="range"
          min={-1}
          max={p.total - 1}
          value={p.cur}
          onChange={(e) => p.onSeek(Number(e.target.value))}
        />
        <span className="counter">
          {Math.max(0, p.cur + 1)}/{p.total}
        </span>
      </div>

      <select className="select" value={p.sessionId} onChange={(e) => p.onSession(e.target.value)} title="Session">
        {p.sessions.map((x) => (
          <option key={x.id} value={x.id}>
            {fmtTime(x.started)} · {x.denies}⛔ · {x.prompt.slice(0, 34) || x.id.slice(0, 8)}
          </option>
        ))}
      </select>
    </header>
  );
}
