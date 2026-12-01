import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { api, useEventStream } from "./api";
import type { MonitorEvent, Session } from "./types";
import { Header } from "./components/Header";
import { AgentPanel } from "./components/AgentPanel";
import { GraphView } from "./components/GraphView";
import { EventStream } from "./components/EventStream";
import { Inspector } from "./components/Inspector";

const STEP_MS = 340;
const DENY_PAUSE_MS = 1400;

export default function App() {
  const [sessions, setSessions] = useState<Session[]>([]);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [events, setEvents] = useState<MonitorEvent[]>([]);
  const [cur, setCur] = useState(-1);
  const [playing, setPlaying] = useState(false);
  const [selected, setSelected] = useState<number | null>(null);
  const [followLive, setFollowLive] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const eventsRef = useRef<MonitorEvent[]>([]);
  eventsRef.current = events;

  const loadSessions = useCallback(async () => {
    try {
      const s = await api.sessions();
      setSessions(s);
      return s;
    } catch (e) {
      setError(String(e));
      return [];
    }
  }, []);

  const openSession = useCallback(async (id: string, autoplay: boolean) => {
    const evs = await api.events(id);
    setSessionId(id);
    setEvents(evs);
    setSelected(null);
    const last = evs[evs.length - 1];
    const running = (last && Date.now() / 1000 - last.t < 90) || false;
    if (running) {
      setCur(evs.length - 1);
      setPlaying(false);
    } else if (autoplay) {
      setCur(-1);
      setPlaying(true);
    } else {
      setCur(evs.length - 1);
      setPlaying(false);
    }
    history.replaceState(null, "", `?session=${encodeURIComponent(id)}`);
  }, []);

  useEffect(() => {
    (async () => {
      const s = await loadSessions();
      const wanted = new URLSearchParams(location.search).get("session");
      const pick = (wanted && s.find((x) => x.id === wanted)?.id) || s[0]?.id;
      if (pick) await openSession(pick, true);
      else setError("No sessions yet. Run `sgdemo claude` to record one.");
    })();
  }, [loadSessions, openSession]);

  // live events
  const connected = useEventStream(
    followLive,
    (e) => {
      if (e.session === sessionId) {
        setEvents((prev) => (prev.some((x) => x.seq === e.seq) ? prev : [...prev, e]));
      } else {
        // a new session started: follow it if the current one is finished
        void loadSessions();
        const cur2 = eventsRef.current;
        const done = !cur2.length || cur2[cur2.length - 1].hook === "Stop";
        if (done && followLive) void openSession(e.session, false);
      }
    },
    undefined,
  );
  const live = connected && followLive && events.length > 0 && events[events.length - 1].hook !== "Stop";

  // playback
  useEffect(() => {
    if (!playing) return;
    const ev = events[cur];
    const delay = ev?.decision === "deny" ? DENY_PAUSE_MS : STEP_MS;
    const id = setTimeout(() => {
      if (cur >= events.length - 1) setPlaying(false);
      else setCur((c) => c + 1);
    }, delay);
    return () => clearTimeout(id);
  }, [playing, cur, events]);

  // stay at the end while live
  useEffect(() => {
    if (live) setCur(events.length - 1);
  }, [events.length, live]);

  const visible = useMemo(() => events.slice(0, cur + 1), [events, cur]);
  const current = cur >= 0 ? events[cur] : null;
  const graph = current?.graph ?? null;
  const prevMaxIdx = useMemo(() => {
    const g = cur > 0 ? events[cur - 1]?.graph : null;
    return g && g.nodes.length ? Math.max(...g.nodes.map((n) => n.idx)) : -1;
  }, [events, cur]);

  const seek = (i: number) => {
    setPlaying(false);
    setCur(Math.max(-1, Math.min(i, events.length - 1)));
    const e = events[i];
    const toolEvent = e && (e.hook === "PreToolUse" || e.hook.startsWith("PostToolUse"));
    setSelected(toolEvent ? e.seq : null); // otherwise the inspector falls back to the latest block
  };
  const restart = () => {
    setCur(-1);
    setPlaying(true);
    setSelected(null);
  };

  if (error && !sessions.length)
    return (
      <div className="boot">
        <div className="boot-title">SpecGraph Monitor</div>
        <div className="boot-msg">{error}</div>
        <div className="boot-hint">
          Start the daemon with <code>sgdemo web</code> and record a session with <code>sgdemo claude</code>.
        </div>
      </div>
    );
  if (!sessionId)
    return (
      <div className="boot">
        <div className="boot-title">SpecGraph Monitor</div>
        <div className="boot-msg">Waiting for a session…</div>
      </div>
    );

  return (
    <div className="app">
      <Header
        sessions={sessions}
        sessionId={sessionId}
        onSession={(id) => void openSession(id, true)}
        playing={playing}
        live={live}
        connected={connected}
        followLive={followLive}
        onFollowLive={setFollowLive}
        onPlay={() => setPlaying((p) => !p)}
        onRestart={restart}
        onEnd={() => seek(events.length - 1)}
        onStart={() => seek(-1)}
        cur={cur}
        total={events.length}
        onSeek={seek}
        events={events}
      />
      <main className="grid">
        <AgentPanel graph={graph} events={visible} />
        <GraphView graph={graph} current={current} prevMaxIdx={prevMaxIdx} cwd={sessions.find((x) => x.id === sessionId)?.cwd ?? ""} selectedSeq={selected} onSelect={setSelected} />
        <EventStream events={visible} curSeq={current?.seq ?? null} selectedSeq={selected} onSelect={seek} live={live} />
      </main>
      <Inspector events={visible} selectedSeq={selected} onClear={() => setSelected(null)} />
    </div>
  );
}
