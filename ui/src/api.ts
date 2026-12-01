import { useEffect, useRef, useState } from "react";
import type { MonitorEvent, Session } from "./types";

async function json<T>(url: string): Promise<T> {
  const r = await fetch(url);
  if (!r.ok) throw new Error(`${url}: ${r.status}`);
  return r.json() as Promise<T>;
}

export const api = {
  sessions: () => json<Session[]>("/api/sessions"),
  events: (id: string) => json<MonitorEvent[]>(`/api/sessions/${encodeURIComponent(id)}/events`),
  health: () => json<{ ok: boolean }>("/api/health"),
};

/** Server-sent events from the daemon. `onEvent` receives every live monitor event. */
export function useEventStream(active: boolean, onEvent: (e: MonitorEvent) => void, onHello?: () => void) {
  const cb = useRef(onEvent);
  cb.current = onEvent;
  const hello = useRef(onHello);
  hello.current = onHello;
  const [connected, setConnected] = useState(false);
  useEffect(() => {
    if (!active) return;
    const es = new EventSource("/api/stream");
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.onmessage = (m) => {
      try {
        const data = JSON.parse(m.data) as { type: string } & Partial<MonitorEvent>;
        if (data.type === "hello") hello.current?.();
        else if (data.type === "event" && data.seq !== undefined) cb.current(data as MonitorEvent);
      } catch {
        /* ignore malformed frames */
      }
    };
    return () => es.close();
  }, [active]);
  return connected;
}
