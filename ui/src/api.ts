import { useEffect, useRef, useState } from "react";
import { StreamCursor } from "./monitor";
import type {
  Agent, Connection, JudgeConfig, JudgeTestResult, JudgeUpdate, Mode, MonitorEvent, OverviewData, Scenario, Session,
} from "./types";

async function json<T>(url: string, method = "GET", body?: object): Promise<T> {
  let response: Response;
  try {
    response = await fetch("/api" + url, {
      method,
      headers: body && { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
  } catch {
    throw new Error("无法连接本机保护服务，请确认服务已启动后重试。");
  }
  const data = await response.json().catch(() => null);
  if (!response.ok || data === null) {
    throw new Error(typeof data?.detail === "string" ? data.detail : "保护服务暂时无法完成请求，请稍后重试。");
  }
  return data as T;
}

export const api = {
  overview: () => json<OverviewData>("/overview"),
  agents: () => json<Agent[]>("/agents"),
  protect: (id: string, enabled: boolean) => json<{ agent: Agent; message_zh: string }>(
    `/agents/${encodeURIComponent(id)}/protection`, "POST", { enabled }),
  settings: (mode: Mode) => json<{ mode: Mode; message_zh: string }>("/settings", "PUT", { mode }),
  judge: () => json<JudgeConfig>("/judge"),
  saveJudge: (body: JudgeUpdate) => json<JudgeConfig>("/judge", "PUT", body),
  testJudge: () => json<JudgeTestResult>("/judge/test", "POST"),
  scenario: () => json<Scenario>("/scenario"),
  prepare: (reset: boolean) => json<Scenario>("/scenario/prepare", "POST", { kind: "zh-demo", reset }),
  showcase: () => json<{ loaded: number; sessions: string[]; message_zh: string }>("/showcase/load", "POST"),
  sessions: () => json<Session[]>("/sessions"),
  events: (id: string) => json<MonitorEvent[]>(`/sessions/${encodeURIComponent(id)}/events`),
};

export function useEventStream(onEvent: (event: MonitorEvent) => void, onHello: () => void) {
  const callbacks = useRef({ onEvent, onHello });
  callbacks.current = { onEvent, onHello };
  const [connection, setConnection] = useState<Connection>("retrying");
  useEffect(() => {
    let source: EventSource;
    let retry: number;
    let failures = 0;
    const cursor = new StreamCursor();

    function connect() {
      // On first visit subscribe to live events before reading snapshots. On reconnect
      // resume the global stream, even if the previous session has since stopped.
      const es = new EventSource(cursor.url());
      source = es;
      es.onerror = () => {
        es.close();
        failures++;
        setConnection(failures >= 3 ? "offline" : "retrying");
        retry = window.setTimeout(connect, Math.min(1000 * failures, 5000));
      };
      es.onmessage = (message) => {
        let data: MonitorEvent & { type: string };
        try {
          data = JSON.parse(message.data);
        } catch {
          return;
        }
        if (data.type === "hello") {
          cursor.hello(data.t);
          failures = 0;
          setConnection("online");
          callbacks.current.onHello();
        } else if (data.type === "event" && data.seq !== undefined && cursor.accept(data, message.lastEventId)) {
          callbacks.current.onEvent(data);
        }
      };
    }
    connect();
    return () => {
      source.close();
      window.clearTimeout(retry);
    };
  }, []);
  return connection;
}
