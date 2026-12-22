import { useCallback, useEffect, useReducer, useRef, useState } from "react";
import { api, useEventStream } from "./api";
import type { Agent, OverviewData, Session } from "./types";
import { initialMonitor, monitorReducer } from "./monitor";
import { Header, type Page } from "./components/Header";
import { Overview } from "./components/Overview";
import { DrillCenter } from "./components/DrillCenter";
import { Monitor } from "./components/Monitor";

const requested = new URLSearchParams(location.search).get("session");

export default function App() {
  const [page, setPage] = useState<Page>(requested ? "monitor" : "overview");
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [monitor, dispatch] = useReducer(monitorReducer, requested, initialMonitor);
  const [error, setError] = useState("");
  const [sessionError, setSessionError] = useState("");
  const [notice, setNotice] = useState("");
  const [importing, setImporting] = useState(false);
  const [reload, setReload] = useState(0);
  const revision = useRef(0);
  const refreshing = useRef(false);
  const refreshTimer = useRef<number | undefined>(undefined);

  const refresh = useCallback(async () => {
    const request = ++revision.current;
    refreshing.current = true;
    try {
      const results = await Promise.allSettled([api.overview(), api.agents(), api.sessions()]);
      if (request !== revision.current) return;
      const [summary, assistants, list] = results;
      if (summary.status === "fulfilled") setOverview(summary.value);
      if (assistants.status === "fulfilled") setAgents(assistants.value);
      if (list.status === "fulfilled") {
        setSessions(list.value);
        if (list.value.length) dispatch({ type: "initial", id: list.value[0].id });
      }
      const failure = results.find(item => item.status === "rejected");
      setError(failure?.reason.message ?? "");
    } finally {
      if (request === revision.current) refreshing.current = false;
    }
  }, []);

  // Coalesce bursts (including showcase imports) without delaying the actual
  // stream update or dropping the last counter refresh of a burst.
  function scheduleRefresh() {
    if (refreshTimer.current !== undefined) return;
    refreshTimer.current = window.setTimeout(() => {
      refreshTimer.current = undefined;
      if (refreshing.current) scheduleRefresh();
      else void refresh();
    }, 180);
  }

  const connection = useEventStream(event => {
    dispatch({ type: "event", event });
    scheduleRefresh();
  }, refresh);

  useEffect(() => {
    void refresh();
    return () => {
      revision.current++;
      window.clearTimeout(refreshTimer.current);
    };
  }, [refresh]);

  useEffect(() => {
    const id = monitor.id;
    setSessionError("");
    if (!id) return;
    let ignored = false;
    api.events(id).then(events => {
      if (ignored) return;
      if (!events.length) setSessionError("没有找到这个会话的记录，请选择其他会话或等待新任务。");
      dispatch({ type: "snapshot", id, events });
    }).catch(err => {
      if (!ignored) setSessionError(err.message);
    });
    return () => { ignored = true; };
  }, [monitor.id, reload, connection === "online"]);

  useEffect(() => {
    const url = new URL(location.href);
    if (page === "monitor" && monitor.id) url.searchParams.set("session", monitor.id);
    else url.searchParams.delete("session");
    history.replaceState(null, "", url);
  }, [page, monitor.id]);

  useEffect(() => {
    if (!notice) return;
    const timeout = setTimeout(() => setNotice(""), 3800);
    return () => clearTimeout(timeout);
  }, [notice]);

  function navigate(next: Page) {
    setPage(next);
    void refresh();
  }

  async function loadShowcase() {
    setImporting(true);
    try {
      const result = await api.showcase();
      const list = await api.sessions();
      const imported = list.filter(session => result.sessions.includes(session.id));
      const demos = imported.length ? imported : list.filter(session => session.cwd?.includes("acme-cli"));
      const pick = demos.find(session => session.denies) ?? demos[0] ?? list[0];
      if (pick) dispatch({ type: "open", id: pick.id });
      setSessions(list);
      setNotice(result.loaded ? result.message_zh : "演示记录已在会话列表中，无需重复导入。");
      navigate("monitor");
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setImporting(false);
    }
  }

  return (
    <div className={page === "monitor" ? "app monitoring" : "app"}>
      <Header page={page} navigate={navigate} connection={connection} mode={overview?.mode} />
      {error && <div role="alert" className="error-bar">{error}
        <button className="text-button" onClick={refresh}>重试</button>
      </div>}
      {notice && <div role="status" className="notice">{notice}</div>}
      {page === "overview" ? (
        <Overview data={overview} agents={agents} connection={connection} refresh={refresh}
          updateAgent={updated => {
            setAgents(prev => prev.map(agent => agent.id === updated.id ? updated : agent));
            void refresh();
          }}
          updateMode={mode => {
            setOverview(prev => prev && { ...prev, mode });
            void refresh();
          }}
          drill={() => navigate("drill")}
          openBlock={block => {
            dispatch({ type: "open", id: block.session, seq: block.seq });
            navigate("monitor");
          }}
          loadShowcase={loadShowcase} importing={importing}
        />
      ) : page === "drill" ? (
        <DrillCenter agents={agents} overview={() => navigate("overview")} monitor={() => {
          dispatch({ type: "follow", enabled: true });
          navigate("monitor");
        }} />
      ) : (
        <Monitor state={monitor} dispatch={dispatch} sessions={sessions} online={connection === "online"}
          error={sessionError} retry={() => setReload(n => n + 1)} drill={() => navigate("drill")}
          loadShowcase={loadShowcase} importing={importing} />
      )}
    </div>
  );
}
