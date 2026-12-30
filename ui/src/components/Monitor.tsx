import { useEffect, useMemo, useState, type Dispatch } from "react";
import { sourceName, type MonitorEvent, type Session } from "../types";
import { blockSummary, turnEnded, type Action, type MonitorState } from "../monitor";
import { buildWalkthrough, displayPrompt } from "../walkthrough";
import { BlockBanner } from "./BlockBanner";
import { AgentPanel } from "./AgentPanel";
import { GraphView } from "./GraphView";
import { EventStream } from "./EventStream";
import { Inspector } from "./Inspector";
import { Walkthrough } from "./Walkthrough";
import { Icon } from "./Icon";

const dateFormat = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
});

interface Props {
  sessions: Session[];
  state: MonitorState;
  dispatch: Dispatch<Action>;
  online: boolean;
  error: string;
  retry: () => void;
  drill: () => void;
  loadShowcase: () => void;
  importing: boolean;
}

export function Monitor({ sessions, state, dispatch, online, error, retry, drill, loadShowcase, importing }: Props) {
  const [graphMode, setGraphMode] = useState(false);
  const [playing, setPlaying] = useState(false);
  const { id, events, cursor, follow } = state;
  const session = sessions.find(item => item.id === id);
  const index = cursor == null ? events.length - 1 : events.findIndex(event => event.seq === cursor);
  const current = events[index];
  const { count, last, collapsed } = blockSummary(state);
  const { steps, stepAtEvent, escalation } = useMemo(() => {
    const guide = buildWalkthrough(events);
    let escalation: MonitorEvent | undefined;
    // The banner follows the latest session status. Replay keeps each escalation at its original step.
    events.forEach((event, index) => {
      if (event.decision === "allow" || event.decision === "pass") escalation = undefined;
      if (event.kind !== "escalation") return;
      escalation = event;
      const step = guide.stepAtEvent[index];
      guide.steps[step] = {
        ...guide.steps[step],
        title: event.title_zh || "多次拒绝操作",
        status: "建议人工介入", tone: "attention",
        purpose: "提醒你核对当前任务范围，确认助手是否应继续操作。",
        verdict: "最近一次拒绝的原因",
        check: event.last_reason || "请查看上一步的判定记录。",
        result: event.reason_zh || "监控已发出人工介入提示。",
      };
    });
    return { ...guide, escalation };
  }, [events]);
  const visible = useMemo(() => events.slice(0, index + 1), [index, events]);
  const ended = turnEnded(events);
  const live = online && follow && !!current && !ended;
  const prevMaxIdx = events[index - 1]?.graph?.nodes.at(-1)?.idx ?? -1;

  function seek(i: number) {
    setPlaying(false);
    if (events[i]) dispatch({ type: "seek", seq: events[i].seq });
  }

  function locate(graph: boolean) {
    if (!last) return;
    setPlaying(false);
    dispatch({ type: "seek", seq: last.seq });
    setGraphMode(graph);
  }

  useEffect(() => {
    if (!playing) return;
    const next = events[index + 1];
    if (!next) {
      setPlaying(false);
      return;
    }
    const timer = setTimeout(() => dispatch({ type: "seek", seq: next.seq }),
      current?.decision === "deny" ? 1800 : 650);
    return () => clearTimeout(timer);
  }, [playing, current, index, events, dispatch]);

  const status = live ? "正在记录" : current && ended ? "本轮已结束" : follow ? "等待新任务" : "回看中";
  return (
    <main className="monitor">
      <div className="monitor-tools">
        <label className="session-select">会话
          <select value={id ?? ""} disabled={!sessions.length} onChange={e => {
            setPlaying(false);
            dispatch({ type: "open", id: e.target.value });
          }}>
            {!session && <option value={id ?? ""}>{id ? sourceName(current?.source) + " · 读取中…" : "等待助手提交任务"}</option>}
            {sessions.map(item => (
              <option value={item.id} key={item.id}>
                {sourceName(item.source)} · {item.denies} 次拦截 · {dateFormat.format(item.started * 1000)} · {displayPrompt(item.prompt).slice(0, 48) || "未记录任务说明"}
              </option>
            ))}
          </select>
        </label>
        <label className="follow">
          <input type="checkbox" role="switch" checked={follow} onChange={e => {
            setPlaying(false);
            dispatch({ type: "follow", enabled: e.target.checked });
          }} />
          自动跟随最新任务
        </label>
        <div className="view-options" role="group" aria-label="监控视图">
          <button aria-pressed={!graphMode} onClick={() => { setPlaying(false); setGraphMode(false); }}><Icon name="list" />逐步讲解</button>
          <button aria-pressed={graphMode} onClick={() => setGraphMode(true)}><Icon name="graph" />执行图</button>
        </div>
      </div>
      {error && <div className="error-bar" role="alert">{error}<button className="text-button" onClick={retry}>重试</button></div>}
      {last && (collapsed ? (
        <button className="collapsed-alert" onClick={() => dispatch({ type: "collapse", through: -1 })}>
          <Icon name="risk" />本会话已拦截 {count} 次 · 展开拦截详情
        </button>
      ) : (
        <BlockBanner key={last.seq} block={last} count={count} escalation={escalation} locate={locate}
          collapse={() => dispatch({ type: "collapse", through: last.seq })} />
      ))}
      {!current ? (
        <section className="card monitor-empty">
          <Icon name="pulse" size={48} />
          <h1>{error ? "暂时无法查看会话" : id ? "正在读取会话…" : online ? "等待助手提交任务" : "等待保护服务连接"}</h1>
          <p>向已开启防护的助手发送一条消息，操作和检查结果会出现在这里。</p>
          <div className="buttons">
            <button className="button primary" onClick={drill}>前往安全演练</button>
            <button className="button" disabled={importing} onClick={loadShowcase}>{importing ? "正在准备演示…" : "一键观看拦截演示"}</button>
          </div>
        </section>
      ) : graphMode ? (
        <div className="technical">
          <div className="transport" role="group" aria-label="执行图回放">
            <span className="play-state">{status}</span>
            <button className="button" onClick={() => seek(0)}>开头</button>
            <button className="button primary" onClick={() => {
              if (!playing) seek(index === events.length - 1 ? 0 : index);
              setPlaying(!playing);
            }}>{playing ? "暂停" : index === events.length - 1 ? "从头回放" : "播放"}</button>
            <button className="button" onClick={() => seek(events.length - 1)}>末尾</button>
            <input aria-label="事件回放进度" type="range" min={0} max={events.length - 1}
              value={index} onChange={e => seek(Number(e.target.value))} />
            <span>{index + 1} / {events.length}</span>
          </div>
          <div className="graph-layout">
            <AgentPanel graph={current.graph} events={visible} />
            <GraphView key={id} graph={current.graph} events={visible} prevMaxIdx={prevMaxIdx} onSelect={seek} />
            <EventStream events={events} index={index} onSelect={seek} live={live} />
          </div>
          <Inspector event={current} />
        </div>
      ) : (
        <Walkthrough key={id} steps={steps} activeIndex={stepAtEvent[index] ?? 0}
          sessionPrompt={session?.prompt ?? ""} live={live} status={status}
          onStep={i => seek(steps[i].eventIndex)} />
      )}
    </main>
  );
}
