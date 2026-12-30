import { useState } from "react";
import { api } from "../api";
import { sourceName, type Agent, type Block, type Connection, type Mode, type OverviewData } from "../types";
import { actionTitle } from "../walkthrough";
import { JudgeSettings } from "./JudgeSettings";
import { ProtectionCard } from "./ProtectionCard";
import { Icon } from "./Icon";

interface Props {
  data: OverviewData | null;
  agents: Agent[];
  connection: Connection;
  refresh: () => void;
  updateAgent: (agent: Agent) => void;
  updateMode: (mode: Mode) => void;
  drill: () => void;
  openBlock: (block: Block) => void;
  loadShowcase: () => void;
  importing: boolean;
}

function Shield({ ready }: { ready: boolean }) {
  return (
    <svg viewBox="0 0 136 136" className="hero-shield" aria-hidden="true" fill="none">
      <defs>
        <linearGradient id="shield-fill" x1="0" y1="0" x2=".7" y2="1">
          <stop stopColor="#a8ffed" /><stop offset="1" stopColor="#23ccb4" />
        </linearGradient>
      </defs>
      <g stroke="#98fff1">
        <circle cx="68" cy="68" r="64" strokeOpacity=".22" strokeDasharray="2 5" />
        <circle cx="68" cy="68" r="54" strokeOpacity=".3" fill="#69ffdf" fillOpacity=".09" />
        <path d="M68 20Q51 32 30 35v30q0 30 38 50 38-20 38-50V35Q85 32 68 20Z"
          fill="url(#shield-fill)" strokeWidth="2" />
      </g>
      <path d="M68 29Q55 38 38 41v24q0 24 30 41 30-17 30-41V41Q81 38 68 29Z" fill="#007a76"/>
      <path d="M68 29Q55 38 38 41v24q0 24 30 41Z" fill="#029a8f"/>
      <path d={ready ? "m51 65 12 12 23-25" : "M68 50v32M52 66h32"} stroke="white" strokeWidth="7" strokeLinecap="round" strokeLinejoin="round" />
      <g fill="#8bffe7"><circle cx="19" cy="46" r="3"/><circle cx="107" cy="105" r="3"/><circle cx="95" cy="10" r="2"/></g>
    </svg>
  );
}

const formatTime = new Intl.DateTimeFormat("zh-CN", {
  month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false,
});

export function Overview(p: Props) {
  const { data, agents, connection } = p;
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState("");
  const count = data?.protected_agents ?? 0;
  const ready = !!data && connection === "online";
  const sorted = [...agents].sort((a, b) => Number(b.installed) - Number(a.installed));
  const stats = [
    ["bot", "已保护助手", data?.protected_agents, "个"],
    ["checks", "累计检查", data?.total_checks, "次"],
    ["risk", "已拦截风险", data?.total_blocks, "次"],
  ] as const;

  async function changeMode(mode: Mode) {
    setSaving(true);
    try {
      const result = await api.settings(mode);
      p.updateMode(result.mode);
      setFeedback("");
    } catch (err) {
      setFeedback((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <main className="page overview">
      <section className="hero">
        <Shield ready={ready && count > 0} />
        <div className="hero-copy">
          <h1>{!ready ? (connection === "offline" ? "保护服务未连接" : "正在连接保护服务…")
            : count ? "安全防护已开启" : "为 AI 助手开启防护"}</h1>
          <p>{!ready ? "连接后将自动更新防护状态" : count ? <>正在保护 <strong>{count}</strong> 个 AI 助手</>
            : "在下方选择常用的助手，一键开启防护"}</p>
        </div>
        <div className="mode">
          <div className="mode-options" role="group" aria-label="防护模式">
            {(["daily", "strict"] as const).map(mode => (
              <button key={mode} aria-pressed={data?.mode === mode} disabled={!data || saving}
                onClick={() => void changeMode(mode)}>
                {data?.mode === mode && <Icon name="check" size={16} />}
                {mode === "daily" ? "日常防护（推荐）" : "严格模式"}
              </button>
            ))}
          </div>
          <p>{data?.mode === "strict" ? "服务失联时，暂停提交任务和执行工具，直到连接恢复。" : "服务失联时，助手仍可按原有权限继续工作。"}</p>
          {feedback && <p role="alert">{feedback}</p>}
          <JudgeSettings data={data} onSaved={p.refresh} />
        </div>
      </section>
      <section aria-label="防护统计" className="stats">
        {stats.map(([icon, title, number, unit]) => (
          <div className="card stat" key={title}>
            <span className={`stat-icon ${icon}`}><Icon name={icon} size={23} /></span>
            <h3>{title}</h3>
            <strong>{number?.toLocaleString("zh-CN") ?? "—"}</strong>{unit}
          </div>
        ))}
      </section>
      <section>
        <div className="section-head">
          <h2>AI 助手防护</h2>
          <span>已检测到 {agents.filter(a => a.installed).length} 个助手</span>
          <button className="text-button" onClick={p.refresh}><Icon name="refresh" size={16} />重新检测</button>
        </div>
        <div className="assistants">
          {sorted.map(agent => <ProtectionCard key={agent.id} agent={agent} onUpdate={p.updateAgent} />)}
        </div>
      </section>
      <div className="overview-bottom">
        <section className="card quick">
          <h2><Icon name="drill" size={21} />体验一次拦截</h2>
          <p>不用装任何 AI 助手，点下面第一个按钮就能直接看演示。</p>
          <div className="buttons">
            <button className="button primary" disabled={p.importing} onClick={p.loadShowcase}>
              {p.importing ? "正在准备演示…" : "一键观看拦截演示"}<Icon name="arrow" size={16} />
            </button>
            <button className="button" onClick={p.drill}>自己去演练试试</button>
          </div>
        </section>
        <section className="card recent">
          <h2><Icon name="history" size={21} />最近拦截记录</h2>
          {!data?.recent_blocks.length ? <p className="empty-row">暂无拦截记录。发现风险后，可以在这里查看拦截原因。</p>
            : data.recent_blocks.map(block => (
              <button key={block.session + "/" + block.seq} onClick={() => p.openBlock(block)}>
                <span className="recent-action">{actionTitle(block)}</span>
                <span>{sourceName(block.source)}</span>
                <time>{formatTime.format(block.t * 1000)}</time><Icon name="right" size={16} />
              </button>
            ))}
        </section>
      </div>
    </main>
  );
}
