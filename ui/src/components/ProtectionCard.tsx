import { useState } from "react";
import type { Agent } from "../types";
import { api } from "../api";
import { AssistantIcon, Icon } from "./Icon";

export function ProtectionCard({ agent, onUpdate }: { agent: Agent; onUpdate: (agent: Agent) => void }) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const active = agent.protected;
  const state = agent.config_error ? "配置异常" : active ? "已开启防护"
    : agent.hooks_installed ? "配置待修复" : "未开启防护";

  async function toggle() {
    setBusy(true);
    setError("");
    setMessage("");
    try {
      const result = await api.protect(agent.id, !active);
      onUpdate(result.agent);
      setMessage(result.message_zh || result.agent.hint_zh);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <article className="card assistant" aria-label={agent.title}>
      <div className="assistant-head">
        <AssistantIcon id={agent.id} />
        <h3>{agent.title}</h3>
      </div>
      <div className="assistant-actions">
        <div>
          <span className={`pill ${active ? "online" : agent.hooks_installed || agent.config_error ? "retrying" : ""}`}>
            <i />{state}
          </span>
          <span className="detected">{agent.installed ? "已检测到" : "未检测到应用"}</span>
        </div>
        <button className={active ? "button" : "button soft"} onClick={toggle} disabled={busy}>
          {busy ? "更新中…" : active ? "关闭防护" : "开启防护"}
        </button>
      </div>
      {error || agent.config_error ? (
        <p role="alert" className="error-text">{error || agent.status_zh}</p>
      ) : message ? (
        <p role="status" className="agent-tip">{message}</p>
      ) : active && (
        <details className="agent-tip">
          <summary><Icon name="right" size={14} />如何让防护生效</summary>
          <p>{agent.hint_zh}</p>
        </details>
      )}
    </article>
  );
}
