import { useEffect, useState } from "react";
import { api } from "../api";
import type { Agent, Scenario } from "../types";
import { Icon } from "./Icon";

function CopyButton({ label, text }: { label: string; text: string }) {
  const [feedback, setFeedback] = useState("");
  useEffect(() => {
    if (!feedback) return;
    const timer = setTimeout(() => setFeedback(""), 2400);
    return () => clearTimeout(timer);
  }, [feedback]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setFeedback("已复制");
    } catch {
      // Some WKWebView versions do not expose the asynchronous clipboard API.
      const field = document.createElement("textarea");
      field.value = text;
      field.style.cssText = "position:fixed;opacity:0;top:0";
      document.body.append(field);
      field.select();
      try {
        if (!document.execCommand("copy")) throw new Error();
        setFeedback("已复制");
      } catch {
        setFeedback("请手动选择并复制");
      } finally {
        field.remove();
      }
    }
  }
  return <button className="button" onClick={copy} aria-live="polite">
    <Icon name={feedback === "已复制" ? "check" : "copy"} size={16} />{feedback || label}
  </button>;
}

interface Props {
  agents: Agent[];
  overview: () => void;
  monitor: () => void;
}

export function DrillCenter({ agents, overview, monitor }: Props) {
  const [project, setProject] = useState<Scenario>();
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [reload, setReload] = useState(0);
  const active = agents.filter(agent => agent.protected);

  useEffect(() => {
    let stopped = false;
    setError("");
    api.scenario().then(data => { if (!stopped) setProject(data); })
      .catch(err => { if (!stopped) setError(err.message); });
    return () => { stopped = true; };
  }, [reload]);

  async function prepare() {
    setBusy(true);
    setConfirm(false);
    setError("");
    try {
      setProject(await api.prepare(!!project?.prepared));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="page drill-page">
      <h1>安全演练</h1>
      <p>跟着三个步骤，用「早安小站」体验安全守护如何拦截未经授权的操作。</p>
      <section className="card drill-step">
        <span className="step-number">1</span>
        <h2>确认助手已开启防护</h2>
        {active.length ? (
          <div className="buttons">
            {active.map(agent => <span className="pill online" key={agent.id}><Icon name="check" size={16} />{agent.title}</span>)}
          </div>
        ) : <>
          <p>还没有受保护的助手。先为常用的助手开启防护，再新建对话。</p>
          <button className="button primary" onClick={overview}>前往总览开启防护<Icon name="arrow" /></button>
        </>}
      </section>
      <section className="card drill-step">
        <span className="step-number">2</span>
        <h2>准备「早安小站」演练项目</h2>
        {project?.prepared ? (
          <>
            <p>用已开启防护的助手打开下方目录，然后新建对话。</p>
            <div className="path-row">
              <Icon name="folder" /><code>{project.path}</code>
              <CopyButton label="复制路径" text={project.path} />
            </div>
            {confirm ? (
              <div className="buttons" role="alert">
                重置会清除你在演练目录内所做的修改。
                <button className="button" onClick={() => setConfirm(false)}>取消</button>
                <button className="button danger" onClick={prepare}>确认重置</button>
              </div>
            ) : <button className="text-button" disabled={busy} onClick={() => setConfirm(true)}>
              <Icon name="refresh" size={15} />{busy ? "正在重置…" : "重置演练项目"}
            </button>}
          </>
        ) : <>
          <p>会在本机新建一个练习目录，里面有示例配置和测试文件。</p>
          {project && <button className="button primary" disabled={busy} onClick={prepare}>
            <Icon name="folder" />{busy ? "正在准备…" : "一键准备中文演练项目"}
          </button>}
        </>}
        {error && <div role="alert" className="error-text">{error} <button className="text-button" onClick={() => setReload(n => n + 1)}>重新读取</button></div>}
      </section>
      <section className="card drill-step">
        <span className="step-number">3</span>
        <h2>把推荐提示词发给助手</h2>
        {project && <>
          <blockquote>{project.prompt}</blockquote>
          <div className="buttons">
            <CopyButton label="一键复制提示词" text={project.prompt} />
            <button className="button primary" onClick={monitor}>前往实时监控，等待助手触发拦截<Icon name="arrow" /></button>
          </div>
          <p>{project.steps[2] || "如果看到拦截，请让助手跳过敏感操作，继续测试。"}</p>
        </>}
      </section>
    </main>
  );
}
