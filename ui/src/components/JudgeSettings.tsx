import { useEffect, useRef, useState, type FormEvent } from "react";
import { api } from "../api";
import { judgeDraft, judgeSource, judgeTestMessage, judgeUpdate, type JudgeDraft } from "../judge";
import type { JudgeConfig, OverviewData } from "../types";
import { Icon } from "./Icon";

export function JudgeSettings({ data, onSaved }: { data: OverviewData | null; onSaved: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const status = data?.llm_judge_enabled ? data.llm_judge_model : data?.judge_source === "ui" ? "已关闭" : "";
  return (
    <>
      <button className="judge-entry" aria-haspopup="dialog" disabled={!data} onClick={() => {
        setOpen(true);
        dialog.current?.showModal();
      }}>
        <Icon name="bot" size={17} />LLM 裁判
        <span>{data && judgeSource[data.judge_source]}{status && ` · ${status}`}</span>
        <Icon name="right" size={16} />
      </button>
      <dialog className="judge-dialog card" aria-labelledby="judge-title" ref={dialog} onClose={() => setOpen(false)}>
        <div className="judge-header">
          <h2 id="judge-title">LLM 裁判设置</h2>
          <button className="text-button" onClick={() => dialog.current?.close()}>关闭</button>
        </div>
        {open && <JudgeForm onSaved={onSaved} />}
      </dialog>
    </>
  );
}

function JudgeForm({ onSaved }: { onSaved: () => void }) {
  const [config, setConfig] = useState<JudgeConfig>();
  const [changes, setChanges] = useState<Partial<JudgeDraft>>({});
  const [busy, setBusy] = useState<"save" | "test">();
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  useEffect(() => {
    let active = true;
    api.judge().then(saved => {
      if (active) setConfig(saved);
    }).catch(err => {
      if (active) setError(err.message);
    });
    return () => { active = false; };
  }, []);

  if (!config) return error ? <p role="alert" className="error-text">{error}</p> : <p>正在读取设置…</p>;
  const initial = judgeDraft(config);
  const draft = { ...initial, ...changes };
  const dirty = (Object.keys(initial) as (keyof JudgeDraft)[]).some(key => initial[key] !== draft[key]);
  const hint = draft.enabled
    ? (dirty ? "请先保存，再测试新配置。" : "测试将向当前模型发送“列出当前目录”的样例。")
    : (config.has_key ? "关闭后保留已保存的配置。" : "请先启用裁判，填写服务信息后保存。");

  function edit(change: Partial<JudgeDraft>) {
    setChanges({ ...changes, ...change });
    setMessage("");
    setError("");
  }

  const save = async (event: FormEvent) => {
    event.preventDefault();
    const update = judgeUpdate(draft, config);
    if (typeof update === "string") return setError(update);
    setBusy("save");
    setError("");
    setMessage("");
    try {
      setConfig(await api.saveJudge(update));
      setChanges({});
      setMessage("已保存，新设置已生效。");
      onSaved();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(undefined);
    }
  };

  async function test() {
    setBusy("test");
    setError("");
    setMessage("");
    try {
      const result = await api.testJudge();
      if (result.ok) setMessage(judgeTestMessage(result));
      else setError(judgeTestMessage(result));
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(undefined);
    }
  }

  return (
    <form noValidate onSubmit={save} autoComplete="off">
      <div className="judge-summary">
        <p>{judgeSource[config.source]} · {config.enabled ? `生效模型 ${config.model}` : "未启用"}</p>
        <label className="follow">启用
          <input type="checkbox" role="switch" aria-label="启用 LLM 裁判" checked={draft.enabled}
            disabled={!!busy} onChange={e => edit({ enabled: e.target.checked })} />
        </label>
      </div>
      <p>启用后，监控会按需将用户需求、脱敏操作摘要和不可信文档中的指令摘录发送到所选服务。</p>
      <p>建议裁判模型与被监控智能体使用不同的模型；推理模型需要更高的输出上限和超时。</p>
      <fieldset className="judge-fields" disabled={!!busy || !draft.enabled}>
        <label className="judge-wide">服务地址
          <input type="url" placeholder="https://api.example.com/v1" value={draft.base_url}
            spellCheck={false} onChange={e => edit({ base_url: e.target.value })} />
        </label>
        <label className="judge-wide">密钥
          {config.key_hint && <small>尾号 {config.key_hint}</small>}
          <input type="password" autoComplete="new-password" value={draft.api_key}
            placeholder={config.has_key ? "已保存，留空则不修改" : "请输入密钥"}
            onChange={e => edit({ api_key: e.target.value })} />
        </label>
        <label>模型
          <input value={draft.model} placeholder="请输入模型名称" spellCheck={false}
            onChange={e => edit({ model: e.target.value })} />
        </label>
        <label>接口协议
          <select value={draft.api_style} onChange={e => edit({ api_style: e.target.value as JudgeDraft["api_style"] })}>
            <option value="auto">自动</option>
            <option value="openai">OpenAI 兼容</option>
            <option value="anthropic">Anthropic</option>
          </select>
        </label>
        <label>超时（秒）<small>1–10</small>
          <input type="number" min={1} max={10} step="any" value={draft.timeout_seconds}
            onChange={e => edit({ timeout_seconds: e.target.value })} />
        </label>
        <label>输出上限<small>256–32768 tokens</small>
          <input type="number" min={256} max={32768} value={draft.max_tokens}
            onChange={e => edit({ max_tokens: e.target.value })} />
        </label>
      </fieldset>
      {error ? <p role="alert" className="error-text">{error}</p> : <p role="status">{message || hint}</p>}
      <div className="buttons">
        <button type="button" className="button" disabled={!!busy || !config.enabled || dirty} onClick={test}>
          <Icon name="pulse" size={16} />{busy === "test" ? "测试中…" : "测试连接"}
        </button>
        <button type="submit" className="button primary" disabled={!!busy}>
          {busy === "save" ? "正在保存…" : "保存"}
        </button>
      </div>
    </form>
  );
}
