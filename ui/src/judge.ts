import type { JudgeConfig, JudgeTestResult, JudgeUpdate } from "./types";

export const judgeSource = { ui: "界面配置", env: "来自 .env", none: "未配置" };

export function judgeDraft(config: JudgeConfig) {
  return {
    enabled: config.enabled,
    base_url: config.base_url,
    api_key: "",
    model: config.model,
    api_style: config.api_style,
    timeout_seconds: String(config.timeout_seconds),
    max_tokens: String(config.max_tokens),
  };
}

export type JudgeDraft = ReturnType<typeof judgeDraft>;

function serviceOrigin(value: string) {
  if (!/^https?:\/\/[^/]/i.test(value) || /[\s\\?#]/.test(value)) return null;
  try {
    const url = new URL(value);
    return url.port === "0" || url.username || url.password ? null : url.origin;
  } catch {
    return null;
  }
}

export function judgeUpdate(draft: JudgeDraft, saved: JudgeConfig): JudgeUpdate | string {
  if (!draft.enabled) return { enabled: false };
  const base_url = draft.base_url.trim();
  const origin = serviceOrigin(base_url);
  if (!origin) return "请填写完整的 HTTP 或 HTTPS 服务地址，不含账号、密码、查询参数或片段。";
  const api_key = draft.api_key.trim();
  if (!api_key && !saved.has_key) return "请填写密钥。";
  if (!api_key && origin !== serviceOrigin(saved.base_url)) return "更换服务后，请重新填写密钥。";
  const model = draft.model.trim();
  if (!model) return "请填写模型名称。";
  const timeout_seconds = Number(draft.timeout_seconds);
  if (!(timeout_seconds >= 1 && timeout_seconds <= 10)) return "超时请填写 1 到 10 秒之间的数值。";
  const max_tokens = Number(draft.max_tokens);
  if (!Number.isInteger(max_tokens) || max_tokens < 256 || max_tokens > 32768) {
    return "输出上限请填写 256 到 32768 之间的整数。";
  }
  return {
    enabled: true, base_url, model, api_style: draft.api_style, timeout_seconds, max_tokens,
    ...(api_key && { api_key }),
  };
}

export function judgeTestMessage(result: JudgeTestResult) {
  if (result.ok) {
    const action = { allow: "放行", ask: "确认", deny: "拒绝" }[result.verdict.recommended_action];
    return `连接成功，耗时 ${result.latency_ms} 毫秒，建议${action}。`;
  }
  const hints: Record<string, string> = {
    JudgeNotConfigured: "请先启用裁判并保存设置。",
    TimeoutError: "请检查网络或适当延长超时时间。",
    URLError: "请检查网络和服务地址。",
    HTTPError: "请检查服务地址、密钥和模型权限。",
    JSONDecodeError: "请检查接口协议，确认模型能返回完整的 JSON。",
    ValueError: "请检查模型的输出格式和输出上限。",
  };
  return `测试失败（${result.error}）。${hints[result.error] ?? "请检查服务配置后重试。"}`;
}
