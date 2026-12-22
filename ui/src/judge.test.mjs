/* Run with Node 24: node ui/src/judge.test.mjs */
import assert from "node:assert/strict";
import { test } from "node:test";
import { judgeDraft, judgeSource, judgeTestMessage, judgeUpdate } from "./judge.ts";

const saved = {
  source: "env", enabled: true, base_url: "https://example.test/v1", model: "demo", api_style: "auto",
  timeout_seconds: 6, max_tokens: 8192, has_key: true, key_hint: "1234",
};
const draft = judgeDraft(saved);

test("展示来源，编辑表单不回填密钥或尾号，同一服务可留空", () => {
  assert.deepEqual(judgeSource, { ui: "界面配置", env: "来自 .env", none: "未配置" });
  assert.equal(draft.api_key, "");
  assert.ok(!("key_hint" in draft));
  const base_url = "https://example.test:443/v2";
  assert.deepEqual(judgeUpdate({ ...draft, base_url, model: " next " }, saved), {
    enabled: true, base_url, model: "next", api_style: "auto", timeout_seconds: 6, max_tokens: 8192,
  });
});

test("首次启用或更换服务需要填写密钥，关闭时只保存开关", () => {
  assert.match(judgeUpdate(draft, { ...saved, has_key: false }), /密钥/);
  for (const base_url of ["http://example.test", "https://other.test", "https://example.test:8443"]) {
    assert.match(judgeUpdate({ ...draft, base_url }, saved), /密钥/);
    const form = { ...draft, base_url, api_key: "test" };
    assert.ok(judgeUpdate(form, saved).api_key === form.api_key);
    assert.deepEqual(judgeUpdate({ ...form, enabled: false }, saved), { enabled: false });
  }
});

test("校验地址与模型，超时允许小数，输出上限必须为整数", () => {
  for (const base_url of [
    "", "ftp://example.test", "/v1", "https:///v1", "https://a b", "http://a:0", "http://a:65536",
    "https://user@example.test", "https://example.test?param", "https://example.test#part",
  ]) assert.match(judgeUpdate({ ...draft, base_url }, saved), /地址/);
  assert.match(judgeUpdate({ ...draft, model: "  " }, saved), /模型/);
  for (const timeout_seconds of ["", "0", "0.5", "11", "NaN"]) {
    assert.match(judgeUpdate({ ...draft, timeout_seconds }, saved), /超时/);
  }
  for (const max_tokens of ["", "255", "256.5", "32769", "NaN"]) {
    assert.match(judgeUpdate({ ...draft, max_tokens }, saved), /输出上限/);
  }
  for (const [timeout_seconds, max_tokens] of [["1", "256"], ["2.75", "1024"], ["10", "32768"]]) {
    const result = judgeUpdate({ ...draft, timeout_seconds, max_tokens }, saved);
    assert.equal(result.timeout_seconds, Number(timeout_seconds));
    assert.equal(result.max_tokens, Number(max_tokens));
  }
});

test("测试连接展示延迟、建议动作，失败时给出异常类型与提示", () => {
  for (const [recommended_action, action] of [["allow", "放行"], ["ask", "确认"], ["deny", "拒绝"]]) {
    const message = judgeTestMessage({ ok: true, latency_ms: 28, verdict: { recommended_action } });
    assert.match(message, /28 毫秒/);
    assert.ok(message.includes(action));
  }
  for (const error of ["TimeoutError", "URLError", "HTTPError", "JSONDecodeError", "JudgeNotConfigured", "OtherError"]) {
    const message = judgeTestMessage({ ok: false, latency_ms: 0, error });
    assert.ok(message.includes(error));
    assert.match(message, /请/);
  }
});
