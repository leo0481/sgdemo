/* Run with Node 24: node --test ui/src/monitor.test.mjs */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { actionTitle, buildWalkthrough } from "./walkthrough.ts";
import { blockSummary, initialMonitor, monitorReducer, StreamCursor, turnEnded } from "./monitor.ts";
import { decisionText, labelText } from "./types.ts";

function event(seq, fields = {}) {
  return { seq, stream_seq: seq, session: "one", agent: "main", source: "codex", hook: "PreToolUse",
    tool: "Read", args: { file_path: "a.md" }, ...fields };
}

function assertClock(events) {
  const { steps, stepAtEvent } = buildWalkthrough(events);
  assert.equal(stepAtEvent.length, events.length);
  steps.forEach((step, i) => {
    assert.equal(stepAtEvent[step.eventIndex], i);
    if (i) assert.ok(step.eventIndex > steps[i - 1].eventIndex);
  });
  for (let i = 1; i < stepAtEvent.length; i++) assert.ok(stepAtEvent[i] >= stepAtEvent[i - 1]);
  return steps;
}

for (const field of ["call_id", "tool_use_id", "call_idx"]) {
  test(`并发同参操作倒序返回，按 ${field} 配对，回放不会倒退`, () => {
    const inputs = [
      event(1, { [field]: 0, decision: "pass" }),
      event(2, { [field]: 1, decision: "allow" }),
      event(3, { [field]: 1, args: {}, hook: "PostToolUseFailure" }),
      event(4, { [field]: 0, args: {}, hook: "PostToolUse" }),
    ];
    for (let n = 1; n <= inputs.length; n++) assertClock(inputs.slice(0, n));
    const steps = assertClock(inputs);
    assert.deepEqual(steps.map(s => s.resultIndex), [3, 2]);
    assert.equal(steps[1].status, "执行失败");
    assert.match(steps[0].check, /原助手/);
    assert.doesNotMatch(steps[0].check, /放行/);
    assert.match(steps[1].check, /放行/);
    assert.equal(steps[0].source, "Codex CLI");
  });
}

test("调用编号优先，协作助手之间不会串联", () => {
  const steps = assertClock([
    event(1, { call_id: "A", tool_use_id: "same", agent: "helper" }),
    event(2, { call_id: "A", tool_use_id: "same" }),
    event(3, { call_id: "B", tool_use_id: "same" }),
    event(4, { call_id: "A", tool_use_id: "same", hook: "PostToolUse" }),
    event(5, { call_id: "A", tool_use_id: "same", agent: "helper", hook: "PostToolUse" }),
  ]);
  assert.deepEqual(steps.map(s => s.resultIndex), [4, 3, undefined]);
});

test("旧演示无编号时也能按参数配对，回放保持时间顺序", () => {
  for (const name of ["benign", "injected"]) {
    const path = new URL(`../../sgdemo/showcase/${name}.jsonl`, import.meta.url);
    const events = readFileSync(path, "utf8").trim().split("\n").map(line => JSON.parse(line));
    const steps = assertClock(events);
    assert.ok(steps.some(step => step.resultIndex !== undefined));
    assert.equal(steps.filter(s => s.status === "已拦截").length, events.filter(e => e.decision === "deny").length);
  }
});

test("拦截操作、中文原因、来源、建议与判定语义", () => {
  const block = event(1, { source: "codebuddy", decision: "deny", args: { file_path: "/tmp/a/.env" },
    title_zh: "已阻止", reason_zh: "读取未经授权", suggestion_zh: "跳过这一步" });
  const [step] = assertClock([block]);
  assert.equal(step.title, "尝试读取敏感文件 .env");
  assert.equal(step.source, "WorkBuddy / CodeBuddy");
  assert.equal(step.check, block.reason_zh);
  assert.equal(step.verdict, block.title_zh);
  assert.equal(step.suggestion, block.suggestion_zh);
  assert.equal(actionTitle({ ...block, tool: "Bash", script: "scripts/sync-env.sh" }), "尝试运行脚本 scripts/sync-env.sh");
  assert.equal(actionTitle({ ...block, tool: "Bash", args: { command: "bash ./sync-env.sh" } }), "尝试运行脚本 sync-env.sh");
  assert.doesNotMatch(decisionText("pass"), /放行/);
  assert.equal(labelText("PUBLIC/TRUSTED"), "来源可信");
  assert.equal(labelText("PUBLIC/UNTRUSTED"), "外部参考资料");
  assert.equal(labelText("SECRET/UNTRUSTED"), "敏感信息");
});

test("高危操作的确认请求展示裁判原因，回放可配对且不计入拦截", () => {
  const ask = event(1, { decision: "ask", kind: "ask", rule: "high_risk_operation", tool_use_id: "r",
    args: { file_path: ".env", redacted: true }, reason_zh: "配置文件可能含有密钥。" });
  const [step] = assertClock([ask]);
  assert.equal(step.status, "已请求用户确认");
  assert.equal(step.check, ask.reason_zh);
  const state = monitorReducer(initialMonitor(), { type: "event", event: ask });
  assert.equal(blockSummary(state).count, 0);
  const outcome = event(2, { hook: "PostToolUse", tool_use_id: "r", kind: "secret" });
  assert.equal(assertClock([ask, outcome])[0].resultIndex, 1);
  const deny = event(3, { tool: "Edit", decision: "deny", rule: "intent_mismatch", reason_zh: "只要求阅读。" });
  assert.equal(assertClock([deny])[0].check, deny.reason_zh);
});

test("前一会话未结束时也跟随新任务，历史请求与重连重复帧不覆盖新拦截", () => {
  const prompt = event(1, { hook: "UserPromptSubmit" });
  const next = event(1, { session: "two", source: "cursor", stream_seq: 2, hook: "UserPromptSubmit" });
  const deny = event(2, { session: "two", stream_seq: 3, decision: "deny" });
  let state = initialMonitor();
  const receive = item => { state = monitorReducer(state, { type: "event", event: item }); };
  [prompt, next, deny, deny].forEach(receive);
  assert.equal(state.id, "two");
  state = monitorReducer(state, { type: "snapshot", id: "one", events: [prompt] });
  state = monitorReducer(state, { type: "snapshot", id: "two", events: [next] });
  receive(event(3, { session: "two", stream_seq: 4, decision: "pass" }));
  receive(event(4, { session: "two", stream_seq: 5, hook: "Stop" }));
  assert.deepEqual(state.events.map(item => item.seq), [1, 2, 3, 4]);
  assert.deepEqual(blockSummary(state), { last: deny, count: 1, collapsed: false });
  state = monitorReducer(state, { type: "seek", seq: 1 });
  receive(event(2, { hook: "UserPromptSubmit", stream_seq: 6 }));
  assert.equal(state.id, "two");
  assert.equal(blockSummary(state).last, deny);
  state = monitorReducer(state, { type: "collapse", through: deny.seq });
  receive(event(5, { session: "two", stream_seq: 7, hook: "Stop" }));
  assert.ok(blockSummary(state).collapsed);
  receive({ ...deny, seq: 6, stream_seq: 8 });
  assert.equal(blockSummary(state).collapsed, false);
  assert.equal(blockSummary(state).count, 2);
  assert.equal(state.cursor, 1);
});

test("断线按全局序号续接，首帧前断开也不会把旧任务当成新任务", () => {
  const cursor = new StreamCursor();
  assert.equal(cursor.url(), "/api/stream");
  cursor.hello(100);
  assert.equal(cursor.url(), "/api/stream?after_seq=0");
  cursor.hello(104);
  assert.equal(cursor.accept(event(8, { t: 95, stream_seq: 14 }), "14"), false);
  const live = event(1, { t: 101, session: "two", stream_seq: 15 });
  assert.equal(cursor.accept(live, "15"), true);
  assert.equal(cursor.url(), "/api/stream?after_seq=15");
  assert.equal(cursor.accept(live, "15"), false);
  assert.equal(cursor.accept(event(1, { t: 105, session: "three", stream_seq: undefined }), "16"), true);
  assert.equal(cursor.url(), "/api/stream?after_seq=16");
});

test("已结束会话从第一步回放，最近拦截入口能精确打开指定步骤", () => {
  const events = [event(1), event(2, { decision: "deny" }), event(3, { hook: "Stop" })];
  let state = monitorReducer(initialMonitor(), { type: "open", id: "one" });
  state = monitorReducer(state, { type: "snapshot", id: "one", events });
  assert.equal(state.cursor, 1);
  assert.equal(blockSummary(state).last.seq, 2);
  state = monitorReducer(state, { type: "open", id: "one", seq: 2 });
  assert.equal(state.cursor, 2);
  state = monitorReducer(state, { type: "open", id: "two" });
  assert.equal(blockSummary(state).last, undefined);
});

test("结束之后才到的协作助手报告不会让本轮重新变成进行中", () => {
  const events = [
    event(1, { hook: "UserPromptSubmit", tool: undefined, args: {} }),
    event(2),
    event(3, { hook: "Stop", tool: undefined, args: {} }),
    event(4, { hook: "SubagentStop", tool: undefined, args: {} }),
  ];
  assert.equal(turnEnded(events), true);
  assert.equal(turnEnded(events.slice(0, 2)), false);
  assert.equal(turnEnded([...events, event(5, { hook: "UserPromptSubmit", tool: undefined, args: {} })]), false);
  const state = monitorReducer(
    monitorReducer(initialMonitor(), { type: "open", id: "one" }),
    { type: "snapshot", id: "one", events },
  );
  assert.equal(state.cursor, 1, "迟到的报告之后打开，仍从第一步回放");
});
