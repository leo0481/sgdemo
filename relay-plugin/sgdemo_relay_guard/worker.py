"""将 Relay 工具判定与异步事件送到同一个 sgdemo 会话。"""

from __future__ import annotations

import asyncio
import json
import os
import urllib.request
from http.client import HTTPException
from pathlib import Path
from typing import TYPE_CHECKING, Any
from uuid import uuid4
from weakref import WeakValueDictionary

if TYPE_CHECKING:
    from nemo_relay_plugin import PluginContext

DEFAULT_URL = "http://127.0.0.1:8790"
HTTP_TIMEOUT = 12
Event = dict[str, Any]


def _post(url: str, event: Event) -> Event | None:
    try:
        request = urllib.request.Request(
            url, data=json.dumps(event).encode(), headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT) as response:
            body = response.read()
        result = json.loads(body) if body.strip() else {}
        return result if isinstance(result, dict) else None
    except (OSError, HTTPException, ValueError):
        return None


def _strict(directory: str | None) -> bool:
    if not directory:
        return False
    try:
        settings = json.loads((Path(directory) / "settings.json").read_text(encoding="utf-8-sig"))
        return isinstance(settings, dict) and settings.get("mode") == "strict"
    except (OSError, ValueError):
        return False


def _remember(cache: dict[str, Any], key: str, value: Any) -> None:
    """限制缺少结束事件时保留的作用域与工具入参。"""
    if key:
        cache.pop(key, None)
        cache[key] = value
        if len(cache) > 4096:
            cache.pop(next(iter(cache)))


class Bridge:
    def __init__(self, ctx: PluginContext, config: Event) -> None:
        self.runtime = ctx.runtime
        self.url = config.get("sgdemo_url", DEFAULT_URL).rstrip("/") + "/hooks"
        self.directory = config.get("data_dir") or os.getenv("SGDEMO_DATA_DIR") or os.getenv("SGDEMO_RUNS")
        self.skip = set(config.get("skip_agent_kinds", []))
        self.scopes: dict[str, Event] = {}
        self.tools: dict[str, Any] = {}
        self.locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()

    async def _send(self, context: Event, hook: str, **fields: Any) -> Event | None:
        # 对同一会话按回调到达顺序发送。其他会话仍可独立执行策略判定。
        event = {**context, "_sgdemo_agent": "relay", "hook_event_name": hook, **fields}
        async with self.locks.setdefault(context["session_id"], asyncio.Lock()):
            return await asyncio.to_thread(_post, self.url, event)

    async def policy(self, name: str, args: Any) -> str | None:
        snapshot = await self.runtime.current_scope_stack_snapshot()
        scopes = snapshot.scopes if snapshot else []
        # 工具回调可能先到。栈底 AGENT 标识整个会话，Codex 在其上另有 task。
        root = next((s.scope_id for s in scopes if s.scope_type == "agent"), None)
        if not root:
            root = scopes[0].scope_id if scopes else str(uuid4())
        context = self.scopes.get(root, {"session_id": root})
        if context.get("agent_kind") in self.skip:
            return None
        # 0.11.3 中子代理与主代理在此处的栈相同，按主代理进行判定。
        response = await self._send(context, "PreToolUse", tool_name=name, tool_input=args)
        if response is None:
            if _strict(self.directory):
                return "sgdemo 无法连接监控服务。严格模式已拒绝本次操作，请启动监控后重试。"
            return None
        decision = response.get("decision")
        reason = str(response.get("reason") or "")
        if decision == "deny":
            return reason or "sgdemo 策略判定拒绝本次操作。"
        if decision == "ask":
            return "需要用户确认" + ("。" + reason if reason else "")
        return None

    async def observe(self, event: Event) -> None:
        meta = event.get("metadata") or {}
        role = meta.get("nemo_relay_scope_role")
        name = event.get("name", "")
        phase = event.get("scope_category")
        is_tool = event.get("category") == "tool"
        is_session = event.get("kind") == "mark" and name == "session.start"
        if not (is_tool or role in ("task", "turn", "subagent") or is_session):
            return
        scope = event.get("uuid", "")
        parent = event.get("parent_uuid")
        propagation = event.get("propagation_root_uuid")
        # Claude 子代理有独立的传播根，Codex 的传播根随 task 更换。
        inherited = self.scopes.get(parent) or self.scopes.get(propagation) or {}
        root = meta.get("session_instance_id") or inherited.get("session_id") or propagation
        if not root:
            return
        context = {**self.scopes.get(root, {}), **inherited, "session_id": root}
        if kind := meta.get("agent_kind"):
            context["agent_kind"] = kind
        if native := meta.get("session_id"):
            context["native_session_id"] = native
        if is_session or role == "task":
            _remember(self.scopes, root, context)
            _remember(self.scopes, propagation, context)
            return
        if phase not in ("start", "end"):
            return
        data = event.get("data")
        fields = data if isinstance(data, dict) else {}
        start = phase == "start"
        if role == "turn":
            for key in ("cwd", "thread_id"):
                if fields.get(key):
                    context[key] = fields[key]
            context["turn_id"] = fields.get("turn_id") or meta.get("turn_index") or scope
            _remember(self.scopes, root, context)
            _remember(self.scopes, propagation, context)
            _remember(self.scopes, scope, context)
        elif is_tool:
            if root not in self.scopes and context.get("agent_kind"):
                _remember(self.scopes, root, {"session_id": root, "agent_kind": context["agent_kind"]})
            if meta.get("turn_id"):
                context.setdefault("turn_id", meta["turn_id"])
        if context.get("agent_kind") in self.skip:
            return
        if role == "turn":
            if start:
                await self._send(
                    context,
                    "UserPromptSubmit",
                    prompt=fields.get("prompt", ""),
                    transcript_path=fields.get("transcript_path", ""),
                )
            else:
                await self._send(context, "Stop")
        elif role == "subagent":
            agent = meta.get("agent_id") or fields.get("agent_id") or name.removeprefix("subagent:")
            context["agent_id"] = agent
            if start:
                _remember(self.scopes, scope, context)
                await self._send(
                    context,
                    "SubagentStart",
                    agent_type=meta.get("agent_type") or fields.get("agent_type", ""),
                )
            else:
                await self._send(
                    context, "SubagentStop", last_assistant_message=fields.get("last_assistant_message", "")
                )
        elif is_tool:
            if start:
                _remember(self.tools, scope, data)
                return
            if agent := meta.get("tool_correlation_subagent_id") or meta.get("agent_id"):
                context["agent_id"] = agent
            await self._send(
                context,
                "PostToolUse",
                tool_name=name,
                tool_input=self.tools.pop(scope, {}),
                tool_response=data,
                tool_use_id=(event.get("category_profile") or {}).get("tool_call_id"),
            )


class SpecGraphGuard:
    """Relay 的 worker 注册接口。"""

    plugin_id = "sgdemo.specgraph_guard"
    allows_multiple_components = False

    def validate(self, config: Any) -> list[Event]:
        if not isinstance(config, dict):
            return [{"level": "error", "code": "invalid_config", "message": "监控配置应为对象。"}]
        invalid = config.keys() - {"sgdemo_url", "data_dir", "skip_agent_kinds"}
        url = config.get("sgdemo_url", DEFAULT_URL)
        if not isinstance(url, str) or not url.startswith(("http://", "https://")):
            invalid.add("sgdemo_url")
        if "data_dir" in config and (
            not isinstance(config["data_dir"], str) or not Path(config["data_dir"]).is_absolute()
        ):
            invalid.add("data_dir")
        skip = config.get("skip_agent_kinds", [])
        if not isinstance(skip, list) or not all(isinstance(k, str) and k for k in skip):
            invalid.add("skip_agent_kinds")
        return [
            {"level": "error", "code": "invalid_field", "field": key, "message": f"监控配置 {key} 无效。"}
            for key in sorted(invalid)
        ]

    def register(self, ctx: PluginContext, config: Event) -> None:
        if errors := self.validate(config):
            raise ValueError(errors[0]["message"])
        bridge = Bridge(ctx, config)
        ctx.register_subscriber("sgdemo_events", bridge.observe)
        ctx.register_tool_conditional_execution_guardrail("sgdemo_policy", bridge.policy, priority=10)


async def main() -> None:
    from nemo_relay_plugin import serve_plugin

    await serve_plugin(SpecGraphGuard())


if __name__ == "__main__":
    asyncio.run(main())
