"""离线回放 0.11.3 回调，只使用标准库。"""

from __future__ import annotations

import importlib.util
import io
import json
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import AsyncMock, Mock, patch

ROOT = Path(__file__).resolve().parents[1]
manifest = tomllib.loads((ROOT / "relay-plugin.toml").read_text())
spec = importlib.util.spec_from_file_location("worker", ROOT / manifest["source"]["artifact"])
worker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(worker)


def stack(*ids: str) -> SimpleNamespace:
    return SimpleNamespace(
        scopes=[
            SimpleNamespace(scope_id=scope, scope_type="custom" if scope == "turn" else "agent")
            for scope in ids
        ]
    )


def turn(kind: str, root: str, **data: Any) -> dict[str, Any]:
    return {
        "kind": "scope",
        "category": "custom",
        "name": kind + "-turn",
        "uuid": "turn",
        "propagation_root_uuid": root,
        "parent_uuid": root,
        "scope_category": "start",
        "metadata": {
            "agent_kind": kind,
            "nemo_relay_scope_role": "turn",
            "session_instance_id": "session",
            "session_id": "native",
            "turn_index": 1,
        },
        "data": {"cwd": "/demo", "prompt": "阅读 README", **data},
    }


class WorkerTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self.ctx = Mock()
        self.snapshot = self.ctx.runtime.current_scope_stack_snapshot = AsyncMock(
            return_value=stack("session", "turn")
        )
        self.post = self.enterContext(patch.object(worker, "_post", return_value={}))
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.plugin = worker.SpecGraphGuard()
        self.plugin.register(self.ctx, {"data_dir": str(self.directory)})
        self.observe = self.ctx.register_subscriber.call_args.args[1]
        self.policy = self.ctx.register_tool_conditional_execution_guardrail.call_args.args[1]

    @property
    def sent(self) -> list[dict[str, Any]]:
        return [call.args[1] for call in self.post.call_args_list]

    def test_manifest_and_validation(self) -> None:
        self.assertEqual(manifest["plugin"]["id"], self.plugin.plugin_id)
        self.assertGreater(manifest["load"]["callback_timeouts"]["default_ms"], worker.HTTP_TIMEOUT * 1000)
        for bad in (None, {"unknown": 1}, {"skip_agent_kinds": "codex"}, {"data_dir": "."}):
            self.assertTrue(self.plugin.validate(bad))
        self.assertFalse(self.plugin.validate({}))

    async def test_decisions_and_mode_change_without_restart(self) -> None:
        for decision, expected in (("deny", "理由"), ("ask", "需要用户确认。理由"), ("allow", None)):
            self.post.return_value = {"decision": decision, "reason": "理由"}
            self.assertEqual(await self.policy("Bash", "pwd"), expected)
        self.post.return_value = None
        self.assertIsNone(await self.policy("Bash", "pwd"))
        settings = self.directory / "settings.json"
        settings.write_text('{"mode":"strict"}')
        self.assertIn("严格模式", await self.policy("Bash", "pwd"))
        settings.write_text('{"mode":"daily"}')
        self.assertIsNone(await self.policy("Bash", "pwd"))

    async def test_skip_only_known_native_kind(self) -> None:
        self.plugin.register(self.ctx, {"skip_agent_kinds": ["claude-code"]})
        policy = self.ctx.register_tool_conditional_execution_guardrail.call_args.args[1]
        observe = self.ctx.register_subscriber.call_args.args[1]
        self.assertIsNone(await policy("Read", {}))
        self.assertEqual(self.sent[0]["session_id"], "session")
        await observe(turn("claude-code", "session"))
        self.assertIsNone(await policy("Read", {}))
        self.assertEqual(len(self.sent), 1)
        self.snapshot.return_value = stack("other", "turn")
        await policy("Read", {})
        self.assertEqual(self.sent[-1]["session_id"], "other")

    async def test_v1_full_read_returns_with_reversed_completion(self) -> None:
        await self.observe(turn("claude-code", "session"))
        read = {
            "category": "tool",
            "name": "Read",
            "parent_uuid": "turn",
            "propagation_root_uuid": "session",
        }
        for path in ("README.md", "other.md"):
            await self.observe({**read, "uuid": path, "scope_category": "start", "data": {"file_path": path}})
        self.assertEqual(len(self.sent), 1)
        # 对应未配置导出和关闭全文导出的两次实测，两者的 data 均保留完整内容。
        for path in ("other.md", "README.md"):
            response = {"filePath": path, "content": "FULL-claude-完毕"}
            await self.observe({**read, "uuid": path, "scope_category": "end", "data": response})
            self.assertEqual(self.sent[-1]["tool_input"], {"file_path": path})
            self.assertEqual(self.sent[-1]["tool_response"], response)

    async def test_v2_v3_codex_cross_turn_session(self) -> None:
        self.snapshot.return_value = stack("session", "task1", "turn")
        args = '{"cmd":"cat README.md"}'
        await self.policy("exec_command", args)
        prompt = turn("codex", "task1", thread_id="threadX", turn_id="turnX")
        await self.observe(prompt)
        tool = {
            "category": "tool",
            "scope_category": "start",
            "uuid": "read",
            "parent_uuid": "turn",
            "propagation_root_uuid": "task1",
            "name": "exec_command",
            "category_profile": {"tool_call_id": "call1"},
            "metadata": {"agent_kind": "codex", "session_id": "native", "turn_id": "1"},
            "data": args,
        }
        await self.observe(tool)
        await self.observe({**tool, "scope_category": "end", "data": "完整返回"})
        await self.observe({**prompt, "scope_category": "end"})
        await self.observe(turn("codex", "task2", thread_id="threadX", turn_id="turnY"))
        self.snapshot.return_value = stack("session", "task2", "turn")
        await self.policy("exec_command", "pwd")
        self.assertEqual(
            [e["hook_event_name"] for e in self.sent],
            ["PreToolUse", "UserPromptSubmit", "PostToolUse", "Stop", "UserPromptSubmit", "PreToolUse"],
        )
        self.assertEqual({e["session_id"] for e in self.sent}, {"session"})
        self.assertEqual({e["_sgdemo_agent"] for e in self.sent}, {"relay"})
        post = self.sent[2]
        self.assertEqual(
            (post["native_session_id"], post["thread_id"], post["turn_id"]), ("native", "threadX", "turnX")
        )
        self.assertEqual(
            (post["tool_input"], post["tool_response"], post["tool_use_id"]), (args, "完整返回", "call1")
        )
        self.assertEqual(self.sent[-1]["turn_id"], "turnY")

    async def test_v4_subagent_identity_only_on_subscriber(self) -> None:
        await self.observe(turn("claude-code", "session"))
        child = {
            "category": "agent",
            "scope_category": "start",
            "uuid": "child",
            "parent_uuid": "turn",
            "propagation_root_uuid": "child",
            "name": "subagent:child1",
            "metadata": {"agent_id": "child1", "agent_type": "Explore", "nemo_relay_scope_role": "subagent"},
        }
        await self.observe(child)
        await self.policy("Bash", "pwd")
        await self.observe(
            {
                "name": "Bash",
                "category": "tool",
                "scope_category": "end",
                "parent_uuid": "child",
                "propagation_root_uuid": "session",
                "data": {"stdout": "/demo"},
            }
        )
        await self.observe({**child, "scope_category": "end", "data": {"last_assistant_message": "完成"}})
        _, start, pre, post, end = self.sent
        self.assertNotIn("agent_id", pre)
        self.assertEqual({e["session_id"] for e in self.sent}, {"session"})
        self.assertEqual({e["agent_id"] for e in [start, post, end]}, {"child1"})
        self.assertEqual(start["agent_type"], "Explore")
        self.assertEqual(end["last_assistant_message"], "完成")


class TransportTest(unittest.TestCase):
    def test_http_response_handling(self) -> None:
        # 直接检查真实请求的编码与地址，网络由内存响应替代。
        with patch.object(worker.urllib.request, "urlopen") as send:
            send.return_value = io.BytesIO(b"")
            self.assertEqual(worker._post("http://localhost/hooks", {"tool_name": "Read"}), {})
            request = send.call_args.args[0]
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(json.loads(request.data)["tool_name"], "Read")
            send.return_value = io.BytesIO(b"invalid")
            self.assertIsNone(worker._post("http://localhost/hooks", {}))
            send.side_effect = OSError
            self.assertIsNone(worker._post("http://localhost/hooks", {}))
