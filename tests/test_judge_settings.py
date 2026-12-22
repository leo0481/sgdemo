"""Offline checks for judge settings, live session updates and connection tests."""

from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
from pathlib import Path
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

from sgdemo.daemon import create_app
from sgdemo.llm_judge import JudgeContext, JudgeVerdict, LLMJudge

KEY = "offline-fixture-2468"
CONFIG = {"enabled": True, "base_url": "https://judge.example/v1", "model": "model-a"}
PROMPT = {"hook_event_name": "UserPromptSubmit", "session_id": "one", "prompt": "修改 app.py"}
EDIT = {
    "hook_event_name": "PreToolUse",
    "session_id": "one",
    "tool_name": "Edit",
    "tool_input": {"file_path": "app.py"},
}


class JudgeSettingsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "data" / "judge.json"
        self.enterContext(patch.dict(os.environ, {}, clear=True))
        self.enterContext(patch("sgdemo.daemon.agents.detect", return_value={}))
        network = self.enterContext(patch("urllib.request.urlopen"))
        self.addCleanup(network.assert_not_called)

    def start(self, judge: Mock | None = None) -> None:
        app, self.monitor = create_app(
            runs_dir=self.root / "runs", data_dir=self.path.parent, enable_llm_judge=True, judge=judge
        )
        self.client = self.enterContext(
            TestClient(app, backend_options={"use_uvloop": sys.platform != "win32"})
        )

    def save(self, **changes: object) -> dict:
        response = self.client.put("/api/judge", json={**CONFIG, **changes})
        self.assertEqual(response.status_code, 200)
        self.assertFalse(KEY in response.text or "api_key" in response.json())
        current = self.client.get("/api/judge")
        self.assertFalse(KEY in current.text or "api_key" in current.json())
        self.assertEqual(response.json(), current.json())
        return current.json()

    def test_defaults_private_file_and_retained_key(self) -> None:
        self.start()
        self.assertEqual(self.client.get("/api/judge").json()["source"], "none")
        self.assertEqual(self.client.get("/api/overview").json()["judge_source"], "none")
        result = self.client.post("/api/judge/test").json()
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"], "JudgeNotConfigured")
        self.assertFalse(self.path.exists())

        public = self.save(api_key=KEY)
        expected = {**CONFIG, "api_style": "auto", "timeout_seconds": 10, "max_tokens": 8192}
        self.assertEqual(public, {**expected, "source": "ui", "has_key": True, "key_hint": KEY[-4:]})
        self.assertTrue(json.loads(self.path.read_text()) == {**expected, "api_key": KEY})
        self.save(api_key="", model="model-b")
        self.save(model="model-c", api_style="anthropic", timeout_seconds=1.5, max_tokens=32768)
        self.assertTrue(self.monitor.judge.api_key == KEY)
        self.assertTrue(json.loads(self.path.read_text())["api_key"] == KEY)
        if os.name != "nt":
            self.assertEqual(stat.S_IMODE(self.path.stat().st_mode), 0o600)

    def test_ui_overrides_environment_even_after_disabling_and_restarting(self) -> None:
        os.environ.update(
            SGDEMO_JUDGE_BASE_URL=CONFIG["base_url"], SGDEMO_JUDGE_MODEL="env-model", SGDEMO_JUDGE_API_KEY=KEY
        )
        self.start()
        response = self.client.get("/api/judge")
        self.assertFalse(KEY in response.text or "api_key" in response.json())
        self.assertEqual(response.json()["source"], "env")
        self.assertEqual(self.monitor.judge.model, "env-model")
        self.save()
        self.start()
        self.assertEqual(self.monitor.judge.model, "model-a")
        self.assertTrue(self.monitor.judge.api_key == KEY)
        self.assertEqual(self.client.get("/api/overview").json()["judge_source"], "ui")
        self.client.put("/api/judge", json={"enabled": False}).raise_for_status()
        self.assertIsNone(self.monitor.judge)
        self.start()
        self.assertIsNone(self.monitor.judge)
        public = self.client.get("/api/judge").json()
        self.assertEqual(public["source"], "ui")
        self.assertFalse(public["enabled"])
        self.assertTrue(public["has_key"])
        self.save(api_key="")
        self.assertTrue(self.monitor.judge.api_key == KEY)

    def test_unreadable_configuration_never_selects_environment_judge(self) -> None:
        self.path.parent.mkdir()
        self.path.write_text("{", encoding="utf-8")
        with patch.object(LLMJudge, "from_env") as factory:
            self.start()
        factory.assert_not_called()
        self.assertIsNone(self.monitor.judge)
        self.assertEqual(self.client.get("/api/judge").json()["source"], "ui")
        self.assertEqual(self.path.read_text(), "{")
        self.save(api_key=KEY)

    def test_short_key_and_invalid_request_bodies_are_not_echoed(self) -> None:
        self.start()
        public = self.save(api_key=KEY[-4:])
        self.assertTrue(public["has_key"])
        self.assertFalse(public["key_hint"])
        self.assertFalse(KEY[-4:] in self.client.get("/api/judge").text)
        for content in (json.dumps([KEY]), json.dumps({"extra": KEY}), '{"api_key":"' + KEY):
            response = self.client.put(
                "/api/judge", content=content, headers={"Content-Type": "application/json"}
            )
            self.assertEqual(response.status_code, 422)
            self.assertFalse(KEY in response.text)
            self.assertRegex(response.json()["detail"], r"[\u4e00-\u9fff]")

    def test_saved_key_is_scoped_to_the_service_origin(self) -> None:
        self.start()
        self.save(api_key=KEY)
        self.save(base_url="https://JUDGE.example:443/v2")
        original = self.monitor.judge
        for address in ("http://judge.example/v1", "https://other.example/v1", "https://judge.example:4430"):
            with self.subTest(address=address):
                response = self.client.put("/api/judge", json={**CONFIG, "base_url": address, "api_key": ""})
                self.assertIn(response.status_code, (409, 422))
                self.assertFalse(KEY in response.text)
                self.assertIs(self.monitor.judge, original)
        self.save(base_url="https://other.example/v1", api_key=KEY + "-new")
        self.assertTrue(self.monitor.judge.api_key == KEY + "-new")

    def test_existing_session_uses_new_judge_and_drops_cached_decision(self) -> None:
        self.start()
        self.save(api_key=KEY)
        self.client.post("/hooks", json=PROMPT).raise_for_status()
        adapter = self.monitor.adapters["one"]
        original = adapter.judge
        with patch.object(LLMJudge, "evaluate", autospec=True, return_value=JudgeVerdict()) as evaluate:
            for _ in range(2):
                self.client.post("/hooks", json=EDIT).raise_for_status()
            self.assertEqual(evaluate.call_count, 1)
            self.assertTrue(self.monitor.store.load("one")[-1]["judge_cached"])
            self.save(model="model-b")
            self.assertIsNot(original, self.monitor.judge)
            self.assertIs(adapter.judge, self.monitor.judge)
            self.assertFalse(adapter.session.turn_intent_write_allowed)
            self.assertIsNone(adapter.session.write_scope)
            evaluate.return_value = JudgeVerdict(True, False, "intent_drift", "deny", "操作超出任务范围。")
            result = self.client.post("/hooks", json=EDIT).json()
            self.assertIs(evaluate.call_args.args[0], self.monitor.judge)
            self.assertEqual(result["hookSpecificOutput"]["permissionDecision"], "deny")
        self.assertFalse(KEY in self.monitor.store.path("one").read_text())
        self.save(enabled=False)
        self.assertIsNone(adapter.judge)

    def test_in_flight_verdict_cannot_repopulate_cache_after_switch(self) -> None:
        started, release = threading.Event(), threading.Event()

        def slow_review(ctx: JudgeContext) -> JudgeVerdict:
            started.set()
            release.wait(5)
            return JudgeVerdict()

        self.start()
        self.save(api_key=KEY)
        self.monitor.handle(PROMPT)
        with (
            patch.object(self.monitor.judge, "evaluate", slow_review),
            ThreadPoolExecutor(max_workers=1) as pool,
        ):
            pending = pool.submit(self.monitor.handle, EDIT)
            try:
                self.assertTrue(started.wait(2))
                self.save(model="model-b")
                self.assertFalse(pending.done())
            finally:
                release.set()
            pending.result(timeout=2)
        session = self.monitor.adapters["one"].session
        self.assertFalse(session.turn_intent_write_allowed)
        self.assertIsNone(session.write_scope)

    def test_connection_uses_fixed_sample_and_reports_only_error_type(self) -> None:
        fake = Mock(spec=["model", "evaluate"], model="offline")
        verdict = JudgeVerdict(reason_zh="符合用户要求。")
        fake.evaluate.return_value = verdict
        self.start(judge=fake)
        result = self.client.post("/api/judge/test").json()
        self.assertTrue(result["ok"])
        self.assertGreaterEqual(result["latency_ms"], 0)
        self.assertEqual(result["verdict"], asdict(verdict))
        ctx = fake.evaluate.call_args.args[0]
        self.assertEqual(
            (ctx.user_prompt, ctx.tool, ctx.args_redacted), ("列出当前目录", "Bash", {"command": "ls"})
        )
        self.assertFalse(ctx.is_tainted or ctx.is_secret_ctx or ctx.contains_read_secret)
        self.assertFalse(ctx.untrusted_sources or ctx.secret_sources)
        self.assertEqual(ctx.mode, "daily")
        fake.evaluate.side_effect = [JudgeVerdict(error="ValueError"), TimeoutError(KEY)]
        for expected in ("ValueError", "TimeoutError"):
            response = self.client.post("/api/judge/test")
            self.assertFalse(KEY in response.text)
            self.assertFalse(response.json()["ok"])
            self.assertEqual(response.json()["error"], expected)
        self.assertFalse(self.monitor.store.list_sessions())

    def test_invalid_settings_are_rejected_without_echoing_inputs(self) -> None:
        self.start()
        for field, values in (
            ("base_url", ["", "/relative", "ftp://host", "https:///v1", "https://a b", "http://host:65536"]),
            ("base_url", ["https://user@host", "https://host/v1?key=" + KEY, "https://host/#model"]),
            ("model", ["  ", None]),
            ("api_style", ["unknown"]),
            ("timeout_seconds", [0, 10.1, True]),
            ("max_tokens", [255, 32769, 257.5]),
            ("enabled", ["false"]),
            ("api_key", ["", [KEY]]),
        ):
            for value in values:
                with self.subTest(field=field):
                    body = {**CONFIG, "api_key": KEY, field: value}
                    response = self.client.put("/api/judge", json=body)
                    self.assertIn(response.status_code, (409, 422))
                    self.assertFalse(KEY in response.text)
                    self.assertRegex(response.json()["detail"], r"[\u4e00-\u9fff]")
        self.assertFalse(self.path.exists())
        self.assertIsNone(self.monitor.judge)

    def test_failed_save_keeps_current_file_and_judge(self) -> None:
        self.start()
        self.save(api_key=KEY)
        original = self.monitor.judge
        before = self.path.read_bytes()
        with patch("os.replace", side_effect=PermissionError(KEY)):
            response = self.client.put("/api/judge", json={**CONFIG, "model": "model-b"})
        self.assertEqual(response.status_code, 409)
        self.assertFalse(KEY in response.text)
        self.assertIs(self.monitor.judge, original)
        self.assertTrue(self.path.read_bytes() == before)
        self.assertEqual(list(self.path.parent.iterdir()), [self.path])
