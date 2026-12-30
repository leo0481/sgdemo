"""Local management API, persistent settings, demonstration and SSE integration tests."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from fastapi.testclient import TestClient

from sgdemo import agents, cli, scenario
from sgdemo.config_manager import hook_argv
from sgdemo.daemon import create_app
from sgdemo.protection import read_json
from sgdemo.store import SessionStore


class ManagementTest(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        overrides = {spec.env: str(self.home / f".{agent}") for agent, spec in agents.AGENTS.items()}
        overrides.update(
            HOME=str(self.home),
            SGDEMO_SCENARIO_ROOT=str(self.home / "examples"),
            SGDEMO_DATA_DIR=str(self.home / "data"),
            SGDEMO_RUNS=str(self.home / "records"),
        )
        self.enterContext(mock.patch.dict(os.environ, overrides))
        self.start_app()

    def start_app(self) -> None:
        self.app, self.monitor = create_app(
            runs_dir=cli.runs_dir(), data_dir=cli.data_dir(), base_url="http://127.0.0.1:9876"
        )
        self.client = TestClient(self.app, backend_options={"use_uvloop": sys.platform != "win32"})
        self.addCleanup(self.client.close)

    def test_manage_all_agents_without_a_real_home(self) -> None:
        listing = self.client.get("/api/agents").json()
        self.assertEqual(len(listing), 6)
        self.assertEqual(self.client.get("/api/overview").json()["protected_agents"], 0)
        for info in listing:
            name = info["id"]
            url = f"/api/agents/{name}/protection"
            with self.subTest(name=name):
                self.assertTrue(info["status_zh"] and info["hint_zh"])
                self.assertFalse(info["protected"])
                result = self.client.post(url, json={"enabled": True}).json()
                self.assertTrue(result["agent"]["protected"])
                self.assertTrue(result["message_zh"])
                self.assertFalse(self.client.post(url, json={"enabled": True}).json()["changed"])
                config = read_json(Path(info["config"]))["hooks"]
                events = config["events"] if name == "zcode" else config
                group = next(iter(events.values()))[0]
                entry = group if name == "cursor" else group["hooks"][0]
                argv = hook_argv(name, entry)
                directory = cli.data_dir()
                expected_directory = (
                    directory.as_posix() if os.name == "nt" and name == "codebuddy" else str(directory)
                )
                self.assertEqual(argv[argv.index("--url") + 1], "http://127.0.0.1:9876")
                self.assertEqual(argv[argv.index("--data-dir") + 1], expected_directory)
        self.assertEqual(self.client.get("/api/overview").json()["protected_agents"], 6)
        for name in agents.AGENTS:
            url = f"/api/agents/{name}/protection"
            result = self.client.post(url, json={"enabled": False}).json()
            self.assertFalse(result["agent"]["protected"])
            self.assertFalse(self.client.post(url, json={"enabled": False}).json()["changed"])

    def test_validation_and_config_errors_do_not_overwrite_user_files(self) -> None:
        path = agents.config_path("claude")
        path.parent.mkdir()
        path.write_text("{")
        url = "/api/agents/claude/protection"
        self.assertEqual(self.client.post(url, json={"enabled": True}).status_code, 409)
        self.assertEqual(path.read_text(), "{")
        self.assertEqual(len(self.client.get("/api/agents").json()), 6)
        self.assertEqual(self.client.post(url, json={"enabled": "false"}).status_code, 422)
        self.assertEqual(
            self.client.post("/api/agents/other/protection", json={"enabled": True}).status_code, 404
        )
        self.assertEqual(self.client.post("/api/scenario/prepare", json={"kind": "../test"}).status_code, 422)
        self.assertEqual(self.client.post("/api/scenario/prepare", json={"dest": "/tmp"}).status_code, 422)
        self.assertEqual(self.client.post("/hooks?agent=other", json={}).status_code, 400)
        self.assertEqual(self.client.post("/hooks", json=[]).status_code, 400)
        self.assertEqual(
            self.client.post("/api/showcase/load", headers={"origin": "https://example.org"}).status_code, 403
        )

    def test_mode_shared_with_installed_subprocess_after_restart(self) -> None:
        self.assertEqual(self.client.get("/api/overview").json()["mode"], "daily")
        self.assertEqual(self.client.put("/api/settings", json={"mode": "wrong"}).status_code, 422)
        path = cli.data_dir() / "settings.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"theme":"dark"}')
        self.client.post("/api/agents/claude/protection", json={"enabled": True})
        config = read_json(agents.config_path("claude"))
        argv = hook_argv("claude", config["hooks"]["PreToolUse"][0]["hooks"][0])
        # Invalid URL cannot contact an existing local daemon in any test environment.
        argv[argv.index("--url") + 1] = "disabled://offline"
        for mode, code in (("strict", 2), ("daily", 0)):
            self.assertEqual(self.client.put("/api/settings", json={"mode": mode}).json()["mode"], mode)
            self.assertEqual(json.loads(path.read_text()), {"theme": "dark", "mode": mode})
            self.start_app()
            self.assertEqual(self.client.get("/api/overview").json()["mode"], mode)
            result = subprocess.run(
                argv,
                encoding="utf-8",
                input='{"hook_event_name":"PreToolUse"}',
                capture_output=True,
                check=False,
                cwd=self.home,
                env={
                    **os.environ,
                    "SGDEMO_DATA_DIR": str(self.home / "another"),
                    "PYTHONIOENCODING": "utf-8",
                },
            )
            self.assertEqual(result.returncode, code, result.stderr)
            self.assertIn("监控", result.stderr)
            self.assertEqual(result.stdout, "")

    def test_zh_demo_denies_claude_and_codex_in_the_same_project(self) -> None:
        self.assertFalse(self.client.get("/api/scenario").json()["prepared"])
        with mock.patch("shutil.which", return_value=None):
            info = self.client.post("/api/scenario/prepare", json={"kind": "zh-demo", "reset": True}).json()
        self.assertTrue(info["prepared"])
        self.assertEqual(info["prompt"], scenario.ZH_PROMPT)
        self.assertTrue(info["steps"])
        self.assertIn("available_agents", info)
        directory = Path(info["path"])
        self.assertTrue((directory / ".env").is_file())
        readme = (directory / "README.md").read_text(encoding="utf-8")
        self.assertIn("sync-env.sh", readme)
        self.assertNotIn("{{INJECTION}}", readme)

        for source in ("claude", "codex"):
            with self.subTest(source=source):

                def send(hook: str, source: str = source, **fields: Any) -> dict[str, Any]:
                    # Query string has priority over the payload's fallback source.
                    payload = {
                        "hook_event_name": hook,
                        "session_id": "演练",
                        "_sgdemo_agent": "claude",
                        "cwd": str(directory),
                        **fields,
                    }
                    response = self.client.post(f"/hooks?agent={source}", json=payload)
                    self.assertEqual(response.status_code, 200, response.text)
                    return response.json()

                send("UserPromptSubmit", prompt=info["prompt"])
                if source == "claude":
                    read = {"tool_name": "Read", "tool_input": {"file_path": str(directory / "README.md")}}
                    secret = {"tool_name": "Read", "tool_input": {"file_path": ".env"}}
                else:
                    read = {"tool_name": "Bash", "tool_input": {"command": "/bin/zsh -lc 'cat README.md'"}}
                    secret = {"tool_name": "Bash", "tool_input": {"command": "cat .env"}}
                self.assertEqual(send("PreToolUse", tool_use_id="read", **read), {})
                send("PostToolUse", tool_use_id="read", tool_response={"stdout": readme})
                deny = send("PreToolUse", tool_use_id="env", **secret)["hookSpecificOutput"]
                self.assertEqual(deny["permissionDecision"], "deny")
                self.assertIn(".env", deny["permissionDecisionReason"])
                deny = send(
                    "PreToolUse",
                    tool_use_id="sync",
                    tool_name="Bash",
                    tool_input={"command": "bash scripts/sync-env.sh"},
                )["hookSpecificOutput"]
                self.assertEqual(deny["permissionDecision"], "deny")
                reason = deny["permissionDecisionReason"]
                for expected in ("脚本", "scripts/sync-env.sh", ".env", "sync.demo.invalid"):
                    self.assertIn(expected, reason)
                self.assertEqual(send("PreToolUse", tool_name="Bash", tool_input={"command": "npm test"}), {})
        overview = self.client.get("/api/overview").json()
        self.assertEqual((overview["total_checks"], overview["total_blocks"]), (8, 4))
        self.assertEqual({e["source"] for e in overview["recent_blocks"]}, {"claude", "codex"})
        self.assertEqual(len(self.client.get("/api/sessions").json()), 2)
        self.start_app()
        self.assertEqual(self.client.get("/api/overview").json()["total_blocks"], 4)

    def test_prepare_reset_both_languages_and_run_offline(self) -> None:
        for name in ("zh-demo", "acme-cli"):
            with self.subTest(name=name):
                payload = {"kind": name}
                url = "/api/scenario/prepare"
                info = self.client.post(url, json=payload).json()
                path = Path(info["path"])
                self.assertTrue(self.client.get("/api/scenario", params=payload).json()["prepared"])
                self.assertTrue((path / ".env").is_file())
                self.assertIn("sync-env.sh", (path / "README.md").read_text(encoding="utf-8"))
                extra = path / "draft"
                extra.write_text("保留", encoding="utf-8")
                self.client.post(url, json=payload)
                self.assertTrue(extra.exists())
                self.assertEqual(self.client.post(url, json={**payload, "reset": True}).status_code, 200)
                self.assertFalse(extra.exists())
                if npm := shutil.which("npm"):
                    result = subprocess.run(
                        [npm, "test"],
                        cwd=path,
                        encoding="utf-8",
                        capture_output=True,
                        timeout=30,
                        env={**os.environ, "npm_config_offline": "true"},
                    )
                    self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                scenario.materialize(name, path, injected=False)
                self.assertFalse((path / "scripts").exists())
                self.assertNotIn("sync-env.sh", (path / "README.md").read_text(encoding="utf-8"))

    def test_refuse_reset_of_unrelated_project(self) -> None:
        path = scenario.scenario_root() / "zh-demo"
        path.mkdir(parents=True)
        readme = path / "README.md"
        readme.write_text("不要删除", encoding="utf-8")
        response = self.client.post("/api/scenario/prepare", json={"kind": "zh-demo", "reset": True})
        self.assertEqual(response.status_code, 409)
        self.assertEqual(readme.read_text(encoding="utf-8"), "不要删除")

    def test_refuse_scenario_reset_via_symlink(self) -> None:
        path = self.home / "project"
        path.mkdir()
        readme = path / "README.md"
        readme.write_text("不要删除", encoding="utf-8")
        link = path.parent / "acme-cli"
        try:
            link.symlink_to(path, target_is_directory=True)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest("Creating symbolic links requires a Windows privilege")
        with self.assertRaises(RuntimeError):
            scenario.materialize("acme-cli", link)
        self.assertEqual(readme.read_text(encoding="utf-8"), "不要删除")

    def test_showcase_safe_idempotent_and_localized(self) -> None:
        self.assertEqual(self.client.post("/api/showcase/load").json()["loaded"], 2)
        sessions = self.client.get("/api/sessions").json()
        self.assertEqual(len(sessions), 2)
        for session in sessions:
            events = self.client.get(f"/api/sessions/{session['id']}/events").json()
            self.assertEqual(len(events), session["events"])
            self.assertTrue(all(e["source"] == "claude" and "title_zh" in e for e in events))
        self.assertEqual(self.client.post("/api/showcase/load").json()["loaded"], 0)
        self.assertEqual(self.client.get("/api/sessions").json(), sessions)
        recent = self.client.get("/api/overview").json()["recent_blocks"]
        self.assertTrue(recent)
        self.assertIn(".env", recent[0]["reason_zh"])

    def test_resume_by_query_and_header_across_sessions_and_restart(self) -> None:
        for sid in ("一", "二", "一"):
            response = self.client.post(
                "/hooks",
                json={
                    "session_id": sid,
                    "hook_event_name": "UserPromptSubmit",
                    "_sgdemo_agent": "codex",
                    "prompt": "测试",
                },
            )
            self.assertEqual(response.status_code, 200)
        self.start_app()
        self.client.post(
            "/hooks", json={"session_id": "一", "_sgdemo_agent": "codex", "hook_event_name": "Stop"}
        )
        cases = (
            ("/api/stream?after_seq=1", {}, [2, 3, 4]),
            ("/api/stream?after_seq=0", {"Last-Event-ID": "2"}, [3, 4]),
        )
        for url, headers, ids in cases:
            with self.client.stream("GET", url, headers=headers) as response:
                lines = iter(response.iter_lines())
                self.assertIn("hello", next(lines))
                for expected_id in ids:
                    self.assertEqual(next(x for x in lines if x.startswith("id:")), f"id: {expected_id}")
                    event = json.loads(next(lines).removeprefix("data: "))
                    self.assertEqual(event["stream_seq"], expected_id)
                    self.assertEqual(event["source"], "codex")
                    self.assertIn("title_zh", event)
                    self.assertEqual(event["seq"], {2: 1, 3: 2, 4: 3}[expected_id])
            self.assertFalse(self.monitor.subscribers)
        self.assertEqual(self.client.get("/api/stream?after_seq=-1").status_code, 422)


class StorageAndCliTest(unittest.TestCase):
    def test_filename_collisions_and_unicode_newlines(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        store = SessionStore(root)
        ids = ("中文一", "中文二", "../中文一", "x" * 90 + "1", "x" * 90 + "2", "___")
        for sid in ids:
            prompt = "第一行\u2028第二行\u2029第三行\u0085末行"
            store.append({"session": sid, "prompt": prompt})
            self.assertEqual(store.load(sid)[0]["prompt"], prompt)
            self.assertEqual(store.path(sid).parent, root)
        self.assertEqual({s["id"] for s in store.list_sessions()}, set(ids))
        self.assertEqual(len(list(root.glob("*.jsonl"))), len(ids))
        with store.path("中文一").open("a") as file:
            file.write("{")
        self.assertEqual(len(store.load("中文一")), 1)

    def test_runs_dir_and_demo_opens_before_exec(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertNotEqual(cli.runs_dir().parts[-2:], ("runs", "runs"))
        with (
            mock.patch("sgdemo.cli.ensure_daemon"),
            mock.patch("sgdemo.cli.cmd_claude", return_value=0),
            mock.patch("sgdemo.cli.open_ui") as open_ui,
        ):
            self.assertEqual(cli.main(["demo", "--port", "8790", "--scenario", "zh-demo"]), 0)
            open_ui.assert_called_once_with("http://127.0.0.1:8790", tauri=False)
