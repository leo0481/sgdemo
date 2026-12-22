"""Relay 的用户级配置、命令、接口和可选的真实网关演练。"""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import tomllib
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from unittest.mock import patch

from fastapi.testclient import TestClient

from sgdemo import agents, cli, relay
from sgdemo.daemon import create_app

ROOT = Path(__file__).resolve().parents[1]
BINARY = os.environ.get("SGDEMO_RELAY_BIN")
URL = "http://127.0.0.1:18845"


def load_tests(
    loader: unittest.TestLoader, suite: unittest.TestSuite, pattern: str | None
) -> unittest.TestSuite:
    """将独立 worker 包的离线测试也纳入项目的 unittest discover。"""
    path = ROOT / "relay-plugin/tests/test_relay_worker.py"
    spec = importlib.util.spec_from_file_location("test_relay_worker", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite.addTests(loader.loadTestsFromModule(module))
    return suite


class RelayTest(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.data = self.home / 'demo "临时"'
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "HOME": str(self.home),
                    "XDG_CONFIG_HOME": str(self.home / ".config"),
                    "SGDEMO_DATA_DIR": str(self.data),
                    "SGDEMO_RELAY_BIN": sys.executable,
                    "CLAUDE_CONFIG_DIR": str(self.home / ".claude"),
                    "CODEX_HOME": str(self.home / ".codex"),
                },
            )
        )
        self.path = relay.config_path()
        self.path.parent.mkdir(parents=True)
        self.record: dict[str, Any] = {}
        self.actions: list[str] = []
        self.error = ""
        self.enterContext(patch("sgdemo.relay.subprocess.run", side_effect=self.run_relay))

    def run_relay(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.assertEqual(argv[:2], [sys.executable, "plugins"])
        self.assertNotIn("--config", argv)
        action = argv[2]
        if action == "list":
            entries = [self.record] if self.record else []
            return subprocess.CompletedProcess(argv, 0, json.dumps({"ok": True, "data": entries}), "")
        self.actions.append(action)
        if self.error == action:
            return subprocess.CompletedProcess(argv, 1, "", "测试错误")
        if action == "add":
            self.assertTrue(Path(argv[3]).is_file())
            self.assertFalse(self.record)
            self.record = {"id": relay.PLUGIN_ID, "enabled": False}
            # 模拟 CLI 重新写入 plugins.toml，包括注释丢失。
            content = self.path.read_text().replace("# 用户插件\n", "")
            self.path.write_text(content + f'\n[[plugins.dynamic]]\nmanifest = "{argv[3]}"\n')
        elif action == "enable":
            self.assertEqual(argv[3:], [relay.PLUGIN_ID])
            self.record["enabled"] = True
        else:
            self.assertEqual(action, "remove")
            self.assertEqual(argv[3], self.record["id"])
            self.record.clear()
            self.path.write_text("")
        return subprocess.CompletedProcess(argv, 0, "", "")

    def test_missing_cli_and_api_errors(self) -> None:
        with patch.dict(os.environ, {"SGDEMO_RELAY_BIN": str(self.home / "absent")}):
            app, _ = create_app(runs_dir=self.data)
            with TestClient(app) as client:
                info = client.get("/api/relay").json()
                self.assertFalse(info["available"])
                self.assertIn("安装", info["hint_zh"])
                for action in ("install", "uninstall"):
                    response = client.post("/api/relay/" + action)
                    self.assertEqual(response.status_code, 409)
                    self.assertIn("nemo-relay", response.json()["detail"])
        self.assertFalse(self.path.exists())
        self.assertEqual(self.actions, [])

    def test_install_refresh_and_remove_preserves_user_content(self) -> None:
        original = (
            '# 用户插件\nversion = 1\n[[plugins.dynamic]]\nmanifest = "other.toml"\n'
            "[plugins.dynamic.config]\nkeep = 42\n"
            '[plugins.policy.defaults]\nattestation = "signature_required"'
        ).encode()
        self.path.write_bytes(original)
        for kind in ("claude", "codex"):
            agents.install(kind, URL)
        info = relay.install(URL)
        self.assertTrue(info["enabled"])
        self.assertEqual(info["skip_agent_kinds"], ["claude-code", "codex"])
        self.assertFalse(relay.install(URL)["changed"])
        self.assertEqual(self.actions, ["add", "enable"])
        self.assertEqual(self.path.with_suffix(".toml.sgdemo-bak").read_bytes(), original)
        plugins = tomllib.loads(self.path.read_text())["plugins"]
        self.assertEqual(plugins["policy"]["defaults"]["attestation"], "signature_required")
        self.assertEqual(plugins["policy"]["overrides"][relay.PLUGIN_ID]["attestation"], "integrity_only")
        other, ours = plugins["dynamic"]
        self.assertEqual(other["config"], {"keep": 42})
        self.assertEqual(ours["config"]["data_dir"], str(self.data))
        self.assertEqual(ours["config"]["sgdemo_url"], URL)
        agents.uninstall("claude")
        self.assertEqual(relay.install(URL)["skip_agent_kinds"], ["codex"])
        self.assertEqual(self.actions.count("add"), 1)
        addition = b'\n# added later\n[[plugins.dynamic]]\nmanifest = "later.toml"\n'
        self.path.write_bytes(self.path.read_bytes() + addition)
        note = Path(ours["manifest"]).with_name("local.txt")
        note.write_text("保留")
        self.assertFalse(relay.uninstall()["installed"])
        self.assertFalse(relay.uninstall()["changed"])
        self.assertEqual(self.path.read_bytes(), original + addition)
        self.assertFalse(Path(ours["manifest"]).exists())
        self.assertEqual(note.read_text(), "保留")
        self.assertTrue(agents.status("codex")["protected"])

    def test_integrity_recomputed_in_private_copy(self) -> None:
        source = self.home / "source"
        source.mkdir()
        for name, data in relay._bundle().items():
            (source / name).parent.mkdir(exist_ok=True)
            (source / name).write_bytes(data)
        original = (source / "relay-plugin.toml").read_bytes()
        with patch.object(relay, "_SOURCE", source):
            for revision in (1, 2):
                content = f"# worker {revision}\n".encode()
                (source / "sgdemo_relay_guard/worker.py").write_bytes(content)
                self.assertTrue(relay.install()["changed"])
                plugin = tomllib.loads(self.path.read_text())["plugins"]["dynamic"][0]
                manifest = Path(plugin["manifest"])
                digest = tomllib.loads(manifest.read_text())["integrity"]["sha256"]
                self.assertEqual(digest, "sha256:" + hashlib.sha256(content).hexdigest())
                self.assertEqual((source / "relay-plugin.toml").read_bytes(), original)
        relay.uninstall()
        self.assertFalse(self.path.exists())

    def test_invalid_or_unowned_configuration_unchanged(self) -> None:
        self.path.write_text("bad = [")
        with self.assertRaises(RuntimeError):
            relay.install()
        self.assertEqual(self.path.read_text(), "bad = [")
        self.record = {"id": relay.PLUGIN_ID, "enabled": True}
        self.path.write_text('[[plugins.dynamic]]\nmanifest = "user.toml"\n')
        with self.assertRaises(RuntimeError):
            relay.uninstall()
        self.assertFalse(self.actions)

    def test_activation_failure_rolls_back(self) -> None:
        before = "# 原设置\nversion = 1\n"
        self.path.write_text(before)
        self.error = "enable"
        with self.assertRaisesRegex(RuntimeError, "测试错误"):
            relay.install()
        self.assertEqual(self.path.read_text(), before)
        self.assertFalse(relay.status()["installed"])
        self.assertEqual(self.actions, ["add", "enable", "remove"])

    def test_reinstall_checks_actual_settings_and_keeps_existing_policy(self) -> None:
        policy = f'[plugins.policy.overrides."{relay.PLUGIN_ID}"]\nattestation = "integrity_only"\n'
        self.path.write_text(policy)
        relay.install(URL)
        self.path.write_text(self.path.read_text().replace(URL, "http://localhost:1234"))
        self.assertTrue(relay.install(URL)["changed"])
        self.assertIn(URL, self.path.read_text())
        relay.uninstall()
        self.assertEqual(self.path.read_text().strip(), policy.strip())

    def test_user_config_added_while_preparing_worker(self) -> None:
        def add_with_edit(*args: Any, **kwargs: Any) -> Any:
            result = self.run_relay(*args, **kwargs)
            if args[0][2] == "add":
                with self.path.open("a") as config:
                    config.write('\n[[plugins.dynamic]]\nmanifest = "concurrent.toml"\n')
            return result

        with patch("sgdemo.relay.subprocess.run", side_effect=add_with_edit):
            relay.install(URL)
        relay.uninstall()
        entries = tomllib.loads(self.path.read_text())["plugins"]["dynamic"]
        self.assertEqual(entries, [{"manifest": "concurrent.toml"}])

    def test_summary_includes_native_id_after_early_decision_and_restart(self) -> None:
        session = {"_sgdemo_agent": "relay", "session_id": "stack-root"}
        for first in (True, False):
            app, monitor = create_app(runs_dir=self.data)
            if first:
                monitor.handle({**session, "hook_event_name": "PreToolUse", "tool_name": "Read"})
                monitor.handle(
                    {**session, "hook_event_name": "UserPromptSubmit", "native_session_id": "client"}
                )
            with TestClient(app) as client:
                (summary,) = client.get("/api/sessions").json()
                self.assertEqual(summary["id"], "relay:stack-root")
                self.assertEqual(summary["native_session_id"], "client")

    def test_cli_and_api(self) -> None:
        app, _ = create_app(runs_dir=self.data / "runs", data_dir=self.data, base_url=URL)
        output = io.StringIO()
        with TestClient(app) as client, redirect_stdout(output):
            response = client.post("/api/relay/install", headers={"Origin": "https://other.invalid"})
            self.assertEqual(response.status_code, 403)
            self.assertTrue(client.post("/api/relay/install").json()["enabled"])
            self.assertTrue(client.get("/api/relay").json()["installed"])
            self.assertEqual(cli.main(["relay", "status"]), 0)
            self.assertEqual(cli.main(["relay", "uninstall"]), 0)
            self.assertEqual(cli.main(["relay", "install", "--port", "18845"]), 0)
            self.assertIn(URL, self.path.read_text())
            self.assertFalse(client.post("/api/relay/uninstall").json()["installed"])
        self.assertIn("已启用", output.getvalue())


class IntegrationTest(unittest.TestCase):
    @unittest.skipUnless(
        BINARY and Path(BINARY).is_file() and os.access(BINARY, os.X_OK),
        "需设置 SGDEMO_RELAY_BIN 指向 Relay 0.11.3",
    )
    def test_gateway(self) -> None:
        subprocess.run([sys.executable, str(ROOT / "scripts/relay_e2e.py")], check=True, timeout=360)
