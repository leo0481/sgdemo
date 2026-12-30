"""Round-trip real JSON shapes under a fake home, including mixed user/monitor groups."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sgdemo import agents, hooks
from sgdemo.config_manager import hook_argv, hooks_block
from sgdemo.protection import read_json
from sgdemo.protocols import EVENTS

URL = "http://127.0.0.1:9876"
PYTHON = "/opt/O'Neil 应用/bin/python3"
PATHS = {
    "claude": ".claude/settings.json",
    "codex": ".codex/hooks.json",
    "codebuddy": ".codebuddy/settings.json",
    "zcode": ".zcode/cli/config.json",
    "cursor": ".cursor/hooks.json",
    "gemini": ".gemini/settings.json",
}


class ConfigManagerTest(unittest.TestCase):
    def setUp(self) -> None:
        self.home = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(
            mock.patch.dict(os.environ, {"HOME": str(self.home), "USERPROFILE": str(self.home)}, clear=True)
        )

    def test_paths_registration_and_clean_uninstall(self) -> None:
        self.assertEqual(set(agents.AGENTS), set(PATHS))
        for name, filename in PATHS.items():
            with self.subTest(name=name):
                path, changed = agents.install(name, URL, PYTHON, data_dir=self.home)
                self.assertTrue(changed)
                self.assertEqual(path, self.home / filename)
                self.assertFalse(agents.install(name, URL, PYTHON, data_dir=self.home)[1])
                cfg = read_json(path)
                block = cfg["hooks"]
                if name == "zcode":
                    self.assertTrue(block["enabled"])
                    block = block["events"]
                    self.assertNotIn("SubagentStart", block)
                self.assertEqual(set(block), set(EVENTS[name]))
                directory = (
                    self.home.as_posix() if os.name == "nt" and name == "codebuddy" else str(self.home)
                )
                for groups in block.values():
                    self.assertEqual(len(groups), 1)
                    if name == "cursor":
                        self.assertEqual(cfg["version"], 1)
                        self.assertNotIn("hooks", groups[0])
                        handler = groups[0]
                    else:
                        handler = groups[0]["hooks"][0]
                    if name not in ("cursor", "zcode"):
                        self.assertEqual(handler["type"], "command")
                    self.assertEqual(
                        hook_argv(name, handler),
                        [
                            PYTHON,
                            "-P",
                            "-m",
                            "sgdemo.hook",
                            "--agent",
                            name,
                            "--url",
                            URL,
                            "--data-dir",
                            directory,
                        ],
                    )
                self.assertTrue(agents.status(name)["protected"])
                self.assertEqual(agents.uninstall(name)[1], len(EVENTS[name]))
                self.assertFalse(path.exists())
                self.assertEqual(agents.uninstall(name)[1], 0)

    def test_mixed_groups_and_lookalikes_survive_reinstall_and_uninstall(self) -> None:
        for name in PATHS:
            with self.subTest(name=name):
                path = agents.config_path(name)
                path.parent.mkdir(parents=True)
                event = EVENTS[name][0]
                user = {"type": "command", "command": "printf sgdemo.hook", "description": "sgdemo: mine"}
                group = {"matcher": "Read", "hooks": [user], "custom": 42}
                events = {event: [user if name == "cursor" else group], "Other": [], "StopExtra": [group]}
                original = {
                    "env": {"LANG": "中文"},
                    "permissions": {"allow": ["Read"]},
                    "hooks": {"events": events, "enabled": False, "timeoutMs": 123}
                    if name == "zcode"
                    else events,
                }
                if name == "cursor":
                    original["version"] = 1
                raw = json.dumps(original, ensure_ascii=False).encode()
                path.write_bytes(raw)
                agents.install(name, URL, PYTHON)
                backup = path.with_suffix(".json.sgdemo-bak")
                self.assertEqual(backup.read_bytes(), raw)
                if os.name != "nt":
                    self.assertEqual(backup.stat().st_mode & 0o077, 0)
                cfg = read_json(path)
                handlers = cfg["hooks"]["events"] if name == "zcode" else cfg["hooks"]
                if name != "cursor":
                    handlers[event][0]["hooks"].extend(handlers[event].pop()["hooks"])
                cfg["user_edit"] = "保留"
                path.write_text(json.dumps(cfg))
                self.assertTrue(agents.install(name, URL + "/new", PYTHON)[1])
                self.assertFalse(agents.install(name, URL + "/new", PYTHON)[1])
                self.assertEqual(agents.status(name)["hook_count"], len(EVENTS[name]))
                self.assertEqual(agents.uninstall(name)[1], len(EVENTS[name]))
                self.assertEqual(read_json(path), {**original, "user_edit": "保留"})
                self.assertEqual(backup.read_bytes(), raw)

    def test_uninstall_directly_from_mixed_group(self) -> None:
        path, _ = agents.install("claude")
        config = read_json(path)
        group = config["hooks"]["PreToolUse"][0]
        user = {"type": "command", "command": "python -m sgdemo.hook --help"}
        group["hooks"].append(user)
        path.write_text(json.dumps(config))
        agents.uninstall("claude")
        self.assertEqual(read_json(path), {"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [user]}]}})

    def test_zcode_restores_absent_false_true_and_empty_collections(self) -> None:
        for subtree in (
            {},
            {"events": {}},
            {"events": {"Stop": []}},
            {"enabled": False},
            {"enabled": True},
            {"timeoutMs": 555},
        ):
            with self.subTest(subtree=subtree):
                path = self.home / "config.json"
                original = {"hooks": subtree}
                path.write_text(json.dumps(original))
                agents.install("zcode", path=path)
                agents.install("zcode", URL, path=path)
                agents.uninstall("zcode", path=path)
                self.assertEqual(read_json(path), original)

    def test_migrate_only_recognized_legacy_zcode_entries(self) -> None:
        old = {
            "type": "process",
            "command": "/py",
            "args": ["-m", "sgdemo.hook", "--url", URL],
            "statusMessage": "sgdemo: SubagentStop",
        }
        user = {"type": "process", "command": "node", "args": ["sgdemo.hook.js"]}
        path = self.home / "config.json"
        path.write_text(json.dumps({"hooks": {"events": {"SubagentStop": [{"hooks": [old, user]}]}}}))
        agents.install("zcode", path=path)
        self.assertEqual(read_json(path)["hooks"]["events"]["SubagentStop"], [{"hooks": [user]}])

    def test_invalid_or_incompatible_file_left_intact(self) -> None:
        path = self.home / "hooks.json"
        for raw in ("{", "[]", '{"x":1,"x":2}', '{"hooks":[]}', '{"version":2}', '{"hooks":{"stop":{}}}'):
            with self.subTest(raw=raw):
                path.write_text(raw)
                with self.assertRaises(RuntimeError):
                    agents.install("cursor", path=path)
                self.assertEqual(path.read_text(), raw)

    def test_symlink_config_left_intact(self) -> None:
        path = self.home / "hooks.json"
        path.write_text("{}", encoding="utf-8")
        link = self.home / "link.json"
        try:
            link.symlink_to(path)
        except OSError as exc:
            if getattr(exc, "winerror", None) != 1314:
                raise
            self.skipTest("Creating symbolic links requires a Windows privilege")
        with self.assertRaises(RuntimeError):
            agents.install("codex", path=link)
        self.assertTrue(link.is_symlink())

    def test_interrupted_replace_preserves_old_config(self) -> None:
        path = self.home / "config.json"
        path.write_text('{"hooks":{"enabled":false}}')
        replace = os.replace

        def fail_final_replace(source: Path, destination: Path) -> None:
            self.assertEqual(source.parent, destination.parent)
            if destination == path:
                raise OSError("disk failure")
            replace(source, destination)

        with mock.patch("os.replace", side_effect=fail_final_replace), self.assertRaises(OSError):
            agents.install("zcode", path=path)
        self.assertEqual(path.read_text(), '{"hooks":{"enabled":false}}')
        self.assertFalse(list(self.home.glob(".config.json.*")))
        agents.install("zcode", path=path)
        agents.uninstall("zcode", path=path)
        self.assertEqual(read_json(path), {"hooks": {"enabled": False}})

    def test_detection_and_per_launch_settings(self) -> None:
        (self.home / "Applications/WorkBuddy.app").mkdir(parents=True)
        path = agents.config_path("claude")
        path.parent.mkdir()
        path.write_text("{")
        with mock.patch("shutil.which", return_value=None):
            info = agents.detect()
        self.assertTrue(info["claude"]["config_error"])
        self.assertIn("确认", info["codex"]["hint_zh"])
        self.assertTrue(info["codebuddy"]["desktop_mac"])
        self.assertIsNone(info["codebuddy"]["cli"])
        self.assertIn("桌面端", info["codebuddy"]["status_zh"])
        with mock.patch("shutil.which", return_value="/opt/codebuddy"):
            self.assertIn("CLI", agents.status("codebuddy")["status_zh"])
        self.assertEqual(
            json.loads(hooks.settings_json(URL))["hooks"],
            hooks_block("claude", URL, agents.python_for_hooks()),
        )
        self.assertEqual(path.read_text(), "{")
