"""Desktop backend paths and hook registration on both command-line dialects."""

from __future__ import annotations

import io
import json
import os
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path, PureWindowsPath
from types import SimpleNamespace
from unittest import mock

from sgdemo import agents, cli, protection
from sgdemo.config_manager import (
    _cmd_join,
    _owned,
    _windows_split,
    bridge_args,
    configure,
    hook_argv,
    hooks_block,
    inspect_config,
)
from sgdemo.hook import EXIT_OK
from sgdemo.protocols import EVENTS

URL = "http://127.0.0.1:18790"
WIN_BACKEND = r"C:\Program Files\O'Brien & Team\sgdemo-backend.exe"
WIN_PYTHON = r"C:\Program Files\Python312\python.exe"
MAC_BACKEND = "/Applications/SpecGraph Monitor.app/Contents/MacOS/sgdemo-backend"


class FrozenBackendTest(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_bridge_args_and_posix_hooks(self) -> None:
        directory = self.root / "user's app data"
        for frozen, program, prefix in (
            (True, MAC_BACKEND, ["hook"]),
            (False, "/opt/O'Brien app/bin/python3", ["-P", "-m", "sgdemo.hook"]),
        ):
            with self.subTest(frozen=frozen):
                expected = [*prefix, "--agent", "claude", "--url", URL, "--data-dir", str(directory)]
                args = bridge_args("claude", URL + "/", directory, frozen=frozen)
                self.assertEqual(args, expected)
                block = hooks_block("claude", URL + "/", program, directory, frozen=frozen, windows=False)
                entry = block["PreToolUse"][0]["hooks"][0]
                argv = [program, *expected]
                self.assertEqual(entry, {"type": "command", "command": shlex.join(argv), "timeout": 15})
                self.assertEqual(shlex.split(entry["command"]), argv)
                if frozen:
                    self.assertFalse(_owned("claude", entry, windows=False))
                self.assertEqual(hook_argv("claude", entry, windows=False), argv)
                self.assertTrue(_owned("claude", entry, windows=False, frozen_hook=argv if frozen else None))

    def test_zcode_process_keeps_arguments_separate(self) -> None:
        directory = self.root / "app data"
        for frozen, program, prefix in (
            (True, WIN_BACKEND, ["hook"]),
            (False, WIN_PYTHON, ["-P", "-m", "sgdemo.hook"]),
        ):
            with self.subTest(frozen=frozen):
                block = hooks_block("zcode", URL, program, directory, frozen=frozen, windows=True)
                entry = block["events"]["PreToolUse"][0]["hooks"][0]
                self.assertEqual(entry["type"], "process")
                self.assertEqual(entry["command"], program)
                self.assertEqual(
                    entry["args"], [*prefix, "--agent", "zcode", "--url", URL, "--data-dir", str(directory)]
                )
                argv = [program, *entry["args"]]
                self.assertTrue(_owned("zcode", entry, windows=True, frozen_hook=argv if frozen else None))

    def test_windows_claude_uses_crt_shell_form_for_frozen_and_python_hooks(self) -> None:
        directory = mock.Mock(spec=Path)
        directory.absolute.return_value = PureWindowsPath(r"C:\Users\R&D\严格 数据目录")
        for frozen, program, prefix in (
            (True, WIN_BACKEND, '"hook"'),
            (False, WIN_PYTHON, '"-P" "-m" "sgdemo.hook"'),
        ):
            with self.subTest(frozen=frozen):
                block = hooks_block("claude", URL, program, directory, frozen=frozen, windows=True)
                entry = block["PreToolUse"][0]["hooks"][0]
                command = (
                    f'"{program}" {prefix} "--agent" "claude" "--url" "{URL}" '
                    r'"--data-dir" "C:\Users\R&D\严格 数据目录"'
                )
                self.assertEqual(entry, {"type": "command", "command": command, "timeout": 15})
                argv = [program, *bridge_args("claude", URL, directory, frozen=frozen)]
                self.assertEqual(_windows_split(entry["command"]), argv)
                self.assertEqual(hook_argv("claude", entry, windows=True), argv)
                owned_argv = argv if frozen else None
                self.assertTrue(_owned("claude", entry, windows=True, frozen_hook=owned_argv))
                self.assertFalse(
                    _owned(
                        "claude",
                        {**entry, "command": command + " | echo extra"},
                        windows=True,
                        frozen_hook=owned_argv,
                    )
                )
                if frozen:
                    renamed = str(PureWindowsPath(program).with_name("other-backend.exe"))
                    tampered = {**entry, "command": command.replace(f'"{program}"', f'"{renamed}"', 1)}
                    self.assertFalse(_owned("claude", tampered, windows=True, frozen_hook=argv))

    def test_claude_replaces_legacy_exec_hooks_and_tracks_frozen_shell_invocation(self) -> None:
        backend = self.root / "R&D Space Dir" / "custom-backend.exe"
        backend.parent.mkdir()
        backend.touch()
        directory = self.root / "严格 数据目录"
        args = bridge_args("claude", URL, directory, frozen=True)
        legacy_handler = {"type": "command", "command": str(backend), "args": args, "timeout": 15}
        for windows in (True, False):
            with self.subTest(windows=windows):
                path = self.root / f"claude-{windows}.json"
                state = path.with_suffix(".json.sgdemo-state.json")
                block = hooks_block("claude", URL, str(backend), directory, frozen=True, windows=windows)
                legacy = {
                    event: [{**groups[0], "hooks": [legacy_handler]}] for event, groups in block.items()
                }
                self.assertEqual(configure("claude", path, legacy, windows=windows), 1)
                self.assertEqual(configure("claude", path, block, windows=windows), 1)
                self.assertEqual(protection.read_json(path)["hooks"], block)
                self.assertEqual(protection.read_json(state)["frozen_hook"], [str(backend), *args])
                self.assertTrue(inspect_config("claude", path, windows=windows)["protected"])
                self.assertEqual(configure("claude", path, block, windows=windows), 0)
                self.assertEqual(configure("claude", path, None, windows=windows), len(EVENTS["claude"]))
                self.assertFalse(path.exists())
                self.assertFalse(state.exists())

    def test_windows_command_agents_use_their_shell_and_existing_schema(self) -> None:
        directory = self.root / "team's files & logs"
        for agent in ("cursor", "gemini"):
            with self.subTest(agent=agent):
                event = EVENTS[agent][0]
                group = hooks_block(agent, URL, WIN_BACKEND, directory, frozen=True, windows=True)[event][0]
                entry = group if agent == "cursor" else group["hooks"][0]
                command = entry["command"]
                self.assertTrue(
                    command.startswith(r"& 'C:\Program Files\O''Brien & Team\sgdemo-backend.exe' ")
                )
                keys = {"command", "timeout"} if agent == "cursor" else {"type", "command", "timeout"}
                self.assertEqual(set(entry), keys)
                expected = [WIN_BACKEND, *bridge_args(agent, URL, directory, frozen=True)]
                self.assertEqual(hook_argv(agent, entry, windows=True), expected)
                self.assertTrue(_owned(agent, entry, windows=True, frozen_hook=expected))
                self.assertFalse(
                    _owned(
                        agent,
                        {**entry, "command": command + " | echo extra"},
                        windows=True,
                        frozen_hook=expected,
                    )
                )

    def test_cmd_quotes_all_arguments_by_crt_rules(self) -> None:
        argv = [
            r"C:\R&D\SpecGraph Monitor\sgdemo-backend.exe",
            "中文 &|;",
            'say "hi"',
            r"before\"quote",
            "C:\\Users\\R&D\\中文 路径\\end\\",
            "C:\\Users\\R&D\\中文 路径\\end\\ ",
            "",
        ]
        expected = (
            r'"C:\R&D\SpecGraph Monitor\sgdemo-backend.exe" "中文 &|;" "say \"hi\"" "before\\\"quote" '
            r'"C:\Users\R&D\中文 路径\end\\" "C:\Users\R&D\中文 路径\end\ " ""'
        )
        self.assertEqual(_cmd_join(argv), expected)
        self.assertEqual(_windows_split(expected), argv)
        for separator in ("|", "&", ";"):
            with self.subTest(separator=separator), self.assertRaises(ValueError):
                _windows_split(expected + separator + "echo extra")

    def test_windows_codex_uses_cmd_for_frozen_and_python_hooks(self) -> None:
        directory = mock.Mock(spec=Path)
        directory.absolute.return_value = PureWindowsPath("C:\\Users\\R&D\\中文 路径\\end\\ ")
        for frozen, program, prefix in (
            (True, WIN_BACKEND, '"hook"'),
            (False, WIN_PYTHON, '"-P" "-m" "sgdemo.hook"'),
        ):
            with self.subTest(frozen=frozen):
                block = hooks_block("codex", URL, program, directory, frozen=frozen, windows=True)
                entry = block["PreToolUse"][0]["hooks"][0]
                expected = (
                    f'"{program}" {prefix} "--agent" "codex" "--url" "{URL}" '
                    r'"--data-dir" "C:\Users\R&D\中文 路径\end\ "'
                )
                self.assertEqual(entry, {"type": "command", "command": expected, "timeout": 15})
                argv = [program, *bridge_args("codex", URL, directory, frozen=frozen)]
                self.assertEqual(hook_argv("codex", entry, windows=True), argv)
                self.assertTrue(_owned("codex", entry, windows=True, frozen_hook=argv if frozen else None))
                self.assertEqual(
                    hook_argv("codex", {**entry, "command": expected + " | echo extra"}, windows=True), []
                )

    def test_windows_codebuddy_normalizes_program_and_data_directory_for_bash(self) -> None:
        for name in ("User Name", "UserName"):
            with self.subTest(name=name):
                directory = mock.Mock(spec=Path)
                directory.absolute.return_value = PureWindowsPath(rf"C:\Users\{name}\AppData\Roaming\sgdemo")
                block = hooks_block("codebuddy", URL, WIN_BACKEND, directory, frozen=True, windows=True)
                entry = block["PreToolUse"][0]["hooks"][0]
                self.assertEqual(set(entry), {"type", "command", "timeout"})
                expected = [
                    WIN_BACKEND.replace("\\", "/"),
                    "hook",
                    "--agent",
                    "codebuddy",
                    "--url",
                    URL,
                    "--data-dir",
                    f"C:/Users/{name}/AppData/Roaming/sgdemo",
                ]
                self.assertNotIn("\\", entry["command"])
                self.assertEqual(shlex.split(entry["command"]), expected)
                self.assertEqual(hook_argv("codebuddy", entry, windows=True), expected)
                self.assertTrue(_owned("codebuddy", entry, windows=True, frozen_hook=expected))

    def test_legacy_windows_crt_and_posix_commands(self) -> None:
        args = [
            WIN_PYTHON,
            "-P",
            "-m",
            "sgdemo.hook",
            "--agent",
            "claude",
            "--url",
            URL,
            "--data-dir",
            "C:\\Users\\User Name\\AppData\\",
        ]
        crt_command = subprocess.list2cmdline(args)
        self.assertEqual(_windows_split(crt_command), args)
        for command in (crt_command, shlex.join(args)):
            self.assertTrue(_owned("claude", {"command": command}, windows=True))
        self.assertFalse(_owned("claude", {"command": crt_command + "|echo user hook"}, windows=True))
        powershell_command = "& " + " ".join(f"'{arg}'" for arg in args) + "; exit $LASTEXITCODE"
        legacy = {"type": "command", "command": powershell_command, "shell": "powershell"}
        self.assertEqual(hook_argv("claude", legacy, windows=True), args)
        self.assertTrue(_owned("claude", legacy, windows=True))

    def test_reinstall_and_uninstall_mixed_windows_hooks(self) -> None:
        path = self.root / "settings.json"
        event = "PreToolUse"
        user = {"type": "command", "command": f'"C:\\My Tools\\custom.exe" hook --agent claude --url {URL}'}
        original = {"hooks": {event: [{"matcher": "Bash", "hooks": [user]}]}}
        protection.write_json(path, original)
        old = hooks_block("claude", URL, WIN_PYTHON, self.root / "app data", frozen=False, windows=False)
        new = hooks_block("claude", URL, WIN_BACKEND, self.root / "app data", frozen=True, windows=True)
        with mock.patch("sgdemo.config_manager.os", SimpleNamespace(name="nt")):
            self.assertEqual(configure("claude", path, old), 1)
            self.assertEqual(configure("claude", path, new), 1)
            self.assertEqual(configure("claude", path, new), 0)
            data = protection.read_json(path)
            mixed = data["hooks"][event][0]["hooks"]
            mixed.extend(old[event][0]["hooks"])
            protection.write_json(path, data)
            self.assertEqual(agents.uninstall("claude", path=path)[1], len(EVENTS["claude"]) + 1)
            self.assertEqual(agents.uninstall("claude", path=path)[1], 0)
        self.assertEqual(protection.read_json(path), original)

    def test_only_removes_recorded_frozen_invocation(self) -> None:
        path = self.root / "settings.json"
        others = [
            hooks_block("claude", url, program, frozen=True, windows=True)["PreToolUse"][0]["hooks"][0]
            for program, url in (
                (r"C:\Other\sgdemo-backend.exe", "http://127.0.0.1:9790"),
                (r"C:\Other\sgdemo-backend.exe", URL),
                (WIN_BACKEND, "http://127.0.0.1:9790"),
                (WIN_BACKEND, URL),
            )
        ]
        original = {"hooks": {"PreToolUse": [{"matcher": "Read", "hooks": others}]}}
        protection.write_json(path, original)
        for url in (URL, "http://127.0.0.1:18791"):
            block = hooks_block("claude", url, WIN_BACKEND, frozen=True, windows=True)
            self.assertEqual(configure("claude", path, block, windows=True), 1)
            self.assertEqual(configure("claude", path, block, windows=True), 0)
            self.assertEqual(
                inspect_config("claude", path, windows=True)["hook_count"], len(EVENTS["claude"])
            )
            self.assertEqual(protection.read_json(path)["hooks"]["PreToolUse"][0]["hooks"], others)
        self.assertEqual(configure("claude", path, None, windows=True), len(EVENTS["claude"]))
        self.assertEqual(configure("claude", path, None, windows=True), 0)
        self.assertEqual(protection.read_json(path), original)

    def test_migrates_and_uninstalls_old_frozen_shell_hooks(self) -> None:
        path = self.root / "settings.json"
        state_path = path.with_suffix(".json.sgdemo-state.json")
        old = hooks_block("claude", URL, WIN_BACKEND, frozen=True, windows=True)
        legacy_command = subprocess.list2cmdline([WIN_BACKEND, *bridge_args("claude", URL, frozen=True)])
        for groups in old.values():
            groups[0]["hooks"][0] = {"type": "command", "command": legacy_command, "timeout": 15}
        for upgrade in (False, True):
            with self.subTest(upgrade=upgrade):
                configure("claude", path, old, windows=True)
                state = protection.read_json(state_path)
                del state["frozen_hook"]
                protection.write_json(state_path, state)
                if upgrade:
                    new = hooks_block("claude", URL, WIN_BACKEND, frozen=True, windows=True)
                    self.assertEqual(configure("claude", path, new, windows=True), 1)
                    self.assertEqual(protection.read_json(path)["hooks"], new)
                removed = configure("claude", path, None, windows=True, legacy_hook=(WIN_BACKEND, URL))
                self.assertEqual(removed, len(EVENTS["claude"]))
                self.assertFalse(path.exists())

    def test_renamed_backend_status_and_uninstall_after_path_disappears(self) -> None:
        path = self.root / "settings.json"
        backend = self.root / "custom-backend.exe"
        backend.touch()
        with (
            mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(self.root)}),
            mock.patch("sgdemo.agents.sys", SimpleNamespace(frozen=True, executable=str(backend))),
            mock.patch("sgdemo.config_manager.sys", SimpleNamespace(frozen=True)),
        ):
            self.assertTrue(agents.install("claude", URL)[1])
            self.assertTrue(agents.status("claude")["protected"])
        backend.unlink()
        info = inspect_config("claude", path)
        self.assertTrue(info["hook_executable_missing"])
        self.assertTrue(info["hooks_installed"])
        self.assertFalse(info["protected"])
        self.assertEqual(agents.uninstall("claude", path=path)[1], len(EVENTS["claude"]))
        self.assertFalse(path.exists())

    def test_failed_frozen_reinstall_keeps_original_hook_ownership(self) -> None:
        path = self.root / "settings.json"
        old = hooks_block("claude", URL, WIN_BACKEND, frozen=True, windows=True)
        configure("claude", path, old, windows=True)
        updated = hooks_block("claude", URL, r"C:\Updates\custom-backend.exe", frozen=True, windows=True)

        def fail_config_write(destination, data):
            if destination == path:
                raise OSError("disk failure")
            protection.write_json(destination, data)

        with (
            mock.patch("sgdemo.config_manager.write_json", side_effect=fail_config_write),
            self.assertRaises(OSError),
        ):
            configure("claude", path, updated, windows=True)
        self.assertEqual(protection.read_json(path)["hooks"], old)
        self.assertEqual(configure("claude", path, None, windows=True), len(EVENTS["claude"]))

    def test_frozen_hooks_use_the_backend_executable(self) -> None:
        with (
            mock.patch("sgdemo.agents.sys", SimpleNamespace(frozen=True, executable=MAC_BACKEND)),
            mock.patch.dict(os.environ, {"SGDEMO_PYTHON": WIN_PYTHON}),
        ):
            self.assertEqual(agents.python_for_hooks(), MAC_BACKEND)

    def test_frozen_data_dir_uses_platform_directory_even_in_checkout(self) -> None:
        (self.root / "pyproject.toml").touch()
        appdata = self.root / "AppData" / "Roaming"
        for platform, os_name, expected in (
            ("darwin", "posix", self.root / "Library" / "Application Support" / "sgdemo"),
            ("win32", "nt", appdata / "sgdemo"),
        ):
            with (
                self.subTest(platform=platform),
                mock.patch.object(protection, "ROOT", self.root),
                mock.patch("pathlib.Path.home", return_value=self.root),
                mock.patch("sgdemo.protection.sys", SimpleNamespace(platform=platform, frozen=True)),
                mock.patch("sgdemo.protection.os", wraps=os) as mock_os,
                mock.patch.dict(os.environ, {"APPDATA": str(appdata)}, clear=True),
            ):
                mock_os.name = os_name
                self.assertEqual(protection.data_dir(), expected)
                os.environ["SGDEMO_RUNS"] = str(self.root / "records")
                self.assertEqual(protection.data_dir(), self.root / "records")
                os.environ["SGDEMO_DATA_DIR"] = str(self.root / "custom")
                self.assertEqual(protection.data_dir(), self.root / "custom")
                self.assertEqual(protection.runs_dir(), self.root / "records")

    def test_cli_hook_passes_arguments_and_payload_to_bridge(self) -> None:
        payload = {"hook_event_name": "PreToolUse", "tool_name": "Read"}
        stdout = io.StringIO()
        decision = {"message": "已检查"}
        with (
            mock.patch("sys.stdin", io.StringIO(json.dumps(payload))),
            mock.patch("sys.stdout", stdout),
            mock.patch("sgdemo.hook.forward", return_value=(200, decision)) as forward,
        ):
            result = cli.main(["hook", "--agent", "zcode", "--url", URL + "/", "--timeout", "0.5"])
        self.assertEqual(result, EXIT_OK)
        self.assertEqual(json.loads(stdout.getvalue()), decision)
        forward.assert_called_once_with(URL, {**payload, "_sgdemo_agent": "zcode"}, 0.5)

    def test_ensure_daemon_chooses_native_entry_and_writable_cwd_when_frozen(self) -> None:
        data = self.root / "app data"
        for frozen, executable, prefix, cwd in (
            (True, MAC_BACKEND, [], data),
            (False, "/opt/venv/bin/python", ["-m", "sgdemo.cli"], cli.ROOT),
        ):
            with (
                self.subTest(frozen=frozen),
                mock.patch.dict(os.environ, {"SGDEMO_DATA_DIR": str(data)}, clear=True),
                mock.patch("sgdemo.cli.sys", SimpleNamespace(frozen=frozen, executable=executable)),
                mock.patch("sgdemo.protection.sys", SimpleNamespace(frozen=frozen)),
                mock.patch("sgdemo.cli.health", side_effect=[None, {"ok": True}]),
                mock.patch("sgdemo.cli.subprocess.Popen") as popen,
            ):
                self.assertTrue(cli.ensure_daemon(18790, "127.0.0.1", open_ui=False, auto_allow=True))
                (command,), options = popen.call_args
                self.assertEqual(
                    command,
                    [
                        executable,
                        *prefix,
                        "web",
                        "--port",
                        "18790",
                        "--host",
                        "127.0.0.1",
                        "--no-open",
                        "--auto-allow",
                    ],
                )
                self.assertEqual(options["cwd"], cwd)
                if frozen:
                    self.assertTrue(cwd.is_dir())
                    self.assertEqual(options["env"]["PYINSTALLER_RESET_ENVIRONMENT"], "1")
                else:
                    self.assertIsNone(options["env"])
