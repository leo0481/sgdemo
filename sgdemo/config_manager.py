"""Merge and remove only the bridge commands that sgdemo owns."""

from __future__ import annotations

import hashlib
import ntpath
import os
import re
import shlex
import sys
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any

from sgdemo.protection import atomic_write, read_json, write_json
from sgdemo.protocols import COMMON_EVENTS, EVENTS

Config = dict[str, Any]
DEFAULT_HOOK_TIMEOUT = 15
_LOCK = threading.RLock()
_WINDOWS_TOKENS = re.compile(r'\\*"|[ \t]+|[^"\\ \t]+|\\+')
_POWERSHELL_QUOTES = str.maketrans({mark: mark * 2 for mark in "'‘’"})
_POWERSHELL_LITERAL = re.compile(r"'((?:[^'‘’]|''|‘‘|’’)*)'")
_POWERSHELL_EXIT = "; exit $LASTEXITCODE"


def bridge_args(
    agent: str, url: str, directory: Path | None = None, *, frozen: bool | None = None
) -> list[str]:
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    # The agent controls cwd. Import the installed bridge without prepending that directory.
    prefix = ["hook"] if frozen else ["-P", "-m", "sgdemo.hook"]
    args = [*prefix, "--agent", agent, "--url", url.rstrip("/")]
    if directory is not None:
        args.extend(["--data-dir", str(directory.absolute())])
    return args


def _powershell_join(argv: list[str]) -> str:
    quoted = " ".join("'" + arg.translate(_POWERSHELL_QUOTES) + "'" for arg in argv)
    return "& " + quoted + _POWERSHELL_EXIT


def _cmd_join(argv: list[str]) -> str:
    quoted = []
    for arg in argv:
        # CRT halves runs of backslashes immediately before a literal or closing quote.
        escaped = re.sub(r'(\\*)(?="|\Z)', r"\1\1", arg).replace('"', r"\"")
        quoted.append(f'"{escaped}"')
    return " ".join(quoted)


def _shell_command(agent: str, argv: list[str], windows: bool) -> str:
    if not windows:
        return shlex.join(argv)
    if agent == "codebuddy":
        # CodeBuddy uses Git Bash on Windows and accepts drive paths with forward slashes.
        return shlex.join([arg.replace("\\", "/") for arg in argv])
    if agent in ("claude", "codex"):
        # Use the Windows command quoting supported by Claude's shell hooks and the Codex runner.
        return _cmd_join(argv)
    return _powershell_join(argv)


def hooks_block(
    agent: str,
    url: str,
    python: str,
    directory: Path | None = None,
    timeout: int = DEFAULT_HOOK_TIMEOUT,
    *,
    frozen: bool | None = None,
    windows: bool | None = None,
) -> Config:
    args = bridge_args(agent, url, directory, frozen=frozen)
    windows = os.name == "nt" if windows is None else windows
    command = python if agent == "zcode" else _shell_command(agent, [python, *args], windows)
    events: Config = {}
    for event in EVENTS[agent]:
        if agent == "cursor":
            events[event] = [{"command": command, "timeout": timeout}]
            continue
        handler: Config = {"type": "command", "command": command, "timeout": timeout}
        group: Config = {"hooks": [handler]}
        if agent == "zcode":
            handler.update(
                type="process",
                command=python,
                args=args,
                timeoutMs=timeout * 1000,
                statusMessage=f"sgdemo: {event}",
                onError="allow",
            )
            handler.pop("timeout")
            group["matcher"] = "*"
        elif agent == "gemini":
            handler["timeout"] = timeout * 1000
            if event in ("BeforeTool", "AfterTool"):
                group["matcher"] = ".*"
        elif event in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            group["matcher"] = "*"
        events[event] = [group]
    if agent == "zcode":
        return {"enabled": True, "events": events}
    return events


def _windows_split(command: str) -> list[str]:
    """Read a generated PowerShell invocation or a CRT-quoted command."""
    if command.startswith("& "):
        argv = [re.sub(r"(['‘’])\1", r"\1", item) for item in _POWERSHELL_LITERAL.findall(command)]
        if not argv or _powershell_join(argv) != command:
            raise ValueError("invalid PowerShell hook invocation")
        return argv

    args: list[str] = []
    arg: list[str] = []
    quoted = False
    for token in _WINDOWS_TOKENS.findall(command):
        if token.endswith('"'):
            backslashes = len(token) - 1
            arg.append("\\" * (backslashes // 2))
            if backslashes % 2:
                arg.append('"')
            else:
                quoted = not quoted
        elif not quoted and token[0] in " \t":
            if arg:
                args.append("".join(arg))
                arg.clear()
        elif not quoted and any(char in token for char in "|&<>;\r\n"):
            raise ValueError("shell operator in hook command")
        else:
            arg.append(token)
    if quoted:
        raise ValueError("unclosed quote in hook command")
    if arg:
        args.append("".join(arg))
    return args


def hook_argv(agent: str, entry: Config, *, windows: bool | None = None) -> list[str]:
    """Extract the argument vector from a generated hook or an older registration."""
    command = entry.get("command")
    if not isinstance(command, str) or not command:
        return []
    windows = os.name == "nt" if windows is None else windows
    if agent == "zcode" or "args" in entry:
        kind = "process" if agent == "zcode" else "command"
        args = entry.get("args")
        if (
            agent in ("zcode", "claude")
            and entry.get("type") == kind
            and "shell" not in entry
            and isinstance(args, list)
            and all(isinstance(arg, str) for arg in args)
        ):
            return [command, *args]
        return []
    if entry.get("type", "command") != "command":
        return []
    if agent == "codex" and ("commandWindows" in entry or "command_windows" in entry):
        return []
    powershell = windows and command.startswith("& ")
    crt_command = windows and agent in ("claude", "codex") and command.startswith('"')
    if "shell" in entry and not (agent == "claude" and entry["shell"] == "powershell" and powershell):
        return []
    if not (powershell or crt_command):
        try:
            lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            parts = list(lexer)
        except ValueError:
            parts = []
        # CodeBuddy and earlier releases use POSIX quoting on Windows.
        if not windows or shlex.join(parts) == command:
            return parts
    try:
        return _windows_split(command)
    except ValueError:
        return []


def _same_program(left: str, right: str, windows: bool) -> bool:
    if windows:
        return ntpath.normcase(left) == ntpath.normcase(right)
    return left == right


def _owned(
    agent: str,
    entry: Config,
    *,
    windows: bool | None = None,
    frozen_hook: list[str] | None = None,
    legacy_hook: tuple[str, str] | None = None,
) -> bool:
    """Match the recorded invocation, or a bridge form recognized before records included argv."""
    windows = os.name == "nt" if windows is None else windows
    argv = hook_argv(agent, entry, windows=windows)
    if not argv or not argv[0]:
        return False
    program, *args = argv
    if args[:1] == ["hook"]:
        if frozen_hook is not None:
            return _same_program(program, frozen_hook[0], windows) and args == frozen_hook[1:]
        if legacy_hook is not None:
            expected_program, url = legacy_hook
            return (
                _same_program(program, expected_program, windows)
                and args[:5] == bridge_args(agent, url, frozen=True)
                and (len(args) == 5 or (len(args) == 7 and args[5] == "--data-dir"))
            )
        return False
    if len(args) == 4 and args[:3] == ["-m", "sgdemo.hook", "--url"]:
        # Previous releases registered only these two agents and always supplied the marker.
        marker = entry.get("statusMessage") if agent == "zcode" else entry.get("description")
        return agent in ("zcode", "codebuddy") and str(marker).startswith("sgdemo: ")
    if args[:1] == ["-P"]:
        args = args[1:]
    if args[:2] != ["-m", "sgdemo.hook"]:
        return False
    args = args[2:]
    return args[:3] == ["--agent", agent, "--url"] and (
        len(args) == 4 or (len(args) == 6 and args[4] == "--data-dir")
    )


def _mapping(parent: Config, key: str) -> Config:
    value = parent.get(key, {})
    if not isinstance(value, dict):
        raise RuntimeError(f"配置中的 {key} 应为对象，已保留原文件。")
    return value


def _events(agent: str, config: Config) -> Config:
    hooks = _mapping(config, "hooks")
    if agent == "cursor" and "version" in config and config["version"] != 1:
        raise RuntimeError("仅支持 Cursor hooks 版本 1，已保留原文件。")
    if agent == "zcode":
        if "enabled" in hooks and not isinstance(hooks["enabled"], bool):
            raise RuntimeError("ZCode 的 hooks.enabled 应为布尔值，已保留原文件。")
        return _mapping(hooks, "events")
    return hooks


def _strip(
    agent: str,
    events: Config,
    windows: bool,
    frozen_hook: list[str] | None,
    legacy_hook: tuple[str, str] | None,
) -> tuple[dict[str, int], bool]:
    """Filter individual handlers, including obsolete ZCode events, keeping mixed groups intact."""
    counts: dict[str, int] = {}
    found_frozen = removed_frozen = False

    def owned(entry: Any) -> bool:
        nonlocal removed_frozen
        if not isinstance(entry, dict) or not _owned(
            agent, entry, windows=windows, frozen_hook=frozen_hook, legacy_hook=legacy_hook
        ):
            return False
        if (frozen_hook or legacy_hook) and hook_argv(agent, entry, windows=windows)[1:2] == ["hook"]:
            if removed_frozen:
                return False
            removed_frozen = True
        return True

    for name in COMMON_EVENTS if agent == "zcode" else EVENTS[agent]:
        groups = events.get(name, [])
        if not isinstance(groups, list) or not all(isinstance(g, dict) for g in groups):
            raise RuntimeError(f"配置中的 {name} 事件格式错误，已保留原文件。")
        kept = []
        count = 0
        removed_frozen = False
        # We append one frozen handler per event. Prefer it over an identical, earlier user hook.
        for group in reversed(groups):
            if agent == "cursor":
                if owned(group):
                    count += 1
                else:
                    kept.append(group)
                continue
            handlers = group.get("hooks")
            if not isinstance(handlers, list):
                kept.append(group)
                continue
            others = [h for h in reversed(handlers) if not owned(h)]
            count += len(handlers) - len(others)
            if others or not handlers:
                kept.append({**group, "hooks": others[::-1]})
        found_frozen |= removed_frozen
        if count:
            counts[name] = count
            if kept:
                events[name] = kept[::-1]
            else:
                del events[name]
    return counts, found_frozen


def _read_state(agent: str, path: Path) -> tuple[Path, Config]:
    sidecar = path.with_suffix(path.suffix + ".sgdemo-state.json")
    state = read_json(sidecar)
    bridge = state.get("frozen_hook")
    if (state and state.get("agent") != agent) or (
        bridge is not None
        and (
            not isinstance(bridge, list)
            or bridge[1:2] != ["hook"]
            or not all(isinstance(v, str) for v in bridge)
        )
    ):
        raise RuntimeError("配置备份信息不匹配，已保留原文件。")
    return sidecar, state


def inspect_config(
    agent: str,
    path: Path,
    *,
    windows: bool | None = None,
    legacy_hook: tuple[str, str] | None = None,
) -> Config:
    windows = os.name == "nt" if windows is None else windows
    with _LOCK:
        config = read_json(path)
        events = _events(agent, config)
        _, state = _read_state(agent, path)
        legacy_hook = legacy_hook if state and "frozen_hook" not in state else None
        frozen_hook = state.get("frozen_hook")
        counts, found_frozen = _strip(agent, events, windows, frozen_hook, legacy_hook)
        bridge = frozen_hook or legacy_hook
        missing = bool(found_frozen and bridge and not Path(bridge[0]).is_file())
        active = not config.get("disableAllHooks")
        if agent == "gemini":
            active = _mapping(config, "hooksConfig").get("enabled", True)
        if agent == "zcode":
            active = config.get("hooks", {}).get("enabled") is True
        if agent == "cursor":
            active = config.get("version") == 1
        return {
            "hooks_installed": bool(counts),
            "hooks_enabled": bool(active),
            "protected": bool(active and not missing and all(name in counts for name in EVENTS[agent])),
            "hook_count": sum(counts.values()),
            "hook_executable_missing": missing,
        }


def _initial_state(agent: str, original: Config, exists: bool) -> Config:
    hooks = original.get("hooks", {})
    events = _events(agent, original)
    return {
        "agent": agent,
        "file": exists,
        "hooks": "hooks" in original,
        "events": "events" in hooks,
        "empty": [name for name, groups in events.items() if groups == []],
        "enabled": hooks.get("enabled") if agent == "zcode" else None,
        "version": "version" in original,
    }


def _restore(agent: str, config: Config, events: Config, state: Config) -> None:
    for name in state.get("empty", []):
        events.setdefault(name, [])
    hooks = config.get("hooks", {})
    if agent == "zcode":
        if not events and not state.get("events"):
            hooks.pop("events", None)
        # Preserve a manual switch-off made after installation.
        if hooks.get("enabled") is True and state:
            if state["enabled"] is None:
                hooks.pop("enabled")
            else:
                hooks["enabled"] = state["enabled"]
        elif not state and not hooks.get("events"):
            hooks.pop("enabled", None)
    if not hooks and not state.get("hooks"):
        config.pop("hooks", None)
    if agent == "cursor" and state and not state["version"] and (state["hooks"] or not events):
        config.pop("version", None)


def _backup(path: Path, raw: bytes) -> None:
    backup = path.with_suffix(path.suffix + ".sgdemo-bak")
    if backup.exists() and backup.read_bytes() != raw:
        backup = backup.with_name(f"{backup.name}-{hashlib.sha256(raw).hexdigest()[:12]}")
    if not backup.exists():
        atomic_write(backup, raw)


def _frozen_hook_in_block(agent: str, additions: Config, windows: bool) -> list[str] | None:
    groups = next(iter(additions.values()), [])
    if not groups:
        return None
    handler = groups[0] if agent == "cursor" else groups[0]["hooks"][0]
    argv = hook_argv(agent, handler, windows=windows)
    return argv if len(argv) >= 6 and argv[1:5] == ["hook", "--agent", agent, "--url"] else None


def configure(
    agent: str,
    path: Path,
    block: Config | None,
    *,
    windows: bool | None = None,
    legacy_hook: tuple[str, str] | None = None,
) -> int:
    """Return 1/0 for installation, or the number of removed handlers on uninstall."""
    windows = os.name == "nt" if windows is None else windows
    with _LOCK:
        if path.is_symlink():
            raise RuntimeError(f"{path} 是符号链接，已保留原文件。请先检查配置路径。")
        raw = path.read_bytes() if path.exists() else None
        original = read_json(path)
        config = deepcopy(original)
        events = _events(agent, config)
        sidecar, state = _read_state(agent, path)
        next_state = state
        additions = block["events"] if block is not None and agent == "zcode" else block
        new_bridge = _frozen_hook_in_block(agent, additions, windows) if additions is not None else None
        if state and "frozen_hook" not in state:
            # The original desktop release saved the config shape without the invocation.
            # Only adopt a legacy hook aimed at the same program and endpoint.
            if new_bridge is not None:
                legacy_hook = (new_bridge[0], new_bridge[5])
        else:
            legacy_hook = None
        counts, _ = _strip(agent, events, windows, state.get("frozen_hook"), legacy_hook)
        removed = sum(counts.values())

        if additions is not None:
            for name, groups in additions.items():
                events.setdefault(name, []).extend(groups)
            if agent == "zcode":
                config.setdefault("hooks", {}).update(enabled=True, events=events)
            else:
                config["hooks"] = events
            if agent == "cursor":
                config["version"] = 1
            if not state or not removed:
                next_state = _initial_state(agent, original, raw is not None)
            next_state = {**next_state, "frozen_hook": new_bridge}
        elif removed:
            _restore(agent, config, events, state)
        changed = config != original
        state_changed = next_state != state
        if not changed and not state_changed:
            return 0

        if changed and raw is not None and (not state or not removed):
            _backup(path, raw)
        if state_changed:
            write_json(sidecar, next_state)
        try:
            if (path.read_bytes() if path.exists() else None) != raw:
                raise RuntimeError("配置已被其他程序修改，请重试。")
            if block is None and not config and state.get("file") is False:
                path.unlink()
            elif changed:
                write_json(path, config)
        except (OSError, RuntimeError):
            if state_changed:
                if state:
                    write_json(sidecar, state)
                else:
                    sidecar.unlink(missing_ok=True)
            raise
        if block is None:
            sidecar.unlink(missing_ok=True)
            return removed
        return int(changed)
