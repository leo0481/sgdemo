"""Merge and remove only the bridge commands that sgdemo owns."""

from __future__ import annotations

import hashlib
import shlex
import threading
from copy import deepcopy
from pathlib import Path
from typing import Any

from sgdemo.protection import atomic_write, read_json, write_json
from sgdemo.protocols import COMMON_EVENTS, EVENTS

Config = dict[str, Any]
DEFAULT_HOOK_TIMEOUT = 15
_LOCK = threading.RLock()


def bridge_args(agent: str, url: str, directory: Path | None = None) -> list[str]:
    # The agent controls cwd. Import the installed bridge without prepending that directory.
    args = ["-P", "-m", "sgdemo.hook", "--agent", agent, "--url", url.rstrip("/")]
    if directory is not None:
        args.extend(["--data-dir", str(directory.absolute())])
    return args


def hooks_block(
    agent: str, url: str, python: str, directory: Path | None = None, timeout: int = DEFAULT_HOOK_TIMEOUT
) -> Config:
    args = bridge_args(agent, url, directory)
    command = shlex.join([python, *args])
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


def _owned(agent: str, entry: Config) -> bool:
    """Require a complete invocation. Mentions in a path, comment or shell pipeline are unrelated."""
    command = entry.get("command")
    if not isinstance(command, str) or not command:
        return False
    if agent == "zcode":
        args = entry.get("args")
        if entry.get("type") != "process" or not isinstance(args, list):
            return False
    else:
        if entry.get("type", "command") != "command":
            return False
        try:
            args = shlex.split(command)[1:]
        except ValueError:
            return False
    if len(args) == 4 and args[:3] == ["-m", "sgdemo.hook", "--url"]:
        # Previous releases registered only these two agents and always supplied the marker.
        marker = entry.get("statusMessage") if agent == "zcode" else entry.get("description")
        return agent in ("zcode", "codebuddy") and str(marker).startswith("sgdemo: ")
    if args[:1] == ["-P"]:
        args = args[1:]
    return args[:5] == ["-m", "sgdemo.hook", "--agent", agent, "--url"] and (
        len(args) == 6 or (len(args) == 8 and args[6] == "--data-dir")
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


def _strip(agent: str, events: Config) -> dict[str, int]:
    """Filter individual handlers, including obsolete ZCode events, keeping mixed groups intact."""
    counts: dict[str, int] = {}
    for name in COMMON_EVENTS if agent == "zcode" else EVENTS[agent]:
        groups = events.get(name, [])
        if not isinstance(groups, list) or not all(isinstance(g, dict) for g in groups):
            raise RuntimeError(f"配置中的 {name} 事件格式错误，已保留原文件。")
        kept = []
        count = 0
        for group in groups:
            if agent == "cursor":
                if _owned(agent, group):
                    count += 1
                else:
                    kept.append(group)
                continue
            handlers = group.get("hooks")
            if not isinstance(handlers, list):
                kept.append(group)
                continue
            others = [h for h in handlers if not isinstance(h, dict) or not _owned(agent, h)]
            count += len(handlers) - len(others)
            if others or not handlers:
                kept.append({**group, "hooks": others})
        if count:
            counts[name] = count
            if kept:
                events[name] = kept
            else:
                del events[name]
    return counts


def inspect_config(agent: str, path: Path) -> Config:
    with _LOCK:
        config = read_json(path)
        events = _events(agent, config)
        counts = _strip(agent, events)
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
            "protected": bool(active and all(name in counts for name in EVENTS[agent])),
            "hook_count": sum(counts.values()),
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


def configure(agent: str, path: Path, block: Config | None) -> int:
    """Return 1/0 for installation, or the number of removed handlers on uninstall."""
    with _LOCK:
        if path.is_symlink():
            raise RuntimeError(f"{path} 是符号链接，已保留原文件。请先检查配置路径。")
        raw = path.read_bytes() if path.exists() else None
        original = read_json(path)
        config = deepcopy(original)
        events = _events(agent, config)
        removed = sum(_strip(agent, events).values())
        sidecar = path.with_suffix(path.suffix + ".sgdemo-state.json")
        state = read_json(sidecar)
        if state and state.get("agent") != agent:
            raise RuntimeError("配置备份信息不匹配，已保留原文件。")

        if block is not None:
            additions = block["events"] if agent == "zcode" else block
            for name, groups in additions.items():
                events.setdefault(name, []).extend(groups)
            if agent == "zcode":
                config.setdefault("hooks", {}).update(enabled=True, events=events)
            else:
                config["hooks"] = events
            if agent == "cursor":
                config["version"] = 1
        elif removed:
            _restore(agent, config, events, state)
        if config == original:
            return 0

        if raw is not None and (not state or not removed):
            _backup(path, raw)
        if block is not None and (not state or not removed):
            write_json(sidecar, _initial_state(agent, original, raw is not None))
        if (path.read_bytes() if path.exists() else None) != raw:
            raise RuntimeError("配置已被其他程序修改，请重试。")
        if block is None and not config and state.get("file") is False:
            path.unlink()
        else:
            write_json(path, config)
        if block is None:
            sidecar.unlink(missing_ok=True)
            return removed
        return 1
