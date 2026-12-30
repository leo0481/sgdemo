"""User-level agent discovery and hook installation. No agent subprocesses are started."""

from __future__ import annotations

import os
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sgdemo.config_manager import configure, hooks_block, inspect_config

DEFAULT_PORT = 8790
DEFAULT_HOST = "127.0.0.1"
DEFAULT_URL = f"http://{DEFAULT_HOST}:{DEFAULT_PORT}"


@dataclass(frozen=True)
class Agent:
    title: str
    cli: tuple[str, ...]
    apps: tuple[str, ...]
    env: str
    filename: str
    hint: str


AGENTS = {
    "claude": Agent(
        "Claude Code",
        ("claude",),
        ("Claude",),
        "CLAUDE_CONFIG_DIR",
        "settings.json",
        "请新建 Claude Code 会话，原有权限设置继续生效。",
    ),
    "codex": Agent(
        "Codex CLI",
        ("codex",),
        ("Codex",),
        "CODEX_HOME",
        "hooks.json",
        "请使用 Codex CLI 0.167.0 或更新版本。首次启用或配置变更后，可能需在 Codex 的 /hooks 中确认信任。",
    ),
    "codebuddy": Agent(
        "WorkBuddy / CodeBuddy",
        ("codebuddy", "workbuddy"),
        ("WorkBuddy", "CodeBuddy"),
        "CODEBUDDY_CONFIG_DIR",
        "settings.json",
        "请重启 WorkBuddy 桌面端或 CodeBuddy CLI。",
    ),
    "zcode": Agent(
        "ZCode",
        ("zcode", "zcode-cli"),
        ("ZCode",),
        "ZCODE_HOME",
        "cli/config.json",
        "请在 ZCode 中新建会话或执行 /reload。",
    ),
    "cursor": Agent(
        "Cursor",
        ("cursor", "cursor-agent"),
        ("Cursor",),
        "CURSOR_CONFIG_DIR",
        "hooks.json",
        "请在 Cursor 中重新加载窗口并新建对话。",
    ),
    "gemini": Agent(
        "Gemini CLI", ("gemini",), (), "GEMINI_CONFIG_DIR", "settings.json", "请重启 Gemini CLI 并新建会话。"
    ),
}


def python_for_hooks() -> str:
    if getattr(sys, "frozen", False):
        return sys.executable
    return os.environ.get("SGDEMO_PYTHON") or sys.executable


def config_path(agent: str) -> Path:
    spec = AGENTS[agent]
    directory = Path(os.environ.get(spec.env) or Path.home() / f".{agent}").expanduser()
    return directory / spec.filename


def install(
    agent: str,
    url: str = DEFAULT_URL,
    python: str | None = None,
    *,
    path: Path | None = None,
    data_dir: Path | None = None,
) -> tuple[Path, bool]:
    path = path or config_path(agent)
    block = hooks_block(agent, url, python or python_for_hooks(), data_dir)
    return path, bool(configure(agent, path, block))


def _legacy_frozen_hook(url: str) -> tuple[str, str] | None:
    if getattr(sys, "frozen", False):
        return python_for_hooks(), url
    return None


def uninstall(agent: str, *, path: Path | None = None, url: str = DEFAULT_URL) -> tuple[Path, int]:
    path = path or config_path(agent)
    return path, configure(agent, path, None, legacy_hook=_legacy_frozen_hook(url))


def status(agent: str, *, url: str = DEFAULT_URL) -> dict[str, Any]:
    spec = AGENTS[agent]
    path = config_path(agent)
    cli = next((exe for name in spec.cli if (exe := shutil.which(name))), None)
    desktop = next(
        (
            str(app)
            for root in (Path("/Applications"), Path.home() / "Applications")
            for name in spec.apps
            if (app := root / f"{name}.app").exists()
        ),
        None,
    )
    installed = bool(cli or desktop)
    error = ""
    try:
        hooks = inspect_config(agent, path, legacy_hook=_legacy_frozen_hook(url))
    except (OSError, RuntimeError) as exc:
        hooks = {
            "hooks_installed": False,
            "hooks_enabled": False,
            "protected": False,
            "hook_count": 0,
            "hook_executable_missing": False,
        }
        error = str(exc)
    if error:
        state = "配置无法读取，请检查文件后重试"
    elif hooks["hook_executable_missing"]:
        state = "钩子的保护服务可执行文件已丢失，请重新开启防护"
    elif hooks["protected"]:
        state = "已开启防护"
    elif hooks["hooks_installed"]:
        state = "防护配置不完整或钩子已停用"
    else:
        state = "未开启防护"
    if not installed:
        state = "未检测到应用，" + state
    elif agent == "codebuddy":
        state = (
            ("已检测到桌面端和 CLI" if desktop and cli else "已检测到桌面端" if desktop else "已检测到 CLI")
            + "，"
            + state
        )
    return {
        "id": agent,
        "title": spec.title,
        "installed": installed,
        "cli": cli,
        "desktop_mac": bool(desktop),
        "desktop_path": desktop,
        "config": str(path),
        "config_exists": path.is_file(),
        "config_error": error,
        **hooks,
        "enabled": hooks["protected"],
        "status_zh": state,
        "hint_zh": spec.hint,
    }


def detect(*, url: str = DEFAULT_URL) -> dict[str, dict[str, Any]]:
    return {agent: status(agent, url=url) for agent in AGENTS}


# Compatibility with existing CLI integrations.
def zcode_config_path() -> Path:
    return config_path("zcode")


def codebuddy_config_path() -> Path:
    return config_path("codebuddy")


def zcode_hooks_block(url: str, python: str) -> dict[str, Any]:
    return hooks_block("zcode", url, python)


def codebuddy_hooks_block(url: str, python: str) -> dict[str, Any]:
    return hooks_block("codebuddy", url, python)


def install_zcode(url: str, python: str, *, path: Path | None = None) -> tuple[Path, bool]:
    return install("zcode", url, python, path=path)


def uninstall_zcode(*, path: Path | None = None) -> tuple[Path, int]:
    return uninstall("zcode", path=path)


def install_codebuddy(url: str, python: str, *, path: Path | None = None) -> tuple[Path, bool]:
    return install("codebuddy", url, python, path=path)


def uninstall_codebuddy(*, path: Path | None = None) -> tuple[Path, int]:
    return uninstall("codebuddy", path=path)
