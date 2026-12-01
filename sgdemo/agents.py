"""Hook configuration for agents whose hooks are child processes (ZCode, WorkBuddy / CodeBuddy).

Both agents read Claude Code's hook payload and decision format, so the monitor itself is shared; only
where the hook is registered differs:

- **ZCode**: ``~/.zcode/cli/config.json`` → ``hooks.enabled`` + ``hooks.events.<Event>[].hooks[]`` with a
  ``process`` runner (``command`` + ``args``). Hooks there are *disabled* unless ``hooks.enabled`` is true.
  Workspace hooks (``<project>/.zcode/config.json``) need a Trust click in the UI, so we register at
  user scope.
- **WorkBuddy / CodeBuddy Code CLI**: ``~/.codebuddy/settings.json`` → ``hooks.<Event>[].hooks[]`` with a
  ``command`` shell string. Project-level files need review in ``/hooks``; user scope does not.

:func:`install` merges into the existing file (other hooks / settings are kept) and never removes
anything; :func:`uninstall` removes only the entries this module wrote (tagged by ``sgdemo`` in the
hook's description / command).
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

MARK = "sgdemo"
DEFAULT_PORT = 8790
DEFAULT_HOST = "127.0.0.1"

BLOCKING_EVENTS = ("PreToolUse", "UserPromptSubmit")
OBSERVED_EVENTS = ("PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop", "Stop")


def python_for_hooks() -> str:
    """Interpreter that can ``import sgdemo``: the current one (venv) if installed, else a best effort."""
    return os.environ.get("SGDEMO_PYTHON") or sys.executable


def bridge_args(url: str) -> list[str]:
    return ["-m", "sgdemo.hook", "--url", url]


def _events() -> list[str]:
    return [*BLOCKING_EVENTS, *OBSERVED_EVENTS]


# ------------------------------------------------------------------ ZCode
def zcode_config_path() -> Path:
    return Path(os.environ.get("ZCODE_HOME") or Path.home() / ".zcode") / "cli" / "config.json"


def zcode_hooks_block(url: str, python: str) -> dict[str, Any]:
    """The ``hooks`` subtree ZCode expects (``enabled`` + ``events``), with only our entries."""
    events: dict[str, list[dict[str, Any]]] = {}
    for ev in _events():
        events[ev] = [
            {
                "matcher": "*",
                "hooks": [
                    {
                        "type": "process",
                        "command": python,
                        "args": bridge_args(url),
                        "timeoutMs": 8000,
                        "statusMessage": f"{MARK}: {ev}",
                        "onError": "deny" if ev in BLOCKING_EVENTS else "allow",
                    }
                ],
            }
        ]
    return {"enabled": True, "events": events}


# ------------------------------------------------------------------ WorkBuddy / CodeBuddy
def codebuddy_config_path() -> Path:
    return Path(os.environ.get("CODEBUDDY_CONFIG_DIR") or Path.home() / ".codebuddy") / "settings.json"


def _shell_quote(s: str) -> str:
    return "'" + s.replace("'", "'\\''") + "'"


def codebuddy_hooks_block(url: str, python: str) -> dict[str, Any]:
    """The ``hooks`` subtree WorkBuddy expects: ``hooks.<Event>[]`` with ``command`` shell strings."""
    cmd = " ".join(_shell_quote(p) for p in [python, *bridge_args(url)])
    hooks: dict[str, list[dict[str, Any]]] = {}
    for ev in _events():
        entry: dict[str, Any] = {
            "hooks": [{"type": "command", "command": cmd, "timeout": 10, "description": f"{MARK}: {ev}"}]
        }
        if ev in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
            entry["matcher"] = "*"
        hooks[ev] = [entry]
    return hooks


# ------------------------------------------------------------------ merge
def _is_ours_zcode(hook: dict[str, Any]) -> bool:
    args = hook.get("args") or []
    return any("sgdemo.hook" in str(a) for a in args) or str(hook.get("statusMessage", "")).startswith(MARK)


def _is_ours_codebuddy(hook: dict[str, Any]) -> bool:
    return MARK in str(hook.get("command", "")) or str(hook.get("description", "")).startswith(MARK)


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = path.read_text(encoding="utf-8").strip()
    if not text:
        return {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise RuntimeError(f"{path} is not valid JSON ({e}); fix it by hand first") from e
    if not isinstance(data, dict):
        raise RuntimeError(f"{path} does not contain a JSON object")
    return data


def _save(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        (path.with_suffix(path.suffix + ".sgdemo-bak")).write_text(
            path.read_text(encoding="utf-8"), encoding="utf-8"
        )
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def install_zcode(url: str, python: str, *, path: Path | None = None) -> tuple[Path, bool]:
    """Merge our hooks into ZCode's user config. Returns (path, changed)."""
    path = path or zcode_config_path()
    cfg = _load(path)
    hooks = cfg.get("hooks") if isinstance(cfg.get("hooks"), dict) else {}
    ours = zcode_hooks_block(url, python)
    new_hooks: dict[str, Any] = dict(hooks)
    new_hooks["enabled"] = True
    events = dict(hooks.get("events") or {})
    merged = dict(events)
    for ev, groups in ours["events"].items():
        existing = [
            g for g in (events.get(ev) or []) if not any(_is_ours_zcode(h) for h in g.get("hooks", []))
        ]
        merged[ev] = [*existing, *groups]
    changed = merged != events or hooks.get("enabled") is not True
    new_hooks["events"] = merged
    cfg["hooks"] = new_hooks
    if changed:
        _save(path, cfg)
    return path, changed


def uninstall_zcode(*, path: Path | None = None) -> tuple[Path, int]:
    path = path or zcode_config_path()
    cfg = _load(path)
    hooks = cfg.get("hooks") or {}
    events = hooks.get("events") or {}
    removed = 0
    for ev in list(events):
        kept: list[dict[str, Any]] = []
        for g in events[ev]:
            kept_hooks = [h for h in g.get("hooks", []) if not _is_ours_zcode(h)]
            removed += len(g.get("hooks", [])) - len(kept_hooks)
            if kept_hooks:
                g = {**g, "hooks": kept_hooks}
                kept.append(g)
        if kept:
            events[ev] = kept
        else:
            events.pop(ev, None)
    if events:
        hooks["events"] = events
    else:
        cfg.pop("hooks", None)
    _save(path, cfg)
    return path, removed


def install_codebuddy(url: str, python: str, *, path: Path | None = None) -> tuple[Path, bool]:
    path = path or codebuddy_config_path()
    cfg = _load(path)
    hooks = cfg.get("hooks") if isinstance(cfg.get("hooks"), dict) else {}
    ours = codebuddy_hooks_block(url, python)
    new_hooks: dict[str, Any] = dict(hooks)
    changed = False
    for ev, groups in ours.items():
        existing = [
            g for g in (hooks.get(ev) or []) if not any(_is_ours_codebuddy(h) for h in g.get("hooks", []))
        ]
        merged = [*existing, *groups]
        if merged != hooks.get(ev):
            changed = True
        new_hooks[ev] = merged
    cfg["hooks"] = new_hooks
    if changed:
        _save(path, cfg)
    return path, changed


def uninstall_codebuddy(*, path: Path | None = None) -> tuple[Path, int]:
    path = path or codebuddy_config_path()
    cfg = _load(path)
    hooks = cfg.get("hooks") or {}
    removed = 0
    for ev in list(hooks):
        kept: list[dict[str, Any]] = []
        for g in hooks[ev]:
            kept_hooks = [h for h in g.get("hooks", []) if not _is_ours_codebuddy(h)]
            removed += len(g.get("hooks", [])) - len(kept_hooks)
            if kept_hooks:
                kept.append({**g, "hooks": kept_hooks})
        if kept:
            hooks[ev] = kept
        else:
            hooks.pop(ev, None)
    if hooks:
        cfg["hooks"] = hooks
    else:
        cfg.pop("hooks", None)
    _save(path, cfg)
    return path, removed


# ------------------------------------------------------------------ detection
def detect() -> dict[str, dict[str, Any]]:
    """Which supported agents are installed on this machine, and whether our hooks are present."""
    out: dict[str, dict[str, Any]] = {}

    def cli_path(names: tuple[str, ...]) -> str | None:
        for n in names:
            p = shutil.which(n)
            if p:
                return p
        return None

    zpath = zcode_config_path()
    zcfg = _load(zpath) if zpath.exists() else {}
    zinstalled = (
        any(
            _is_ours_zcode(h)
            for groups in (zcfg.get("hooks", {}).get("events", {}) or {}).values()
            for g in groups
            for h in g.get("hooks", [])
        )
        if zcfg
        else False
    )
    out["zcode"] = {
        "title": "ZCode (Z.ai)",
        "cli": cli_path(("zcode", "zcode-cli")),
        "desktop_mac": Path("/Applications/ZCode.app").exists(),
        "config": str(zpath),
        "hooks_installed": zinstalled,
        "hooks_enabled": bool((zcfg.get("hooks") or {}).get("enabled")) if zcfg else False,
    }

    cpath = codebuddy_config_path()
    ccfg = _load(cpath) if cpath.exists() else {}
    cinstalled = (
        any(
            _is_ours_codebuddy(h)
            for groups in (ccfg.get("hooks", {}) or {}).values()
            for g in groups
            for h in g.get("hooks", [])
        )
        if ccfg
        else False
    )
    out["codebuddy"] = {
        "title": "WorkBuddy / CodeBuddy Code CLI (Tencent)",
        "cli": cli_path(("codebuddy", "workbuddy")),
        "desktop_mac": Path("/Applications/WorkBuddy.app").exists()
        or Path("/Applications/CodeBuddy.app").exists(),
        "config": str(cpath),
        "hooks_installed": cinstalled,
    }

    out["claude"] = {
        "title": "Claude Code (Anthropic)",
        "cli": cli_path(("claude",)),
        "desktop_mac": Path("/Applications/Claude.app").exists(),
        "config": "launched with --settings (nothing written to ~/.claude)",
        "hooks_installed": None,
    }
    return out
