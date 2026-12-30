"""Shared data paths and atomic settings I/O for the daemon and its short-lived hooks."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Literal

Mode = Literal["daily", "strict"]
ROOT = Path(__file__).resolve().parents[1]
_SETTINGS_LOCK = threading.Lock()


def data_dir() -> Path:
    if override := os.getenv("SGDEMO_DATA_DIR") or os.getenv("SGDEMO_RUNS"):
        return Path(override).expanduser().absolute()
    if not getattr(sys, "frozen", False) and (ROOT / "pyproject.toml").is_file():
        return ROOT / "runs"
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    elif os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "sgdemo"


def runs_dir() -> Path:
    if override := os.getenv("SGDEMO_RUNS"):
        return Path(override).expanduser().absolute()
    root = data_dir()
    return root if root.name == "runs" else root / "runs"


def atomic_write(path: Path, content: bytes) -> None:
    """Commit a private file in the same directory so replacement is atomic."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as temp:
        tmp = Path(temp.name)
        try:
            temp.write(content)
            temp.flush()
            os.fsync(temp.fileno())
            temp.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def write_json(path: Path, obj: dict[str, Any]) -> None:
    atomic_write(path, (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode())


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("存在重复字段")
    return result


def read_json(path: Path) -> dict[str, Any]:
    try:
        content = path.read_text(encoding="utf-8-sig")
        obj = json.loads(content, object_pairs_hook=_unique)
    except FileNotFoundError:
        return {}
    except ValueError as exc:
        raise RuntimeError(f"{path} 的 JSON 格式错误，配置未修改。{exc}") from exc
    if not isinstance(obj, dict):
        raise RuntimeError(f"{path} 的顶层必须是 JSON 对象，配置未修改。")
    return obj


def get_mode(directory: Path | None = None) -> Mode:
    try:
        settings = read_json((directory or data_dir()) / "settings.json")
    except (OSError, RuntimeError):
        return "daily"
    return "strict" if settings.get("mode") == "strict" else "daily"


def set_mode(mode: Mode, directory: Path | None = None) -> None:
    if mode not in ("daily", "strict"):
        raise ValueError("防护模式必须为 daily 或 strict")
    path = (directory or data_dir()) / "settings.json"
    with _SETTINGS_LOCK:
        settings = read_json(path)
        if settings.get("mode") != mode:
            write_json(path, {**settings, "mode": mode})
