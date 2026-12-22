"""One-off Claude Code --settings, using the same bridge as the user-level hooks."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from sgdemo.agents import python_for_hooks
from sgdemo.config_manager import DEFAULT_HOOK_TIMEOUT, hooks_block


def settings(
    base_url: str, *, timeout: int = DEFAULT_HOOK_TIMEOUT, data_dir: Path | None = None
) -> dict[str, Any]:
    return {"hooks": hooks_block("claude", base_url, python_for_hooks(), data_dir, timeout)}


def settings_json(base_url: str, *, timeout: int = DEFAULT_HOOK_TIMEOUT) -> str:
    return json.dumps(settings(base_url, timeout=timeout), indent=2)
