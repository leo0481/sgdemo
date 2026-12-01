"""Claude Code hook settings pointing at the monitor daemon (passed via ``claude --settings``).

Hooks from multiple settings levels merge, so this file *adds* to the user's ``~/.claude/settings.json``
instead of replacing it. ``onFailure: block`` makes the agent fail closed when the daemon is down.
"""

from __future__ import annotations

import json
from typing import Any

BLOCKING_EVENTS = ("PreToolUse", "UserPromptSubmit")
OBSERVED_EVENTS = ("PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop", "Stop")


def settings(base_url: str, *, timeout: int = 10) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/hooks"
    hooks: dict[str, list[dict[str, Any]]] = {}
    for event in BLOCKING_EVENTS:
        hooks[event] = [
            {
                "matcher": "*",
                "hooks": [{"type": "http", "url": url, "timeout": timeout, "onFailure": "block"}],
            }
        ]
    for event in OBSERVED_EVENTS:
        hooks[event] = [{"matcher": "*", "hooks": [{"type": "http", "url": url, "timeout": timeout}]}]
    return {"hooks": hooks}


def settings_json(base_url: str, *, timeout: int = 10) -> str:
    return json.dumps(settings(base_url, timeout=timeout), indent=2)
