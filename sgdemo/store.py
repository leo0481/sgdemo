"""Session persistence: one JSONL file per Claude Code session under ``runs/sessions/``.

Each line is one event dict as produced by :class:`sgdemo.adapter.HookAdapter` (already containing the
UI-shaped graph snapshot), so replay is a plain file read with no re-evaluation.
"""

from __future__ import annotations

import json
import re
import threading
from pathlib import Path
from typing import Any

_SAFE = re.compile(r"[^A-Za-z0-9_.-]")


class SessionStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def path(self, session_id: str) -> Path:
        return self.root / f"{_SAFE.sub('_', session_id)[:80] or 'session'}.jsonl"

    def append(self, event: dict[str, Any]) -> None:
        line = json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"
        with self._lock:
            self.root.mkdir(parents=True, exist_ok=True)  # runs/ may be cleaned while we run
            with self.path(str(event.get("session", ""))).open("a", encoding="utf-8") as f:
                f.write(line)

    def load(self, session_id: str) -> list[dict[str, Any]]:
        p = self.path(session_id)
        if not p.exists():
            return []
        events: list[dict[str, Any]] = []
        for line in p.read_text(encoding="utf-8").splitlines():
            if line.strip():
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return events

    def list_sessions(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.root.exists():
            return out
        for p in sorted(self.root.glob("*.jsonl"), key=lambda x: x.stat().st_mtime, reverse=True):
            sid = p.stem
            first = last = None
            n = denies = 0
            agents: set[str] = set()
            with p.open(encoding="utf-8") as f:
                for line in f:
                    if not line.strip():
                        continue
                    try:
                        ev = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    first = first or ev
                    last = ev
                    n += 1
                    if ev.get("decision") == "deny":
                        denies += 1
                    if ev.get("agent"):
                        agents.add(ev["agent"])
            if first is None:
                continue
            out.append(
                {
                    "id": sid,
                    "started": first.get("t"),
                    "prompt": first.get("prompt", ""),
                    "cwd": first.get("cwd", ""),
                    "events": n,
                    "denies": denies,
                    "agents": sorted(agents),
                    "status": "done" if (last or {}).get("hook") == "Stop" else "running",
                    "labels": ((last or {}).get("graph") or {}).get("agents", {}),
                    "last_t": (last or {}).get("t"),
                }
            )
        return out
