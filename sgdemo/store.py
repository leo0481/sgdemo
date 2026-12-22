"""Append-only JSONL sessions with a durable, daemon-wide SSE cursor."""

from __future__ import annotations

import hashlib
import json
import re
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from sgdemo.protection import atomic_write
from sgdemo.reasons import enrich

Event = dict[str, Any]
_SAFE = re.compile(r"[A-Za-z0-9_.-]{1,80}")
SHOWCASE = Path(__file__).resolve().parent / "showcase"


def _records(path: Path) -> Iterator[Event]:
    # JSON strings can contain literal U+2028, U+2029 and U+0085. Only LF ends a JSONL record.
    with path.open(encoding="utf-8", newline="\n") as lines:
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(record, dict):
                yield record


def _line(event: Event) -> str:
    return json.dumps(event, ensure_ascii=False, separators=(",", ":")) + "\n"


class SessionStore:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._cursor = 0
        self._seq: dict[str, int] = {}
        self._checks = self._blocks = 0
        self._recent: list[Event] = []
        for path in self._files():
            for event in _records(path):
                self._index(event)

    def _files(self) -> list[Path]:
        return sorted(self.root.glob("*.jsonl"), key=lambda x: x.stat().st_mtime_ns, reverse=True)

    def path(self, session_id: str) -> Path:
        # Keep historical ASCII filenames readable. The reserved ~ prefix cannot collide with them.
        stem = (
            session_id
            if _SAFE.fullmatch(session_id)
            else "~" + hashlib.sha256(session_id.encode()).hexdigest()
        )
        return self.root / f"{stem}.jsonl"

    def _index(self, event: Event) -> None:
        sid = event.get("session", "")
        self._cursor = max(self._cursor, event.get("stream_seq", 0))
        self._seq[sid] = max(self._seq.get(sid, 0), event.get("seq", 0))
        if event.get("hook") == "PreToolUse":
            self._checks += 1
        if event.get("decision") == "deny":
            self._blocks += 1
            self._recent.append(enrich({k: v for k, v in event.items() if k != "graph"}))
            self._recent.sort(key=lambda e: e.get("t", 0), reverse=True)
            del self._recent[10:]

    def overview(self) -> Event:
        with self._lock:
            return {
                "total_checks": self._checks,
                "total_blocks": self._blocks,
                "recent_blocks": self._recent.copy(),
            }

    def last_seq(self, session_id: str) -> int:
        with self._lock:
            return self._seq.get(session_id, 0)

    def append(self, event: Event) -> None:
        with self._lock:
            event["stream_seq"] = self._cursor + 1
            self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
            with self.path(str(event.get("session", ""))).open("a", encoding="utf-8") as f:
                f.write(_line(event))
            self._index(event)

    def load(self, session_id: str) -> list[Event]:
        with self._lock:
            path = self.path(session_id)
            return [enrich(e) for e in _records(path)] if path.is_file() else []

    def after(self, cursor: int) -> list[Event]:
        with self._lock:
            if cursor >= self._cursor:
                return []
            events = [
                enrich(e) for path in self._files() for e in _records(path) if e.get("stream_seq", 0) > cursor
            ]
            return sorted(events, key=lambda e: e["stream_seq"])

    def load_showcase(self) -> list[Event]:
        """Import each bundled session once, never overwriting a user's recording."""
        imported = []
        with self._lock:
            for src in sorted(SHOWCASE.glob("*.jsonl")):
                events = [enrich(e) for e in _records(src)]
                if not events:
                    continue
                dest = self.path(events[0]["session"])
                if dest.exists():
                    continue
                for offset, event in enumerate(events, 1):
                    event["stream_seq"] = self._cursor + offset
                atomic_write(dest, "".join(map(_line, events)).encode())
                for event in events:
                    self._index(event)
                imported.extend(events)
        return imported

    def list_sessions(self) -> list[Event]:
        with self._lock:
            return [summary for path in self._files() if (summary := self._summary(path))]

    def _summary(self, path: Path) -> Event | None:
        first = last = None
        n = denies = 0
        agents: set[str] = set()
        prompt = cwd = ""
        finished = False
        for event in _records(path):
            first = first or event
            last = event
            n += 1
            denies += event.get("decision") == "deny"
            # Trailing notifications (for example a subagent report that arrives after Stop)
            # must not make a finished turn look live again.
            if event.get("hook") == "UserPromptSubmit":
                finished = False
            elif event.get("hook") == "Stop":
                finished = True
            if agent := event.get("agent"):
                agents.add(agent)
            prompt = prompt or event.get("prompt", "")
            cwd = event.get("cwd") or cwd
        if not first or not last:
            return None
        sid = first.get("session", path.stem)
        return {
            "id": sid if self.path(sid) == path else path.stem,
            "source": first.get("source", "claude"),
            "native_session_id": first.get("native_session_id", sid),
            "turn_id": last.get("turn_id"),
            "started": first.get("t"),
            "prompt": prompt,
            "cwd": cwd,
            "events": n,
            "denies": denies,
            "agents": sorted(agents),
            "status": "done" if finished else "running",
            "labels": (last.get("graph") or {}).get("agents", {}),
            "last_t": last.get("t"),
        }
