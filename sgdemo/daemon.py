"""The monitor daemon: receives Claude Code hook events, enforces, records, and streams to the UI.

Like ``dsh web``, one process serves everything: ``POST /hooks`` (the agent side), ``/api/*`` and
SSE (the UI side), and the built frontend at ``/``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import queue
import time
import webbrowser
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles

from sgdemo.adapter import HookAdapter
from sgdemo.store import SessionStore

log = logging.getLogger("sgdemo")

NOT_BUILT = """<!doctype html><meta charset="utf-8"><title>sgdemo</title>
<body style="font:15px/1.6 -apple-system,system-ui;background:#0b0f17;color:#cbd5e1;padding:48px">
<h2 style="color:#f8fafc">SpecGraph monitor is running</h2>
<p>The UI has not been built yet. Run:</p>
<pre style="background:#111827;padding:12px;border-radius:8px">
pnpm --dir ui install &amp;&amp; pnpm --dir ui build</pre>
<p>Then reload. Hook endpoint: <code>POST /hooks</code>; sessions: <code>/api/sessions</code>.</p>
"""


class Monitor:
    """Routes hook payloads to one :class:`HookAdapter` per Claude Code session and fans events out."""

    def __init__(self, store: SessionStore, *, auto_allow: bool = True) -> None:
        self.store = store
        self.auto_allow = auto_allow
        self.adapters: dict[str, HookAdapter] = {}
        self.order: list[str] = []
        self.subscribers: list[queue.SimpleQueue] = []

    def _adapter(self, session_id: str) -> HookAdapter:
        if session_id not in self.adapters:
            a = HookAdapter(auto_allow=self.auto_allow, sink=self._on_event)
            self.adapters[session_id] = a
            self.order.append(session_id)
        return self.adapters[session_id]

    def _on_event(self, event: dict[str, Any]) -> None:
        self.store.append(event)
        for q in list(self.subscribers):
            try:
                q.put_nowait(event)
            except Exception:  # noqa: BLE001
                pass

    def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        session_id = str(payload.get("session_id") or "default")
        hook = payload.get("hook_event_name")
        if hook == "UserPromptSubmit":
            adapter = self._adapter(session_id)
        elif session_id in self.adapters:
            adapter = self.adapters[session_id]
        elif self.order:
            adapter = self.adapters[self.order[-1]]  # events without a known session: latest
        else:
            return {}
        return adapter.handle(payload)

    def subscribe(self) -> queue.SimpleQueue:
        q: queue.SimpleQueue = queue.SimpleQueue()
        self.subscribers.append(q)
        return q

    def unsubscribe(self, q: queue.SimpleQueue) -> None:
        if q in self.subscribers:
            self.subscribers.remove(q)


def create_app(
    *,
    runs_dir: Path,
    ui_dist: Path | None = None,
    auto_allow: bool = True,
) -> tuple[FastAPI, Monitor]:
    store = SessionStore(runs_dir / "sessions")
    monitor = Monitor(store, auto_allow=auto_allow)
    app = FastAPI(title="sgdemo", docs_url=None, redoc_url=None)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "sessions": len(monitor.adapters), "t": time.time()}

    @app.post("/hooks")
    async def hooks(request: Request) -> JSONResponse:
        try:
            payload = await request.json()
        except Exception:  # noqa: BLE001
            raise HTTPException(status_code=400, detail="invalid JSON") from None
        # Exceptions propagate as 500 on purpose: with onFailure=block the agent then fails closed.
        out = monitor.handle(payload)
        if out:
            log.info(
                "%s %s -> %s",
                payload.get("hook_event_name"),
                payload.get("tool_name", ""),
                json.dumps(out)[:160],
            )
        return JSONResponse(out)

    @app.get("/api/sessions")
    def sessions() -> list[dict[str, Any]]:
        return store.list_sessions()

    @app.get("/api/sessions/{session_id}/events")
    def events(session_id: str) -> list[dict[str, Any]]:
        return store.load(session_id)

    @app.get("/api/sessions/{session_id}/graph")
    def graph(session_id: str) -> dict[str, Any]:
        evs = store.load(session_id)
        if not evs:
            raise HTTPException(status_code=404, detail="no such session")
        return evs[-1]["graph"]

    @app.get("/api/stream")
    async def stream() -> StreamingResponse:
        q = monitor.subscribe()

        async def gen():
            try:
                yield f"data: {json.dumps({'type': 'hello', 't': time.time()})}\n\n"
                loop = asyncio.get_running_loop()
                while True:
                    try:
                        ev = await loop.run_in_executor(None, q.get, True, 15)
                    except queue.Empty:
                        yield ": ping\n\n"
                        continue
                    yield f"data: {json.dumps({'type': 'event', **ev}, separators=(',', ':'))}\n\n"
            except asyncio.CancelledError:  # client disconnected
                pass
            finally:
                monitor.unsubscribe(q)

        return StreamingResponse(
            gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    dist = ui_dist or (Path(__file__).resolve().parents[1] / "ui" / "dist")
    if (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}")
        def spa(full_path: str) -> Response:
            candidate = dist / full_path
            if full_path and candidate.is_file():
                return FileResponse(candidate)
            return FileResponse(dist / "index.html")

    else:

        @app.get("/")
        def not_built() -> Response:
            return Response(NOT_BUILT, media_type="text/html")

    return app, monitor


def open_url(url: str) -> None:
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001
        log.warning("could not open browser for %s", url)
