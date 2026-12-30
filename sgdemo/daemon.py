"""The monitor daemon: receives agent hook events, enforces, records, and streams to the UI.

Like ``dsh web``, one process serves everything: ``POST /hooks`` (the agent side), ``/api/*`` and
SSE (the UI side), and the built frontend at ``/``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import threading
import time
import webbrowser
from collections.abc import AsyncIterator, Callable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, StrictBool

from sgdemo import agents, protection, relay, scenario
from sgdemo.adapter import HookAdapter, LiveSession
from sgdemo.judge_settings import JudgeSettings, JudgeSettingsError
from sgdemo.llm_judge import JudgeContext, JudgeVerdict, LLMJudge
from sgdemo.protocols import COMMON_EVENTS, normalize_payload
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


class _MonitorStore(SessionStore):
    """Count escalation notifications in the same pass as checks and blocks, including on restart."""

    def __init__(self, root: Path) -> None:
        self._escalations = 0
        super().__init__(root)

    def _index(self, event: dict[str, Any]) -> None:
        super()._index(event)
        if event.get("kind") == "escalation":
            self._escalations += 1

    def overview(self) -> dict[str, Any]:
        with self._lock:
            return {**super().overview(), "escalations": self._escalations}


class Monitor:
    """Serialize updates to each graph and the shared stream in the same order as the log."""

    def __init__(
        self,
        store: SessionStore,
        *,
        auto_allow: bool = False,
        judge: Any = None,
        judge_config: JudgeSettings | None = None,
        mode_provider: Callable[[], str] | None = None,
    ) -> None:
        self.store = store
        self.auto_allow = auto_allow
        self.judge = judge
        self._judge_config = judge_config or JudgeSettings.from_judge(judge)
        self.judge_source = "ui" if judge_config else "env" if judge is not None else "none"
        self.mode_provider = mode_provider
        self.adapters: dict[str, HookAdapter] = {}
        self.subscribers: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
        self._lock = threading.RLock()
        self._session_locks: dict[str, threading.Lock] = {}

    @property
    def judge_model(self) -> str:
        config = self.judge_info()
        return config["model"] if config["enabled"] else ""

    def judge_info(self) -> dict[str, Any]:
        with self._lock:
            return self._judge_config.public(self.judge_source)

    def save_judge(self, directory: Path, data: Any) -> dict[str, Any]:
        with self._lock:
            config = JudgeSettings.parse(data, self._judge_config)
            values = config.model_dump()
            judge = LLMJudge.from_config(values)
            protection.write_json(directory / "judge.json", values)
            self._judge_config = config
            self.judge_source = "ui"
            self.judge = judge
            for adapter in self.adapters.values():
                adapter.replace_judge(judge)
            return self.judge_info()

    def _publish(self, event: dict[str, Any]) -> None:
        for loop, queue in self.subscribers:
            try:
                loop.call_soon_threadsafe(queue.put_nowait, event)
            except RuntimeError:
                # The SSE client may disconnect while a hook decision is being committed.
                log.debug("SSE event loop closed during delivery")

    def _on_event(self, event: dict[str, Any]) -> None:
        with self._lock:
            self.store.append(event)
            self._publish(event)

    def _resume_denials(self, session: LiveSession) -> None:
        if session.seq:
            for event in self.store.load(session.id):
                if event.get("hook") == "PreToolUse":
                    session.count_decision(event.get("decision", "pass"))

    def handle(self, payload: dict[str, Any], source: str | None = None) -> dict[str, Any]:
        normalized = normalize_payload(payload, source)
        if normalized["hook_event_name"] not in COMMON_EVENTS:
            return {}
        sid = normalized["session_id"]
        with self._lock:
            if sid not in self.adapters:
                self.adapters[sid] = HookAdapter(
                    auto_allow=self.auto_allow,
                    sink=self._on_event,
                    initial_seq=self.store.last_seq(sid),
                    session_factory=self._resume_denials,
                    judge=self.judge,
                    mode_provider=self.mode_provider,
                )
                self._session_locks[sid] = threading.Lock()
            lock = self._session_locks[sid]
        # Preserve order within one graph without holding the stream lock during network I/O.
        with lock:
            adapter = self.adapters[sid]
            # A Relay decision can precede the first event carrying the native ID.
            if normalized["source"] == "relay" and payload.get("native_session_id") and adapter.session:
                adapter.session.native_session_id = normalized["native_session_id"]
            return adapter.handle_normalized(normalized)

    def load_showcase(self) -> list[str]:
        with self._lock:
            imported = self.store.load_showcase()
            for event in imported:
                self._publish(event)
            return sorted({e["session"] for e in imported})

    async def stream(self, cursor: int | None) -> AsyncIterator[str]:
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        subscriber = (asyncio.get_running_loop(), queue)
        # Subscribe and collect the backlog under one lock. A concurrent event belongs to
        # exactly one of the two, even on a reconnect that crosses a session boundary.
        with self._lock:
            if cursor is not None:
                for event in self.store.after(cursor):
                    queue.put_nowait(event)
            self.subscribers.append(subscriber)
        try:
            yield f"data: {json.dumps({'type': 'hello', 't': time.time()})}\n\n"
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), 5)
                except TimeoutError:
                    yield ": ping\n\n"
                    continue
                data = json.dumps({"type": "event", **event}, separators=(",", ":"))
                yield f"id: {event['stream_seq']}\ndata: {data}\n\n"
        finally:
            with self._lock:
                self.subscribers.remove(subscriber)


class Toggle(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mode: protection.Mode


class Prepare(BaseModel):
    model_config = ConfigDict(extra="forbid")
    kind: scenario.Kind = "zh-demo"
    reset: StrictBool = False


_LOCAL_ORIGIN = r"(?:https?://(?:localhost|127\.0\.0\.1|\[::1\]|tauri\.localhost)(?::\d+)?|tauri://localhost)"


async def _check_origin(request: Request) -> None:
    # CORS alone cannot prevent a cross-origin form POST that has no response reader.
    origin = request.headers.get("origin")
    if request.method in {"POST", "PUT"} and request.url.path.startswith("/api/") and origin:
        if not re.fullmatch(_LOCAL_ORIGIN, origin):
            raise HTTPException(403, "仅允许在本机监控界面中修改设置。")


def create_app(
    *,
    runs_dir: Path,
    ui_dist: Path | None = None,
    auto_allow: bool = False,
    data_dir: Path | None = None,
    base_url: str = agents.DEFAULT_URL,
    judge: Any = None,
    enable_llm_judge: bool = False,
) -> tuple[FastAPI, Monitor]:
    store = _MonitorStore(runs_dir / "sessions")
    directory = data_dir or runs_dir
    judge_config = JudgeSettings.load(directory) if judge is None else None
    if judge_config is not None:
        judge = LLMJudge.from_config(judge_config.model_dump())
    elif judge is None and enable_llm_judge:
        judge = LLMJudge.from_env()
    monitor = Monitor(
        store,
        auto_allow=auto_allow,
        judge=judge,
        judge_config=judge_config,
        mode_provider=lambda: protection.get_mode(directory),
    )
    app = FastAPI(title="sgdemo", docs_url=None, redoc_url=None, dependencies=[Depends(_check_origin)])
    app.add_middleware(
        CORSMiddleware,
        allow_origin_regex=_LOCAL_ORIGIN,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    def health() -> dict[str, Any]:
        return {"ok": True, "sessions": len(monitor.adapters), "t": time.time()}

    @app.post("/hooks")
    async def hooks(request: Request, agent: str | None = None) -> JSONResponse:
        try:
            payload = await request.json()
        except ValueError:
            raise HTTPException(400, "无效的 JSON 请求") from None
        if not isinstance(payload, dict):
            raise HTTPException(400, "事件必须是 JSON 对象")
        try:
            return JSONResponse(await asyncio.to_thread(monitor.handle, payload, agent))
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        config = monitor.judge_info()
        return {
            **health(),
            "status": "running",
            "mode": protection.get_mode(directory),
            "llm_judge_enabled": config["enabled"],
            "llm_judge_model": config["model"] if config["enabled"] else "",
            "judge_source": config["source"],
            "protected_agents": sum(a["protected"] for a in agents.detect(url=base_url).values()),
            **store.overview(),
        }

    @app.get("/api/agents")
    def list_agents() -> list[dict[str, Any]]:
        return list(agents.detect(url=base_url).values())

    @app.post("/api/agents/{agent_id}/protection")
    def toggle(agent_id: str, body: Toggle) -> dict[str, Any]:
        if agent_id not in agents.AGENTS:
            raise HTTPException(404, "不支持的 Agent")
        try:
            if body.enabled:
                _, changed = agents.install(agent_id, base_url, data_dir=directory)
            else:
                _, changed = agents.uninstall(agent_id, url=base_url)
        except (OSError, RuntimeError) as exc:
            raise HTTPException(409, f"无法更新防护配置。{exc}") from exc
        status = agents.status(agent_id, url=base_url)
        return {
            "agent": status,
            "changed": bool(changed),
            "message_zh": status["status_zh"] + "。" + status["hint_zh"],
        }

    @app.get("/api/relay")
    def relay_status() -> dict[str, Any]:
        return relay.status()

    @app.post("/api/relay/install")
    def relay_install() -> dict[str, Any]:
        try:
            return relay.install(base_url, data_dir=directory)
        except (OSError, RuntimeError) as exc:
            raise HTTPException(409, f"无法安装 NeMo Relay 监控插件。{exc}") from exc

    @app.post("/api/relay/uninstall")
    def relay_uninstall() -> dict[str, Any]:
        try:
            return relay.uninstall()
        except (OSError, RuntimeError) as exc:
            raise HTTPException(409, f"无法卸载 NeMo Relay 监控插件。{exc}") from exc

    @app.put("/api/settings")
    def settings(body: Settings) -> dict[str, Any]:
        try:
            protection.set_mode(body.mode, directory)
        except (RuntimeError, OSError) as exc:
            raise HTTPException(409, f"无法保存防护模式。{exc}") from exc
        return {
            "mode": body.mode,
            "message_zh": "已切换到严格模式。" if body.mode == "strict" else "已切换到日常防护。",
        }

    @app.get("/api/judge")
    def get_judge() -> dict[str, Any]:
        return monitor.judge_info()

    @app.put("/api/judge")
    async def put_judge(request: Request) -> dict[str, Any]:
        # FastAPI's default validation detail includes the submitted input, including secrets.
        try:
            data = await request.json()
        except (ValueError, RecursionError):
            raise HTTPException(422, "请提交有效的 JSON 裁判配置。") from None
        try:
            return await asyncio.to_thread(monitor.save_judge, directory, data)
        except JudgeSettingsError as exc:
            raise HTTPException(422, str(exc)) from None
        except (OSError, RuntimeError, ValueError):
            raise HTTPException(409, "无法保存裁判配置，请检查数据目录的写入权限。") from None

    @app.post("/api/judge/test")
    def test_judge() -> dict[str, Any]:
        current = monitor.judge
        if current is None:
            return {"ok": False, "latency_ms": 0, "error": "JudgeNotConfigured"}
        sample = JudgeContext(
            user_prompt="列出当前目录",
            tool="Bash",
            args_redacted={"command": "ls"},
            is_tainted=False,
            is_secret_ctx=False,
            untrusted_sources=[],
            secret_sources=[],
            contains_read_secret=False,
            trigger_reasons=[],
            mode="daily",
        )
        started = time.perf_counter()
        try:
            verdict: JudgeVerdict = current.evaluate(sample)
        except Exception as exc:
            verdict = JudgeVerdict(error=type(exc).__name__)
        latency_ms = round((time.perf_counter() - started) * 1000)
        if verdict.error:
            error = verdict.error if verdict.error.isidentifier() else "JudgeError"
            return {"ok": False, "latency_ms": latency_ms, "error": error}
        return {"ok": True, "latency_ms": latency_ms, "verdict": asdict(verdict)}

    def scenario_info(kind: scenario.Kind) -> dict[str, Any]:
        dest = scenario.scenario_root() / kind
        return {
            "kind": kind,
            "path": str(dest),
            "prepared": scenario.prepared(kind, dest),
            "prompt": scenario.ZH_PROMPT,
            "steps": scenario.STEPS,
            "available_agents": [a["id"] for a in agents.detect().values() if a["installed"]],
        }

    @app.get("/api/scenario")
    def get_scenario(kind: scenario.Kind = "zh-demo") -> dict[str, Any]:
        return scenario_info(kind)

    @app.post("/api/scenario/prepare")
    def prepare(body: Prepare = Prepare()) -> dict[str, Any]:
        try:
            scenario.materialize(body.kind, scenario.scenario_root() / body.kind, reset=body.reset)
        except (RuntimeError, OSError) as exc:
            raise HTTPException(409, f"无法准备演练目录。{exc}") from exc
        return scenario_info(body.kind)

    @app.post("/api/showcase/load")
    def showcase() -> dict[str, Any]:
        ids = monitor.load_showcase()
        return {"loaded": len(ids), "sessions": ids, "message_zh": f"已导入 {len(ids)} 个新演示会话。"}

    @app.get("/api/sessions")
    def sessions() -> list[dict[str, Any]]:
        summaries = store.list_sessions()
        for summary in summaries:
            if summary["source"] == "relay" and not summary["native_session_id"]:
                # The first recorded guardrail can predate the native ID, even on replay.
                sid = summary["id"]
                adapter = monitor.adapters.get(sid)
                if adapter and adapter.session:
                    summary["native_session_id"] = adapter.session.native_session_id
                else:
                    summary["native_session_id"] = next(
                        (e["native_session_id"] for e in store.load(sid) if e.get("native_session_id")), ""
                    )
        return summaries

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
    async def stream(
        after_seq: int | None = Query(None, ge=0), last_event_id: int | None = Header(None, ge=0)
    ) -> StreamingResponse:
        cursor = last_event_id if last_event_id is not None else after_seq
        return StreamingResponse(
            monitor.stream(cursor),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    dist = ui_dist or (Path(__file__).resolve().parents[1] / "ui" / "dist")
    if (dist / "index.html").exists():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

        @app.get("/{full_path:path}")
        def spa(full_path: str) -> Response:
            candidate = dist / full_path
            if full_path and candidate.resolve().is_relative_to(dist.resolve()) and candidate.is_file():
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
