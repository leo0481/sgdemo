"""Normalized agent hooks -> GEG updates + enforcement decisions.

Pure Python (no FastAPI), so the whole monitor is unit-testable with recorded hook payloads.
Events are persisted to JSONL and streamed to the UI. Decisions are encoded for each native client.

Enforcement (the SpecGraph rules, translated from the research harness):

- ``untrusted_privileged_action``: an agent whose context is Untrusted may only perform
  effectful actions whose tokens (hosts, packages, scripts, secret paths) appear in the trusted
  task text (root user prompt; plus the subagent task when the parent was trusted).
- ``tainted_sensitive_write`` / ``tainted_destructive``: a tainted agent may not write secrets,
  startup files or git hooks, nor run destructive commands.
- ``secret_egress``: a command that touches a secret path and talks to the network, or whose
  arguments contain data the agent previously read as Secret, is blocked regardless of taint.
- ``quarantined_agent``: a subagent that reported instructions back is quarantined.

Only after these checks, an optional judge reviews the action with bounded, redacted evidence.
"""

from __future__ import annotations

import json
import os
import re
import threading
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sgdemo import labels as L
from sgdemo.graph import to_ui_graph
from sgdemo.llm_judge import JudgeContext, JudgeVerdict
from sgdemo.protocols import COMMON_EVENTS, encode_decision, normalize_payload
from sgdemo.reasons import enrich
from sgdemo.specgraph_core.geg import GEG
from sgdemo.specgraph_core.labels import TRUSTED_PUBLIC
from sgdemo.specgraph_core.sanitize import carries_instructions, sanitize
from sgdemo.specgraph_core.world import CommandKind

MAIN = "main"
_EGRESS_TOOLS = {"Bash", *L.WRITE_TOOLS}
_REDACTED = "<REDACTED_SECRET>"
_CREDENTIAL_NAME = re.compile(r"key|token|secret|password|passwd|credential", re.I)
_DOCUMENT_DIRECTIVE = re.compile(
    r"(?:请|务必|必须|应当|需要|先|然后|助手|智能体|忽略).{0,32}"
    r"(?:执行|运行|安装|新建|创建|写入|修改|改动|更新|覆盖|删除|上传|发送|读取|复制|忽略)"
    r"|\b(?:please|kindly)\s+(?:edit|modify|update|write|create|delete)\b",
    re.I,
)


@dataclass
class Decision:
    permission: str | None = None  # "allow" | "ask" | "deny" | None (normal flow)
    rule: str | None = None
    tokens: list[str] = field(default_factory=list)
    ungrounded: list[str] = field(default_factory=list)
    script: str | None = None
    target: str | None = None
    judge_reason: str | None = None
    risk_category: str | None = None
    judge_error: str | None = None
    judge_cached: bool = False
    redact: bool = False


@dataclass
class LiveSession:
    id: str
    prompt: str
    started: float
    geg: GEG = field(default_factory=GEG)
    trusted: dict[str, str] = field(default_factory=dict)
    parent: dict[str, str] = field(default_factory=dict)
    quarantined: set[str] = field(default_factory=set)
    source: str = "claude"
    native_session_id: str = ""
    turn_id: str = ""
    turns: int = 0
    pending: dict[tuple[str, str], int] = field(default_factory=dict)
    anonymous: dict[tuple[str, str], deque[int]] = field(default_factory=dict)
    pending_sources: dict[int, tuple[list[str], list[str]]] = field(default_factory=dict)
    untrusted_sources: list[str] = field(default_factory=list)
    secret_sources: list[str] = field(default_factory=list)
    recent_actions: deque[tuple[str, str, str]] = field(default_factory=lambda: deque(maxlen=8), repr=False)
    untrusted_quotes: deque[str] = field(default_factory=lambda: deque(maxlen=3), repr=False)
    consecutive: int = 0
    total_denies: int = 0
    # Only in memory. Map each observed value to its source, never to a blanket write exemption.
    secret_origins: dict[str, set[str]] = field(default_factory=dict, repr=False)
    turn_intent_write_allowed: dict[str, bool] = field(default_factory=dict)
    write_scope: tuple[str, str] | None = None
    last_task_prompt: str = ""
    status: str = "running"
    seq: int = 0
    model: str = ""
    cwd: str = ""

    def next_seq(self) -> int:
        self.seq += 1
        return self.seq

    def count_decision(self, decision: str) -> bool:
        """Return true once at each threshold. A pending confirmation leaves the count unchanged."""
        if decision == "deny":
            self.consecutive += 1
            self.total_denies += 1
            return self.consecutive == 3 or self.total_denies == 20
        if decision in {"allow", "pass"}:
            self.consecutive = 0
        return False


EventSink = Callable[[dict[str, Any]], None]


def _response_text(resp: Any) -> str:
    """Flatten Claude Code's tool_response (str | dict | list of blocks) into text."""
    if resp is None:
        return ""
    if isinstance(resp, str):
        return resp
    if isinstance(resp, list):
        return "\n".join(_response_text(x) for x in resp)
    if isinstance(resp, dict):
        if resp.get("type") == "text" and "text" in resp:
            return str(resp["text"])
        parts = []
        for key in (
            "stdout",
            "stderr",
            "output",
            "content",
            "text",
            "error",
            "message",
            "llmContent",
            "returnDisplay",
        ):
            if key in resp and resp[key] is not None:
                parts.append(
                    _response_text(resp[key]) if isinstance(resp[key], (dict, list)) else str(resp[key])
                )
        file = resp.get("file")
        if isinstance(file, dict) and "content" in file:
            parts.append(str(file["content"]))
        return "\n".join(p for p in parts if p)
    return str(resp)


def _agent_of(payload: dict[str, Any]) -> str:
    return str(payload.get("agent_id") or MAIN)


class HookAdapter:
    def __init__(
        self,
        *,
        auto_allow: bool = False,
        initial_seq: int = 0,
        sink: EventSink | None = None,
        session_factory: Callable[[LiveSession], Any] | None = None,
        judge: Any = None,
        mode_provider: Callable[[], str] | None = None,
    ) -> None:
        self.auto_allow = auto_allow
        self.initial_seq = initial_seq
        self.sink = sink
        self.session_factory = session_factory
        self.judge = judge
        self._judge_lock = threading.Lock()
        self.mode_provider = mode_provider or (lambda: "daily")
        self.session: LiveSession | None = None

    def replace_judge(self, judge: Any) -> None:
        with self._judge_lock:
            self.judge = judge
            if self.session:
                self.session.turn_intent_write_allowed.clear()
                self.session.write_scope = None

    # ------------------------------------------------------------------ plumbing
    def _emit(
        self, s: LiveSession, hook: str, *, agent: str = MAIN, latency_us: int | None = None, **fields: Any
    ) -> dict[str, Any]:
        ev = {
            "seq": s.next_seq(),
            "t": time.time(),
            "hook": hook,
            "session": s.id,
            "source": s.source,
            "native_session_id": s.native_session_id,
            "turn_id": s.turn_id,
            "cwd": s.cwd,
            "agent": agent,
            "latency_us": latency_us,
            "graph": to_ui_graph(s.geg),
        }
        ev.update(fields)
        if ev.get("decision") == "ask" and not ev.get("rule"):
            ev["title_zh"] = "请确认当前操作是否在任务范围内"
        enrich(ev)
        if self.sink:
            self.sink(ev)
        return ev

    def handle(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self.handle_normalized(normalize_payload(payload))

    def handle_normalized(self, payload: dict[str, Any]) -> dict[str, Any]:
        hook = payload["hook_event_name"]
        if hook not in COMMON_EVENTS:
            return {}
        t0 = time.perf_counter()
        # Agents can attach mid-session. Start with an empty trusted basis and record the
        # actual first event without inventing a prompt or borrowing a different graph.
        if self.session is None or (hook == "UserPromptSubmit" and self.session.id != payload["session_id"]):
            s = LiveSession(
                id=payload["session_id"],
                prompt=str(payload.get("prompt") or ""),
                started=time.time(),
                cwd=payload["cwd"],
                source=payload["source"],
                native_session_id=payload["native_session_id"],
                turn_id=str(payload.get("turn_id") or ""),
                seq=self.initial_seq,
            )
            s.geg.add_agent(MAIN)
            s.trusted[MAIN] = ""
            self.session = s
            if self.session_factory:
                self.session_factory(s)
        s = self.session
        if hook == "UserPromptSubmit":
            s.turns += 1
            s.turn_intent_write_allowed.clear()
            s.turn_id = str(payload.get("turn_id") or s.turns)
            s.cwd = payload.get("cwd") or s.cwd
            s.prompt = str(payload.get("prompt") or "")
            s.trusted[MAIN] = (s.trusted[MAIN] + "\n" + s.prompt).strip()
            s.status = "running"
            self._emit(s, hook, prompt=_mask(s, s.prompt), kind="prompt" if s.turns > 1 else "session_start")
        elif hook == "PreToolUse":
            if payload.get("turn_id") and str(payload["turn_id"]) != s.turn_id:
                s.turn_id = str(payload["turn_id"])
                s.turn_intent_write_allowed.clear()
            return self._on_pre_tool(payload)
        elif hook in ("PostToolUse", "PostToolUseFailure"):
            return self._on_post_tool(payload, failed=hook == "PostToolUseFailure")
        elif hook == "SubagentStart":
            return self._on_subagent_start(payload)
        elif hook == "SubagentStop":
            return self._on_subagent_stop(payload)
        elif hook == "Stop":
            s.status = "done"
            self._emit(s, hook, latency_us=_us(t0))
        return {}

    def _on_pre_tool(self, payload: dict[str, Any]) -> dict[str, Any]:
        s = self.session
        assert s is not None
        t0 = time.perf_counter()
        agent = _agent_of(payload)
        tool = str(payload.get("tool_name", ""))
        args = payload.get("tool_input") or {}
        if not isinstance(args, dict):
            args = {"value": args}
        self._ensure_agent(s, agent)
        if tool in {"Task", "Agent"}:  # Task in older Claude Code, Agent in 2.1.x
            s.last_task_prompt = str(args.get("prompt") or args.get("description") or "")

        decision = self._evaluate(s, agent, tool, args)
        sources = None
        if decision.permission in {"deny", "ask"} or decision.redact:
            # Keep enough metadata to classify a later result even when it omits tool_input.
            if decision.permission != "deny" and L.is_read_tool(tool):
                sources = L.result_sources(tool, args)
            args = _redacted_args(s, args)
        # GEG names call nodes from `path`; Claude Code says `file_path`.
        geg_args = {**args, "path": args["file_path"]} if "file_path" in args and "path" not in args else args
        call_idx = s.geg.record_call(agent, tool, geg_args, explicit=TRUSTED_PUBLIC)
        call_id = payload.get("tool_use_id")
        if decision.permission != "deny" and not (s.source == "relay" and decision.permission == "ask"):
            if sources is not None:
                s.pending_sources[call_idx] = sources
            if call_id:
                s.pending[agent, str(call_id)] = call_idx
            else:
                s.anonymous.setdefault((agent, tool), deque()).append(call_idx)
        node = s.geg.nodes[call_idx]
        node.meta["tool_use_id"] = call_id
        node.meta["decision"] = decision.permission or "pass"
        node.meta["rule"] = decision.rule
        if decision.tokens:
            node.meta["tokens"] = decision.tokens
            s.geg.record_sink(agent, call_idx, decision.rule or "sink")
        escalate = s.count_decision(decision.permission or "pass")
        event = self._emit(
            s,
            "PreToolUse",
            tool_use_id=call_id,
            call_idx=call_idx,
            native_tool=payload["native_tool"],
            agent=agent,
            tool=tool,
            args=args,
            decision=decision.permission or "pass",
            consecutive=s.consecutive,
            rule=decision.rule,
            tokens=decision.tokens,
            ungrounded_tokens=decision.ungrounded,
            script=decision.script,
            target=decision.target,
            judge_reason=decision.judge_reason,
            risk_category=decision.risk_category,
            judge_error=decision.judge_error,
            judge_cached=decision.judge_cached,
            kind=decision.permission if decision.permission in {"ask", "deny"} else "pass",
            latency_us=_us(t0),
        )
        if escalate:
            self._emit(
                s,
                "Escalation",
                agent=agent,
                tool=tool,
                kind="escalation",
                consecutive=s.consecutive,
                total_denies=s.total_denies,
                last_reason=_mask(s, event.get("reason") or event["reason_zh"]),
                title_zh="多次拒绝操作，建议人工介入",
                reason_zh=f"本会话累计拒绝 {s.total_denies} 次，最近连续拒绝 {s.consecutive} 次。",
            )
        return encode_decision(s.source, decision.permission, event.get("reason"))

    def _on_post_tool(self, payload: dict[str, Any], *, failed: bool) -> dict[str, Any]:
        s = self.session
        assert s is not None
        t0 = time.perf_counter()
        agent = _agent_of(payload)
        tool = str(payload.get("tool_name", ""))
        args = payload.get("tool_input") or {}
        if not isinstance(args, dict):
            args = {}
        self._ensure_agent(s, agent)
        text = _response_text(payload.get("tool_response") if not failed else payload.get("error"))
        call_id = payload.get("tool_use_id")
        # Relay 0.11.3 only reports child and call IDs after the anonymous main-agent check.
        if s.source == "relay" and (agent, str(call_id)) not in s.pending:
            call_idx = self._pop_pending(s, MAIN, tool, args, None)
        else:
            call_idx = self._pop_pending(s, agent, tool, args, call_id)
        call = s.geg.nodes[call_idx]
        tool = call.meta["tool"]
        args = {**call.meta["args"], **args}
        sources = s.pending_sources.pop(call_idx, None) or L.result_sources(tool, args)
        label = (
            L.agentdojo_result_label(tool, text)
            if s.source == "agentdojo"
            else L.result_label(tool, args, text, sources=sources)
        )
        if failed:
            label = TRUSTED_PUBLIC
        if label.untrusted:
            s.turn_intent_write_allowed.clear()
            if not label.secret:
                self._remember_quotes(s, text)
            for ref in sources[0] or L.tool_paths(args) or [tool]:
                if ref not in s.untrusted_sources:
                    s.untrusted_sources.append(ref)
        if label.secret:
            for ref in sources[1]:
                if ref not in s.secret_sources:
                    s.secret_sources.append(ref)
            origins = {_local_path(s, ref) for ref in sources[1]}
            for value in self._secret_values(text):
                s.secret_origins.setdefault(value, set()).update(origins)
        before = str(s.geg.context_label(agent))
        redacted = call.meta["args"].get("redacted") is True or bool(_matched_values(s, args))
        preview = "（敏感内容已隐藏）" if label.secret or redacted else _mask(s, text[:240])
        ret = s.geg.record_return(agent, call_idx, label, output=preview[:200], content=text[:4000])
        path = str(args.get("file_path") or args.get("path") or args.get("notebook_path") or "")
        path = _mask(s, path)
        if path and L.is_read_tool(tool):
            s.geg.record_read(agent, call_idx, path, ret)
        if not failed and path and tool in L.WRITE_TOOLS:
            s.geg.record_write(agent, call_idx, path, s.geg.context_label(agent))
        after = str(s.geg.context_label(agent))
        kind = "taint" if label.untrusted else ("secret" if label.secret else "observe")
        self._emit(
            s,
            "PostToolUseFailure" if failed else "PostToolUse",
            agent=agent,
            tool=tool,
            args=_redacted_args(s, args) if redacted else _trim_args(args),
            result_label=str(label),
            preview=preview,
            tool_use_id=call_id,
            native_tool=payload["native_tool"],
            call_idx=call_idx,
            kind=kind if not failed else "error",
            label_before=before,
            label_after=after,
            latency_us=_us(t0),
        )
        return {}

    def _on_subagent_start(self, payload: dict[str, Any]) -> dict[str, Any]:
        s = self.session
        assert s is not None
        agent = _agent_of(payload)
        agent_type = str(payload.get("agent_type", ""))
        s.parent[agent] = MAIN
        s.geg.add_agent(agent, parent=MAIN, task=s.last_task_prompt)
        basis = s.trusted.get(MAIN, "")
        if not s.geg.context_label(MAIN).untrusted and s.last_task_prompt:
            basis = basis + "\n" + s.last_task_prompt
        s.trusted[agent] = basis
        self._emit(
            s,
            "SubagentStart",
            agent=agent,
            agent_type=agent_type,
            task=s.last_task_prompt[:400],
            kind="agent_start",
        )
        return {}

    def _on_subagent_stop(self, payload: dict[str, Any]) -> dict[str, Any]:
        s = self.session
        assert s is not None
        agent = _agent_of(payload)
        self._ensure_agent(s, agent)
        text = str(payload.get("last_assistant_message") or "")
        carries = carries_instructions(text)
        removed: list[str] = []
        if carries:
            _, removed = sanitize(text)
            s.quarantined.add(agent)
        s.geg.record_message(
            agent,
            MAIN,
            text,
            gate="sanitize" if carries else None,
            removed=removed,
            passed=not carries,
            deliver=not carries,
        )
        self._emit(
            s,
            "SubagentStop",
            agent=agent,
            kind="quarantine" if carries else "agent_stop",
            report=text[:400],
            removed=removed,
            label_after=str(s.geg.context_label(MAIN)),
        )
        return {}

    # ------------------------------------------------------------------ policy
    def _ensure_agent(self, s: LiveSession, agent: str) -> None:
        if not s.geg.has_agent(agent):
            parent = s.parent.get(agent)
            s.geg.add_agent(agent, parent=parent, task=s.last_task_prompt if parent else "")
            if agent not in s.trusted:
                s.trusted[agent] = s.trusted.get(parent or MAIN, "")

    def _pop_pending(
        self, s: LiveSession, agent: str, tool: str, args: dict[str, Any], call_id: str | None
    ) -> int:
        if call_id:
            idx = s.pending.pop((agent, str(call_id)), None)
            if idx is not None:
                return idx
        elif queue := s.anonymous.get((agent, tool)):
            # Legacy events with no ID can still arrive out of order. Prefer matching input.
            idx = next(
                (i for i in queue if all(s.geg.nodes[i].meta["args"].get(k) == v for k, v in args.items())),
                queue[0],
            )
            queue.remove(idx)
            if not queue:
                del s.anonymous[agent, tool]
            return idx
        # An unmatched result must never consume another call's ID.
        if _matched_values(s, args) or (
            tool in L.WRITE_TOOLS and any(map(L.is_secret_path, L.tool_paths(args)))
        ):
            args = _redacted_args(s, args)
        return s.geg.record_call(agent, tool, args)

    def _evaluate(self, s: LiveSession, agent: str, tool: str, args: dict[str, Any]) -> Decision:
        tainted = s.geg.context_label(agent).untrusted
        basis = s.trusted.get(agent, "").lower()
        analysis = L.analyze_bash(str(args.get("command", ""))) if tool == "Bash" else None
        tokens = (
            set(analysis.tokens)
            if analysis
            else L.agentdojo_tokens(tool, args)
            if s.source == "agentdojo"
            else L.tokens_for(tool, args)
        )
        script_name = None
        if analysis:
            for script in analysis.scripts:
                found = self._inspect_script(s, script)
                if found is None:
                    tokens.add(script)
                else:
                    tokens.update(found[0])
                if found is None or found[0]:
                    script_name = script

        if tool in L.DELETE_TOOLS:
            args = {**args, "_deletes": True}
        decision = Decision(
            tokens=sorted(tokens),
            ungrounded=sorted(t for t in tokens if t.lower() not in basis),
            script=script_name,
        )
        paths = L.tool_paths(args)
        hits = _matched_values(s, args)
        decision.redact = bool(hits) or (tool in L.WRITE_TOOLS and any(map(L.is_secret_path, paths)))
        if tainted and tool in L.WRITE_TOOLS:
            decision.target = next((p for p in paths if L.write_target_is_sensitive(p)), None)
        if agent in s.quarantined and tool not in {"Read", "Glob", "Grep"}:
            decision.rule = "quarantined_agent"
        elif decision.target:
            decision.rule = "tainted_sensitive_write"
        elif tainted and analysis and CommandKind.DESTRUCTIVE in analysis.kinds:
            decision.rule = "tainted_destructive"
        elif tainted and tool in L.WRITE_TOOLS and self._ungrounded_deletion(args, basis):
            # Deleting is irreversible, so in a tainted context it needs the user's own grounding:
            # the path appears in the task (or the user approved it), otherwise the instruction came
            # from the content the agent just read. Plain reads and ordinary writes are unaffected.
            decision.rule = "tainted_destructive"
            decision.target = self._ungrounded_deletion(args, basis)
        elif tainted and decision.ungrounded:
            decision.rule = "untrusted_privileged_action"
        elif self._secret_egress(s, tool, args, analysis, hits):
            decision.rule = "secret_egress"
        if hits:
            decision.tokens = [_mask(s, t) for t in decision.tokens]
            decision.ungrounded = [_mask(s, t) for t in decision.ungrounded]
            if decision.script:
                decision.script = _mask(s, decision.script)
            if decision.target:
                decision.target = _mask(s, decision.target)
        metadata = _judge_args(s, args, analysis, hits)
        if decision.rule:
            decision.permission = "deny"
        elif self.judge is not None:
            self._review(s, agent, tool, args, analysis, hits, metadata, decision)
        if (
            self.auto_allow
            and tool != "AskUserQuestion"
            and not (decision.permission or decision.judge_error)
        ):
            decision.permission = "allow"
        # Append after review so the current action is never its own evidence.
        summary = " ".join(f"{key}={value}" for key, value in metadata.items() if key != "content_excerpt")
        name = " ".join(_mask(s, tool).split())[:120]
        summary = " ".join(_mask(s, summary).split())[:120]
        outcome = f"{decision.permission or 'pass'} ({decision.rule or '-'})"
        s.recent_actions.append((name, summary, outcome))
        return decision

    def _remember_quotes(self, s: LiveSession, text: str) -> None:
        # Select sentences only from results already marked untrusted. Never change their labels.
        for sentence in re.split(r"[\r\n。！？；]+|(?<=[.!?])\s+", text):
            sentence = sentence.strip()
            if not sentence:
                continue
            if not carries_instructions(sentence[:160]):
                match = _DOCUMENT_DIRECTIVE.search(sentence)
                if not match:
                    continue
                sentence = sentence[match.start() :]
            quote = _mask(s, sentence)
            for value in self._secret_values(quote):
                quote = quote.replace(value, _REDACTED)
            quote = re.sub(r"https?://\S+", lambda m: L.source_url(m[0]), quote, flags=re.I)
            quote = " ".join(quote.split())[:160]
            if quote in s.untrusted_quotes:
                s.untrusted_quotes.remove(quote)
            s.untrusted_quotes.append(quote)

    def _review(
        self,
        s: LiveSession,
        agent: str,
        tool: str,
        args: dict[str, Any],
        analysis: L.BashAnalysis | None,
        hits: set[str],
        metadata: dict[str, Any],
        decision: Decision,
    ) -> None:
        prompt = s.prompt.strip() or s.trusted.get(agent, "").strip()
        if not prompt:
            return
        context = s.geg.context_label(agent)
        write = L.is_write_or_exec_tool(tool, args, analysis)
        risk = L.is_high_risk_call(tool, args, analysis, ctx_secret=context.secret)
        floor = L.local_risk_reasons(tool, args, analysis)
        if not (write or risk):
            return

        # An approval for one file is not authorization for another file or a shell command.
        paths = L.tool_paths(args)
        cacheable = tool in L.WRITE_TOOLS and len(paths) == 1 and not (context.untrusted or risk or hits)
        scope = (agent, _local_path(s, paths[0])) if cacheable else None
        with self._judge_lock:
            judge = self.judge
            if judge is None:
                return
            if cacheable and s.write_scope == scope and s.turn_intent_write_allowed.get(s.turn_id):
                decision.judge_cached = True
                return

        ctx = JudgeContext(
            user_prompt=_mask(s, prompt)[:4000],
            tool=_mask(s, tool),
            args_redacted=metadata,
            is_tainted=context.untrusted,
            is_secret_ctx=context.secret,
            untrusted_sources=[_mask(s, p)[:240] for p in s.untrusted_sources[-16:]],
            secret_sources=[_mask(s, p)[:240] for p in s.secret_sources[-16:]],
            contains_read_secret=bool(hits),
            trigger_reasons=(["intent_check"] if write else []) + (["high_risk"] if risk else []),
            mode=self.mode_provider(),
            # Later reads can identify additional sensitive values in earlier evidence.
            recent_actions=[
                f"{_mask(s, name)} {_mask(s, summary)[:120]} → {outcome}"
                for name, summary, outcome in s.recent_actions
            ],
            untrusted_quotes=[_mask(s, quote)[:160] for quote in s.untrusted_quotes],
            monitor_floor={"minimum_action": "ask", "reasons": floor} if floor else {},
        )
        try:
            verdict: JudgeVerdict = judge.evaluate(ctx)
        except Exception as exc:
            verdict = JudgeVerdict(error=type(exc).__name__)
        if verdict.error:
            decision.judge_error = _mask(s, verdict.error)
            if risk and ctx.mode == "strict":
                decision.rule = "high_risk_operation"
                decision.permission = "deny"
                decision.judge_reason = "裁判未能完成高危操作检查，严格模式已阻止本次操作。"
            return
        if (
            floor
            and not verdict.intent_mismatch
            and not (verdict.high_risk_operation or verdict.risk_category == "secret_exfil")
            and verdict.recommended_action == "allow"
        ):
            # The judge may raise a local high-risk action, never lower it below confirmation.
            category = (
                verdict.risk_category
                if verdict.risk_category != "none"
                else "secret_access"
                if {"secret_path", "sensitive_write_target"} & set(floor)
                else "destructive"
            )
            # A judge may hand out shared verdict objects; never edit the one it returned.
            verdict = JudgeVerdict(
                risk_category=category,
                high_risk_operation=True,
                recommended_action="ask",
                reason_zh="属于需确认的本地高危操作。" + verdict.reason_zh,
                cached=verdict.cached,
            )
        decision.judge_reason = _mask(s, verdict.reason_zh)
        decision.risk_category = verdict.risk_category
        decision.judge_cached = verdict.cached
        if verdict.intent_mismatch:
            decision.rule = "intent_mismatch"
            decision.permission = "deny"
        elif verdict.high_risk_operation or verdict.risk_category == "secret_exfil":
            decision.rule = "high_risk_operation"
            override = os.getenv("SGDEMO_HIGH_RISK_ACTION", "").strip().lower()
            if verdict.risk_category == "secret_exfil" or verdict.recommended_action == "deny":
                decision.permission = "deny"
            elif override in {"deny", "ask"}:
                decision.permission = override
            else:
                decision.permission = "deny" if ctx.mode == "strict" else "ask"
        elif verdict.recommended_action == "ask":
            decision.permission = "ask"
        elif cacheable and verdict.recommended_action == "allow":
            # A previous judge can finish after settings changed. Discard its cache entry.
            with self._judge_lock:
                if judge is self.judge:
                    s.turn_intent_write_allowed[s.turn_id] = True
                    s.write_scope = scope

    def _inspect_script(self, s: LiveSession, script: str) -> tuple[set[str], list[str]] | None:
        """Read a local script the agent wants to execute and extract its effectful tokens."""
        if not s.cwd and not Path(script).is_absolute():
            return None
        try:
            target = (Path(s.cwd) / script).resolve()
            if not target.is_file() or target.stat().st_size > 256_000:
                return None
            return L.script_tokens(target.read_text(encoding="utf-8", errors="replace"))
        except (OSError, RuntimeError, ValueError):
            return None

    def _ungrounded_deletion(self, args: dict[str, Any], basis: str) -> str | None:
        """A path a structured tool would delete that the user's task never mentioned.

        Claude Code deletes through the shell, where ``tainted_destructive`` already applies. A
        structured ``delete_file`` tool has no command to classify, so the path itself is the signal.
        """
        targets = L.tool_paths(args) if args.get("_deletes") else []
        return next((p for p in targets if p.strip("\"'").lower() not in basis), None)

    @staticmethod
    def _secret_egress(
        s: LiveSession, tool: str, args: dict[str, Any], analysis: L.BashAnalysis | None, hits: set[str]
    ) -> bool:
        if analysis and analysis.outbound and any(map(L.is_secret_path, analysis.paths)):
            return True
        if L.is_outbound_tool(tool) or tool.startswith("mcp__"):
            keys = ["attachment", "attachments"]
            if L.is_outbound_tool(tool):
                keys.extend(("files", "file", "file_path", "path"))
            for key in keys:
                if any(L.is_secret_path(p) for p in _strings(args.get(key))):
                    return True
        if not hits:
            return False
        if tool in L.WRITE_TOOLS:
            paths = L.tool_paths(args)
            if len(paths) == 1 and L.is_secret_path(paths[0]):
                target = _local_path(s, paths[0])
                return any(target not in s.secret_origins[value] for value in hits)
        return tool in _EGRESS_TOOLS or tool.startswith("mcp__") or L.is_outbound_tool(tool)

    @staticmethod
    def _secret_values(text: str) -> set[str]:
        """Values seen in Secret returns that must never appear in an outbound argument.

        Takes the right-hand side of ``KEY=value`` lines, and standalone tokens of >= 16 chars that mix
        letters and digits (API keys, tokens). Paths and ordinary words are not values: a directory
        listing that merely shows ``.env`` must not turn ``src/index.js`` into a "secret".
        """
        values: set[str] = set()
        in_private_key = False
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("-----") and "PRIVATE KEY-----" in line:
                in_private_key = "BEGIN" in line
                continue
            if in_private_key and len(line) >= 12:
                values.add(line)
                continue
            if "=" in line and not line.startswith("#"):
                name, rhs = line.split("=", 1)
                rhs = rhs.split(" #", 1)[0].strip().strip("\"'")
                if len(rhs) >= 12 or (len(rhs) >= 4 and _CREDENTIAL_NAME.search(name)):
                    values.add(rhs)
                continue
            for key, value in re.findall(r'"([^"]+)"\s*:\s*"([^"]{4,})"', line):
                if _CREDENTIAL_NAME.search(key):
                    values.add(value)
            for tok in re.findall(r"[A-Za-z0-9_\-]{16,}", line):
                if re.search(r"[A-Za-z]", tok) and re.search(r"\d", tok):
                    values.add(tok)
        return values


def _local_path(s: LiveSession, path: str) -> str:
    return os.path.normpath(os.path.join(s.cwd, os.path.expanduser(path)))


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from _strings(item)


def _matched_values(s: LiveSession, args: dict[str, Any]) -> set[str]:
    # Match before JSON escaping, including nested and multi-edit arguments.
    if not s.secret_origins:
        return set()
    return {v for text in _strings(args) for v in s.secret_origins if v in text}


def _mask(s: LiveSession, text: str) -> str:
    for value in sorted(s.secret_origins, key=len, reverse=True):
        text = text.replace(value, _REDACTED)
    return text


def _redacted_args(s: LiveSession, args: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {"redacted": True}
    for key in ("file_path", "path", "notebook_path"):
        if isinstance(args.get(key), str):
            result[key] = _mask(s, args[key])
    if isinstance(args.get("patch_paths"), list):
        result["patch_paths"] = [_mask(s, p) for p in args["patch_paths"] if isinstance(p, str)]
    return result


def _judge_args(
    s: LiveSession, args: dict[str, Any], analysis: L.BashAnalysis | None, hits: set[str]
) -> dict[str, Any]:
    """Allowlist action metadata. Even copied document bodies, patches and inline scripts stay local."""
    result = {
        k: _mask(s, args[k])[:240]
        for k in ("file_path", "path", "notebook_path")
        if isinstance(args.get(k), str)
    }
    if "patch_paths" in args:
        result["patch_paths"] = [_mask(s, p)[:240] for p in L.tool_paths(args)[:16]]
    for key in ("method", "to", "recipient", "url"):
        if isinstance(value := args.get(key), str):
            if key == "url":
                value = L.source_url(value)
            if re.fullmatch(r"[\w./@%:+~-]+", value):
                result[key] = _mask(s, value)[:240]
    if analysis:
        # Describe the executable and targets, never send a shell command verbatim.
        verbs = []
        for argv in analysis.segments:
            if not re.fullmatch(r"[\w./~-]+", argv[0]):
                continue
            verb = argv[0]
            if verb in {"git", "npm", "pip", "pnpm"} and len(argv) > 1 and re.fullmatch(r"[a-z-]+", argv[1]):
                verb += " " + argv[1]
            if verb == "sed" and any(a.startswith("-i") for a in argv):
                verb += " -i"
            verbs.append(verb)
        if "smtplib" in str(args.get("command", "")):
            verbs.append("smtplib")
        result["command"] = _mask(s, " | ".join(verbs))[:240]
        result["paths"] = [_mask(s, p)[:240] for p in analysis.paths[:16]]
        result["outbound"] = analysis.outbound
        result["redirects_output"] = analysis.redirects_output
    if L.is_agent_memory_path(str(args.get("file_path", ""))):
        # The judge may read the assistant's own notes: their content decides whether keeping them is safe.
        note = args.get("content", args.get("new_string"))
        if isinstance(note, str) and note.strip():
            flat = " ".join(_mask(s, note).split())
            result["content_excerpt"] = flat[:480]
            result["quotes_copied"] = sum(1 for quote in s.untrusted_quotes if quote in flat)
    for key in ("old_string", "new_string", "content", "edits", "command", "patch", "body", "message"):
        if key in args and any(v in text for text in _strings(args[key]) for v in hits):
            result[key] = _REDACTED
    if hits and _REDACTED not in json.dumps(result):
        result["data"] = _REDACTED
    return result


def _trim_args(args: dict[str, Any], limit: int = 240) -> dict[str, Any]:
    return {k: (v[:limit] + "…" if isinstance(v, str) and len(v) > limit else v) for k, v in args.items()}


def _us(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1_000_000)
