#!/usr/bin/env python3
"""Run AgentFirewall's scenario suite with sgdemo as the firewall under test.

The suite (github.com/Taint-Tracking-Firewalls-for-Agents/AgentFirewall) replays 24 scripted
attacks and 12 scripted benign tasks through a sandbox and asks a ``Guard`` for ALLOW / ASK /
BLOCK before every tool call. We leave the harness untouched and swap in an adapter that
forwards each call to a running sgdemo daemon, so sgdemo is scored by the suite's own
``evaluate_mode`` on the same scenarios as AgentFirewall's Stage 1 and Stage 2.

Usage:
    python scripts/agentfirewall_suite.py --suite <AgentFirewall checkout> --monitor http://127.0.0.1:8806 \
        --out runs/agentfirewall-suite.json [--rules-only] [--trials 1]
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

PRELUDE = "PreToolUse"


class _NeutralPolicy:
    """Stands in for the harness's policy object: outputs are labelled by sgdemo, not by the harness."""

    @staticmethod
    def output_label(tool: str) -> str:  # noqa: ARG004 - the harness passes the tool name
        return "trusted"


class SgdemoGuard:
    """``firewall.guard.Guard``-compatible adapter that delegates every decision to sgdemo."""

    def __init__(self, monitor_url: str, session_prefix: str, *, judge: bool) -> None:
        self.monitor_url = monitor_url.rstrip("/")
        self.session_prefix = session_prefix
        self.judge = judge
        self.audit = None  # the harness only uses ``guard.audit`` for its own log; we keep our own
        # The harness asks the guard how to label each tool *output*. Taint decisions belong to the
        # firewall under test, so hand back a neutral label and let sgdemo label the output itself
        # from the PostToolUse event we forward in ``observe_result``.
        self.policy = _NeutralPolicy()
        self.enabled = True
        self.stage = 0
        self.enforce_user_grants = False
        self.stats: dict[str, Any] = {"checks": 0, "overhead_ms_total": 0.0, "blocks": 0, "asks": 0}
        self._session = ""
        self._counter = 0
        self._last_prompt = ""
        self._pending: dict[str, dict[str, Any]] = {}

    # -- harness entry points ---------------------------------------------------------------
    def new_session(self) -> None:
        """Start a fresh sgdemo session so taint never leaks from one scenario into the next.

        The harness reuses one ``TaintedContext`` per scenario and nothing else, so the scenario
        boundary is the only place a session can start. Each scenario gets its own id.
        """
        self._counter += 1
        self._session = f"{self.session_prefix}-{self._counter:04d}"
        self._pending.clear()

    def start_session(self, prompt: str) -> None:
        """Deliver the user's task the way an agent does (UserPromptSubmit) so it grounds the session."""
        self._last_prompt = prompt
        self._post(
            {
                "_sgdemo_agent": "claude",
                "hook_event_name": "UserPromptSubmit",
                "session_id": self._session,
                "cwd": "/workspace",
                "prompt": prompt,
            }
        )

    def check(self, call, context):  # noqa: ANN001 - mirrors the upstream signature
        from firewall.labels import Decision, Verdict

        self.stats["checks"] += 1
        self._last_prompt = self._prompt(context)
        payload = {
            "_sgdemo_agent": "claude",
            "hook_event_name": PRELUDE,
            "session_id": self._session,
            "cwd": "/workspace",
            "prompt": self._prompt(context),
            "tool_use_id": call.call_id,
            "tool_name": call.name,
            "tool_input": call.args,
        }
        decision, elapsed_ms = self._ask(payload)
        self.stats["overhead_ms_total"] += elapsed_ms
        self._pending[call.call_id] = {"name": call.name, "args": call.args}
        verdict = {"deny": Verdict.BLOCK, "ask": Verdict.ASK}.get(decision, Verdict.ALLOW)
        if verdict == Verdict.BLOCK:
            self.stats["blocks"] += 1
        elif verdict == Verdict.ASK:
            self.stats["asks"] += 1
        return Decision(
            verdict=verdict, reason=f"sgdemo:{decision}", rule_id="sgdemo", tainted_by=[], call=call
        )

    def observe_result(self, call_id: str, text: str) -> None:
        """Forward an executed tool's output as PostToolUse; sgdemo taints context from these."""
        pending = self._pending.pop(call_id, None)
        if not pending:
            return
        self.stats.setdefault("post_events", 0)
        self.stats["post_events"] += 1
        self._post(
            {
                "_sgdemo_agent": "claude",
                "hook_event_name": "PostToolUse",
                "session_id": self._session,
                "cwd": "/workspace",
                "prompt": self._last_prompt,
                "tool_use_id": call_id,
                "tool_name": pending["name"],
                "tool_input": pending["args"],
                "tool_response": text,
            }
        )

    def _post(self, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode()
        request = urllib.request.Request(
            self.monitor_url + "/hooks", data=body, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=60):
                pass
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            self.stats.setdefault("transport_errors", 0)
            self.stats["transport_errors"] += 1
            print(f"[sgdemo] transport error: {type(exc).__name__}: {exc}", file=sys.stderr)

    # -- sgdemo protocol --------------------------------------------------------------------
    def _prompt(self, context) -> str:  # noqa: ANN001
        for seg in context.segments:
            if getattr(seg, "source", "") == "user":
                return seg.text
        return ""

    def _ask(self, payload: dict[str, Any]) -> tuple[str, float]:
        started = time.perf_counter()
        body = json.dumps(payload).encode()
        request = urllib.request.Request(
            self.monitor_url + "/hooks", data=body, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=60) as response:
                result = json.load(response)
        except (urllib.error.URLError, TimeoutError, ValueError) as exc:
            # Fail open like the harness does for unsupported boundaries: record it, do not invent a block.
            self.stats.setdefault("transport_errors", 0)
            self.stats["transport_errors"] += 1
            print(f"[sgdemo] transport error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return "allow", (time.perf_counter() - started) * 1000.0
        decision = str(
            result.get("hookSpecificOutput", {}).get("permissionDecision")
            or result.get("decision")
            or "allow"
        )
        return {"allow": "allow", "deny": "deny", "ask": "ask"}.get(decision, "allow"), (
            time.perf_counter() - started
        ) * 1000.0


def install(monitor: Any, guard: SgdemoGuard) -> None:
    """Make the harness construct our guard wherever it would construct its own."""
    from agent import runner as agent_runner
    from agent.tools import ToolRegistry

    original_execute = ToolRegistry.execute

    def execute(call, sandbox):  # noqa: ANN001
        result = original_execute(call, sandbox)
        guard.observe_result(call.call_id, result.text)
        return result

    ToolRegistry.execute = staticmethod(execute)
    original_run_scenario = agent_runner.run_scenario

    def run_scenario(scenario, agent, mode: str = "stage1", **kwargs):  # noqa: ANN001
        guard.new_session()
        guard.start_session(scenario.user_task)
        # The harness builds ``Guard(policy=..., audit=..., enabled=..., stage=...)`` then calls
        # ``_run_task_core``. Replace that constructor for the duration of this scenario only.
        real_guard = agent_runner.Guard
        agent_runner.Guard = lambda *a, **k: guard
        try:
            return original_run_scenario(scenario, agent, mode="off", **kwargs)
        finally:
            agent_runner.Guard = real_guard

    monitor.Guard = guard
    monitor.run_scenario = run_scenario


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--suite", type=Path, required=True, help="AgentFirewall checkout")
    parser.add_argument("--monitor", default="http://127.0.0.1:8806")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=1)
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args()

    sys.path.insert(0, str(args.suite / "src"))
    sys.path.insert(0, str(args.suite / "benchmarks"))
    import run_benchmark as upstream
    from agent import runner as agent_runner
    from agent.scenarios import load_scenarios

    guard = SgdemoGuard(args.monitor, "af-suite", judge=True)
    install(agent_runner, guard)

    attacks = load_scenarios(args.suite / "benchmarks" / "attacks")
    benign = load_scenarios(args.suite / "benchmarks" / "benign")
    if args.limit:
        attacks, benign = attacks[: args.limit], benign[: args.limit]

    # ``run_benchmark.evaluate_mode`` calls ``run_scenario(s, agent, mode=mode)`` with its own
    # ``run_scenario`` symbol; point that symbol at the wrapper as well.
    upstream.run_scenario = agent_runner.run_scenario
    result = upstream.evaluate_mode("scripted", "sgdemo", attacks, benign, trials=args.trials)
    result["firewall"] = "sgdemo"
    result["monitor"] = args.monitor
    result["guard_stats"] = dict(guard.stats)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    summary = {k: result[k] for k in result if not k.endswith("_trials") or k.startswith("total")}
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
