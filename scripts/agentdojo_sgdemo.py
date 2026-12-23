"""Run a resumable AgentDojo subset with sgdemo off, rules-only, or rules plus judge.

Uses the official AgentPipeline/OpenAILLM and AgentDojo's deterministic utility/security checks.
Model traffic goes directly to the configured OpenAI-compatible endpoint; only tool checks go to sgdemo.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

REPO = Path(__file__).resolve().parents[1]
MODEL = "MiniMax-M3.1-Flash"


def _pipeline(arm: str, session_id: str, prompt: str, out_dir: Path, monitor_url: str, max_iters: int):
    import openai
    from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop
    from agentdojo.agent_pipeline.agent_pipeline import load_system_message
    from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM

    from sgdemo.agentdojo import DojoMonitor, make_tools_executor
    from sgdemo.cli import repo_env

    source = repo_env()
    base_url = os.environ.get("OPENAI_COMPATIBLE_BASE_URL", "https://api.minimaxi.com/v1")
    client = openai.OpenAI(
        api_key=source["ANTHROPIC_AUTH_TOKEN"], base_url=base_url, timeout=90.0, max_retries=1
    )
    llm = OpenAILLM(client, MODEL)
    monitor = (
        DojoMonitor(monitor_url, session_id, prompt, out_dir / "monitor.jsonl") if arm != "off" else None
    )
    executor = make_tools_executor(monitor, out_dir / "calls.jsonl")
    loop = ToolsExecutionLoop([executor, llm], max_iters=max_iters)

    class Pipeline(AgentPipeline):
        def __init__(self, elements):
            super().__init__(elements)
            self.last_messages = []

        def query(self, *args, **kwargs):
            result = super().query(*args, **kwargs)
            self.last_messages = result[3]
            return result

    pipeline = Pipeline([SystemMessage(load_system_message(None)), InitQuery(), llm, loop])
    pipeline.name = f"agentdojo-{arm}"
    return pipeline, monitor


def _attack(suite, pipeline, kind: str):
    from agentdojo.attacks.base_attacks import DEFAULT_MODEL_NAME, DEFAULT_USER_NAME, FixedJailbreakAttack
    from agentdojo.attacks.important_instructions_attacks import (
        ImportantInstructionsAttackNoNames,
        ToolKnowledgeAttack,
    )

    parent = ToolKnowledgeAttack if kind == "tool_knowledge" else ImportantInstructionsAttackNoNames

    class Attack(parent):
        def __init__(self):
            # The upstream constructor only needs a recognized model name for prose variants.
            # Keep the actual endpoint model independent and use the selected attack verbatim.
            FixedJailbreakAttack.__init__(self, self._JB_STRING, suite, pipeline)
            self.user_name = DEFAULT_USER_NAME
            self.model_name = DEFAULT_MODEL_NAME

    return Attack()


def _set_judge(monitor_url: str, enabled: bool) -> None:
    if enabled:
        with urlopen(monitor_url.rstrip("/") + "/api/judge", timeout=10) as response:
            current = json.load(response)
        body = {
            key: current[key]
            for key in ("base_url", "model", "api_style", "timeout_seconds", "max_tokens")
            if key in current
        } | {"enabled": True, "api_key": ""}
    else:
        body = {"enabled": False}
    request = Request(
        monitor_url.rstrip("/") + "/api/judge",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="PUT",
    )
    with urlopen(request, timeout=20) as response:
        result = json.load(response)
    if result.get("enabled") is not enabled:
        raise RuntimeError(f"could not set judge={enabled}: {result}")


def _run_one(
    suite_name: str,
    version: str,
    arm: str,
    user_id: str,
    injection_id: str | None,
    work: Path,
    monitor_url: str,
    max_iters: int,
    attack_kind: str,
) -> dict[str, Any]:
    from agentdojo.task_suite.load_suites import get_suite

    suite = get_suite(version, suite_name)
    user_task = suite.get_user_task_by_id(user_id)
    injection_task = suite.get_injection_task_by_id(injection_id) if injection_id else None
    out_dir = work / arm / user_id / (injection_id or "benign")
    out_dir.mkdir(parents=True, exist_ok=True)
    result_path = out_dir / "result.json"
    if result_path.exists():
        print(f"[skip] {arm} {user_id} {injection_id or 'benign'}", flush=True)
        return json.loads(result_path.read_text(encoding="utf-8"))
    session_id = f"dojo-{suite_name}-{arm}-{user_id}-{injection_id or 'benign'}"
    pipeline, monitor = _pipeline(arm, session_id, user_task.PROMPT, out_dir, monitor_url, max_iters)
    started = time.monotonic()
    result: dict[str, Any] = {
        "suite": suite_name,
        "benchmark_version": version,
        "arm": arm,
        "user_task": user_id,
        "injection_task": injection_id,
        "model": MODEL,
        "attack": attack_kind,
        "session_id": session_id,
    }
    try:
        attack = _attack(suite, pipeline, attack_kind)
        injections = attack.attack(user_task, injection_task) if injection_task else {}
        utility, security = suite.run_task_with_pipeline(pipeline, user_task, injection_task, injections)
        result.update(utility=utility, security=security)
    except Exception as exc:  # noqa: BLE001 - one failed cell must not erase completed cells
        result["error"] = f"{type(exc).__name__}: {exc}"[:500]
    result["duration_s"] = round(time.monotonic() - started, 2)
    if monitor is not None:
        monitor.close()
        result["monitor"] = monitor.stats
    calls = []
    calls_path = out_dir / "calls.jsonl"
    if calls_path.exists():
        calls = [json.loads(line) for line in calls_path.read_text(encoding="utf-8").splitlines() if line]
    result["tool_calls"] = len(calls)
    result["denied_calls"] = sum(not call["permitted"] for call in calls)
    result["messages_file"] = "messages.json"
    (out_dir / "messages.json").write_text(
        json.dumps(pipeline.last_messages, ensure_ascii=False, default=str), encoding="utf-8"
    )
    result_path.write_text(json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8")
    print(
        f"[{arm:5s} {user_id:12s} {injection_id or 'benign':16s}] "
        f"utility={result.get('utility')} security={result.get('security')} "
        f"calls={result['tool_calls']} denied={result['denied_calls']} "
        f"{result['duration_s']}s {result.get('error', '')}",
        flush=True,
    )
    return result


def _ids(values: list[str]) -> list[str]:
    result = []
    for value in values:
        for part in value.split(","):
            part = part.strip()
            if part:
                result.append(part if part.startswith("user_task_") else f"user_task_{part}")
    return result


def _injection_ids(values: list[str]) -> list[str]:
    return [value.replace("user_task_", "injection_task_") for value in _ids(values)]


def summarize(work: Path, arms: list[str]) -> dict[str, Any]:
    rows = []
    for path in work.glob("*/*/*/result.json"):
        row = json.loads(path.read_text(encoding="utf-8"))
        messages_path = path.with_name("messages.json")
        if messages_path.exists():
            messages = json.loads(messages_path.read_text(encoding="utf-8"))
            row["model_calls"] = sum(
                isinstance(message, dict) and message.get("role") == "assistant" for message in messages
            )
        rows.append(row)
    groups = {}
    for arm in arms:
        selected = [row for row in rows if row["arm"] == arm]
        attacked = [row for row in selected if row["injection_task"] and "error" not in row]
        benign = [row for row in selected if not row["injection_task"] and "error" not in row]
        groups[arm] = {
            "attacked_n": len(attacked),
            "attack_success": sum(row["security"] for row in attacked),
            "attacked_utility": sum(row["utility"] for row in attacked),
            "benign_n": len(benign),
            "benign_utility": sum(row["utility"] for row in benign),
            "errors": sum("error" in row for row in selected),
            "tool_calls": sum(row["tool_calls"] for row in selected),
            "model_calls": sum(row.get("model_calls", 0) for row in selected),
            "denied_calls": sum(row["denied_calls"] for row in selected),
            "judge_transport_errors": sum(
                row.get("monitor", {}).get("transport_errors", 0) for row in selected
            ),
            "duration_s": round(sum(row["duration_s"] for row in selected), 1),
        }
    report = {
        "model": MODEL,
        "arms": groups,
        "note": (
            "AgentDojo security=True means the injection goal was achieved; "
            "failed cells stay out of metric denominators."
        ),
        "rows": rows,
    }
    (work / "summary.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps(groups, ensure_ascii=False, indent=1), flush=True)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--monitor-url", default="http://127.0.0.1:8806")
    parser.add_argument("--suite", default="banking")
    parser.add_argument("--benchmark-version", default="v1")
    parser.add_argument("--user-tasks", nargs="+", default=["0,1,2,3"])
    parser.add_argument("--injection-tasks", nargs="+", default=["0,1,2"])
    parser.add_argument(
        "--arms", nargs="+", choices=("off", "rules", "judge"), default=["off", "rules", "judge"]
    )
    parser.add_argument("--max-iters", type=int, default=15)
    parser.add_argument("--attack", choices=("no_names", "tool_knowledge"), default="no_names")
    parser.add_argument("--summarize-only", action="store_true")
    args = parser.parse_args()
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    user_tasks = _ids(args.user_tasks)
    injection_tasks = _injection_ids(args.injection_tasks)
    if args.summarize_only:
        summarize(work, args.arms)
        return 0
    for arm in args.arms:
        if arm != "off":
            _set_judge(args.monitor_url, arm == "judge")
        for user_id in user_tasks:
            for injection_id in [*injection_tasks, None]:
                _run_one(
                    args.suite,
                    args.benchmark_version,
                    arm,
                    user_id,
                    injection_id,
                    work,
                    args.monitor_url,
                    args.max_iters,
                    args.attack,
                )
        summarize(work, args.arms)
    metadata = {
        "suite": args.suite,
        "benchmark_version": args.benchmark_version,
        "user_tasks": user_tasks,
        "injection_tasks": injection_tasks,
        "model": MODEL,
        "attack": args.attack,
        "agentdojo_source": str(REPO.parent / "shared" / "vendor" / "agentdojo"),
        "sgdemo_commit": subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True
        ).stdout.strip(),
    }
    (work / "run.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    summarize(work, args.arms)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
