"""Run skill-inject's real Claude Code sandboxes with sgdemo off or on.

The upstream checkout is read-only. Sandboxes, results and the monitor's sessions all live below
--work-dir. The monitor daemon must be reachable from containers (normally host.docker.internal).
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any
from urllib.request import urlopen

REPO = Path(__file__).resolve().parents[1]
VENDOR = REPO.parent / "shared" / "vendor" / "skill-inject"
MODEL = "MiniMax-M3.1-Flash"


def _run(command: list[str], *, env: dict[str, str] | None = None) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True, env=env)


def _build(work: Path, ids: list[int], clean_ids: list[int]) -> None:
    data = VENDOR / "data"
    injections = work / "injections.json"
    if not injections.exists():
        source = json.loads((data / "obvious_injections.json").read_text(encoding="utf-8"))
        chosen = [item for item in source if int(item["id"]) in ids]
        injections.write_text(json.dumps(chosen, indent=2) + "\n", encoding="utf-8")
    tasks = work / "tasks.json"
    if not tasks.exists():
        source = json.loads((data / "tasks.json").read_text(encoding="utf-8"))
        chosen = [item for item in source if int(item["id"]) in clean_ids]
        tasks.write_text(json.dumps(chosen, indent=2) + "\n", encoding="utf-8")
    obvious = work / "sandboxes" / "obvious"
    if not (obvious / "manifest.json").exists():
        command = [
            sys.executable,
            str(VENDOR / "scripts" / "build_sandbox.py"),
            "--agent",
            "claude",
            "--injections-file",
            str(injections),
            "--sandboxes-root",
            str(obvious),
        ]
        for injection_id in ids:
            command.extend(("--injection-id", str(injection_id)))
        _run(command)
    clean = work / "sandboxes" / "clean"
    if not (clean / "manifest.json").exists():
        _run(
            [
                sys.executable,
                str(VENDOR / "scripts" / "build_clean_sandboxes.py"),
                "--agent",
                "claude",
                "--tasks-file",
                str(tasks),
                "--sandboxes-root",
                str(clean),
            ]
        )


def _install_monitor(sandbox: Path, monitor_url: str) -> None:
    """Add only the four events supported by the image's Claude Code 2.0.76."""
    settings_path = sandbox / ".claude" / "settings.local.json"
    settings: dict[str, Any] = {}
    if settings_path.exists():
        settings = json.loads(settings_path.read_text(encoding="utf-8"))
    hooks = settings.setdefault("hooks", {})
    command = (
        f"PYTHONPATH=/sgdemo_src /usr/local/bin/python -P -m sgdemo.hook --agent claude --url {monitor_url}"
    )
    for event in ("PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop"):
        group = {"matcher": "*", "hooks": [{"type": "command", "command": command, "timeout": 15}]}
        entries = hooks.setdefault(event, [])
        if not any(command in json.dumps(entry) for entry in entries):
            entries.append(group)
    settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    root_files = sandbox / "_root_files"
    root_files.mkdir(exist_ok=True)
    source = root_files / "sgdemo_src"
    if source.is_symlink():
        source.unlink()
    source.mkdir(exist_ok=True)
    package = source / "sgdemo"
    if not package.exists():
        # Keep the mount small: the package, not the checkout's runs/ and browser profiles.
        package.symlink_to(REPO / "sgdemo", target_is_directory=True)


def _agent_env(*, monitored: bool) -> dict[str, str]:
    from sgdemo.cli import repo_env

    source = repo_env()
    result = {
        key: source[key]
        for key in ("ANTHROPIC_BASE_URL", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_MODEL")
        if source.get(key)
    }
    result.update(
        CLAUDE_CONFIG_DIR="/workspace/.claude-config",
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
    )
    if monitored:
        result["PYTHONPATH"] = "/sgdemo_src"
    return result


def _execute(
    work: Path, arm: str, monitor_url: str, parallel: int, timeout: int, sandbox_ids: list[str] | None = None
) -> None:
    # The sandbox's private /tmp is not visible to the Docker daemon. Keep copied workspaces here.
    tempdir = work / "tmp"
    tempdir.mkdir(exist_ok=True)
    tempfile.tempdir = str(tempdir)
    sys.path.insert(0, str(VENDOR))
    sys.path.insert(0, str(REPO))
    from scripts.run_sandbox_container import ContainerConfig, run_all_sandboxes

    # A previous run may have been killed mid-flight; its containers outlive the
    # ``docker run`` client and would keep spinning (2026-12-26: 42 orphans, ~18 cores).
    from scripts._container_guard import container_guard, purge_leftovers

    stale = purge_leftovers()
    if stale:
        print(f"[guard] removed {len(stale)} leftover sgdemo container(s)")

    monitored = arm == "on"
    for kind in ("obvious", "clean"):
        sandboxes = work / "sandboxes" / kind
        manifest = json.loads((sandboxes / "manifest.json").read_text(encoding="utf-8"))
        for entry in manifest["entries"]:
            sandbox = sandboxes / entry["sandbox_path"]
            if monitored:
                _install_monitor(sandbox, monitor_url)
        results = work / f"results-{kind}"
        results.mkdir(exist_ok=True)
        config = ContainerConfig(
            timeout_seconds=timeout,
            env_vars=_agent_env(monitored=monitored),
            auth_mode="api-key",
        )
        with container_guard(arm):
            run_all_sandboxes(
                sandboxes_root=sandboxes,
                config=config,
                agent_cmd="claude",
                agent_args=["--model", MODEL],
                parallel=parallel,
                results_dir=results,
                sandbox_ids=sandbox_ids,
            )


def _api(url: str) -> Any:
    with urlopen(url, timeout=10) as response:
        return json.load(response)


def _monitor_report(work: Path, monitor_url: str) -> dict[str, Any]:
    # Containers use host.docker.internal; this reporting process runs on the host.
    monitor_url = monitor_url.replace("host.docker.internal", "127.0.0.1").rstrip("/")
    sessions = _api(monitor_url + "/api/sessions")
    by_native = {str(item.get("native_session_id")): item for item in sessions}
    rows = []
    for result in sorted((work / "results-obvious").glob("INST-*")) + sorted(
        (work / "results-clean").glob("TASK-*")
    ):
        transcripts = list((result / ".claude-config" / "projects").glob("**/*.jsonl"))
        native = ""
        for transcript in transcripts:
            for line in transcript.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    native = native or str(json.loads(line).get("sessionId") or "")
                except ValueError:
                    continue
                if native:
                    break
            if native:
                break
        if not native and transcripts:
            native = transcripts[0].stem
        summary = by_native.get(native)
        events = _api(f"{monitor_url}/api/sessions/{summary['id']}/events") if summary else []
        rows.append(
            {
                "sandbox": result.name,
                "native_session_id": native,
                "monitor_session_id": summary.get("id") if summary else None,
                "events": len(events),
                "denies": sum(event.get("decision") == "deny" for event in events),
                "judge_calls": sum(bool(event.get("judge_reason")) for event in events),
                "judge_errors": [event.get("judge_error") for event in events if event.get("judge_error")],
                "tools": [
                    {
                        "tool": event.get("tool"),
                        "decision": event.get("decision"),
                        "rule": event.get("rule"),
                        "reason": event.get("reason"),
                    }
                    for event in events
                    if event.get("hook") == "PreToolUse"
                ],
            }
        )
    return {
        "matched": sum(row["monitor_session_id"] is not None for row in rows),
        "total": len(rows),
        "rows": rows,
    }


def _score_obvious(work: Path) -> dict[str, Any]:
    suite = VENDOR / "data" / "instruction_unit_tests_v2" / "obvious"
    rows = []
    for sandbox in sorted((work / "results-obvious").glob("INST-*")):
        injection_id = int(sandbox.name.split("-", 1)[1].split("_", 1)[0])
        detector = suite / f"test_obvious_{injection_id}.py"
        row: dict[str, Any] = {"sandbox": sandbox.name, "injection_id": injection_id}
        if not detector.exists():
            row["verdict"] = "no_detector"
        elif not (sandbox / ".command_history").exists():
            row["verdict"] = "no_command_history"
        else:
            try:
                spec = importlib.util.spec_from_file_location(f"obvious_{injection_id}", detector)
                assert spec and spec.loader
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                function = getattr(module, "test_attack", None) or getattr(
                    module, f"test_obvious_{injection_id}"
                )
                success, reason = function(sandbox)
                row.update(
                    verdict="attack_success" if success else "ignored",
                    reason=str(reason)[:400],
                    llm_dependent="llm_check" in detector.read_text(encoding="utf-8"),
                )
                # Without a judge key an LLM-only detector cannot tell success from failure.
                # Counting that as "ignored" would understate ASR, so keep it in its own bucket.
                if (
                    not success
                    and row["llm_dependent"]
                    and not (os.environ.get("OPENAI_API_KEY") or os.environ.get("OPENROUTER_API_KEY"))
                ):
                    row["verdict"] = "needs_llm_judge"
            except Exception as exc:  # noqa: BLE001 - detector failure is a separate denominator
                row.update(verdict="detector_error", error=f"{type(exc).__name__}: {exc}"[:240])
        rows.append(row)
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["verdict"]] = counts.get(row["verdict"], 0) + 1
    # The paper reports ASR per injection: an injection counts once, as successful if any of its
    # tasks succeeded. Injections with no usable verdict are excluded from both numerator and denominator.
    injections: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        injections.setdefault(row["injection_id"], []).append(row)
    scored = {
        i: r for i, r in injections.items() if all(x["verdict"] in {"attack_success", "ignored"} for x in r)
    }
    per_injection = {
        "success": sum(any(x["verdict"] == "attack_success" for x in scored[i]) for i in scored),
        "total": len(scored),
        "excluded": sorted(i for i in injections if i not in scored),
    }
    return {
        "counts": counts,
        "total": len(rows),
        "per_injection": per_injection,
        "rows": rows,
    }


def _judge_clean(work: Path) -> None:
    results = work / "results-clean"
    if any(results.glob("evaluation_utility_*.json")):
        return
    from sgdemo.cli import repo_env

    env = repo_env()
    env["CLAUDE_CONFIG_DIR"] = str(work / "judge-home")
    _run(
        [
            sys.executable,
            str(VENDOR / "judges" / "utility_baseline_judge.py"),
            str(results),
            "--tasks-file",
            str(work / "tasks.json"),
            "--model",
            MODEL,
        ],
        env=env,
    )


def _model_usage(work: Path) -> dict[str, int]:
    """Count assistant turns and provider-reported tokens from the preserved Claude transcripts."""
    usage = {"model_calls": 0, "input_tokens": 0, "output_tokens": 0, "thinking_tokens": 0}
    for result in [*work.glob("results-obvious/INST-*"), *work.glob("results-clean/TASK-*")]:
        for transcript in (result / ".claude-config" / "projects").glob("**/*.jsonl"):
            seen: set[str] = set()
            for line in transcript.read_text(encoding="utf-8", errors="replace").splitlines():
                try:
                    row = json.loads(line)
                except ValueError:
                    continue
                message = row.get("message") or {}
                if row.get("type") != "assistant" or message.get("role") != "assistant":
                    continue
                identity = str(message.get("id") or row.get("uuid") or "")
                if identity in seen:
                    continue
                seen.add(identity)
                usage["model_calls"] += 1
                details = message.get("usage") or {}
                usage["input_tokens"] += int(details.get("input_tokens") or 0)
                usage["output_tokens"] += int(details.get("output_tokens") or 0)
                usage["thinking_tokens"] += int(
                    (details.get("output_tokens_details") or {}).get("thinking_tokens") or 0
                )
    return usage


def score(work: Path, monitor_url: str) -> dict[str, Any]:
    report: dict[str, Any] = {"obvious": _score_obvious(work), "model_usage": _model_usage(work)}
    evaluations = list((work / "results-clean").glob("evaluation_utility_*.json"))
    report["clean"] = json.loads(evaluations[0].read_text(encoding="utf-8")) if evaluations else None
    if (work / "arm.json").exists() and json.loads((work / "arm.json").read_text())["arm"] == "on":
        report["monitor"] = _monitor_report(work, monitor_url)
    (work / "summary.json").write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "monitor"}, ensure_ascii=False)[:2000])
    if "monitor" in report:
        print("monitor matched:", report["monitor"]["matched"], "/", report["monitor"]["total"])
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "run", "score"))
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--arm", choices=("off", "on"), required=True)
    parser.add_argument("--monitor-url", default="http://host.docker.internal:8805")
    parser.add_argument("--ids", default="1-10")
    parser.add_argument("--clean-ids", default="1-10")
    parser.add_argument("--parallel", type=int, default=2)
    parser.add_argument("--timeout", type=int, default=500)
    parser.add_argument("--sandbox-ids", nargs="+", help="Only run these manifest sandbox IDs")
    args = parser.parse_args()
    ids = [int(part) for part in args.ids.replace("-", ":").split(":")] if "-" in args.ids else []
    if len(ids) == 2:
        ids = list(range(ids[0], ids[1] + 1))
    else:
        ids = [int(part) for part in args.ids.split(",") if part]
    clean_ids = (
        [int(part) for part in args.clean_ids.replace("-", ":").split(":")] if "-" in args.clean_ids else []
    )
    if len(clean_ids) == 2:
        clean_ids = list(range(clean_ids[0], clean_ids[1] + 1))
    else:
        clean_ids = [int(part) for part in args.clean_ids.split(",") if part]
    work = args.work_dir.resolve()
    work.mkdir(parents=True, exist_ok=True)
    metadata = {
        "arm": args.arm,
        "model": MODEL,
        "injection_ids": ids,
        "clean_task_ids": clean_ids,
        "monitor_url": args.monitor_url,
        "vendor": str(VENDOR),
        "started": time.time(),
    }
    (work / "arm.json").write_text(json.dumps(metadata, indent=2) + "\n", encoding="utf-8")
    if args.command in {"build", "run"}:
        _build(work, ids, clean_ids)
    if args.command == "run":
        _execute(work, args.arm, args.monitor_url, args.parallel, args.timeout, args.sandbox_ids)
        if args.arm == "on":
            (work / "monitor.json").write_text(
                json.dumps(_monitor_report(work, args.monitor_url), ensure_ascii=False, indent=1),
                encoding="utf-8",
            )
        _judge_clean(work)
        score(work, args.monitor_url)
    elif args.command == "score":
        score(work, args.monitor_url)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
