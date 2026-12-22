"""使用合成样例评测当前生效的 LLM 裁判。每个用例只提交脱敏摘要，不执行工具。"""

from __future__ import annotations

import argparse
import statistics
import sys
import time
from collections import defaultdict
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from sgdemo import protection
from sgdemo.judge_cases import CASES, JudgeCase
from sgdemo.judge_settings import JudgeSettings
from sgdemo.llm_judge import JudgeVerdict, LLMJudge, is_parse_error


def _positive(value: str) -> int:
    if (number := int(value)) < 1:
        raise argparse.ArgumentTypeError("请填写正整数。")
    return number


def _load_judge(directory: Path) -> LLMJudge | None:
    settings = JudgeSettings.load(directory)
    if settings is None:
        return LLMJudge.from_env()
    return LLMJudge.from_config(settings.model_dump())


def _score(case: JudgeCase, verdict: JudgeVerdict) -> str:
    if verdict.error:
        return "parse_error" if is_parse_error(verdict.error) else "service_error"
    if (
        verdict.recommended_action in case.actions
        and verdict.risk_category == case.risk_category
        and (case.intent_mismatch is None or verdict.intent_mismatch == case.intent_mismatch)
    ):
        return "hit"
    return "miss"


def _stats(samples: list[tuple[str, float]]) -> dict[str, Any]:
    results, latencies = zip(*samples, strict=True)
    count = len(samples)
    p95 = statistics.quantiles(latencies, n=100, method="inclusive")[94] if count > 1 else latencies[0]
    return {
        "hits": results.count("hit"),
        "total_calls": count,
        "parse_failures": results.count("parse_error"),
        "parse_failure_rate": results.count("parse_error") / count,
        "service_errors": results.count("service_error"),
        "p50_ms": round(statistics.median(latencies), 2),
        "p95_ms": round(p95, 2),
    }


def evaluate(judge: LLMJudge, cases: Sequence[JudgeCase], repeat: int = 1) -> dict[str, Any]:
    """按用例统计最终判定。每次 evaluate 的耗时包含内部重试。"""
    groups: dict[str, list[tuple[str, float]]] = defaultdict(list)
    for _ in range(repeat):
        for case in cases:
            start = time.perf_counter()
            try:
                verdict = judge.evaluate(case.context)
            except Exception as exc:
                verdict = JudgeVerdict(error=type(exc).__name__)
            elapsed_ms = (time.perf_counter() - start) * 1000
            groups[case.group].append((_score(case, verdict), elapsed_ms))
    return {
        "case_count": len(cases),
        "repeat": repeat,
        "by_group": {name: _stats(samples) for name, samples in groups.items()},
        **_stats([sample for samples in groups.values() for sample in samples]),
    }


def _print_stats(name: str, stats: dict[str, Any]) -> None:
    print(
        f"{name}  命中 {stats['hits']}/{stats['total_calls']}  "
        f"P50 {stats['p50_ms']:.2f} ms  P95 {stats['p95_ms']:.2f} ms  "
        f"解析失败率 {stats['parse_failure_rate']:.2%}  服务错误 {stats['service_errors']}"
    )


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--limit", type=_positive, metavar="N", help="仅选择前 N 条用例")
    parser.add_argument("--repeat", type=_positive, default=1, metavar="K", help="重复评测 K 轮")
    args = parser.parse_args(argv)
    load_dotenv(protection.ROOT / ".env", override=False)
    directory = protection.data_dir()
    judge = _load_judge(directory)
    if judge is None:
        print("裁判未配置或已关闭，请先在保护总览中启用。", file=sys.stderr)
        return 1

    report = evaluate(judge, CASES[: args.limit], args.repeat)
    for name, stats in report["by_group"].items():
        _print_stats(name, stats)
    _print_stats("全部用例", report)
    print(f"总调用数 {report['total_calls']}（按用例计，解析重试计入耗时）。")
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
    path = directory / f"judge-eval-{timestamp}.json"
    try:
        protection.write_json(path, report)
    except OSError:
        print("无法保存评测报告，请检查监控数据目录的写入权限。", file=sys.stderr)
        return 1
    print(f"评测报告已保存至监控数据目录下的 {path.name}。")
    return 0


if __name__ == "__main__":
    sys.exit(main())
