"""stdin/stdout hook bridge. A missing daemon only blocks pre-action events in strict mode."""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from http.client import HTTPException
from pathlib import Path
from typing import Any

from sgdemo.protection import get_mode
from sgdemo.protocols import BLOCKING_EVENTS, EVENTS, canonical_event

EXIT_OK = 0
EXIT_BLOCK = 2


def resolve_url(explicit: str | None) -> str:
    return (explicit or os.environ.get("SGDEMO_URL") or "http://127.0.0.1:8790").rstrip("/")


def read_payload() -> dict[str, Any] | None:
    try:
        data, _ = json.JSONDecoder().raw_decode(sys.stdin.read().lstrip())
    except ValueError:
        return None
    return data if isinstance(data, dict) else None


def forward(url: str, payload: dict[str, Any], timeout: float) -> tuple[int, dict[str, Any] | None]:
    try:
        req = urllib.request.Request(
            url + "/hooks",
            data=json.dumps(payload).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            result = json.loads(body) if body.strip() else {}
            return resp.status, result if isinstance(result, dict) else None
    except urllib.error.HTTPError as exc:
        return exc.code, None
    except (OSError, ValueError, HTTPException):
        return 0, None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sgdemo hook")
    ap.add_argument("--agent", choices=EVENTS)
    ap.add_argument("--url")
    ap.add_argument("--timeout", type=float, default=12.0)
    ap.add_argument("--data-dir", type=Path)
    modes = ap.add_mutually_exclusive_group()
    modes.add_argument("--mode", choices=("daily", "strict"))
    modes.add_argument("--fail-open", dest="mode", action="store_const", const="daily")
    modes.add_argument("--strict", dest="mode", action="store_const", const="strict")
    args = ap.parse_args(argv)
    payload = read_payload()
    if payload is None:
        sys.stderr.write("sgdemo hook: no JSON payload on stdin，已跳过检查。\n")
        return EXIT_OK
    if args.agent:
        payload["_sgdemo_agent"] = args.agent
    status, body = forward(resolve_url(args.url), payload, args.timeout)
    if body is None:
        error = f"HTTP {status}" if status else "连接失败或响应无效"
        message = f"sgdemo 无法连接监控服务（{error}）。"
        if canonical_event(payload) not in BLOCKING_EVENTS:
            sys.stderr.write(message + "本次仅记录事件，未阻断操作。\n")
            return EXIT_OK
        if (args.mode or get_mode(args.data_dir)) == "strict":
            sys.stderr.write(message + "严格模式已阻断操作，请启动监控后重试（blocking）。\n")
            return EXIT_BLOCK
        sys.stderr.write(message + "日常防护已放行本次操作，请启动监控以恢复检查（fail-open）。\n")
        return EXIT_OK

    if body:
        sys.stdout.write(json.dumps(body, ensure_ascii=False))
        sys.stdout.flush()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
