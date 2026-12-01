"""``sgdemo hook`` — stdin/stdout bridge for agents whose hooks are child processes, not HTTP.

ZCode and WorkBuddy (CodeBuddy) write one JSON line to the hook's stdin and read the decision from
stdout / exit code, with Claude Code's field names (``session_id``, ``tool_name``, ``tool_input``,
``permissionDecision``). This script forwards the payload to the monitor daemon and prints what it
returns, so all three agents go through the same :class:`sgdemo.adapter.HookAdapter`.

Fail-closed: if the daemon cannot be reached, the script prints nothing and exits **2**, which both
agents treat as a block for blockable events (PreToolUse / UserPromptSubmit).

Usage in an agent's hook config::

    {"type": "process", "command": "<python>", "args": ["-m", "sgdemo.hook", "--url", "http://127.0.0.1:8790"]}

``SGDEMO_URL`` (default ``http://127.0.0.1:8790``) is used when ``--url`` is absent.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

EXIT_OK = 0
EXIT_BLOCK = 2


def resolve_url(explicit: str | None) -> str:
    return (explicit or os.environ.get("SGDEMO_URL") or "http://127.0.0.1:8790").rstrip("/")


def read_payload() -> dict | None:
    """Agents write a single JSON line; tolerate pretty-printed JSON and trailing whitespace."""
    raw = sys.stdin.read()
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        # fall back to the first complete JSON object on the first line
        first = raw.splitlines()[0] if raw.splitlines() else ""
        try:
            data = json.loads(first)
        except json.JSONDecodeError:
            return None
    return data if isinstance(data, dict) else None


def forward(url: str, payload: dict, timeout: float) -> tuple[int, dict | None]:
    """POST the payload; return (status, parsed body). status 0 = daemon unreachable."""
    req = urllib.request.Request(
        url + "/hooks",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8")
            return resp.status, (json.loads(body) if body.strip() else {})
    except urllib.error.HTTPError as e:
        # 4xx/5xx from the daemon: treat as failure so the agent blocks (fail-closed)
        return e.code, None
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="sgdemo hook", add_help=False)
    ap.add_argument("--url", default=None)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument(
        "--fail-open", action="store_true", help="exit 0 when the daemon is unreachable (not recommended)"
    )
    args = ap.parse_args(argv)

    payload = read_payload()
    if payload is None:
        # nothing intelligible: do not invent a decision; let the agent proceed
        sys.stderr.write("sgdemo hook: no JSON payload on stdin\n")
        return EXIT_OK

    status, body = forward(resolve_url(args.url), payload, args.timeout)
    if body is None:
        if args.fail_open:
            sys.stderr.write(f"sgdemo hook: daemon unreachable ({status}); fail-open\n")
            return EXIT_OK
        sys.stderr.write(
            f"sgdemo hook: monitor unreachable (HTTP {status or 'connection refused'}); blocking (exit 2)\n"
        )
        return EXIT_BLOCK

    if body:
        sys.stdout.write(json.dumps(body, ensure_ascii=False))
        sys.stdout.flush()
    return EXIT_OK


if __name__ == "__main__":
    sys.exit(main())
