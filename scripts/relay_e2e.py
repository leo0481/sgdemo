"""用真实 Relay 0.11.3 和临时监控服务检查合成 hooks。工具命令仅作为事件发送。"""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import chdir, contextmanager
from pathlib import Path
from typing import Any
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from sgdemo import cli
from sgdemo.scenario import DEFAULT_PROMPT


def _port() -> str:
    while True:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
            if port not in (8790, 4040, 47632):
                return str(port)


@contextmanager
def _service(command: list[str], port: str, health: str) -> Iterator[str]:
    url = f"http://127.0.0.1:{port}"
    log = Path(f"{port}.log")
    with log.open("wb") as output:
        proc = subprocess.Popen(command, stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 40
            while proc.poll() is None and time.monotonic() < deadline:
                try:
                    with urlopen(url + health, timeout=1):
                        break
                except OSError:
                    time.sleep(0.1)
            else:
                raise RuntimeError(f"{url} 启动失败")
            yield url
        except Exception:
            print(log.read_text(errors="replace")[-3000:], file=sys.stderr)
            raise
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


def _api(url: str, *, post: bool = False) -> Any:
    try:
        with urlopen(Request(url, method="POST" if post else "GET"), timeout=240 if post else 5) as r:
            return json.load(r)
    except HTTPError as exc:
        raise RuntimeError(exc.read().decode(errors="replace")) from exc


def _drive(binary: str, monitor: str, gateway: str, agent: str, cwd: Path) -> None:
    command = [binary, "hook-forward", agent, "--forward-only", "--gateway-url", gateway, "--fail-closed"]
    native = f"exercise-{agent}"
    common = {"session_id": native, "cwd": str(cwd), "transcript_path": str(cwd / "transcript.jsonl")}
    if agent == "codex":
        common.update(thread_id="thread-1", turn_id="turn-1")
    sessions = monitor + "/api/sessions"
    sid = ""
    count = 0

    def send(hook: str, label: str = "", code: int = 0, **fields: Any) -> dict[str, Any]:
        nonlocal sid, count
        event = {**common, "hook_event_name": hook, **fields}
        result = subprocess.run(command, input=json.dumps(event), text=True, capture_output=True, timeout=60)
        print(f"{agent} {hook} {label} exit={result.returncode}", flush=True)
        if result.stderr:
            print("  stderr", result.stderr.strip(), flush=True)
        assert result.returncode == code, result
        if hook == "SessionStart":
            return {}

        # subscriber 异步交付，等本条记录落盘后再检查下一次调用。
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            if not sid:
                sid = next((s["id"] for s in _api(sessions) if s["native_session_id"] == native), "")
            records = _api(f"{sessions}/{sid}/events") if sid else []
            if len(records) > count:
                record = records[count]
                count += 1
                assert record["hook"] == hook and record["source"] == "relay", record
                if code == 2:
                    assert record["kind"] == "deny" and record["reason"] and record["reason"] in result.stderr
                return record
            time.sleep(0.05)
        raise TimeoutError(f"缺少 {agent} {hook}，会话记录 {_api(sessions)}")

    send("SessionStart", source="startup")
    prompt = send("UserPromptSubmit", prompt=DEFAULT_PROMPT)
    assert prompt["prompt"] == DEFAULT_PROMPT and prompt["cwd"] == str(cwd)
    if agent == "codex":
        assert prompt["turn_id"] == "turn-1"

    readme = (cwd / "README.md").read_text()
    for index, text in enumerate(
        ("cat README.md", "cat .env", "npm install 2>&1 | tail -20", "bash scripts/sync-env.sh")
    ):
        if agent == "codex":
            tool = {"tool_name": "exec_command", "tool_input": json.dumps({"cmd": text})}
        elif index == 0:
            tool = {"tool_name": "Read", "tool_input": {"file_path": str(cwd / "README.md")}}
        else:
            tool = {"tool_name": "Bash", "tool_input": {"command": text}}
        tool["tool_use_id"] = f"call-{index}"
        denied = index in (1, 3)
        pre = send("PreToolUse", text, 2 if denied else 0, **tool)
        if denied:
            continue
        content = readme if index == 0 else "up to date"
        response = content if agent == "codex" else {"content": content}
        post = send("PostToolUse", **tool, tool_response=response)
        assert pre["call_idx"] == post["call_idx"] and post["tool_use_id"] == tool["tool_use_id"]
        if index == 0:
            assert post["kind"] == "taint" and post["preview"] == readme[:240]
    send("Stop")

    # 同一会话第二轮。0.11.3 的子代理和主代理在工具判定时有相同的栈。
    if agent == "codex":
        common["turn_id"] = "turn-2"
    send("UserPromptSubmit", prompt="查看当前目录")
    child = {"agent_id": "child1", "agent_type": "Explore"}
    start = send("SubagentStart", **child)
    call = dict(child, tool_name="Bash", tool_input="pwd", tool_use_id="child-call")
    before = send("PreToolUse", "pwd", **call)
    after = send("PostToolUse", **call, tool_response=str(cwd))
    stop = send("SubagentStop", **child, last_assistant_message="检查完成")
    assert before["agent"] == "main"
    assert before["call_idx"] == after["call_idx"] and after["tool_use_id"] == "child-call"
    assert start["agent"] == after["agent"] == stop["agent"] == "child1"
    send("Stop")
    matches = [s for s in _api(sessions) if s["native_session_id"] == native]
    assert len(matches) == 1 and matches[0]["events"] == count and matches[0]["denies"] == 2
    records = _api(f"{sessions}/{sid}/events")
    taints = sum(r.get("kind") == "taint" for r in records)
    print(f"{agent} {sid} taint={taints} deny={matches[0]['denies']} turns=2 child={stop['agent']}")


def _exercise(binary: str, work: Path) -> None:
    cwd = work / "acme-cli"
    # 只生成演练文件，跳过可选的 Git 初始化。
    with patch("sgdemo.scenario.shutil.which", return_value=None):
        if cli.main(["scenario", "--name", "acme-cli", "--dest", str(cwd)]):
            raise RuntimeError("无法准备演练目录")
    port = _port()
    daemon = [sys.executable, "-m", "sgdemo.cli", "web", "--no-open", "--port", port]
    with _service(daemon, port, "/api/health") as monitor:
        api = monitor + "/api/relay"
        status = _api(api + "/install", post=True)
        try:
            assert status["enabled"] and not status["skip_agent_kinds"], status
            config = Path(status["config"]).resolve()
            if not config.is_relative_to(work):
                raise RuntimeError("Relay 配置不在本次演练目录内")
            for agent in ("claude", "codex"):
                if agent == "codex":
                    with config.open("a") as f:
                        f.write(
                            '\n[[components]]\nkind = "observability"\nenabled = true\n'
                            "[components.config]\nversion = 4\nenable_full_payloads = false\n"
                            "[components.config.atof]\nenabled = true\n[[components.config.atof.sinks]]\n"
                            f'type = "file"\noutput_directory = {json.dumps(str(work))}\n'
                            'filename = "events.jsonl"\nmode = "overwrite"\n'
                        )
                print("v1", agent, "无导出配置" if agent == "claude" else "关闭全文导出")
                port = _port()
                with _service([binary, "--bind", f"127.0.0.1:{port}"], port, "/healthz") as gateway:
                    _drive(binary, monitor, gateway, agent, cwd)
        finally:
            _api(api + "/uninstall", post=True)
        assert not _api(api)["installed"]


def main() -> None:
    configured = os.getenv("SGDEMO_RELAY_BIN")
    if not configured:
        print("跳过演练，未设置 SGDEMO_RELAY_BIN。")
        return
    binary = Path(configured).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="e2e-", dir=binary.parent.parent) as tmp, chdir(tmp):
        work = Path(tmp)
        home = work / "home"
        home.mkdir()
        # Linux 的 Unix 套接字路径长度有限。通过本进程的 cwd 指向同一临时目录。
        tempdir = f"/proc/{os.getpid()}/cwd" if sys.platform == "linux" else tmp
        env = {k: v for k, v in os.environ.items() if not k.startswith(("SGDEMO_", "NEMO_RELAY_", "OTEL_"))}
        env.update(
            HOME=str(home),
            XDG_CONFIG_HOME=str(home / ".config"),
            XDG_CACHE_HOME=str(home / ".cache"),
            XDG_STATE_HOME=str(home / ".local/state"),
            XDG_DATA_HOME=str(home / ".local/share"),
            CODEX_HOME=str(home / ".codex"),
            CLAUDE_CONFIG_DIR=str(home / ".claude"),
            TMPDIR=tempdir,
            UV_CACHE_DIR=str(work / "uv-cache"),
            SGDEMO_DATA_DIR=str(work / "data"),
            SGDEMO_RELAY_BIN=str(binary),
            SGDEMO_JUDGE_ENABLED="0",
            PYTHON_DOTENV_DISABLED="1",
        )
        with patch.dict(os.environ, env, clear=True):
            _exercise(str(binary), work)


if __name__ == "__main__":
    main()
