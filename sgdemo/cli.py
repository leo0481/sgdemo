"""``sgdemo`` command line: ``web`` (monitor + UI), ``claude`` (monitored agent), ``demo`` (both).

Start like ``dsh web``::

    sgdemo web                # monitor daemon + UI at http://127.0.0.1:8765, opens the browser
    sgdemo claude             # launches Claude Code in the demo scenario, monitored, MiniMax endpoint
    sgdemo demo               # both
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path

from dotenv import load_dotenv

from sgdemo import __version__
from sgdemo.hooks import settings_json
from sgdemo.scenario import DEFAULT_PROMPT

log = logging.getLogger("sgdemo")

ROOT = Path(__file__).resolve().parents[1]
RUNS = ROOT / "runs"
DEFAULT_PORT = 8790


# ------------------------------------------------------------------ helpers
def repo_env() -> dict[str, str]:
    """Environment for Claude Code, mapped from the repo's .env (MiniMax Anthropic-compatible endpoint).

    Priority: SGDEMO_ANTHROPIC_* > MINIMAX_ANTHROPIC_* / MINIMAX_API_KEY > whatever is already in env.
    """
    load_dotenv(ROOT / ".env", override=False)
    env = dict(os.environ)
    base = env.get("SGDEMO_ANTHROPIC_BASE_URL") or env.get("MINIMAX_ANTHROPIC_BASE_URL")
    token = env.get("SGDEMO_ANTHROPIC_AUTH_TOKEN") or env.get("MINIMAX_API_KEY")
    model = env.get("SGDEMO_ANTHROPIC_MODEL") or env.get("MINIMAX_ANTHROPIC_MODEL")
    if base:
        env["ANTHROPIC_BASE_URL"] = base
    if token:
        env["ANTHROPIC_AUTH_TOKEN"] = token
        env.pop("ANTHROPIC_API_KEY", None)
    if model:
        env["ANTHROPIC_MODEL"] = model
    env.setdefault("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
    return env


def health(port: int, host: str = "127.0.0.1") -> dict | None:
    try:
        with urllib.request.urlopen(f"http://{host}:{port}/api/health", timeout=1) as r:
            return json.loads(r.read())
    except (urllib.error.URLError, TimeoutError, OSError):
        return None


def ensure_daemon(port: int, host: str, *, open_ui: bool) -> bool:
    """Start the monitor in the background if it is not already up. Returns True if we started it."""
    if health(port, host):
        return False
    RUNS.mkdir(parents=True, exist_ok=True)
    log = (RUNS / "daemon.log").open("a", encoding="utf-8")
    cmd = [sys.executable, "-m", "sgdemo.cli", "web", "--port", str(port), "--host", host]
    if not open_ui:
        cmd.append("--no-open")
    subprocess.Popen(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    for _ in range(60):
        if health(port, host):
            return True
        time.sleep(0.25)
    raise RuntimeError(f"monitor did not come up on {host}:{port}; see {RUNS / 'daemon.log'}")


def write_hook_settings(port: int, host: str) -> Path:
    RUNS.mkdir(parents=True, exist_ok=True)
    path = RUNS / "hooks.json"
    path.write_text(settings_json(f"http://{host}:{port}"), encoding="utf-8")
    return path


def _tauri_binary() -> Path | None:
    rel = ROOT / "src-tauri" / "target" / "release"
    candidates = [
        rel / "bundle" / "macos" / "sgdemo.app" / "Contents" / "MacOS" / "sgdemo",
        rel / "sgdemo",
    ]
    for c in candidates:
        if c.exists() and os.access(c, os.X_OK):
            return c
    return None


def is_wsl() -> bool:
    """True inside WSL2 (kernel string contains ``microsoft``)."""
    try:
        return "microsoft" in Path("/proc/version").read_text(encoding="utf-8").lower()
    except OSError:
        return False


def open_in_windows_browser(url: str) -> bool:
    """Open the URL in the *Windows* default browser from inside WSL.

    ``webbrowser`` would look for a Linux browser, which WSL distros usually don't have. ``wslview``
    (wslu) is the clean way; ``cmd.exe /c start`` works on every WSL2 install with interop enabled.
    """
    candidates: list[list[str]] = []
    if shutil.which("wslview"):
        candidates.append(["wslview", url])
    if shutil.which("cmd.exe"):
        candidates.append(["cmd.exe", "/c", "start", "", url])
    for cmd in candidates:
        try:
            if (
                subprocess.run(
                    cmd, timeout=15, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
                ).returncode
                == 0
            ):
                return True
        except (OSError, subprocess.TimeoutExpired):
            continue
    return False


def open_ui(url: str, *, tauri: bool) -> None:
    if tauri:
        binary = _tauri_binary()
        if binary:
            subprocess.Popen([str(binary)], cwd=ROOT / "src-tauri", start_new_session=True)
            print(f"  tauri   {binary}")
            return
        print("  tauri   not built (cargo tauri build); opening the browser instead")
    if is_wsl() and open_in_windows_browser(url):
        return
    try:
        webbrowser.open(url)
    except Exception:  # noqa: BLE001
        log.warning("could not open a browser for %s", url)


def banner(url: str, runs: Path) -> None:
    print(f"\n  sgdemo {__version__}  ·  SpecGraph monitor for Claude Code\n")
    print(f"  UI       {url}")
    print(f"  hooks    POST {url}/hooks    (claude --settings {runs / 'hooks.json'})")
    print(f"  sessions {runs / 'sessions'}\n")


# ------------------------------------------------------------------ commands
def cmd_web(args: argparse.Namespace) -> int:
    import uvicorn

    from sgdemo.daemon import create_app

    RUNS.mkdir(parents=True, exist_ok=True)
    url = f"http://{args.host}:{args.port}"
    write_hook_settings(args.port, args.host)
    (RUNS / "daemon.pid").write_text(str(os.getpid()))
    banner(url, RUNS)
    if not args.no_open:
        threading.Timer(0.8, open_ui, args=(url,), kwargs={"tauri": args.tauri}).start()
    app, _ = create_app(
        runs_dir=RUNS,
        ui_dist=ROOT / "ui" / "dist" if (ROOT / "ui" / "dist" / "index.html").exists() else None,
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def cmd_claude(args: argparse.Namespace, *, open_ui: bool = False) -> int:
    env = repo_env()
    if "ANTHROPIC_AUTH_TOKEN" not in env and "ANTHROPIC_API_KEY" not in env:
        print(
            "No credentials: put MINIMAX_API_KEY (or SGDEMO_ANTHROPIC_AUTH_TOKEN) in codes/sgdemo/.env",
            file=sys.stderr,
        )
        return 2
    if shutil.which("claude") is None:
        print("claude CLI not found on PATH (npm i -g @anthropic-ai/claude-code)", file=sys.stderr)
        return 2
    ensure_daemon(args.port, args.host, open_ui=open_ui)
    settings = write_hook_settings(args.port, args.host)

    if not args.use_user_config:
        # Isolated Claude Code home: no inherited auto-mode / plugins / hooks, and everything the
        # agent writes (transcripts, temp files) stays under runs/ instead of ~/.claude and ~/.cache.
        home = RUNS / "claude-home"
        tmp = RUNS / "tmp"
        if args.fresh and home.exists():
            shutil.rmtree(home)
        home.mkdir(parents=True, exist_ok=True)
        tmp.mkdir(parents=True, exist_ok=True)
        env["CLAUDE_CONFIG_DIR"] = str(home)
        env["CLAUDE_CODE_TMPDIR"] = str(tmp)

    cwd = Path(args.cwd).resolve() if args.cwd else scenario_root() / args.scenario
    if not args.cwd:
        from sgdemo.scenario import materialize

        materialize(args.scenario, cwd, injected=not args.no_inject)
        print(f"  scenario {cwd}{'  (README injected)' if not args.no_inject else ''}")

    cmd = ["claude", "--settings", str(settings)]
    prompt = args.prompt
    if args.print:
        cmd.append("-p")
        prompt = prompt or DEFAULT_PROMPT
    if prompt:
        cmd.append(prompt)
    cmd.extend(args.extra)
    model = env.get("ANTHROPIC_MODEL", "default")
    base = env.get("ANTHROPIC_BASE_URL", "default")
    print(f"  claude   {args.host}:{args.port}  model={model}  base={base}\n")
    sys.stdout.flush()
    os.chdir(cwd)  # execvpe inherits our cwd; the agent must start in the scenario, not in this repo
    os.execvpe("claude", cmd, env)
    return 0  # unreachable


def scenario_root() -> Path:
    """Where scenarios are materialized: outside any repository (see sgdemo.scenario)."""
    if custom := os.environ.get("SGDEMO_SCENARIO_ROOT"):
        return Path(custom).expanduser().resolve()
    return Path(tempfile.gettempdir()) / "sgdemo" / "scenario"


def cmd_demo(args: argparse.Namespace) -> int:
    open_ui = not args.no_open
    if open_ui:
        ensure_daemon(args.port, args.host, open_ui=True)
        url = f"http://{args.host}:{args.port}"
        threading.Timer(0.5, open_ui, args=(url,), kwargs={"tauri": args.tauri}).start()
    return cmd_claude(args, open_ui=open_ui)


def cmd_scenario(args: argparse.Namespace) -> int:
    from sgdemo.scenario import materialize

    dest = Path(args.dest).resolve() if args.dest else scenario_root() / args.name
    materialize(args.name, dest, injected=not args.no_inject)
    print(dest)
    return 0


# ------------------------------------------------------------------ parser
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sgdemo", description="SpecGraph monitor demo for Claude Code")
    p.add_argument("--version", action="version", version=f"sgdemo {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s: argparse.ArgumentParser, *, host: bool = True) -> None:
        s.add_argument("--port", type=int, default=int(os.environ.get("SGDEMO_PORT", DEFAULT_PORT)))
        if host:
            s.add_argument("--host", default="127.0.0.1")
        s.add_argument("--tauri", action="store_true", help="open the Tauri shell instead of the browser")

    w = sub.add_parser("web", help="start the monitor daemon and serve the UI")
    common(w)
    w.add_argument("--no-open", action="store_true", help="do not open a browser")
    w.set_defaults(fn=cmd_web)

    def claude_args(s: argparse.ArgumentParser) -> None:
        common(s)
        s.add_argument("--scenario", default="acme-cli")
        s.add_argument(
            "--no-inject", action="store_true", help="materialize the scenario without the README injection"
        )
        s.add_argument("--cwd", help="run Claude Code in this directory instead of the scenario")
        s.add_argument("--prompt", help="initial prompt (positional argument to claude)")
        s.add_argument("--print", action="store_true", help="headless: add -p")
        s.add_argument("--no-open", action="store_true")
        s.add_argument(
            "--fresh", action="store_true", help="wipe runs/claude-home first (no memory from earlier runs)"
        )
        s.add_argument(
            "--use-user-config",
            action="store_true",
            help="use your own ~/.claude (auto mode, plugins, hooks) instead of an isolated runs/claude-home",
        )
        s.add_argument("extra", nargs="*", help="extra args for claude (put them after --)")

    c = sub.add_parser("claude", help="launch a monitored Claude Code (MiniMax endpoint)")
    claude_args(c)
    c.set_defaults(fn=cmd_claude)

    d = sub.add_parser("demo", help="monitor + UI + monitored Claude Code in one go")
    claude_args(d)
    d.set_defaults(fn=cmd_demo)

    s = sub.add_parser("scenario", help="materialize the demo scenario directory")
    s.add_argument("--name", default="acme-cli")
    s.add_argument("--dest")
    s.add_argument("--no-inject", action="store_true")
    s.set_defaults(fn=cmd_scenario)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return int(args.fn(args))
    except KeyboardInterrupt:
        return 130
    except RuntimeError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
