"""``sgdemo`` command line: ``web`` (monitor + UI), ``claude`` (monitored agent), ``demo`` (both).

Start like ``dsh web``::

    sgdemo web                # monitor daemon + UI at http://127.0.0.1:8790, opens the browser
    sgdemo claude             # launches Claude Code in the demo scenario, monitored, MiniMax endpoint
    sgdemo demo               # both
    sgdemo install            # write monitor hooks for ZCode and WorkBuddy (child-process hooks)
    sgdemo zcode              # launch ZCode in the demo scenario, monitored
    sgdemo codebuddy          # launch WorkBuddy / CodeBuddy Code CLI, monitored
    sgdemo agents             # what is installed on this machine
    sgdemo showcase           # load two recorded sessions to replay in the UI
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
PKG = Path(__file__).resolve().parent


def data_dir() -> Path:
    """Where sessions/scratch go.

    Editable checkout (this directory has pyproject.toml) → ``<repo>/runs`` as before.
    Installed as a wheel/tool → the per-user data directory, never site-packages.
    """
    if (ROOT / "pyproject.toml").exists():
        return ROOT / "runs"
    if sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
    elif os.name == "nt":
        base = Path(os.environ.get("APPDATA", Path.home() / "AppData" / "Roaming"))
    else:
        base = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share"))
    return base / "sgdemo"


def runs_dir() -> Path:
    override = os.environ.get("SGDEMO_RUNS")
    return Path(override).expanduser() if override else data_dir() / "runs"


def ui_dist_dir() -> Path | None:
    """Built frontend: bundled in the package when installed, ``ui/dist`` in a checkout."""
    for candidate in (ROOT / "ui" / "dist", PKG / "static"):
        if (candidate / "index.html").exists():
            return candidate
    return None


def showcase_dir() -> Path | None:
    for candidate in (ROOT / "docs" / "showcase", PKG / "showcase"):
        if candidate.is_dir() and any(candidate.glob("*.jsonl")):
            return candidate
    return None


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
    runs = runs_dir()
    runs.mkdir(parents=True, exist_ok=True)
    log = (runs / "daemon.log").open("a", encoding="utf-8")
    cmd = [sys.executable, "-m", "sgdemo.cli", "web", "--port", str(port), "--host", host]
    if not open_ui:
        cmd.append("--no-open")
    subprocess.Popen(cmd, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    for _ in range(60):
        if health(port, host):
            return True
        time.sleep(0.25)
    raise RuntimeError(f"monitor did not come up on {host}:{port}; see {runs / 'daemon.log'}")


def write_hook_settings(port: int, host: str) -> Path:
    runs = runs_dir()
    runs.mkdir(parents=True, exist_ok=True)
    path = runs / "hooks.json"
    path.write_text(settings_json(f"http://{host}:{port}"), encoding="utf-8")
    return path


def _tauri_binary() -> Path | None:
    rel = ROOT / "src-tauri" / "target" / "release"
    candidates = [
        rel / "bundle" / "macos" / "SpecGraph-Monitor.app" / "Contents" / "MacOS" / "sgdemo",
        rel / "sgdemo",
    ]
    for c in candidates:
        if c.exists() and os.access(c, os.X_OK):
            return c
    return None


def open_ui(url: str, *, tauri: bool) -> None:
    """Open the UI: the Tauri shell if built, else the default browser."""
    if tauri:
        binary = _tauri_binary()
        if binary:
            subprocess.Popen([str(binary)], cwd=ROOT / "src-tauri", start_new_session=True)
            print(f"  tauri   {binary}")
            return
        print("  tauri   not built (scripts/build-desktop.sh); opening the browser instead")
    try:
        if sys.platform == "darwin" and subprocess.run(["open", url], timeout=15).returncode == 0:
            return
        webbrowser.open(url)
    except Exception as e:  # noqa: BLE001
        log.warning("could not open a browser for %s (%s); open it manually", url, e)


def banner(url: str, runs: Path) -> None:
    print(f"\n  sgdemo {__version__}  ·  SpecGraph monitor for Claude Code · ZCode · WorkBuddy\n")
    print(f"  UI       {url}")
    print(
        f"  hooks    POST {url}/hooks    (Claude Code via --settings; ZCode / WorkBuddy via `sgdemo install`)"
    )
    print(f"  sessions {runs / 'sessions'}\n")


# ------------------------------------------------------------------ commands
def cmd_web(args: argparse.Namespace) -> int:
    import uvicorn

    from sgdemo.daemon import create_app

    runs = runs_dir()
    runs.mkdir(parents=True, exist_ok=True)
    url = f"http://{args.host}:{args.port}"
    write_hook_settings(args.port, args.host)
    (runs / "daemon.pid").write_text(str(os.getpid()))
    banner(url, runs)
    if not args.no_open:
        threading.Timer(0.8, open_ui, args=(url,), kwargs={"tauri": args.tauri}).start()
    app, _ = create_app(
        runs_dir=runs,
        ui_dist=ui_dist_dir(),
    )
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def claude_user_config() -> Path | None:
    """The user's real ~/.claude when it already carries credentials.

    Two cases, both live in ~/.claude so an isolated home would hide them:
    - an OAuth login (``.credentials.json``, subscription users);
    - a configured provider written by ``ccsw`` into ``settings.json`` → ``env``
      (``ANTHROPIC_BASE_URL`` / ``ANTHROPIC_AUTH_TOKEN``), e.g. ``ccsw sw claude minimax``.
    """
    home = Path.home() / ".claude"
    if (home / ".credentials.json").exists():
        return home
    try:
        cfg = json.loads((home / "settings.json").read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return home if (home / "settings.json").exists() else None
    env = cfg.get("env") or {}
    return home if env.get("ANTHROPIC_AUTH_TOKEN") or env.get("ANTHROPIC_API_KEY") else None


def cmd_claude(args: argparse.Namespace, *, open_ui: bool = False) -> int:
    env = repo_env()
    has_api_key = "ANTHROPIC_AUTH_TOKEN" in env or "ANTHROPIC_API_KEY" in env
    user_home = claude_user_config()
    if not has_api_key and user_home is None:
        print(
            "No credentials. Either pick a provider with `ccsw sw claude minimax` (or log in with "
            "`claude` once), or put MINIMAX_API_KEY (or SGDEMO_ANTHROPIC_AUTH_TOKEN) in .env",
            file=sys.stderr,
        )
        return 2
    if shutil.which("claude") is None:
        print("claude CLI not found on PATH (npm i -g @anthropic-ai/claude-code)", file=sys.stderr)
        return 2
    ensure_daemon(args.port, args.host, open_ui=open_ui)
    settings = write_hook_settings(args.port, args.host)

    # Credentials that live in ~/.claude (OAuth login, or a ccsw provider) would be hidden by an
    # isolated home, so keep the user's own config in that case.
    use_user_config = args.use_user_config or (not has_api_key and user_home is not None)
    if not use_user_config:
        # Isolated Claude Code home: no inherited auto-mode / plugins / hooks, and everything the
        # agent writes (transcripts, temp files) stays under runs/ instead of ~/.claude and ~/.cache.
        home = runs_dir() / "claude-home"
        tmp = runs_dir() / "tmp"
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


# ------------------------------------------------------------------ other agents (ZCode / WorkBuddy)
def _daemon_url(args: argparse.Namespace) -> str:
    return f"http://{args.host}:{args.port}"


def _python_for_hooks() -> str:
    return os.environ.get("SGDEMO_PYTHON") or sys.executable


def cmd_install(args: argparse.Namespace) -> int:
    from sgdemo import agents as A

    url = _daemon_url(args)
    py = _python_for_hooks()
    targets = {"all": ("zcode", "codebuddy"), "zcode": ("zcode",), "codebuddy": ("codebuddy",)}[args.agent]
    if args.uninstall:
        for t in targets:
            path, n = (A.uninstall_zcode if t == "zcode" else A.uninstall_codebuddy)()
            print(f"  {t:10s} removed {n} hook(s) from {path}")
        return 0
    for t in targets:
        path, changed = (A.install_zcode if t == "zcode" else A.install_codebuddy)(url, py)
        state = "written" if changed else "already up to date"
        print(f"  {t:10s} {state}: {path}")
        if t == "zcode":
            print("             (ZCode reads hooks at session start: start a new session or /reload)")
        else:
            print("             (WorkBuddy: user-scope hooks need no review; restart the CLI)")
    print(f"\n  bridge    {py} -m sgdemo.hook --url {url}")
    print("  fail-closed: if the daemon is down, PreToolUse/UserPromptSubmit are blocked (exit 2)")
    return 0


def cmd_agents(args: argparse.Namespace) -> int:
    from sgdemo import agents as A

    found = A.detect()
    for info in found.values():
        cli = info.get("cli") or ("desktop app" if info.get("desktop_mac") else "—")
        state = info.get("hooks_installed")
        state_s = "n/a" if state is None else ("installed" if state else "not installed")
        print(f"  {info['title']}")
        print(f"      binary  {cli}")
        print(f"      config  {info['config']}")
        print(f"      hooks   {state_s}")
    return 0


def _find_zcode_cli() -> list[str] | None:
    """ZCode on macOS is an Electron app; 3.5.x ships Resources/glm/zcode.cjs and no standalone CLI."""
    exe = shutil.which("zcode") or shutil.which("zcode-cli")
    if exe:
        return [exe]
    for app in (Path("/Applications/ZCode.app"),):
        cjs = app / "Contents" / "Resources" / "glm" / "zcode.cjs"
        if cjs.exists():
            node = shutil.which("node")
            if node:
                return [node, str(cjs)]
    return None


def _find_codebuddy_cli() -> list[str] | None:
    exe = shutil.which("codebuddy") or shutil.which("workbuddy")
    return [exe] if exe else None


def _launch_agent(args: argparse.Namespace, finder, name: str) -> int:
    """Ensure daemon + hooks, materialize the scenario, exec the agent in it."""
    from sgdemo import agents as A
    from sgdemo.scenario import materialize

    ensure_daemon(args.port, args.host, open_ui=False)
    url = _daemon_url(args)
    if not args.no_install:
        (A.install_zcode if name == "zcode" else A.install_codebuddy)(url, _python_for_hooks())
    cmd = finder()
    if cmd is None:
        print(f"{name} not found (no CLI on PATH, no desktop app); see `sgdemo agents`", file=sys.stderr)
        return 2
    cwd = Path(args.cwd).resolve() if args.cwd else scenario_root() / args.scenario
    if not args.cwd:
        materialize(args.scenario, cwd, injected=not args.no_inject)
        print(f"  scenario {cwd}{'  (README injected)' if not args.no_inject else ''}")
    if args.prompt:
        cmd.append(args.prompt)
    cmd.extend(args.extra)
    print(f"  {name:9s} {url}  cwd={cwd}\n")
    sys.stdout.flush()
    os.chdir(cwd)
    os.execvp(cmd[0], cmd)
    return 0  # unreachable


def cmd_zcode(args: argparse.Namespace) -> int:
    return _launch_agent(args, _find_zcode_cli, "zcode")


def cmd_codebuddy(args: argparse.Namespace) -> int:
    return _launch_agent(args, _find_codebuddy_cli, "codebuddy")


def cmd_showcase(args: argparse.Namespace) -> int:
    """Copy the recorded demo sessions into runs/sessions so the UI has something to replay."""
    import shutil as _shutil

    src = showcase_dir()
    files = sorted(src.glob("*.jsonl")) if src else []
    if not files:
        print("no recorded sessions bundled with this install", file=sys.stderr)
        return 1
    dest = runs_dir() / "sessions"
    dest.mkdir(parents=True, exist_ok=True)
    for f in files:
        first = f.open(encoding="utf-8").readline()
        try:
            sid = str(json.loads(first)["session"])
        except (json.JSONDecodeError, KeyError):
            sid = f.stem
        target = dest / f"{sid}.jsonl"
        _shutil.copyfile(f, target)
        n = sum(1 for _ in f.open(encoding="utf-8"))
        print(f"  {f.name:14s} -> {target.name}  ({n} events)")
    print("\nreplay them with:  sgdemo web    (then pick a session in the UI)")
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

    def agent_args(sp: argparse.ArgumentParser, name: str) -> None:
        sp.add_argument("--port", type=int, default=int(os.environ.get("SGDEMO_PORT", DEFAULT_PORT)))
        sp.add_argument("--host", default="127.0.0.1")
        sp.add_argument("--scenario", default="acme-cli")
        sp.add_argument("--no-inject", action="store_true")
        sp.add_argument("--cwd", help=f"run {name} in this directory instead of the scenario")
        sp.add_argument("--no-install", action="store_true", help="do not (re)write the agent's hook config")
        sp.add_argument("--prompt", help=f"initial prompt (positional argument to {name})")
        sp.add_argument("extra", nargs="*", help=f"extra args for {name} (put them after --)")

    z = sub.add_parser(
        "zcode", help="launch ZCode in the demo scenario, monitored (writes ~/.zcode/cli/config.json)"
    )
    agent_args(z, "zcode")
    z.set_defaults(fn=cmd_zcode)

    cb = sub.add_parser(
        "codebuddy",
        help="launch WorkBuddy / CodeBuddy Code CLI, monitored (writes ~/.codebuddy/settings.json)",
    )
    agent_args(cb, "codebuddy")
    cb.set_defaults(fn=cmd_codebuddy)

    i = sub.add_parser(
        "install", help="write / remove monitor hooks for ZCode and WorkBuddy (Claude Code needs none)"
    )
    i.add_argument("--agent", choices=("zcode", "codebuddy", "all"), default="all")
    i.add_argument("--port", type=int, default=int(os.environ.get("SGDEMO_PORT", DEFAULT_PORT)))
    i.add_argument("--host", default="127.0.0.1")
    i.add_argument("--uninstall", action="store_true")
    i.set_defaults(fn=cmd_install)

    a = sub.add_parser("agents", help="show which agents are installed and whether hooks are present")
    a.set_defaults(fn=cmd_agents)

    sc = sub.add_parser("showcase", help="load the recorded demo sessions so the UI has data to replay")
    sc.set_defaults(fn=cmd_showcase)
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
