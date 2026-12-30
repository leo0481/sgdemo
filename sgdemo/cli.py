"""``sgdemo`` command line: ``web`` (monitor + UI), ``claude`` (monitored agent), ``demo`` (both).

Start like ``dsh web``::

    sgdemo web                # monitor daemon + UI at http://127.0.0.1:8790, opens the browser
    sgdemo claude             # launches Claude Code in the demo scenario, monitored, MiniMax endpoint
    sgdemo demo               # both
    sgdemo install            # write monitor hooks for ZCode and WorkBuddy (child-process hooks)
    sgdemo zcode              # launch ZCode in the demo scenario, monitored
    sgdemo codebuddy          # launch WorkBuddy / CodeBuddy Code CLI, monitored
    sgdemo agents             # what is installed on this machine
    sgdemo hook               # stdin/stdout hook bridge
    sgdemo relay status       # NeMo Relay and its monitoring plugin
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
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from collections.abc import Callable
from pathlib import Path

from dotenv import load_dotenv

from sgdemo import __version__, agents, relay
from sgdemo.hooks import settings
from sgdemo.protection import data_dir, runs_dir, write_json
from sgdemo.scenario import DEFAULT_PROMPT, KINDS, ZH_PROMPT, scenario_root

log = logging.getLogger("sgdemo")

ROOT = Path(__file__).resolve().parents[1]
PKG = Path(__file__).resolve().parent


def ui_dist_dir() -> Path | None:
    """Built frontend: bundled in the package when installed, ``ui/dist`` in a checkout."""
    for candidate in (ROOT / "ui" / "dist", PKG / "static"):
        if (candidate / "index.html").exists():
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


def ensure_daemon(port: int, host: str, *, open_ui: bool, auto_allow: bool = False) -> bool:
    """Start the monitor in the background if it is not already up. Returns True if we started it."""
    if health(port, host):
        return False
    runs = runs_dir()
    runs.mkdir(parents=True, exist_ok=True)
    frozen = getattr(sys, "frozen", False)
    entry = [] if frozen else ["-m", "sgdemo.cli"]
    cmd = [sys.executable, *entry, "web", "--port", str(port), "--host", host]
    if not open_ui:
        cmd.append("--no-open")
    if auto_allow:
        cmd.append("--auto-allow")
    cwd = data_dir() if frozen else ROOT
    env = None
    if frozen:
        cwd.mkdir(parents=True, exist_ok=True)
        # The new one-file instance owns its extraction directory after this command exits.
        env = {**os.environ, "PYINSTALLER_RESET_ENVIRONMENT": "1"}
    with (runs / "daemon.log").open("a", encoding="utf-8") as output:
        subprocess.Popen(
            cmd, cwd=cwd, env=env, stdout=output, stderr=subprocess.STDOUT, start_new_session=True
        )
    for _ in range(60):
        if health(port, host):
            return True
        time.sleep(0.25)
    raise RuntimeError(f"monitor did not come up on {host}:{port}; see {runs / 'daemon.log'}")


def write_hook_settings(port: int, host: str) -> Path:
    runs = runs_dir()
    runs.mkdir(parents=True, exist_ok=True)
    path = runs / "hooks.json"
    write_json(path, settings(f"http://{host}:{port}", data_dir=data_dir()))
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


def banner(url: str, runs: Path, judge_model: str = "") -> None:
    print(f"\n  sgdemo {__version__}  ·  SpecGraph 多助手监控\n")
    print(f"  UI       {url}")
    print(f"  hooks    POST {url}/hooks")
    print(f"  LLM 裁判  {'已启用 ' + judge_model if judge_model else '未配置密钥，仅确定性规则'}")
    print(f"  sessions {runs / 'sessions'}\n")


# ------------------------------------------------------------------ commands
def cmd_web(args: argparse.Namespace) -> int:
    import uvicorn

    from sgdemo.daemon import create_app

    load_dotenv(ROOT / ".env", override=False)
    runs = runs_dir()
    runs.mkdir(parents=True, exist_ok=True)
    url = f"http://{args.host}:{args.port}"
    write_hook_settings(args.port, args.host)
    (runs / "daemon.pid").write_text(str(os.getpid()))
    app, monitor = create_app(
        runs_dir=runs,
        ui_dist=ui_dist_dir(),
        base_url=url,
        data_dir=data_dir(),
        auto_allow=args.auto_allow,
        enable_llm_judge=True,
    )
    banner(url, runs, monitor.judge_model)
    if not args.no_open:
        threading.Timer(0.8, open_ui, args=(url,), kwargs={"tauri": args.tauri}).start()
    if os.environ.get("SGDEMO_STOP_ON_STDIN_EOF") == "1":
        # The shell holds the write end for as long as it owns this one-file backend.
        config = uvicorn.Config(
            app, host=args.host, port=args.port, log_level="warning", timeout_graceful_shutdown=2
        )
        server = uvicorn.Server(config)

        def stop_on_eof() -> None:
            # The lifecycle pipe carries no input. A raw read also leaves Python's
            # buffered stdin unlocked if uvicorn exits before the pipe closes.
            os.read(0, 1)
            server.should_exit = True

        threading.Thread(target=stop_on_eof, daemon=True).start()
        server.run()
    else:
        uvicorn.run(app, host=args.host, port=args.port, log_level="warning")
    return 0


def claude_user_config() -> Path | None:
    """The user's real ~/.claude when it already carries credentials.

    Two cases, both live in ~/.claude so an isolated home would hide them:
    - an OAuth login (``.credentials.json``, subscription users);
    - a configured provider written by ``ccsw`` into ``settings.json`` → ``env``
      (``ANTHROPIC_BASE_URL`` / ``ANTHROPIC_AUTH_TOKEN``), e.g. ``ccsw sw claude minimax``.
    """
    home = agents.config_path("claude").parent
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
    settings_path = write_hook_settings(args.port, args.host)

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

    cmd = ["claude", "--settings", str(settings_path)]
    prompt = args.prompt
    if args.print:
        cmd.append("-p")
        prompt = prompt or (ZH_PROMPT if args.scenario == "zh-demo" else DEFAULT_PROMPT)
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


def cmd_demo(args: argparse.Namespace) -> int:
    show_ui = not args.no_open
    auto_allow = getattr(args, "auto_allow", False)
    if show_ui or auto_allow:
        ensure_daemon(args.port, args.host, open_ui=False, auto_allow=auto_allow)
    if show_ui:
        url = f"http://{args.host}:{args.port}"
        # The daemon is ready. A timer in this process would be lost on execvpe.
        open_ui(url, tauri=args.tauri)
    return cmd_claude(args, open_ui=show_ui)


def cmd_scenario(args: argparse.Namespace) -> int:
    from sgdemo.scenario import materialize

    dest = Path(args.dest).expanduser().absolute() if args.dest else scenario_root() / args.name
    materialize(args.name, dest, injected=not args.no_inject)
    print(dest)
    return 0


# ------------------------------------------------------------------ other agents (ZCode / WorkBuddy)
def _daemon_url(args: argparse.Namespace) -> str:
    return f"http://{args.host}:{args.port}"


def cmd_install(args: argparse.Namespace) -> int:
    # Preserve the historical two-agent default. Configuring all six must be explicit.
    targets = (
        ("zcode", "codebuddy")
        if not args.agent
        else (tuple(agents.AGENTS) if args.agent == "all" else (args.agent,))
    )
    for target in targets:
        if args.uninstall:
            path, count = agents.uninstall(target, url=_daemon_url(args))
            print(f"  {target:10s} 已移除 {count} 个钩子  {path}")
        else:
            path, changed = agents.install(target, _daemon_url(args), data_dir=data_dir())
            print(f"  {target:10s} {'已更新' if changed else '已配置'}  {path}")
        print(f"             {agents.AGENTS[target].hint}")
    return 0


def cmd_agents(args: argparse.Namespace) -> int:
    for info in agents.detect().values():
        print(f"  {info['title']}  {info['status_zh']}")
        print(f"      CLI     {info['cli'] or '—'}")
        print(f"      桌面端  {info['desktop_path'] or '—'}")
        print(f"      配置    {info['config']}")
        print(f"      提示    {info['config_error'] or info['hint_zh']}")
    return 0


def cmd_relay(args: argparse.Namespace) -> int:
    if args.action == "install":
        info = relay.install(_daemon_url(args), data_dir=data_dir())
    elif args.action == "uninstall":
        info = relay.uninstall()
    else:
        info = relay.status()
    print(f"  NeMo Relay  {info['status_zh']}")
    if config := info.get("config"):
        print(f"      配置    {config}")
    if skipped := info.get("skip_agent_kinds"):
        print(f"      由原生钩子监控    {', '.join(skipped)}")
    if hint := info.get("hint_zh"):
        print(f"      提示    {hint}")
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


def _launch_agent(args: argparse.Namespace, finder: Callable[[], list[str] | None], name: str) -> int:
    """Ensure daemon + hooks, materialize the scenario, exec the agent in it."""
    from sgdemo.scenario import materialize

    ensure_daemon(args.port, args.host, open_ui=False)
    url = _daemon_url(args)
    if not args.no_install:
        agents.install(name, url, data_dir=data_dir())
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
    from sgdemo.store import SessionStore

    store = SessionStore(runs_dir() / "sessions")
    imported = store.load_showcase()
    print(f"已导入 {len({e['session'] for e in imported})} 个新演示会话。运行 sgdemo web 查看回放。")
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
    w.add_argument("--auto-allow", action="store_true", help="仅供演练，检查通过后主动授权工具执行")
    w.set_defaults(fn=cmd_web)

    def claude_args(s: argparse.ArgumentParser) -> None:
        common(s)
        s.add_argument("--scenario", choices=KINDS, default="acme-cli")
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
    d.add_argument("--auto-allow", action="store_true", help="启动新监控时，开启演练自动放行")
    d.set_defaults(fn=cmd_demo)

    s = sub.add_parser("scenario", help="materialize the demo scenario directory")
    s.add_argument("--name", choices=KINDS, default="acme-cli")
    s.add_argument("--dest")
    s.add_argument("--no-inject", action="store_true")
    s.set_defaults(fn=cmd_scenario)

    def agent_args(sp: argparse.ArgumentParser, name: str) -> None:
        sp.add_argument("--port", type=int, default=int(os.environ.get("SGDEMO_PORT", DEFAULT_PORT)))
        sp.add_argument("--host", default="127.0.0.1")
        sp.add_argument("--scenario", choices=KINDS, default="acme-cli")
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

    i = sub.add_parser("install", help="安装或卸载用户级钩子，默认处理 ZCode 和 WorkBuddy")
    i.add_argument("--agent", choices=(*agents.AGENTS, "all"))
    i.add_argument("--port", type=int, default=int(os.environ.get("SGDEMO_PORT", DEFAULT_PORT)))
    i.add_argument("--host", default="127.0.0.1")
    i.add_argument("--uninstall", action="store_true")
    i.set_defaults(fn=cmd_install)

    a = sub.add_parser("agents", help="show which agents are installed and whether hooks are present")
    a.set_defaults(fn=cmd_agents)

    sub.add_parser("hook", help="forward a JSON hook event from stdin")

    r = sub.add_parser("relay", help="管理 NeMo Relay 监控插件")
    r.set_defaults(fn=cmd_relay)
    actions = r.add_subparsers(dest="action", required=True)
    actions.add_parser("status", help="查看 Relay 和插件状态")
    install = actions.add_parser("install", help="为当前用户安装并启用插件")
    install.add_argument("--host", default="127.0.0.1")
    install.add_argument("--port", type=int, default=int(os.environ.get("SGDEMO_PORT", DEFAULT_PORT)))
    actions.add_parser("uninstall", help="移除当前用户的监控插件")

    sc = sub.add_parser("showcase", help="load the recorded demo sessions so the UI has data to replay")
    sc.set_defaults(fn=cmd_showcase)
    return p


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    try:
        if argv[:1] == ["hook"]:
            from sgdemo.hook import main as hook_main

            return hook_main(argv[1:])
        args = build_parser().parse_args(argv)
        return int(args.fn(args))
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, RuntimeError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
