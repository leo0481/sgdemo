"""管理用户级 NeMo Relay worker。0.11.3 的 hook-forward 实测结果如下。

v1 未配置 observability 和 enable_full_payloads=false 时，subscriber 均收到完整的
   Claude 对象和 Codex 字符串工具返回。监控不依赖导出设置。
v2 栈底 AGENT 等于轮次 metadata.session_instance_id，同一会话跨 Stop 保持稳定。
   Claude 普通工具的 propagation_root_uuid 与它相同。Codex 每轮另有一个 AGENT
   任务根，工具的 propagation_root_uuid 指向该任务。用栈底 ID 和轮次元数据归并。
v3 Codex 保留 exec_command、字符串入参及返回。thread_id、turn_id 在轮次 data，
   工具 metadata.turn_id 是轮次序号。只传 thread_id 时各次 hook 得到不同的临时
   session_id，故上游需一并提供稳定的 session_id。pi 的合成 tool_call 保留
   小写 read、bash 和 input 对象，tool_execution_end 提供 result。
v4 子代理作用域的 metadata 和 data 含 agent_id、agent_type。Claude 子代理可有独立
   传播根。工具的 metadata.tool_correlation_subagent_id、agent_id 和 parent_uuid
   可用于归属。实测子代理和主代理的 guardrail 栈相同，只能按主代理做调用前判定。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import tomllib
from contextlib import suppress
from pathlib import Path
from typing import Any

from sgdemo import agents, protection

PLUGIN_ID = "sgdemo.specgraph_guard"
_HINT = (
    "请从 https://github.com/NVIDIA/NeMo-Relay/releases/tag/0.11.3 安装 nemo-relay，或设置 SGDEMO_RELAY_BIN。"
)
_LOCK = threading.RLock()
_SOURCE = Path(__file__).with_name("relay_plugin")
if not _SOURCE.is_dir():
    _SOURCE = Path(__file__).resolve().parents[1] / "relay-plugin"
_MANIFEST = "relay-plugin.toml"
_WORKER = "sgdemo_relay_guard/worker.py"
_POLICY = f'[plugins.policy.overrides."{PLUGIN_ID}"]\nattestation = "integrity_only"\n'
_STATE = ".sgdemo-relay.json"


def config_path() -> Path:
    root = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return root.expanduser().absolute() / "nemo-relay" / "plugins.toml"


def _binary() -> str | None:
    return shutil.which(os.environ.get("SGDEMO_RELAY_BIN") or "nemo-relay")


def _run(binary: str, *args: str) -> str:
    env = os.environ.copy()
    if not getattr(sys, "frozen", False):
        env.setdefault("NEMO_RELAY_PYTHON", sys.executable)
    try:
        # In 0.11.3 enable resolves the registered ID and accepts no scope flag.
        scope = [] if args[0] == "enable" else ["--user"]
        proc = subprocess.run(
            [binary, "plugins", *args, *scope],
            capture_output=True,
            text=True,
            timeout=180 if args[0] == "add" else 30,
            env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(f"Relay plugins {args[0]} 超时。") from exc
    if proc.returncode:
        detail = (proc.stderr or proc.stdout).strip()[-800:]
        raise RuntimeError(f"Relay plugins {args[0]} 失败。{detail}")
    return proc.stdout


def _record(binary: str) -> dict[str, Any]:
    try:
        items = json.loads(_run(binary, "list", "--json"))["data"]
        return next((item for item in items if item["id"] == PLUGIN_ID), {})
    except (ValueError, TypeError, KeyError) as exc:
        raise RuntimeError("无法读取 Relay 用户插件列表。") from exc


def _parse(raw: bytes) -> dict[str, Any]:
    try:
        doc = tomllib.loads(raw.decode())
    except ValueError as exc:
        raise RuntimeError(f"plugins.toml 格式错误。{exc}") from exc
    plugins = doc.get("plugins", {})
    if not isinstance(plugins, dict) or not isinstance(plugins.get("dynamic", []), list):
        raise RuntimeError("plugins.toml 插件列表格式错误。")
    for item in plugins.get("dynamic", []):
        if not isinstance(item, dict) or not isinstance(item.get("config", {}), dict):
            raise RuntimeError("plugins.toml 中的插件配置应为表。")
    policy = plugins.get("policy", {})
    if not isinstance(policy, dict) or not isinstance(policy.get("overrides", {}), dict):
        raise RuntimeError("plugins.toml 中的插件策略应为表。")
    return plugins


def _entry(plugins: dict[str, Any], manifest: Path) -> dict[str, Any]:
    return next((p for p in plugins.get("dynamic", []) if p.get("manifest") == str(manifest)), {})


def _state(path: Path) -> dict[str, Any]:
    state = protection.read_json(path)
    if state and not (
        isinstance(state.get("manifest"), str)
        and isinstance(state.get("settings"), dict)
        and isinstance(state.get("policy"), bool)
        and isinstance(state.get("existed"), bool)
    ):
        raise RuntimeError("无法读取 Relay 插件的安装记录，已保留原配置。")
    return state


def status() -> dict[str, Any]:
    """只查询用户级配置和 Relay 生命周期状态。"""
    binary = _binary()
    path = config_path()
    info = {
        "available": bool(binary),
        "binary": binary,
        "config": str(path),
        "installed": False,
        "enabled": False,
        "skip_agent_kinds": [],
        "status_zh": "未找到 nemo-relay",
        "hint_zh": _HINT,
    }
    if not binary:
        return info
    with _LOCK:
        try:
            record = _record(binary)
            state = _state(path.with_name(_STATE))
            if record and state and path.exists():
                entry = _entry(_parse(path.read_bytes()), Path(state["manifest"]))
                info["skip_agent_kinds"] = entry.get("config", {}).get("skip_agent_kinds", [])
        except (OSError, RuntimeError) as exc:
            return {**info, "status_zh": "Relay 配置无法读取", "hint_zh": str(exc)}
    enabled = bool(record.get("enabled"))
    return {
        **info,
        "installed": bool(record),
        "enabled": enabled,
        "status_zh": "已启用监控插件" if enabled else "插件已停用" if record else "未安装监控插件",
        "hint_zh": "配置变更后请重启 Relay 网关。" if enabled else "运行 sgdemo relay install。",
    }


def _bundle() -> dict[str, bytes]:
    files = {
        name: (_SOURCE / name).read_bytes() for name in ("pyproject.toml", "config.schema.json", _WORKER)
    }
    digest = hashlib.sha256(files[_WORKER]).hexdigest()
    template = (_SOURCE / _MANIFEST).read_text(encoding="utf-8")
    manifest = re.sub(r'(?m)^sha256 = "sha256:[0-9a-f]{64}"$', f'sha256 = "sha256:{digest}"', template)
    if tomllib.loads(manifest)["integrity"]["sha256"] != f"sha256:{digest}":
        raise RuntimeError("Relay 插件清单缺少有效的 SHA-256 字段。")
    files[_MANIFEST] = manifest.encode()
    return files


def _stage(directory: Path, files: dict[str, bytes]) -> Path:
    # Relay 保存清单的绝对路径，独立副本须保留至卸载。
    root = Path(tempfile.mkdtemp(prefix=".sgdemo-worker-", dir=directory))
    try:
        for name, content in files.items():
            protection.atomic_write(root / name, content)
    except OSError:
        shutil.rmtree(root, ignore_errors=True)
        raise
    return root / _MANIFEST


def _remove_bundle(manifest: Path) -> None:
    """保留用户后来放入插件目录的文件。"""
    root = manifest.parent
    package = (root / _WORKER).parent
    if root.is_symlink() or package.is_symlink():
        return
    for item in (manifest, root / _WORKER, root / "pyproject.toml", root / "config.schema.json"):
        with suppress(OSError):
            item.unlink()
    for folder in (package, root):
        with suppress(OSError):
            folder.rmdir()


def _block(manifest: Path, settings: dict[str, Any], policy: bool) -> bytes:
    lines = [
        "",
        "[[plugins.dynamic]]",
        f"manifest = {json.dumps(str(manifest), ensure_ascii=False)}",
        "",
        "[plugins.dynamic.config]",
    ]
    lines.extend(f"{k} = {json.dumps(v, ensure_ascii=False)}" for k, v in settings.items())
    if policy:
        lines.extend(["", _POLICY.rstrip()])
    return ("\n".join(lines) + "\n").encode()


def _base(raw: bytes, state: dict[str, Any], path: Path) -> tuple[bytes, Path]:
    """仅移去上次写入的配置，保留安装前后的其他用户内容。"""
    manifest = Path(state.get("manifest", ""))
    root = manifest.parent
    if (
        manifest.name != _MANIFEST
        or root.parent != path.parent
        or not root.name.startswith(".sgdemo-worker-")
        or root.is_symlink()
    ):
        raise RuntimeError("Relay 插件安装记录不匹配，已保留原配置。")
    entry = _entry(_parse(raw), manifest)
    if not entry:
        raise RuntimeError("未找到本次安装的 Relay 插件配置，已保留原文件。")
    block = _block(manifest, state["settings"], state["policy"])
    if raw.count(block) == 1:
        before, _, after = raw.partition(block)
        if before and after and not before.endswith(b"\n") and not after.startswith(b"\n"):
            before += b"\n"
        base = before + after
        _parse(base)
        return base, manifest

    # Relay 管理其他插件时会重新排列 TOML 表。仅识别本插件的独立表。
    parts = re.split(rb"(?m)(?=^\[)", raw)
    for i, part in enumerate(parts):
        if part.startswith(b"[[plugins.dynamic]]") and _entry(_parse(part), manifest):
            parts[i] = b""
            if i + 1 < len(parts) and parts[i + 1].startswith(b"[plugins.dynamic.config]"):
                parts[i + 1] = b""
            break
    else:
        raise RuntimeError("无法单独定位 Relay 插件配置，已保留原文件。")
    if state["policy"]:
        parts = [p for p in parts if p.strip() != _POLICY.strip().encode()]
    base = b"".join(parts)
    _parse(base)
    return base, manifest


def _write(path: Path, raw: bytes | None) -> None:
    if raw is None:
        path.unlink(missing_ok=True)
    else:
        protection.atomic_write(path, raw)


def _after_add(path: Path, manifest: Path, base: bytes, policy: bool) -> bytes:
    """保留 Relay 建立受管环境期间其他程序对用户配置的更新。"""
    current = path.read_bytes()
    if not _entry(_parse(current), manifest):
        raise RuntimeError("Relay 未在用户配置中登记本插件。")
    updated, _ = _base(current, {"manifest": str(manifest), "settings": {}, "policy": policy}, path)
    return base if tomllib.loads(updated.decode()) == tomllib.loads(base.decode()) else updated


def _configure(settings: dict[str, Any] | None) -> dict[str, Any]:
    binary = _binary()
    if not binary:
        raise RuntimeError("未找到 nemo-relay。" + _HINT)
    path = config_path()
    sidecar = path.with_name(_STATE)
    if path.is_symlink() or sidecar.is_symlink():
        raise RuntimeError("Relay 配置为符号链接，已保留原文件。")
    original = path.read_bytes() if path.exists() else None
    base = original or b""
    plugins = _parse(base)
    state = _state(sidecar)
    record = _record(binary)
    if bool(record) != bool(state):
        raise RuntimeError("Relay 中的同名插件与本地安装记录不一致，已保留原配置。")
    if not record and settings is None:
        return {**status(), "changed": False}

    old = None
    if state:
        base, old = _base(base, state, path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    policy = PLUGIN_ID not in _parse(base).get("policy", {}).get("overrides", {})
    existed = state.get("existed", original is not None)
    manifest = old
    files = {}
    if settings is not None:
        files = _bundle()
        if old and all(
            (old.parent / k).is_file() and (old.parent / k).read_bytes() == v for k, v in files.items()
        ):
            if _entry(plugins, old).get("config") == settings and record.get("enabled"):
                return {**status(), "changed": False}
            files = {}
    if settings is not None and original is not None:
        backup = path.with_suffix(".toml.sgdemo-bak")
        if backup.exists() and backup.read_bytes() != original:
            backup = backup.with_name(f"{backup.name}-{hashlib.sha256(original).hexdigest()[:12]}")
        if not backup.exists():
            protection.atomic_write(backup, original)

    if (path.read_bytes() if path.exists() else None) != original:
        raise RuntimeError("Relay 配置已被其他程序修改，请重试。")
    if files:
        manifest = _stage(path.parent, files)
    removed = added = False
    try:
        if old and (settings is None or manifest != old):
            _run(binary, "remove", PLUGIN_ID)
            removed = True
        if settings is None:
            _write(path, base if base or existed else None)
            sidecar.unlink()
        else:
            assert manifest
            if manifest != old:
                _write(path, base + (b"\n" + _POLICY.encode() if policy else b""))
                _run(binary, "add", str(manifest))
                added = True
                # pip 在新建的副本中生成临时构建文件。
                for name in ("build", "sgdemo_relay_guard.egg-info"):
                    shutil.rmtree(manifest.parent / name, ignore_errors=True)
                refreshed = _after_add(path, manifest, base, policy)
                if refreshed != base:
                    base = refreshed
                    original = base + _block(old, state["settings"], state["policy"]) if old else base
            # Relay 重写 TOML 时会移除注释，使用原始字节和本插件的独立配置。
            configured = base + _block(manifest, settings, policy)
            _parse(configured)
            _write(path, configured)
            _run(binary, "enable", PLUGIN_ID)
            current = path.read_bytes()
            if current != configured and tomllib.loads(current.decode()) == tomllib.loads(
                configured.decode()
            ):
                _write(path, configured)
            protection.write_json(
                sidecar,
                {"manifest": str(manifest), "settings": settings, "policy": policy, "existed": existed},
            )
    except (OSError, RuntimeError):
        try:
            if added:
                _run(binary, "remove", PLUGIN_ID)
            if removed and old:
                _write(path, base)
                _run(binary, "add", str(old))
                _write(path, original)
                if record.get("enabled"):
                    _run(binary, "enable", PLUGIN_ID)
        finally:
            _write(path, original)
            if manifest and manifest != old:
                shutil.rmtree(manifest.parent, ignore_errors=True)
        raise
    if removed and old:
        _remove_bundle(old)
    return {**status(), "changed": True}


def install(url: str = agents.DEFAULT_URL, *, data_dir: Path | None = None) -> dict[str, Any]:
    with _LOCK:
        return _configure(
            {
                "sgdemo_url": url.rstrip("/"),
                "data_dir": str((data_dir or protection.data_dir()).absolute()),
                "skip_agent_kinds": [
                    kind
                    for agent, kind in (("claude", "claude-code"), ("codex", "codex"))
                    if agents.status(agent)["protected"]
                ],
            }
        )


def uninstall() -> dict[str, Any]:
    with _LOCK:
        return _configure(None)
