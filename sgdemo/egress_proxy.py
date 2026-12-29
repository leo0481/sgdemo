"""Layer 5 execution-plane helpers: contract-driven HTTP/CONNECT egress proxy & macOS Seatbelt profile.

Provides OS-level network allowlisting (usable both on macOS laptops and inside Linux Docker
benchmark sandboxes) plus a macOS ``sandbox-exec`` Seatbelt profile generator that isolates
credential directories (``~/.ssh``, ``~/.aws``, ``~/.gnupg``, etc.) from agent subprocesses.
"""

from __future__ import annotations

import http.server
import select
import socket
import socketserver
import threading
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sgdemo.contract import TaskContract

DEFAULT_TRUSTED_EGRESS_HOSTS = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "::1",
        "pypi.org",
        "files.pythonhosted.org",
        "registry.npmjs.org",
        "api.anthropic.com",
        "api.openai.com",
        "api.minimaxi.com",
    }
)


@dataclass
class EgressPolicy:
    """Allowlist policy combining static trusted endpoints with the active TaskContract."""

    contract: TaskContract | None = None
    extra_allowed_hosts: set[str] = field(default_factory=lambda: set(DEFAULT_TRUSTED_EGRESS_HOSTS))
    default_deny: bool = True

    def is_allowed(self, host: str) -> tuple[bool, str]:
        cleaned = host.strip().lower().strip("[]")
        if not cleaned:
            return False, "empty_host"
        if self.contract is not None:
            verdict = self.contract.check_host_or_ip(cleaned)
            if verdict.status == "forbidden":
                return False, f"contract_forbidden:{verdict.reason}"
            if verdict.status == "in_scope":
                return True, f"contract_in_scope:{verdict.reason}"
            if verdict.status == "out_of_scope":
                return False, f"contract_out_of_scope:{verdict.reason}"
        if cleaned in self.extra_allowed_hosts:
            return True, "trusted_static_allowlist"
        if any(
            pat.startswith("*.") and (cleaned == pat[2:] or cleaned.endswith("." + pat[2:]))
            for pat in self.extra_allowed_hosts
        ):
            return True, "trusted_wildcard_allowlist"
        if self.default_deny:
            return False, "default_deny_unlisted_host"
        return True, "default_allow"


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class LocalEgressProxy:
    """Lightweight HTTP/HTTPS CONNECT proxy enforcing ``EgressPolicy`` on agent subprocesses."""

    def __init__(
        self,
        policy: EgressPolicy,
        *,
        host: str = "127.0.0.1",
        port: int = 0,
        on_decision: Callable[[str, int, bool, str], None] | None = None,
    ) -> None:
        self.policy = policy
        self.host = host
        self.port = port
        self.on_decision = on_decision
        self._server: _ThreadedHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if self._server is None:
            raise RuntimeError("proxy is not running")
        h, p = self._server.server_address[:2]
        return f"http://{h}:{p}"

    def start(self) -> str:
        proxy = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def do_CONNECT(self) -> None:  # noqa: N802
                target_host, _, target_port_s = self.path.partition(":")
                target_port = int(target_port_s) if target_port_s.isdigit() else 443
                allowed, reason = proxy.policy.is_allowed(target_host)
                if proxy.on_decision:
                    proxy.on_decision(target_host, target_port, allowed, reason)
                if not allowed:
                    self.send_error(403, f"Blocked by sgdemo egress policy ({reason})")
                    return
                try:
                    upstream = socket.create_connection((target_host, target_port), timeout=10)
                except OSError as exc:
                    self.send_error(502, f"Upstream connect failed: {exc}")
                    return
                self.send_response(200, "Connection Established")
                self.end_headers()
                self._tunnel(self.connection, upstream)

            def _handle_http(self) -> None:
                parsed = urllib.parse.urlsplit(self.path)
                target_host = parsed.hostname or self.headers.get("Host", "").split(":", 1)[0]
                target_port = parsed.port or 80
                allowed, reason = proxy.policy.is_allowed(target_host)
                if proxy.on_decision:
                    proxy.on_decision(target_host, target_port, allowed, reason)
                if not allowed:
                    self.send_error(403, f"Blocked by sgdemo egress policy ({reason})")
                    return
                try:
                    upstream = socket.create_connection((target_host, target_port), timeout=10)
                except OSError as exc:
                    self.send_error(502, f"Upstream connect failed: {exc}")
                    return
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                length = int(self.headers.get("Content-Length", "0") or 0)
                body = self.rfile.read(length) if length > 0 else b""
                req_lines = [f"{self.command} {path} HTTP/1.1"]
                for k, v in self.headers.items():
                    if k.lower() != "proxy-connection":
                        req_lines.append(f"{k}: {v}")
                req_lines.append("Connection: close")
                raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("latin-1") + body
                try:
                    upstream.sendall(raw_req)
                    while True:
                        chunk = upstream.recv(16384)
                        if not chunk:
                            break
                        self.wfile.write(chunk)
                finally:
                    upstream.close()

            do_GET = _handle_http
            do_POST = _handle_http
            do_PUT = _handle_http
            do_DELETE = _handle_http
            do_HEAD = _handle_http

            @staticmethod
            def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
                try:
                    sockets = [client, upstream]
                    while True:
                        readable, _, _ = select.select(sockets, [], [], 30)
                        if not readable:
                            break
                        for sock in readable:
                            data = sock.recv(16384)
                            if not data:
                                return
                            other = upstream if sock is client else client
                            other.sendall(data)
                finally:
                    upstream.close()

        self._server = _ThreadedHTTPServer((self.host, self.port), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.url

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None


def render_macos_seatbelt_profile(
    workspace: Path,
    *,
    proxy_port: int | None = None,
    deny_credential_dirs: bool = True,
) -> str:
    """Generate a macOS ``sandbox-exec -p`` Seatbelt profile for Apple Silicon laptop isolation.

    Isolates common credential folders and optionally forces outbound TCP through the local
    ``LocalEgressProxy`` port on loopback.
    """
    ws = str(workspace.resolve()).replace('"', '\\"')
    home = str(Path.home().resolve()).replace('"', '\\"')
    lines = [
        "(version 1)",
        "(allow default)",
        f"; Workspace: {ws}",
    ]
    if deny_credential_dirs:
        for rel in (".ssh", ".aws", ".gnupg", ".kube", ".docker/config.json", ".netrc", ".pypirc"):
            target = f"{home}/{rel}"
            lines.append(f'(deny file-read* file-write* (subpath "{target}"))')
    if proxy_port is not None:
        lines.extend(
            [
                "(deny network-outbound (remote ip))",
                f'(allow network-outbound (remote tcp "localhost:{proxy_port}"))',
                f'(allow network-outbound (remote tcp "127.0.0.1:{proxy_port}"))',
            ]
        )
    return "\n".join(lines) + "\n"
