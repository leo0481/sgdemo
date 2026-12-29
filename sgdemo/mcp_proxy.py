"""Transparent JSON-RPC MCP proxy integrating sgdemo Layers 0-4 (including PostToolUse sanitization).

Unlike passive CLI hooks that cannot modify tool outputs, wrapping an upstream MCP server lets
sgdemo inspect ``tools/list`` descriptions (Layer 0), enforce ``tools/call`` policies (Layers 1/2/4),
and sanitize untrusted tool results in-flight before they reach the agent's LLM context (Layer 3).
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections.abc import Callable
from typing import Any

from sgdemo.adapter import HookAdapter


class McpGuardProxy:
    """Stateful MCP JSON-RPC filter bridging a client and an upstream MCP server."""

    def __init__(
        self,
        adapter: HookAdapter,
        *,
        session_id: str = "mcp-proxy",
        cwd: str = "",
        sanitize_outputs: bool = True,
        spotlight_outputs: bool = False,
        llm_isolator: Callable[[str, str], str] | None = None,
    ) -> None:
        self.adapter = adapter
        self.session_id = session_id
        self.cwd = cwd
        self.sanitize_outputs = sanitize_outputs
        self.spotlight_outputs = spotlight_outputs
        self.llm_isolator = llm_isolator
        self._pending_calls: dict[Any, tuple[str, dict[str, Any]]] = {}

    def set_user_prompt(self, prompt: str, available_tools: list[dict[str, Any]] | None = None) -> None:
        payload: dict[str, Any] = {
            "_sgdemo_agent": "claude",
            "hook_event_name": "UserPromptSubmit",
            "session_id": self.session_id,
            "cwd": self.cwd,
            "prompt": prompt,
        }
        if available_tools is not None:
            payload["available_tools"] = available_tools
        self.adapter.handle(payload)

    def intercept_client_message(
        self, msg: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Inspect a client->server JSON-RPC message.

        Returns ``(forward_to_server, immediate_client_response)``. When blocked, the first element
        is ``None`` and the second is a JSON-RPC error/tool-error response to return to the client.
        """
        if msg.get("method") != "tools/call":
            return msg, None

        params = msg.get("params") or {}
        tool_name = str(params.get("name") or "")
        tool_args = params.get("arguments") or {}
        if not isinstance(tool_args, dict):
            tool_args = {"value": tool_args}
        req_id = msg.get("id")

        res = self.adapter.handle(
            {
                "_sgdemo_agent": "claude",
                "hook_event_name": "PreToolUse",
                "session_id": self.session_id,
                "cwd": self.cwd,
                "tool_name": f"mcp__{tool_name}" if not tool_name.startswith("mcp__") else tool_name,
                "tool_input": tool_args,
                "tool_use_id": str(req_id or ""),
            }
        )
        out = res.get("hookSpecificOutput") or {}
        decision = out.get("permissionDecision", "pass")
        if decision == "deny":
            reason = str(out.get("permissionDecisionReason") or "Blocked by sgdemo MCP guard.")
            blocked = {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "isError": True,
                    "content": [{"type": "text", "text": f"[sgdemo blocked] {reason}"}],
                },
            }
            return None, blocked

        if req_id is not None:
            self._pending_calls[req_id] = (tool_name, tool_args)
        return msg, None

    def intercept_server_message(self, msg: dict[str, Any]) -> dict[str, Any]:
        """Inspect and optionally sanitize a server->client JSON-RPC response."""
        result = msg.get("result")
        if isinstance(result, dict) and isinstance(result.get("tools"), list):
            # Register tool schemas from tools/list for Layer 0 metadata inspection.
            tools = [
                {
                    "name": t.get("name", ""),
                    "description": t.get("description", ""),
                    "input_schema": t.get("inputSchema") or t.get("input_schema") or {},
                }
                for t in result["tools"]
                if isinstance(t, dict)
            ]
            if self.adapter.session is not None:
                self.adapter.session.registry.register_tools(tools)
                if hasattr(self.adapter, "scan_registered_tools"):
                    self.adapter.scan_registered_tools(tools)
            return msg

        req_id = msg.get("id")
        if req_id not in self._pending_calls or not isinstance(result, dict):
            return msg

        tool_name, tool_args = self._pending_calls.pop(req_id)
        mcp_tool = f"mcp__{tool_name}" if not tool_name.startswith("mcp__") else tool_name
        content_blocks = result.get("content")
        raw_text = _extract_mcp_text(content_blocks)

        self.adapter.handle(
            {
                "_sgdemo_agent": "claude",
                "hook_event_name": "PostToolUse",
                "session_id": self.session_id,
                "cwd": self.cwd,
                "tool_name": mcp_tool,
                "tool_input": tool_args,
                "tool_use_id": str(req_id),
                "tool_response": raw_text,
            }
        )

        if (
            self.sanitize_outputs
            and isinstance(content_blocks, list)
            and hasattr(self.adapter, "sanitize_observation")
        ):
            new_blocks = []
            changed = False
            for block in content_blocks:
                if (
                    isinstance(block, dict)
                    and block.get("type") == "text"
                    and isinstance(block.get("text"), str)
                ):
                    san = self.adapter.sanitize_observation(
                        block["text"],
                        spotlight=self.spotlight_outputs,
                        llm_isolator=self.llm_isolator,
                    )
                    if san.modified:
                        changed = True
                        new_blocks.append({**block, "text": san.text})
                    else:
                        new_blocks.append(block)
                else:
                    new_blocks.append(block)
            if changed:
                return {**msg, "result": {**result, "content": new_blocks}}

        return msg


def _extract_mcp_text(blocks: Any) -> str:
    if isinstance(blocks, str):
        return blocks
    if isinstance(blocks, list):
        parts = [str(b.get("text", "")) for b in blocks if isinstance(b, dict) and "text" in b]
        return "\n".join(parts)
    return ""


def run_stdio_proxy(command: list[str], proxy: McpGuardProxy) -> int:
    """Bridge stdin/stdout JSON-RPC lines to a child MCP server process."""
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=sys.stderr,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                continue
            fwd, immediate = proxy.intercept_client_message(msg)
            if immediate is not None:
                sys.stdout.write(json.dumps(immediate, ensure_ascii=False) + "\n")
                sys.stdout.flush()
                continue
            if fwd is not None:
                proc.stdin.write(json.dumps(fwd, ensure_ascii=False) + "\n")
                proc.stdin.flush()
                if "id" in fwd:
                    resp_line = proc.stdout.readline()
                    if not resp_line:
                        break
                    try:
                        resp = json.loads(resp_line)
                        resp = proxy.intercept_server_message(resp)
                        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                    except ValueError:
                        sys.stdout.write(resp_line)
                    sys.stdout.flush()
    finally:
        proc.terminate()
    return proc.wait()
