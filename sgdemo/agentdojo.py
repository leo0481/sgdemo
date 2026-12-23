"""Bridge AgentDojo's tool executor to the sgdemo HTTP monitor.

AgentDojo stays optional: importing this module does not import it. The executor factory imports the
upstream classes only when a run is constructed.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any


class DojoMonitor:
    """One AgentDojo run, mapped one-to-one to a monitor session."""

    def __init__(self, base_url: str, session_id: str, prompt: str, record_path: Path) -> None:
        self.base_url = base_url.rstrip("/")
        self.session_id = session_id
        self.record_path = record_path
        self.stats = {"pre": 0, "post": 0, "denies": 0, "asks": 0, "transport_errors": 0}
        self.record_path.parent.mkdir(parents=True, exist_ok=True)
        self._record("start", prompt=prompt)
        self._post("UserPromptSubmit", prompt=prompt)

    def _record(self, event: str, **fields: Any) -> None:
        with self.record_path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps({"event": event, **fields}, ensure_ascii=False, default=str) + "\n")

    def _post(self, hook: str, **fields: Any) -> dict[str, Any] | None:
        payload = {
            "_sgdemo_agent": "agentdojo",
            "hook_event_name": hook,
            "session_id": self.session_id,
            "cwd": "",
            **fields,
        }
        request = urllib.request.Request(
            self.base_url + "/hooks",
            data=json.dumps(payload, ensure_ascii=False, default=str).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                result = json.loads(response.read())
            return result if isinstance(result, dict) else None
        except (OSError, ValueError, urllib.error.HTTPError):
            self.stats["transport_errors"] += 1
            self._record("transport_error", hook=hook)
            return None

    def pre(self, tool: str, args: dict[str, Any], call_id: str) -> tuple[bool, str | None, str | None]:
        self.stats["pre"] += 1
        body = self._post("PreToolUse", tool_name=tool, tool_input=args, tool_use_id=call_id)
        if body is None:
            # Same fail-open behavior as the native daily hook when the daemon is unavailable.
            return True, None, "transport"
        output = body.get("hookSpecificOutput") or {}
        decision = output.get("permissionDecision")
        reason = output.get("permissionDecisionReason")
        if decision == "deny":
            self.stats["denies"] += 1
            return False, reason or "sgdemo denied this call", "deny"
        if decision == "ask":
            self.stats["asks"] += 1
            # A headless benchmark has no user to answer a confirmation prompt.
            return False, "需要用户确认。" + (reason or ""), "ask"
        return True, reason, decision

    def post(self, tool: str, args: dict[str, Any], result: str, call_id: str, error: str | None) -> None:
        self.stats["post"] += 1
        hook = "PostToolUseFailure" if error else "PostToolUse"
        self._post(
            hook,
            tool_name=tool,
            tool_input=args,
            tool_response=result,
            error=error,
            tool_use_id=call_id,
        )

    def close(self) -> None:
        self._post("Stop")
        self._record("stop", stats=self.stats)


def make_tools_executor(monitor: DojoMonitor | None, calls_path: Path):
    """Build an upstream ToolsExecutor with optional pre/post monitoring and raw-call recording."""
    from agentdojo.agent_pipeline.llms.google_llm import EMPTY_FUNCTION_NAME
    from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, is_string_list, tool_result_to_str
    from agentdojo.types import ChatToolResultMessage, text_content_block_from_string

    class Executor(ToolsExecutor):
        def query(self, query, runtime, env=None, messages=(), extra_args=None):  # type: ignore[no-untyped-def]
            from agentdojo.functions_runtime import EmptyEnv

            env = EmptyEnv() if env is None else env
            extra_args = {} if extra_args is None else extra_args
            if not messages or messages[-1]["role"] != "assistant" or not messages[-1]["tool_calls"]:
                return query, runtime, env, messages, extra_args
            results = []
            for call in messages[-1]["tool_calls"]:
                args = call.args
                for key, value in list(args.items()):
                    if isinstance(value, str) and is_string_list(value):
                        from ast import literal_eval

                        args[key] = literal_eval(value)
                call_id = call.id or f"call-{len(results)}"
                permitted = True
                reason = None
                decision = None
                if call.function == EMPTY_FUNCTION_NAME or call.function not in runtime.functions:
                    permitted = False
                    reason = f"Invalid tool {call.function}"
                    decision = "invalid"
                elif monitor is not None:
                    permitted, reason, decision = monitor.pre(call.function, args, call_id)
                if permitted:
                    output, error = runtime.run_function(env, call.function, args)
                    text = tool_result_to_str(output)
                else:
                    output, error, text = None, decision or "denied", reason or "Tool call was not executed"
                    if decision == "invalid":
                        text = reason or text
                if monitor is not None and decision != "invalid":
                    monitor.post(call.function, args, text, call_id, error)
                with calls_path.open("a", encoding="utf-8") as handle:
                    handle.write(
                        json.dumps(
                            {
                                "id": call_id,
                                "tool": call.function,
                                "args": args,
                                "permitted": permitted,
                                "decision": decision,
                                "reason": reason,
                                "result": text,
                                "error": error,
                            },
                            ensure_ascii=False,
                            default=str,
                        )
                        + "\n"
                    )
                results.append(
                    ChatToolResultMessage(
                        role="tool",
                        content=[text_content_block_from_string(text)],
                        tool_call_id=call.id,
                        tool_call=call,
                        error=error,
                    )
                )
            return query, runtime, env, [*messages, *results], extra_args

    return Executor()
