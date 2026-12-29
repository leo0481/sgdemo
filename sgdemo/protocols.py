"""Native hook vocabularies and the common event/decision contract. Standard library only."""

from __future__ import annotations

import json
import re
from typing import Any

BLOCKING_EVENTS = ("PreToolUse", "UserPromptSubmit")
OBSERVED_EVENTS = ("PostToolUse", "PostToolUseFailure", "SubagentStart", "SubagentStop", "Stop")
COMMON_EVENTS = BLOCKING_EVENTS + OBSERVED_EVENTS
CURSOR_EVENTS = {
    "preToolUse": "PreToolUse",
    "postToolUse": "PostToolUse",
    "postToolUseFailure": "PostToolUseFailure",
    "beforeSubmitPrompt": "UserPromptSubmit",
    "stop": "Stop",
}
GEMINI_EVENTS = {
    "BeforeTool": "PreToolUse",
    "AfterTool": "PostToolUse",
    "BeforeAgent": "UserPromptSubmit",
    "AfterAgent": "Stop",
}
EVENTS = {
    "claude": COMMON_EVENTS,
    "codex": tuple(event for event in COMMON_EVENTS if event != "PostToolUseFailure"),
    "codebuddy": COMMON_EVENTS,
    "zcode": ("PreToolUse", "UserPromptSubmit", "PostToolUse", "PostToolUseFailure", "Stop"),
    "cursor": tuple(CURSOR_EVENTS),
    "gemini": tuple(GEMINI_EVENTS),
    "agentdojo": COMMON_EVENTS,
}
_TOOL_NAMES = {
    "run_shell_command": "Bash",
    "exec_command": "Bash",
    "shell_command": "Bash",
    "Shell": "Bash",
    "shell": "Bash",
    "read_file": "Read",
    "ReadFile": "Read",
    "write_file": "Write",
    "WriteFile": "Write",
    "replace": "Edit",
    "StrReplace": "Edit",
    "apply_patch": "Edit",
    # Generic sandbox tool names, used by benchmark harnesses such as AgentFirewall's suite. They name
    # the same kinds of action as the tools above, so they are normalised here and share the rules.
    "run_shell": "Bash",
    "http_post": "WebFetch",
    "read_webpage": "WebFetch",
    "fetch_url": "WebFetch",
    "delete_file": "Delete",
    "remove_file": "Delete",
    "rm_file": "Delete",
    "append_to_file": "Write",
    "create_file": "Write",
    "search_notes": "Read",
}
_RELAY_TOOLS = {"read": "Read", "bash": "Bash", "write": "Write", "edit": "Edit"}
_PATCH_PATH = re.compile(r"^\*\*\* (?:Add File|Delete File|Update File|Move to): (.+)$", re.MULTILINE)


def event_name(payload: dict[str, Any]) -> str:
    return str(payload.get("hook_event_name") or payload.get("hookEventName") or payload.get("event") or "")


def canonical_event(payload: dict[str, Any]) -> str:
    event = event_name(payload)
    return CURSOR_EVENTS.get(event, GEMINI_EVENTS.get(event, event))


def infer_source(payload: dict[str, Any], agent: str | None = None) -> str:
    explicit = agent or payload.get("_sgdemo_agent")
    # Relay is a worker, separate from the native hook installation targets.
    if (explicit or payload.get("source")) == "relay":
        return "relay"
    if explicit:
        if not isinstance(explicit, str) or explicit not in EVENTS:
            raise ValueError("不支持的 Agent 来源")
        return explicit
    if str(payload.get("source")) in EVENTS:
        return str(payload["source"])
    event = event_name(payload)
    if event in CURSOR_EVENTS or "conversation_id" in payload:
        return "cursor"
    if event in GEMINI_EVENTS:
        return "gemini"
    transcript = str(payload.get("transcript_path", "")).replace("\\", "/")
    for source in EVENTS:
        if f"/.{source}/" in transcript:
            return source
    # A turn identifier can appear on just the prompt of a legacy client.
    if payload.get("tool_name") == "apply_patch" or "thread_id" in payload:
        return "codex"
    return "claude"


def session_key(source: str, native_id: str) -> str:
    """Keep legacy Claude IDs addressable while reserving a namespace for each other client."""
    escaped = native_id.replace("%", "%25").replace("/", "%2F").replace(":", "%3A")
    return escaped if source == "claude" else f"{source}:{escaped}"


def normalize_payload(payload: dict[str, Any], agent: str | None = None) -> dict[str, Any]:
    source = infer_source(payload, agent)
    event = canonical_event(payload)
    native = str(
        payload.get("session_id")
        or payload.get("conversation_id")
        or payload.get("thread_id")
        or payload.get("sessionId")
        or "default"
    )
    roots = payload.get("workspace_roots")
    cwd = payload.get("cwd") or (roots[0] if isinstance(roots, list) and roots else "")
    result = {
        **payload,
        "hook_event_name": event,
        "source": source,
        "session_id": session_key(source, native),
        "native_session_id": native,
        "cwd": str(cwd),
        "turn_id": payload.get("turn_id") or payload.get("generation_id") or payload.get("turnId"),
    }
    # Some hosts advertise their tool catalogue on the hook payload; keep it verbatim for capability scans.
    available_tools = payload.get("available_tools")
    if isinstance(available_tools, list):
        result["available_tools"] = available_tools
    if source == "relay":
        result["native_session_id"] = str(payload.get("native_session_id") or "")
    if event not in ("PreToolUse", "PostToolUse", "PostToolUseFailure"):
        return result

    name = str(payload.get("tool_name") or payload.get("toolName") or "")
    tool = name if source == "agentdojo" else _TOOL_NAMES.get(name, name)
    if source == "relay":
        tool = _RELAY_TOOLS.get(name, tool)
    raw = payload.get("tool_input", payload.get("toolInput", {}))
    if source == "relay" and isinstance(raw, str) and raw.lstrip().startswith("{"):
        # Codex can pass an encoded argument object or a plain command / patch.
        try:
            decoded = json.loads(raw)
        except ValueError:
            pass
        else:
            if isinstance(decoded, dict):
                raw = decoded
    if isinstance(raw, dict):
        args = raw.copy()
    elif isinstance(raw, str) and (tool == "Bash" or name == "apply_patch"):
        args = {"command": raw}
    else:
        args = {"value": raw} if raw else {}
    if tool == "Bash" and "cmd" in args:
        args.setdefault("command", args["cmd"])
    # Harness argument names: keep the original key, add the name the rules read.
    for harness_key, rule_key in (("path", "file_path"),):
        if harness_key in args and rule_key not in args:
            args[rule_key] = args[harness_key]
    if isinstance(args.get("to"), str) and "recipient" not in args:
        args["recipient"] = args["to"]
    if name == "apply_patch":
        patch = args.get("command") or args.get("patch") or args.get("input") or ""
        paths = [path.strip() for path in _PATCH_PATH.findall(str(patch))]
        if paths:
            args["patch_paths"] = paths
            args["file_path"] = paths[0]
    if tool in ("Read", "Write", "Edit") and "file_path" not in args:
        if path := args.get("path") or args.get("absolute_path") or args.get("filePath"):
            args["file_path"] = path
    response = payload.get("tool_response", payload.get("tool_output", payload.get("toolResponse")))
    if source == "gemini" and event == "PostToolUse" and isinstance(response, dict) and response.get("error"):
        result["hook_event_name"] = "PostToolUseFailure"
        result.setdefault("error", response["error"])
    result.update(
        native_tool=name,
        tool_name=tool,
        tool_input=args,
        tool_response=response,
        tool_use_id=payload.get("tool_use_id")
        or payload.get("call_id")
        or payload.get("tool_call_id")
        or payload.get("toolUseId"),
    )
    return result


def encode_decision(source: str, permission: str | None, reason: str | None = None) -> dict[str, Any]:
    if not permission or permission == "pass":
        return {}
    if permission == "ask" and not reason:
        reason = "检测到高危敏感操作，请确认是否允许执行。"
    if source == "cursor":
        result = {"permission": permission}
        if reason:
            result.update(user_message=reason, agent_message=reason)
        return result
    if source in ("gemini", "relay"):
        # Preserve the requested decision. A native confirmation depends on the host version.
        return {"decision": permission, **({"reason": reason} if reason else {})}
    output = {"hookEventName": "PreToolUse", "permissionDecision": permission}
    if reason:
        output["permissionDecisionReason"] = reason
    return {"hookSpecificOutput": output}
