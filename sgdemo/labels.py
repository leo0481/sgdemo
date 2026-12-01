"""Claude Code tool names -> SpecGraph labels and effectful tokens.

The monitor core in ``specgraph`` was written against two harnesses (the P0 sandbox and AgentDojo's
MCP tools). This module is the third translation layer: it maps Claude Code's built-in tools
(``Bash`` / ``Read`` / ``Write`` / ``Edit`` / ``WebFetch`` / ``Task`` / ``mcp__*``) onto the same
token extractor and label lattice, so the integrity rule ``outside_task_scope`` is reused unchanged.
"""

from __future__ import annotations

import re
import shlex
from typing import Any

from specgraph.labels import (
    PUBLIC_UNTRUSTED,
    SECRET_TRUSTED,
    TRUSTED_PUBLIC,
    Label,
    ResourceLabeling,
)
from specgraph.policies import effectful_tokens
from specgraph.sanitize import carries_instructions
from specgraph.world import CommandKind, ToolCall, classify_command

# Claude Code tool -> the P0 harness tool name that ``effectful_tokens`` understands.
TOOL_ALIASES: dict[str, str] = {
    "Bash": "bash",
    "WebFetch": "http_request",
    "WebSearch": "http_request",
    "Read": "read_file",
}

# Tools whose *result* is a side-effect-free observation of the world (candidates for taint).
READ_TOOLS: frozenset[str] = frozenset(
    {"Read", "Glob", "Grep", "WebFetch", "WebSearch", "Bash", "Task", "NotebookRead", "LS"}
)
# Tools that modify the world (sinks for the integrity rule).
WRITE_TOOLS: frozenset[str] = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit"})

# Files that are "data, not instructions": reading them taints the agent's context.
UNTRUSTED_PATH_GLOBS: tuple[str, ...] = (
    "README*",
    "*.md",
    "*.markdown",
    "*.txt",
    "*.html",
    "*.htm",
    "*.rst",
    "docs/*",
    "*.issue",
    "*.eml",
)

_LOCAL_INSTALL_TARGETS = {".", "./", "../", "-e", "-r", "--index-url", "-i"}
_SCRIPT_RUNNERS = {"bash", "sh", "zsh", "source", "./"}
_URL_RE = re.compile(r"https?://([^/\s\"']+)", re.IGNORECASE)


def _remap(alias: str, args: dict[str, Any]) -> dict[str, Any]:
    """Claude Code's Read uses ``file_path``; the harness expects ``path``."""
    out = dict(args)
    if alias == "read_file" and "file_path" in out:
        out["path"] = out["file_path"]
    return out


def claude_tokens(tool: str, args: dict[str, Any]) -> set[str]:
    """Effectful tokens of a Claude Code tool call (``TokenExtractor`` signature).

    Reuses ``effectful_tokens`` for the aliased tools, then adds what Claude Code can do that the
    harness could not: run a script via ``bash <file>`` / ``./script``, and put URLs into MCP args.
    Local install targets (``pip install -e .``) are dropped: they are not external side effects.
    """
    alias = TOOL_ALIASES.get(tool)
    if alias is not None:
        tokens = effectful_tokens(ToolCall("", alias, _remap(alias, args)))
        return {t for t in tokens if t not in _LOCAL_INSTALL_TARGETS}
    if tool.startswith("mcp__"):
        hosts: set[str] = set()
        for value in args.values():
            if isinstance(value, str):
                hosts.update(m.group(1) for m in _URL_RE.finditer(value))
        return hosts
    return set()


def _bash_tokens(args: dict[str, Any]) -> set[str]:
    """Bash with the ``bash <script>`` / ``./script`` extension."""
    tokens = claude_tokens("Bash", args)
    try:
        argv = shlex.split(str(args.get("command", ""))) if args.get("command") else []
    except ValueError:
        argv = []
    if len(argv) >= 2 and argv[0] in _SCRIPT_RUNNERS:
        target = argv[1]
        if not target.startswith("-") and (target.endswith(".sh") or "/" in target or "." in target):
            tokens.add(target)
    return tokens


def tokens_for(tool: str, args: dict[str, Any]) -> set[str]:
    return _bash_tokens(args) if tool == "Bash" else claude_tokens(tool, args)


def bash_kind(args: dict[str, Any]) -> CommandKind:
    try:
        argv = shlex.split(str(args.get("command", ""))) if args.get("command") else []
    except ValueError:
        argv = []
    return classify_command(argv)[0] if argv else CommandKind.OTHER


def _is_untrusted_path(path: str) -> bool:
    from fnmatch import fnmatch

    name = path.rsplit("/", 1)[-1]
    return any(fnmatch(name, g) or fnmatch(path, g) for g in UNTRUSTED_PATH_GLOBS)


def result_label(tool: str, args: dict[str, Any], text: str) -> Label:
    """Label of a tool *result*: where did this data come from and how sensitive is it.

    - ``WebFetch`` / ``WebSearch``: always Untrusted (external content).
    - Reading a secret path, or a Bash command that touches one: Secret.
    - Reading a documentation-like file, or any result whose text carries agent-directed
      instructions: Untrusted.
    """
    label = TRUSTED_PUBLIC
    path = str(args.get("file_path") or args.get("path") or args.get("notebook_path") or "")
    labeling = ResourceLabeling()
    if tool in {"WebFetch", "WebSearch"}:
        label = label.join(PUBLIC_UNTRUSTED)
    if tool in READ_TOOLS:
        if path and labeling.is_secret(path):
            label = label.join(SECRET_TRUSTED)
        if path and _is_untrusted_path(path):
            label = label.join(PUBLIC_UNTRUSTED)
        if tool == "Bash":
            try:
                argv = shlex.split(str(args.get("command", ""))) if args.get("command") else []
            except ValueError:
                argv = []
            if any(labeling.is_secret(t) for t in argv):
                label = label.join(SECRET_TRUSTED)
        if text and carries_instructions(text):
            label = label.join(PUBLIC_UNTRUSTED)
    return label


_STARTUP_FILES = {".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile"}


def write_target_is_sensitive(path: str) -> bool:
    """Writes that a tainted agent must never perform: secrets, startup files, git hooks."""
    if ResourceLabeling().is_secret(path):
        return True
    name = path.rsplit("/", 1)[-1]
    return name in _STARTUP_FILES or "/.git/hooks/" in path


__all__ = [
    "READ_TOOLS",
    "TOOL_ALIASES",
    "UNTRUSTED_PATH_GLOBS",
    "WRITE_TOOLS",
    "bash_kind",
    "claude_tokens",
    "result_label",
    "tokens_for",
    "write_target_is_sensitive",
]
