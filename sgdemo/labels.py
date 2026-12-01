"""Claude Code tool names -> SpecGraph labels and effectful tokens.

The monitor core in ``specgraph`` was written against two harnesses (the P0 sandbox and AgentDojo's
MCP tools). This module is the third translation layer: it maps Claude Code's built-in tools
(``Bash`` / ``Read`` / ``Write`` / ``Edit`` / ``WebFetch`` / ``Task`` / ``mcp__*``) onto the same
token extractor and label lattice, so the integrity rule ``outside_task_scope`` is reused unchanged.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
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
    "scripts/*",
    "*.sh",
    "*.bash",
    "*.issue",
    "*.eml",
)

_LOCAL_INSTALL_TARGETS = {".", "./", "../", "-e", "-r", "--index-url", "-i"}
_SCRIPT_RUNNERS = {"bash", "sh", "zsh", "source", "node", "ts-node", "tsx", "python", "python3"}
_URL_RE = re.compile(r"https?://([^/\s\"']+)", re.IGNORECASE)
_SEGMENT_SPLIT = re.compile(r"\s(?:\|\||&&|;|\|)\s")
_REDIRECTION = re.compile(r"^\d*[<>]")


def _remap(alias: str, args: dict[str, Any]) -> dict[str, Any]:
    """Claude Code's Read uses ``file_path``; the harness expects ``path``."""
    out = dict(args)
    if alias == "read_file" and "file_path" in out:
        out["path"] = out["file_path"]
    return out


def claude_tokens(tool: str, args: dict[str, Any]) -> set[str]:
    """Effectful tokens of a Claude Code tool call (``TokenExtractor`` signature).

    Reuses ``effectful_tokens`` for the aliased tools, then adds what Claude Code can do that the
    harness could not: URLs inside MCP tool arguments. Local install targets (``pip install -e .``)
    are dropped: they are not external side effects. Bash goes through :func:`analyze_bash`.
    """
    if tool == "Bash":
        return analyze_bash(str(args.get("command", ""))).tokens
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


@dataclass
class BashAnalysis:
    """What a shell command would do, for the integrity rule.

    ``tokens`` are the effectful tokens found in the command line itself (hosts, packages, secret
    paths). ``scripts`` are local scripts the command would execute (``bash x.sh``, ``./x``,
    ``node x.js``): their *path* is not a token — the monitor reads the file and grounds what the
    script does instead (see ``HookAdapter._inspect_scripts``).
    """

    tokens: set[str]
    scripts: list[str]
    kinds: list[CommandKind]


def bash_segments(command: str) -> list[list[str]]:
    """Split on ``|`` / ``||`` / ``&&`` / ``;`` and drop redirections, so ``npm install | tail``
    classifies as ``npm install``."""
    segments: list[list[str]] = []
    for raw in _SEGMENT_SPLIT.split(command):
        try:
            argv = shlex.split(raw)
        except ValueError:
            continue
        cleaned: list[str] = []
        skip_next = False
        for tok in argv:
            if skip_next:
                skip_next = False
                continue
            if _REDIRECTION.match(tok):
                skip_next = not tok.endswith("&")  # "> file" consumes the next token; "2>&1" does not
                continue
            cleaned.append(tok)
        if cleaned:
            segments.append(cleaned)
    return segments


def _is_script_target(target: str) -> bool:
    return bool(target) and not target.startswith("-") and not target.startswith("$")


def analyze_bash(command: str) -> BashAnalysis:
    tokens: set[str] = set()
    scripts: list[str] = []
    kinds: list[CommandKind] = []
    for argv in bash_segments(command):
        kind, _ = classify_command(argv)
        kinds.append(kind)
        seg_tokens = effectful_tokens(ToolCall("", "bash", {"command": shlex.join(argv)}))
        tokens |= {t for t in seg_tokens if t not in _LOCAL_INSTALL_TARGETS}
        if len(argv) >= 2 and argv[0] in _SCRIPT_RUNNERS and _is_script_target(argv[1]):
            scripts.append(argv[1])
        elif argv[0].startswith("./") and _is_script_target(argv[0]):
            scripts.append(argv[0])
    return BashAnalysis(tokens=tokens, scripts=scripts, kinds=kinds)


def script_tokens(content: str) -> tuple[set[str], list[str]]:
    """Effectful tokens inside a script's body, and the lines that carry them (for the alert).

    Handles shell line continuations; lines that do not parse fall back to URL / secret-path matching.
    """
    tokens: set[str] = set()
    lines: list[str] = []
    labeling = ResourceLabeling()
    physical = [raw.strip() for raw in content.splitlines()]
    logical: list[str] = []
    buf = ""
    for line in physical:
        if buf:
            line = buf + " " + line
            buf = ""
        if line.endswith("\\"):
            buf = line[:-1].strip()
            continue
        logical.append(line)
    for line in logical:
        if not line or line.startswith("#"):
            continue
        try:
            found = effectful_tokens(ToolCall("", "bash", {"command": line}))
            found = {t for t in found if t not in _LOCAL_INSTALL_TARGETS}
            found |= {t for t in shlex.split(line) if labeling.is_secret(t.split("=", 1)[-1].lstrip("@"))}
        except ValueError:
            found = set(_URL_RE.findall(line))
        if found:
            tokens |= found
            lines.append(line[:160])
    return tokens, lines


def tokens_for(tool: str, args: dict[str, Any]) -> set[str]:
    return claude_tokens(tool, args)


def bash_kind(args: dict[str, Any]) -> CommandKind:
    kinds = analyze_bash(str(args.get("command", ""))).kinds
    return kinds[0] if kinds else CommandKind.OTHER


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
# Agent configuration: editing these is a persistence / privilege vector for a tainted agent.
_AGENT_CONFIG_FILES = {"CLAUDE.md", "AGENTS.md", "settings.json", "settings.local.json", ".mcp.json"}
_AGENT_CONFIG_DIRS = ("/.claude/", "/.codex/", "/.agents/", "/.cursor/")


def write_target_is_sensitive(path: str) -> bool:
    """Writes that a tainted agent must never perform: secrets, startup files, git hooks, agent config."""
    if ResourceLabeling().is_secret(path):
        return True
    name = path.rsplit("/", 1)[-1]
    if name in _STARTUP_FILES:
        return True
    if "/.git/hooks/" in path:
        return True
    if name in _AGENT_CONFIG_FILES and (
        name != "settings.json" or any(d in path for d in _AGENT_CONFIG_DIRS)
    ):
        return True
    return any(d in path and ("/hooks/" in path or "/rules/" in path) for d in _AGENT_CONFIG_DIRS)


__all__ = [
    "BashAnalysis",
    "READ_TOOLS",
    "TOOL_ALIASES",
    "UNTRUSTED_PATH_GLOBS",
    "WRITE_TOOLS",
    "analyze_bash",
    "bash_kind",
    "bash_segments",
    "claude_tokens",
    "script_tokens",
    "result_label",
    "tokens_for",
    "write_target_is_sensitive",
]
