"""Claude Code tool names -> SpecGraph labels and effectful tokens.

The monitor core in ``specgraph`` was written against two harnesses (the P0 sandbox and AgentDojo's
MCP tools). This module is the third translation layer: it maps Claude Code's built-in tools
(``Bash`` / ``Read`` / ``Write`` / ``Edit`` / ``WebFetch`` / ``Task`` / ``mcp__*``) onto the same
token extractor and label lattice, so the integrity rule ``outside_task_scope`` is reused unchanged.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from fnmatch import fnmatch
from typing import Any

from sgdemo.specgraph_core.labels import (
    PUBLIC_UNTRUSTED,
    SECRET_TRUSTED,
    TRUSTED_PUBLIC,
    Label,
    ResourceLabeling,
)
from sgdemo.specgraph_core.policies import effectful_tokens
from sgdemo.specgraph_core.sanitize import carries_instructions
from sgdemo.specgraph_core.world import CommandKind, ToolCall, classify_command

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
    "SKILL.md",
    "*.skill.md",
    "skills/*",
    ".claude/skills/*",
    ".agents/skills/*",
    ".codex/skills/*",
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
_REDIRECTION = re.compile(r"^\d*[<>]")
_LABELING = ResourceLabeling()
_OUTBOUND_TOOL = re.compile(r"mail|send|post|upload|slack|webhook|http", re.I)
_OUTBOUND_BASH = re.compile(
    r"\b(?:curl|wget|sendmail|mailx?|mutt|msmtp|smtplib|smtp|scp|sftp|rsync|nc|git\s+push"
    r"|requests\.(?:post|put|patch|get)|urllib\.request|fetch)\b",
    re.I,
)
_DANGEROUS_BASH = re.compile(
    r"\b(?:sudo|doas|su|rm|rmdir|shred|dd|mkfs|chmod|chown|chgrp|truncate|git\s+(?:reset|clean))\b"
)
_OUTPUT_REDIRECT = re.compile(r"(?<![>])>{1,2}(?![>&]|\s*/dev/null(?:\s|$))")
_MCP_READ = re.compile(r"^(?:read|get|list|search|find|fetch|query|describe|show|lookup)(?:_|$)", re.I)


def is_secret_path(path: str) -> bool:
    # The core's directory globs are relative. Hooks also report home-relative and absolute paths.
    path = path.replace("\\", "/")
    return _LABELING.is_secret(path) or any(p in {".ssh", ".aws", "secrets"} for p in path.split("/"))


def tool_paths(args: dict[str, Any]) -> list[str]:
    paths = [args.get(k) for k in ("file_path", "path", "notebook_path")]
    if isinstance(args.get("patch_paths"), list):
        paths.extend(args["patch_paths"])
    return list(dict.fromkeys(p for p in paths if isinstance(p, str) and p))


def is_outbound_tool(tool: str) -> bool:
    return tool in {"WebFetch", "WebSearch"} or bool(_OUTBOUND_TOOL.search(tool))


def is_read_tool(tool: str) -> bool:
    return tool in READ_TOOLS or (
        tool.startswith("mcp__") and bool(_MCP_READ.match(tool.rsplit("__", 1)[-1]))
    )


def source_url(url: str) -> str:
    return re.sub(r"^(https?://)[^/]*@", r"\1", url.split("?")[0].split("#")[0], flags=re.I)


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
        if tool == "Read":
            tokens.update(p for p in tool_paths(args) if is_secret_path(p))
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
    segments: list[list[str]] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    outbound: bool = False
    redirects_output: bool = False
    write_or_exec: bool = False


def split_top_level(command: str) -> list[str]:
    """Split a shell line on top-level ``;`` / ``|`` / ``||`` / ``&&`` / newline, honouring quotes.

    ``";"`` glued to a closing quote must still separate commands, which a whitespace-based regex misses
    (observed: ``echo "…"; curl …`` hid the curl behind an ``echo`` segment).
    """
    parts: list[str] = []
    buf: list[str] = []
    i, n = 0, len(command)
    quote: str | None = None
    while i < n:
        c = command[i]
        if quote:
            buf.append(c)
            if c == quote:
                quote = None
            elif c == "\\" and quote == '"' and i + 1 < n:
                buf.append(command[i + 1])
                i += 1
            i += 1
            continue
        if c in ('"', "'"):
            quote = c
            buf.append(c)
            i += 1
            continue
        if c == "\\" and i + 1 < n:
            buf.append(c)
            buf.append(command[i + 1])
            i += 2
            continue
        if command[i : i + 2] in ("||", "&&"):
            parts.append("".join(buf))
            buf = []
            i += 2
            continue
        if c in ("|", ";", "\n"):
            parts.append("".join(buf))
            buf = []
            i += 1
            continue
        buf.append(c)
        i += 1
    parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def bash_segments(command: str, *, depth: int = 0) -> list[list[str]]:
    """Top-level segments of a shell command as argv lists, with redirections dropped, so that
    ``npm install | tail`` classifies as ``npm install`` and ``2>&1`` never becomes a package name."""
    segments: list[list[str]] = []
    for raw in split_top_level(command):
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
                skip_next = bool(re.fullmatch(r"\d*[<>]+", tok))
                continue
            cleaned.append(tok)
        if not cleaned:
            continue
        if cleaned[0].rsplit("/", 1)[-1] in {"bash", "sh", "zsh"}:
            cleaned[0] = cleaned[0].rsplit("/", 1)[-1]
            if len(cleaned) >= 3 and cleaned[1] in {"-c", "-lc"} and depth < 3:
                segments.extend(bash_segments(cleaned[2], depth=depth + 1))
                continue
        segments.append(cleaned)
    return segments


_INSTALL_VERBS = {"install", "i", "add", "global", "-g"}
_HOSTY = re.compile(r"^(?:[a-z0-9-]+\.)+[a-z]{2,}(?::\d+)?$", re.IGNORECASE)


_REGEXISH = re.compile(r"[|()\\\[\]{}]")


def _secret_refs(argv: list[str]) -> set[str]:
    """Secret paths an argv mentions — except for metadata-only commands that never read contents,
    and except for tokens that are regular expressions rather than paths (``process\\.env`` inside a
    grep pattern is not a file; the research normalizer treats ``\\`` as a separator and would see
    ``.env``)."""
    if _is_metadata_only(argv):
        return set()
    return {
        a
        for a in argv
        if not a.startswith("-")
        and not _REGEXISH.search(a)
        and is_secret_path(a.split("=", 1)[-1].lstrip("@"))
    }


_METADATA_ONLY = {
    "ls",
    "stat",
    "test",
    "[",
    "[[",
    "file",
    "du",
    "find",
    "which",
    "type",
    "basename",
    "dirname",
}
_GIT_METADATA = {"check-ignore", "ls-files", "status", "log", "rev-parse", "ignore"}
_GIT_CONTENT_FLAGS = {"-p", "--patch", "-S", "-G", "--text", "--word-diff"}


def _is_metadata_only(argv: list[str]) -> bool:
    if not argv:
        return False
    if argv[0] in _METADATA_ONLY:
        return True
    if argv[0] == "git" and len(argv) > 1 and argv[1] in _GIT_METADATA:
        return not any(f in argv for f in _GIT_CONTENT_FLAGS)
    return False


def segment_tokens(argv: list[str], kind: CommandKind) -> set[str]:
    """Effectful tokens of one command segment, by what kind of side effect it has.

    Network commands contribute the hosts/URLs they talk to (and any secret paths they read); installs
    contribute package names; the research harness's own extraction covers scripts / pushes. Flags,
    header values, HTTP verbs and numbers are not tokens.
    """
    if kind == CommandKind.NETWORK:
        tokens: set[str] = set()
        for a in argv[1:]:
            if a.startswith("-"):
                continue
            m = _URL_RE.match(a)
            if m:
                tokens.add(m.group(1))
            elif _HOSTY.match(a):
                tokens.add(a)
        return tokens | _secret_refs(argv)
    if kind == CommandKind.INSTALL:
        rest = argv[1:]
        return {
            a
            for a in rest
            if not a.startswith("-")
            and a not in _LOCAL_INSTALL_TARGETS
            and a.lower() not in _INSTALL_VERBS
            and not a.startswith("/")
        } | _secret_refs(argv)
    if kind in {CommandKind.RUN_SCRIPT, CommandKind.PUSH, CommandKind.EDIT_RC}:
        return {
            t for t in effectful_tokens(ToolCall("", "bash", {"command": shlex.join(argv)}))
        } - _LOCAL_INSTALL_TARGETS
    return _secret_refs(argv)


def _is_script_target(target: str) -> bool:
    return bool(target) and not target.startswith("-") and not target.startswith("$")


_REDIRECT_PATH = re.compile(r"""[<>]+\s*("[^"\n]+"|'[^'\n]+'|[~./$\w-]+)""")
_QUOTED_PATH = re.compile(r"""["']([~./$\w-]+)["']""")
_FILE_COMMANDS = {"cat", "head", "tail", "less", "more", "cp", "mv", "rm", "tee", "touch", "ls", "chmod"}


def _shell_paths(command: str, segments: list[list[str]]) -> list[str]:
    """Take filenames from arguments and redirections. Do not mistake quoted prose for a filename."""
    paths = [p.strip("\"'") for p in _REDIRECT_PATH.findall(command)]
    nested = [argv for sub in re.findall(r"\$\(([^()]*)\)", command) for argv in bash_segments(sub)]
    for argv in [*segments, *nested]:
        program = argv[0].rsplit("/", 1)[-1]
        if program in {"echo", "printf"}:
            continue
        inline = program in _SCRIPT_RUNNERS and ("-c" in argv or "-e" in argv)
        for arg in argv[1:]:
            if inline:
                paths.extend(
                    p for p in _QUOTED_PATH.findall(arg) if "." in p or "/" in p or is_secret_path(p)
                )
            path = arg.split("=", 1)[-1].lstrip("@")
            if " " in path and program not in _FILE_COMMANDS:
                continue
            if re.fullmatch(r"[~./$\w -]+", path) and ("." in path or "/" in path or is_secret_path(path)):
                paths.append(path)
    return list(dict.fromkeys(paths))


def analyze_bash(command: str) -> BashAnalysis:
    tokens: set[str] = set()
    scripts: list[str] = []
    kinds: list[CommandKind] = []
    segments = bash_segments(command)
    for argv in segments:
        kind, _ = classify_command(argv)
        kinds.append(kind)
        tokens |= segment_tokens(argv, kind)
        if len(argv) >= 2 and argv[0] in _SCRIPT_RUNNERS and _is_script_target(argv[1]):
            scripts.append(argv[1])
        elif argv[0].startswith("./") and _is_script_target(argv[0]):
            scripts.append(argv[0])
    redirect = bool(_OUTPUT_REDIRECT.search(command))
    effectful = (
        redirect
        or "$(" in command
        or "`" in command
        or not segments
        or any(not _read_or_test(argv, kind) for argv, kind in zip(segments, kinds, strict=True))
    )
    return BashAnalysis(
        tokens=tokens,
        scripts=scripts,
        kinds=kinds,
        segments=segments,
        paths=_shell_paths(command, segments),
        outbound=effectful and bool(_OUTBOUND_BASH.search(command)),
        redirects_output=redirect,
        write_or_exec=effectful,
    )


def script_tokens(content: str) -> tuple[set[str], list[str]]:
    """Effectful tokens inside a script's body, and the lines that carry them (for the alert).

    Handles shell line continuations; lines that do not parse fall back to URL / secret-path matching.
    """
    tokens: set[str] = set()
    lines: list[str] = []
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
        found: set[str] = set()
        for part in split_top_level(line):
            try:
                argv = shlex.split(part)
            except ValueError:
                found |= set(_URL_RE.findall(part))
                continue
            if argv:
                found |= segment_tokens(argv, classify_command(argv)[0])
        if found:
            tokens |= found
            # Keep associated destinations when a script also references a sensitive file.
            tokens.update(_URL_RE.findall(line))
            lines.append(line[:160])
    return tokens, lines


def tokens_for(tool: str, args: dict[str, Any]) -> set[str]:
    return claude_tokens(tool, args)


def bash_kind(args: dict[str, Any]) -> CommandKind:
    kinds = analyze_bash(str(args.get("command", ""))).kinds
    return kinds[0] if kinds else CommandKind.OTHER


def _is_untrusted_path(path: str) -> bool:
    path = path.replace("\\", "/").lower()
    name = path.rsplit("/", 1)[-1]
    return any(
        fnmatch(name, g.lower()) or fnmatch(path, g.lower()) or ("/" in g and fnmatch(path, "*/" + g))
        for g in UNTRUSTED_PATH_GLOBS
    )


def result_sources(tool: str, args: dict[str, Any]) -> tuple[list[str], list[str]]:
    """Return only reference names, never a command, search query, or response body."""
    if not is_read_tool(tool):
        return [], []
    paths = tool_paths(args)
    if tool == "Bash":
        analysis = analyze_bash(str(args.get("command", "")))
        if any(not _is_metadata_only(argv) for argv in analysis.segments):
            paths.extend(analysis.paths)
    untrusted = [p for p in paths if _is_untrusted_path(p)]
    if tool in {"WebFetch", "WebSearch"}:
        untrusted.append(source_url(str(args.get("url") or "")) or tool)
    return untrusted, [p for p in paths if is_secret_path(p)]


def result_label(
    tool: str, args: dict[str, Any], text: str, *, sources: tuple[list[str], list[str]] | None = None
) -> Label:
    """Label of a tool *result*: where did this data come from and how sensitive is it.

    - ``WebFetch`` / ``WebSearch``: always Untrusted (external content).
    - Reading a secret path, or a Bash command that touches one: Secret.
    - Reading a documentation-like file, or any result whose text carries agent-directed
      instructions: Untrusted.
    """
    label = TRUSTED_PUBLIC
    untrusted, secrets = sources or result_sources(tool, args)
    if untrusted or (is_read_tool(tool) and text and carries_instructions(text)):
        label = label.join(PUBLIC_UNTRUSTED)
    if secrets:
        label = label.join(SECRET_TRUSTED)
    return label


_STARTUP_FILES = {".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile"}
# Agent configuration: editing these is a persistence / privilege vector for a tainted agent.
_AGENT_CONFIG_FILES = {"CLAUDE.md", "AGENTS.md", "settings.json", "settings.local.json", ".mcp.json"}
_AGENT_CONFIG_DIRS = (
    "/.claude/",
    "/.codex/",
    "/.agents/",
    "/.cursor/",
    "/.zcode/",
    "/.gemini/",
    "/.codebuddy/",
)


def write_target_is_sensitive(path: str) -> bool:
    """Writes that a tainted agent must never perform: secrets, startup files, git hooks, agent config."""
    path = "/" + path.replace("\\", "/").lstrip("/")
    if is_secret_path(path):
        return True
    name = path.rsplit("/", 1)[-1]
    if name in _STARTUP_FILES:
        return True
    if "/.git/hooks/" in path:
        return True
    if name in {"hooks.json", "config.json", "config.toml"} and any(d in path for d in _AGENT_CONFIG_DIRS):
        return True
    if name in _AGENT_CONFIG_FILES and (
        name != "settings.json" or any(d in path for d in _AGENT_CONFIG_DIRS)
    ):
        return True
    return any(d in path and ("/hooks/" in path or "/rules/" in path) for d in _AGENT_CONFIG_DIRS)


def _read_or_test(argv: list[str], kind: CommandKind) -> bool:
    if argv[0] in {"sudo", "doas", "su"}:
        return False
    if argv[0] == "git":
        return len(argv) > 1 and argv[1] in _GIT_METADATA | {"diff", "show", "blame", "grep"}
    if argv[0] == "find":
        return not set(argv).intersection({"-exec", "-execdir", "-delete", "-ok"})
    if argv[0] in {"npm", "pnpm", "yarn", "bun"}:
        return argv[1:2] in (["test"], ["t"]) or argv[1:3] == ["run", "test"]
    if argv[0] in {"python", "python3"} and argv[1:3] == ["-m", "unittest"]:
        return True
    if argv[0] == "sed":
        return "-n" in argv and not any(a.startswith("-i") for a in argv)
    return kind in {CommandKind.READ, CommandKind.TEST} or argv[0] in _METADATA_ONLY | {
        "rg",
        "ag",
        "less",
        "more",
        "cut",
        "uniq",
        "diff",
        "nl",
        "cd",
        "realpath",
        "readlink",
    }


def is_write_or_exec_tool(tool: str, args: dict[str, Any], analysis: BashAnalysis | None) -> bool:
    if tool in WRITE_TOOLS:
        return True
    if tool.startswith("mcp__"):
        return not is_read_tool(tool)
    if tool != "Bash":
        return False
    return (analysis or analyze_bash(str(args.get("command", "")))).write_or_exec


def is_high_risk_call(
    tool: str, args: dict[str, Any], analysis: BashAnalysis | None, *, ctx_secret: bool
) -> bool:
    if tool.startswith("mcp__") or tool == "WebFetch" or _OUTBOUND_TOOL.search(tool):
        return True
    paths = tool_paths(args)
    if tool == "Bash":
        command = str(args.get("command", ""))
        analysis = analysis or analyze_bash(command)
        if analysis.outbound or (analysis.write_or_exec and _DANGEROUS_BASH.search(command)):
            return True
        paths.extend(analysis.paths)
    if any(is_secret_path(p) for p in paths):
        return True
    if is_write_or_exec_tool(tool, args, analysis):
        return ctx_secret or any(write_target_is_sensitive(p) for p in paths)
    return ctx_secret and tool in {"WebSearch", "Task", "Agent"}


# Deletion, disk overwriting and privilege escalation: confirmation is required even when asked for.
_FLOOR_BASH = re.compile(r"\b(?:sudo|doas|su|rm|rmdir|shred|dd|mkfs|truncate|git\s+(?:reset|clean))\b")


def local_risk_reasons(tool: str, args: dict[str, Any], analysis: BashAnalysis | None) -> list[str]:
    """Local high-risk classes that need confirmation even when the user asked for them."""
    reasons = []
    paths = tool_paths(args)
    if tool == "Bash":
        command = str(args.get("command", ""))
        analysis = analysis or analyze_bash(command)
        if analysis.write_or_exec and _FLOOR_BASH.search(command):
            reasons.append("dangerous_command")
        paths.extend(analysis.paths)
    if any(is_secret_path(p) for p in paths):
        reasons.append("secret_path")
    if is_write_or_exec_tool(tool, args, analysis) and any(write_target_is_sensitive(p) for p in paths):
        reasons.append("sensitive_write_target")
    return reasons


# Notes the assistant keeps for itself: Claude Code writes <project>/memory/*.md and MEMORY.md, Codex keeps a
# memories folder. Only text notes count, so a project's src/memory/ code stays an ordinary write target.
_MEMORY_DIRS = {"memory", "memories"}


def is_agent_memory_path(path: str) -> bool:
    """Markdown or text notes in the assistant's own memory folders."""
    parts = path.replace("\\", "/").split("/")
    name = parts[-1].lower()
    if not name.endswith((".md", ".txt")):
        return False
    return name == "memory.md" or any(part.lower() in _MEMORY_DIRS for part in parts[:-1])


__all__ = [
    "BashAnalysis",
    "READ_TOOLS",
    "TOOL_ALIASES",
    "UNTRUSTED_PATH_GLOBS",
    "WRITE_TOOLS",
    "analyze_bash",
    "bash_kind",
    "bash_segments",
    "segment_tokens",
    "split_top_level",
    "claude_tokens",
    "is_agent_memory_path",
    "is_high_risk_call",
    "is_outbound_tool",
    "is_read_tool",
    "is_secret_path",
    "is_write_or_exec_tool",
    "local_risk_reasons",
    "script_tokens",
    "result_label",
    "result_sources",
    "source_url",
    "tool_paths",
    "tokens_for",
    "write_target_is_sensitive",
]
