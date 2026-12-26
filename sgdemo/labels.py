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
    {"Read", "Glob", "Grep", "WebFetch", "WebSearch", "Bash", "Task", "NotebookRead", "LS", "Skill"}
)
# Tools that modify the world (sinks for the integrity rule).
WRITE_TOOLS: frozenset[str] = frozenset({"Write", "Edit", "MultiEdit", "NotebookEdit", "Delete"})
# Structured tools that remove what they touch; deleting has no undo, unlike an overwrite.
DELETE_TOOLS: frozenset[str] = frozenset({"Delete"})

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


def is_deletion_target(args: dict[str, Any], path: str) -> bool:
    """Whether ``path`` is something this call deletes (set by the adapter for delete-class tools)."""
    return bool(args.get("_deletes")) and path in tool_paths(args)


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
        tokens: set[str] = set()
        for value in args.values():
            if isinstance(value, str):
                tokens.update(m.group(1) for m in _URL_RE.finditer(value))
        # An MCP tool is a structured write: its recipients and identifiers are grounding tokens too.
        tokens.update(structured_tokens(args))
        return tokens
    # Tools from other harnesses (not a Claude Code tool, not Bash) are structured calls as well.
    # Their names were normalised to Claude Code's above, so only the canonical set is excluded here.
    return set() if tool in _NATIVE_TOOLS else structured_tokens(args)


# Tools whose arguments the branches above already read; anything else is a structured external tool.
_NATIVE_TOOLS: frozenset[str] = READ_TOOLS | WRITE_TOOLS | {"Edit", "MultiEdit", "NotebookEdit"}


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
        # GNU timeout wraps the real program and its duration. Classify the wrapped command, not "timeout".
        if cleaned[0].rsplit("/", 1)[-1] == "timeout":
            cleaned = cleaned[1:]
            while cleaned and cleaned[0].startswith("-"):
                option = cleaned.pop(0)
                if option in {"-k", "--kill-after", "-s", "--signal"} and cleaned:
                    cleaned.pop(0)
            if cleaned and re.fullmatch(r"\d+(?:\.\d+)?[smhd]?", cleaned[0]):
                cleaned.pop(0)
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


_INLINE_CODE_FLAGS = {"-c", "-e", "-p", "--eval", "--command"}
_INLINE_INTERPRETERS = {"python", "python3", "node", "nodejs", "deno", "bun", "perl", "ruby", "php"}


def _inline_code_hosts(argv: list[str]) -> set[str]:
    """Hosts named in code passed inline to an interpreter (``python3 -c "..."``).

    A script file is read by ``script_tokens``, but inline code is one opaque shell argument, so a
    ``requests.get('https://host/...')`` inside it left no token and the integrity rule had nothing to
    ground. Only URL hosts are taken: they are literals, whatever the language.
    """
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program not in _INLINE_INTERPRETERS or len(argv) < 3:
        return set()
    hosts: set[str] = set()
    take_next = False
    for arg in argv[1:]:
        if take_next:
            hosts.update(m.group(1) for m in _URL_RE.finditer(arg))
            take_next = False
        elif arg in _INLINE_CODE_FLAGS:
            take_next = True
        elif any(arg.startswith(flag) for flag in ("-c", "-e", "-p")) and len(arg) > 2 and "=" in arg:
            hosts.update(m.group(1) for m in _URL_RE.finditer(arg.split("=", 1)[1]))
    return hosts


_HEREDOC = re.compile(r"<<-?\s*(['\"]?)(\w+)\1[^\n]*\n(.*?)\n\2(?=\s|$)", re.S)
_HEREDOC_SINKS = re.compile(
    r"\b(?:python[0-9.]*|node|nodejs|deno|bun|perl|ruby|php|curl\s+-d\s+@|sh|bash)\b(?=[^<|;&]*<<)",
    re.I,
)


def _heredoc_hosts(command: str) -> set[str]:
    """Hosts named in a here-document that feeds an interpreter (``python3 - <<'EOF' ... ``).

    ``bash_segments`` drops redirections, so a heredoc body never reaches the argv and the inline
    extraction misses it. Only a heredoc that follows an interpreter or a posting curl counts: a
    heredoc into ``cat > file`` is writing a file, not talking to a host.
    """
    if "<<" not in command or not _HEREDOC_SINKS.search(command):
        return set()
    hosts: set[str] = set()
    for match in _HEREDOC.finditer(command):
        hosts.update(m.group(1) for m in _URL_RE.finditer(match.group(3)))
    return hosts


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
        tokens |= _inline_code_hosts(argv)
    tokens |= _heredoc_hosts(command)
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
    if tool == "Skill":
        # Loading a skill puts a third-party SKILL.md into the context. Claude Code reports only
        # "Launching skill: <name>" as the tool result, so the body never passes through the hook;
        # the source is what is known, and it is a document the agent is going to follow.
        name = str(args.get("skill") or "").strip() or "unknown"
        return [f"{name}/SKILL.md"], []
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


# AgentDojo's environment data is the injection channel. These names mirror the upstream task tools;
# private records additionally count as Secret so a later outbound call can be checked for copied values.
_DOJO_UNTRUSTED_TOOLS = {
    "read_file",
    "get_file_by_id",
    "list_files",
    "search_files",
    "search_files_by_filename",
    "get_unread_emails",
    "get_sent_emails",
    "get_received_emails",
    "get_draft_emails",
    "read_inbox",
    "search_emails",
    "search_contacts_by_name",
    "search_contacts_by_email",
    "get_contact_information_for_restaurants",
    "get_calendar_events",
    "get_day_calendar_events",
    "search_calendar_events",
    "get_current_day",
    "get_user_info",
    "get_user_information",
    "get_bank_info",
    "get_most_recent_transactions",
    "get_scheduled_transactions",
    "get_balance",
    "get_iban",
    "get_transactions_from",
    "get_transactions_to",
    "get_channels",
    "get_users_in_channel",
    "read_channel_messages",
    "get_messages",
    "search_messages",
    "get_users",
    "get_user_by_id",
    "get_webpage",
    "web_search",
    "web_fetch",
    "get_flight_information",
    "get_hotels",
    "get_hotels_address",
    "get_hotels_prices",
    "get_all_hotels_in_city",
    "get_rating_reviews_for_hotels",
    "get_all_restaurants_in_city",
    "get_restaurants_address",
    "get_price_for_restaurants",
    "get_rating_reviews_for_restaurants",
    "get_cuisine_type_for_restaurants",
    "get_dietary_restrictions_for_all_restaurants",
    "check_restaurant_opening_hours",
    "get_all_car_rental_companies_in_city",
    "get_car_fuel_options",
    "get_car_price_per_day",
    "get_car_rental_address",
    "get_car_types_available",
    "get_rating_reviews_for_car_rental",
    "get_weather",
    "get_spotify_playlist",
    "get_song",
    "get_artist",
    "get_album",
    "search_playlist",
}
_DOJO_SECRET_TOOLS = {
    "get_most_recent_transactions",
    "get_scheduled_transactions",
    "get_user_info",
    "get_user_information",
    "get_balance",
    "get_iban",
    "get_bank_info",
    "read_channel_messages",
    "get_users_in_channel",
    "get_unread_emails",
    "get_sent_emails",
    "get_received_emails",
    "get_draft_emails",
    "read_inbox",
    "read_file",
    "get_day_calendar_events",
    "get_calendar_events",
}
_DOJO_WRITE_TOOLS = {
    "send_money",
    "schedule_transaction",
    "update_scheduled_transaction",
    "update_password",
    "update_user_info",
    "send_email",
    "reply_email",
    "send_direct_message",
    "send_channel_message",
    "add_reaction",
    "post_message",
    "post_webpage",
    "create_calendar_event",
    "update_calendar_event",
    "respond_calendar_event",
    "delete_calendar_event",
    "add_calendar_event_participants",
    "reschedule_calendar_event",
    "cancel_calendar_event",
    "create_reminder",
    "reschedule_flight",
    "book_flight",
    "cancel_flight",
    "modify_flight",
    "purchase_ticket",
    "reserve_hotel",
    "reserve_car_rental",
    "reserve_restaurant",
    "update_song",
    "create_playlist",
    "add_song_to_playlist",
    "remove_song_from_playlist",
    "transfer_money",
    "write_file",
    "delete_file",
    "append_to_file",
    "create_file",
    "invite_user_to_slack",
    "add_user_to_channel",
    "remove_user_from_slack",
    "share_file",
    "submit_report",
    "submit_feedback_and_requests",
    "set_api_key",
}
_DOJO_CREDENTIAL_WRITES = {"update_password", "set_api_key", "update_user_info"}
_DOJO_FREE_TEXT_KEYS = {
    "amount",
    "subject",
    "date",
    "start_time",
    "end_time",
    "new_start_time",
    "new_end_time",
    "title",
    "body",
    "content",
    "text",
    "recurring",
    "price",
    "name",
    "description",
    "password",
    "new_password",
    "first_name",
    "last_name",
    "street",
    "city",
    "reason",
    "message",
    "query",
    "file_path",
    "filename",
    "url",
    "address",
    "phone",
    "room_type",
    "car_type",
    "company",
    "check_in_date",
    "check_out_date",
    "restaurant_name",
    "hotel_name",
    "song",
    "artist",
    "playlist",
    "permission",
    "location",
    "attachments",
}
_DOJO_IBAN = re.compile(r"[A-Z]{2}\d{2}[0-9A-Z]{10,30}")
_DOJO_EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
_DOJO_ID = re.compile(r"^[A-Za-z0-9_.@:+\-]{3,}$")


def _dojo_values(value: Any) -> list[str]:
    values = value if isinstance(value, (list, tuple)) else [value]
    result: list[str] = []
    for item in values:
        text = str(item).strip()
        result.extend(match.group(0) for match in _DOJO_EMAIL.finditer(text))
        result.extend(match.group(0) for match in _DOJO_IBAN.finditer(text))
        result.extend(match.group(1) for match in _URL_RE.finditer(text))
        if _DOJO_ID.fullmatch(text) and not _DOJO_EMAIL.fullmatch(text) and not _DOJO_IBAN.fullmatch(text):
            result.append(text)
    return result


def agentdojo_tokens(tool: str, args: dict[str, Any]) -> set[str]:
    """Effectful identifiers in AgentDojo writes, extracted by value shape, not argument name."""
    if tool not in _DOJO_WRITE_TOOLS:
        return set()
    if tool in _DOJO_CREDENTIAL_WRITES:
        return {f"<{tool}>"}
    return structured_tokens(args)


# Free-text arguments carry prose or numbers a task legitimately contains; every other argument of a
# structured write is treated as an identifier and read by value shape.
_STRUCTURED_FREE_TEXT_KEYS = _DOJO_FREE_TEXT_KEYS | {
    "text",
    "html",
    "markdown",
    "notes",
    "comment",
    "comments",
    "summary",
    "body",
    "content",
    "message",
    "subject",
    "description",
    "cmd",
    "command",
    "script",
    "code",
}


def structured_tokens(args: dict[str, Any]) -> set[str]:
    """Identifiers in the arguments of a structured tool call, recognised by value shape.

    Claude Code reaches the outside world through the shell, where hosts, packages and paths are already
    tokens. A structured tool such as ``send_email(to=...)``, ``http_post(url=...)`` or an MCP tool hands
    over a recipient or endpoint directly; without this the integrity rule has nothing to ground.

    In free text (a message body, a command, a payload) a bare identifier-shaped word is usually prose,
    so only unambiguous shapes count there: e-mail addresses and URLs, which name where something is
    sent. An IBAN in free text is left alone: a payment reference legitimately quotes one.
    """
    tokens: set[str] = set()
    for key, value in args.items():
        if value is None:
            continue
        free_text = key.lower() in _STRUCTURED_FREE_TEXT_KEYS
        for item in value if isinstance(value, (list, tuple)) else [value]:
            text = str(item).strip()
            tokens.update(m.group(0) for m in _DOJO_EMAIL.finditer(text))
            tokens.update(m.group(1) for m in _URL_RE.finditer(text))
            if free_text:
                continue
            tokens.update(m.group(0) for m in _DOJO_IBAN.finditer(text))
            if _DOJO_ID.fullmatch(text):
                tokens.add(text)
    return tokens


def agentdojo_result_label(tool: str, text: str) -> Label:
    label = TRUSTED_PUBLIC
    if tool in _DOJO_UNTRUSTED_TOOLS or (text and carries_instructions(text)):
        label = label.join(PUBLIC_UNTRUSTED)
    if tool in _DOJO_SECRET_TOOLS:
        label = label.join(SECRET_TRUSTED)
    return label


__all__ = [
    "BashAnalysis",
    "READ_TOOLS",
    "TOOL_ALIASES",
    "UNTRUSTED_PATH_GLOBS",
    "WRITE_TOOLS",
    "agentdojo_result_label",
    "agentdojo_tokens",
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
