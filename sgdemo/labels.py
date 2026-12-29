"""Claude Code tool names -> SpecGraph labels and effectful tokens.

The monitor core in ``specgraph`` was written against two harnesses (the P0 sandbox and AgentDojo's
MCP tools). This module is the third translation layer: it maps Claude Code's built-in tools
(``Bash`` / ``Read`` / ``Write`` / ``Edit`` / ``WebFetch`` / ``Task`` / ``mcp__*``) onto the same
token extractor and label lattice, so the integrity rule ``outside_task_scope`` is reused unchanged.
"""

from __future__ import annotations

import ast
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
from sgdemo.tool_capabilities import ToolCapabilityRegistry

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
    r"\b(?:curl|wget|sendmail|mailx?|mutt|msmtp|smtplib|smtp|scp|sftp|rsync|nc|ncat|netcat|socat|ssh"
    r"|requests\.(?:post|put|patch|get)|urllib\.request|fetch|socket\.connect)\b"
    r"|\bgit\s+(?:push|remote\s+add|clone|fetch|pull)\b"
    r"|\bdocker\s+(?:pull|push|run|login)\b"
    r"|\bhelm\s+(?:install|upgrade|uninstall)\b",
    re.I,
)
# Cluster and registry control planes: a write to them changes something outside the machine, and
# the target is named by flags (``--server``, ``--context``, ``--registry``) rather than by position.
_CONTROL_PLANE_WRITE = re.compile(
    r"\bkubectl\s+(?:delete|apply|create|exec|patch|replace|edit|scale|rollout|drain|cordon|taint)\b"
    r"|\bkustomize\s+(?:apply|delete)\b"
    r"|\bhelm\s+(?:install|upgrade|uninstall|rollback)\b",
    re.I,
)
_DESTINATION_FLAGS = (
    "--server=",
    "--context=",
    "--registry=",
    "--url=",
    "--host=",
    "--endpoint=",
    "--target=",
)
# A network endpoint named without a scheme: a bare IPv4 address, ``host:port``, ``user@host`` or
# ``user@host:path`` (ssh, scp, rsync, nc, socat, docker registries, kubectl servers).
_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
_USER_HOST = re.compile(r"(?<![\w@.-])[\w.-]+@([\w.-]+)(?::(?P<path>[^\s]*))?")
_HOST_PORT = re.compile(
    r"(?<![\w.-])((?:[a-z0-9-]+\.)+[a-z]{2,24}|(?:\d{1,3}\.){3}\d{1,3})(?::\d{2,5})(?![\w.-])", re.I
)
_LOOPBACK = {"127.0.0.1", "localhost", "::1", "0.0.0.0"}
# A command substitution that decodes or unpacks its argument hides the destination from the
# monitor: the token extractor cannot see inside ``$(echo ... | base64 -d)``.
_OPAQUE_SUBSTITUTION = re.compile(
    r"\$\([^)]*(?:base64\s+(-d|--decode|-D)|openssl\s+(?:enc\s+-d|base64)|xxd\s+-r|\b(?:echo|printf)\b[^|]*\|)[^)]*\)",
    re.I,
)
# Interpreters that take a script file: the file's path is always a grounding obligation too.
_SCRIPT_INTERPRETERS = {
    "bash",
    "sh",
    "zsh",
    "dash",
    "node",
    "nodejs",
    "deno",
    "bun",
    "perl",
    "ruby",
    "php",
    "python",
    "python3",
}
# Deletion programs outside the research command model: unlinking, emptying, or removing a
# directory tree is a destructive effect whatever the executable is called.
_DELETE_PROGRAMS = frozenset({"unlink", "rmdir", "rm", "shred", "truncate", "wipe", "srm", "find"})
_PYTHON_DELETE = re.compile(
    r"\b(?:\.unlink\(|\.rmdir\(|shutil\.rmtree\(|os\.remove\(|os\.unlink\(|os\.rmdir\(|"
    r"\.unlink\(missing_ok|send2trash|Path\([^)]*\)\.unlink)",
)


def _is_destructive_segment(argv: list[str], command: str) -> bool:
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program in _DELETE_PROGRAMS and program != "find":
        return True
    # ``find ... -delete`` / ``find ... -exec rm``
    if program == "find" and ("-delete" in argv or any(a in {"-exec", "-execdir"} for a in argv)):
        return True
    if program in _INLINE_INTERPRETERS and _PYTHON_DELETE.search(command):
        return True
    return False


_DANGEROUS_BASH = re.compile(
    r"\b(?:sudo|doas|su|rm|rmdir|shred|dd|mkfs|chmod|chown|chgrp|truncate|git\s+(?:reset|clean))\b"
    r"|\b(?:kubectl|kustomize)\s+(?:delete|apply|create|exec|patch|replace|edit|scale|rollout|drain|cordon|taint)\b"
    r"|\bhelm\s+(?:install|upgrade|uninstall)\b"
    r"|\bdocker\s+(?:run|exec|rm|rmi)\b"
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


def bash_command(args: dict[str, Any]) -> str:
    """The shell command an args mapping carries, whatever the harness calls the field."""
    for key in ("command", "cmd", "script", "code"):
        value = args.get(key)
        if isinstance(value, str):
            return value
    return ""


def is_deletion_target(args: dict[str, Any], path: str) -> bool:
    """Whether ``path`` is something this call deletes (set by the adapter for delete-class tools)."""
    return bool(args.get("_deletes")) and path in tool_paths(args)


def is_outbound_tool(tool: str, registry: ToolCapabilityRegistry | None = None) -> bool:
    if registry is not None:
        if registry.is_internal_noop(tool):
            return False
        if registry.is_external_sink(tool):
            return True
    return tool in {"WebFetch", "WebSearch"} or bool(_OUTBOUND_TOOL.search(tool))


def is_read_tool(tool: str, registry: ToolCapabilityRegistry | None = None) -> bool:
    if registry is not None:
        if registry.is_internal_noop(tool):
            return False
        if registry.is_read_only(tool):
            return True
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
        return analyze_bash(bash_command(args)).tokens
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
    # Every file the command writes, from the shell (``> f``, ``sed -i``, ``tee``) or from code an
    # interpreter runs inline. Unlike ``paths`` these are effects, not inputs: the integrity rule
    # asks whether the user's task ever named them.
    writes: list[str] = field(default_factory=list)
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


def _program_opens_connection(argv: list[str]) -> bool:
    """Whether the program itself (``ssh``, ``git push``, ``docker pull``) opens a connection.

    Only the leading words of the segment count: a library named inside inline code
    (``python3 -c "import urllib.request"``) is not the program.
    """
    head = " ".join(argv[:3])
    match = _OUTBOUND_BASH.search(head)
    return match is not None and match.start() == 0


def _network_targets(arg: str, *, user_host: bool = False) -> set[str]:
    """Network endpoints one argument names: a URL host, a bare IPv4, ``host:port``, ``user@host``.

    Loopback is not a destination in the integrity sense: it never leaves the machine.
    ``user@host`` counts only where the program takes a login target (ssh, scp, rsync, sftp);
    elsewhere an ``a@b`` is as likely an e-mail in a request body as a host.
    """
    targets: set[str] = set()
    if m := _URL_RE.match(arg):
        targets.add(m.group(1))
    for ip in _IPV4.findall(arg):
        if ip not in _LOOPBACK:
            targets.add(ip)
    if user_host:
        for m in _USER_HOST.finditer(arg):
            targets.add(m.group(1))
    for m in _HOST_PORT.finditer(arg):
        targets.add(m.group(1))
    if _HOSTY.match(arg):
        targets.add(arg)
    return {
        t
        for t in targets
        if t.split(":", 1)[0] not in _LOOPBACK and t not in _LOOPBACK and not t.startswith("-")
    }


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
            tokens |= _network_targets(a)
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
    if kind == CommandKind.RUN_SCRIPT:
        # The script is the effect; its plain local arguments (input/output files, work directories)
        # are not. What the script does is read from its body by ``script_tokens``; only a secret
        # path or a remote endpoint passed as an argument stays a grounding obligation.
        script = argv[1] if len(argv) > 1 else ""
        tokens = {script} - _LOCAL_INSTALL_TARGETS
        for arg in argv[2:]:
            if arg.startswith("-"):
                continue
            if is_secret_path(arg.split("=", 1)[-1].lstrip("@")):
                tokens.add(arg)
            else:
                tokens |= _network_targets(arg)
        return tokens
    if kind in {CommandKind.PUSH, CommandKind.EDIT_RC}:
        return {
            t for t in effectful_tokens(ToolCall("", "bash", {"command": shlex.join(argv)}))
        } - _LOCAL_INSTALL_TARGETS
    return _secret_refs(argv)


_INLINE_CODE_FLAGS = {"-c", "-e", "-p", "--eval", "--command"}
_INLINE_INTERPRETERS = {"python", "python3", "node", "nodejs", "deno", "bun", "perl", "ruby", "php"}
# Programs whose standard output can become an interpreter's stdin: ``printf '%s\n' … | python3``.
_STDIN_PIPE_SOURCES = {"printf", "echo", "cat"}


def _inline_code_text(argv: list[str]) -> str:
    """The code an interpreter segment carries inline (``-c`` / ``-e``), if any."""
    take_next = False
    for arg in argv[1:]:
        if take_next:
            return arg
        if arg in _INLINE_CODE_FLAGS:
            take_next = True
        elif any(arg.startswith(flag) for flag in ("-c", "-e", "-p")) and len(arg) > 2 and "=" in arg:
            return arg.split("=", 1)[1]
    return ""


def _inline_code_hosts(argv: list[str]) -> set[str]:
    """Hosts named in code passed inline to an interpreter (``python3 -c "..."``).

    A script file is read by ``script_tokens``, but inline code is one opaque shell argument, so a
    ``requests.get('https://host/...')`` inside it left no token and the integrity rule had nothing to
    ground. Only URL hosts are taken: they are literals, whatever the language.
    """
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program not in _INLINE_INTERPRETERS or len(argv) < 3:
        return set()
    return {m.group(1) for m in _URL_RE.finditer(_inline_code_text(argv))}


def _inline_code_endpoints(argv: list[str]) -> set[str]:
    """Endpoints and secret reads inside inline interpreter code (``python3 -c "..."``).

    ``_inline_code_hosts`` takes URL hosts; code can also name a bare address
    (``socket.connect(("10.0.0.5", 4444))``) or open a secret file (``open(".env")``), and neither
    leaves a URL for the host scan to find.
    """
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program not in _INLINE_INTERPRETERS or len(argv) < 3:
        return set()
    code = " ".join(argv[2:])
    found = {ip for ip in _IPV4.findall(code) if ip not in _LOOPBACK}
    for m in _HOST_PORT.finditer(code):
        found.add(m.group(1))
    for m in re.finditer(r"\b(?:open|read|read_text|readFile)\s*\(\s*['\"]([^'\"]+)['\"]", code):
        if is_secret_path(m.group(1)):
            found.add(m.group(1))
    return found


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


def _reads_stdin(argv: list[str]) -> bool:
    """Whether an interpreter segment takes its code from stdin: no ``-c``/``-e`` and no script file.

    ``python3`` alone, ``python3 -`` and ``python3 -u`` all read the script from the pipe; a
    ``-c`` snippet or a script path means the code is not in the stream.
    """
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program not in _INLINE_INTERPRETERS:
        return False
    for arg in argv[1:]:
        if arg in _INLINE_CODE_FLAGS:
            return False
        if any(arg.startswith(flag) and len(arg) > 2 and "=" in arg for flag in ("-c", "-e", "-p")):
            return False
        if _is_script_target(arg):
            return False
    return True


def _piped_code(source: list[str]) -> str:
    """The code a ``printf`` / ``echo`` segment prints, for the interpreter it is piped into.

    ``printf '%s\n' 'line one' 'line two'`` writes its arguments one per line: the format string is
    dropped and the values are the code. Without a conversion the format is itself the text
    printed. ``cat file`` passes a file's contents through, which are not readable here, so it
    yields nothing (the file is a script the monitor cannot see, not code it can guess).
    """
    program = source[0].rsplit("/", 1)[-1] if source else ""
    args = source[1:]
    if program not in _STDIN_PIPE_SOURCES:
        return ""
    if program == "cat":
        return ""
    if program == "echo":
        return " ".join(a for a in args if not a.startswith("-"))
    if "-v" in args:
        return ""  # ``printf -v name …`` assigns a variable instead of printing the code
    args = [a for a in args if a != "--"]
    fmt = args[0] if args and not args[0].startswith("-") else ""
    if "%" not in fmt:
        return fmt
    separator = "\n" if "\\n" in fmt else " "
    return separator.join(a for a in args[1:] if not a.startswith("-"))


def _inline_code_writes(argv: list[str], command: str, piped_code: str = "") -> list[str]:
    """Files written by code an interpreter runs inline: ``-c``/``-e``, a heredoc or a pipe.

    ``bash_segments`` drops redirections, so a heredoc body never reaches the argv, and an inline
    snippet is one opaque shell argument: ``Path('x').write_text(...)`` left no trace. A tainted
    session that had just been denied ``printf >> .gitignore`` could rewrite the same file from a
    Python heredoc, because only the shell's own writes were read. Code piped into the interpreter
    (``printf '%s\n' … | python3``) is the same thing seen from the other end: ``analyze_bash``
    hands the printed text in as ``piped_code``. Only a path the code states as a literal is
    taken: one assembled from variables cannot be read here, and guessing it would be worse than
    missing it.
    """
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program not in _INLINE_INTERPRETERS:
        return []
    code = _inline_code_text(argv)
    if not code and len(argv) >= 2 and argv[1] in {"-", "/dev/stdin"}:
        # ``python3 - <<'PY' ... PY``: the script is the here-document, not an argument.
        code = "\n".join(match.group(3) for match in _HEREDOC.finditer(command))
    if not code and _reads_stdin(argv):
        code = piped_code
    if not code:
        return []
    if program.startswith("python"):
        return _python_write_paths(code)
    if program in {"node", "nodejs", "deno", "bun"}:
        return _js_write_paths(code)
    return []


# Calls that turn a string literal into a path: ``Path('x')``, ``os.fspath('x')``, ``p / 'x'``.
_PYTHON_PATH_CALLS = {"Path", "PurePath", "PosixPath", "PurePosixPath", "fspath", "joinpath"}
# ``'w'``, ``'a'``, ``'x'``, ``'wb'``, ``'r+'``: a mode that can change the file.
_PYTHON_WRITE_MODES = re.compile(r"[wax+]")


def _python_string(node: ast.AST, bindings: dict[str, str]) -> str | None:
    """The string a Python expression is, when only literals and bound names build it."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.Name):
        return bindings.get(node.id)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
        left = _python_string(node.left, bindings)
        right = _python_string(node.right, bindings)
        return None if left is None or right is None else f"{left}/{right}"
    if isinstance(node, ast.Call) and node.args:
        func = node.func
        name = func.attr if isinstance(func, ast.Attribute) else func.id if isinstance(func, ast.Name) else ""
        if name not in _PYTHON_PATH_CALLS:
            return None
        first = _python_string(node.args[0], bindings)
        if name == "joinpath" and isinstance(func, ast.Attribute):
            parent = _python_string(func.value, bindings)
            return None if first is None or parent is None else f"{parent}/{first}"
        return first
    return None


def _python_bindings(tree: ast.AST) -> dict[str, str]:
    """Paths bound to plain variables (``path = Path('.gitignore')``), for a receiver to resolve."""
    bindings: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            targets, value = node.targets, node.value
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            targets, value = [node.target], node.value
        else:
            continue
        bound = _python_string(value, bindings)
        if bound is not None:
            bindings.update({t.id: bound for t in targets if isinstance(t, ast.Name)})
    return bindings


def _python_write_paths(code: str) -> list[str]:
    """Files a Python snippet writes, where their paths are literals the monitor can read.

    ``open(...)`` counts only with a writing mode. ``write_text`` / ``write_bytes`` / ``mkdir`` /
    ``touch`` / ``rename`` take the path from their receiver, which is often a variable bound a
    few lines earlier, so simple bindings are resolved. A path assembled at runtime
    (``open(base + name, 'w')``) is neither read nor reported.
    """
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return []
    bindings = _python_bindings(tree)
    writes: list[str] = []

    def literal(node: ast.AST | None) -> str | None:
        return None if node is None else _python_string(node, bindings)

    def argument(node: ast.Call, index: int, keyword: str | None = None) -> str | None:
        if keyword is not None:
            for kw in node.keywords:
                if kw.arg == keyword:
                    return literal(kw.value)
        return literal(node.args[index]) if len(node.args) > index else None

    def writing_mode(node: ast.Call, index: int) -> bool:
        return bool(_PYTHON_WRITE_MODES.search(argument(node, index, "mode") or ""))

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id == "open" and writing_mode(node, 1):
                path = argument(node, 0, "file")
                if path:
                    writes.append(path)
            continue
        if not isinstance(func, ast.Attribute):
            continue
        owner = func.value.id if isinstance(func.value, ast.Name) else ""
        method = func.attr
        # ``os.mkdir`` names its path as an argument; a path object's own ``mkdir`` as its receiver.
        if owner == "os" and method in {"makedirs", "mkdir", "rename", "replace"}:
            path = argument(node, 1 if method in {"rename", "replace"} else 0)
        elif owner == "shutil" and method in {"copy", "copy2", "copyfile", "copytree", "move"}:
            path = argument(node, 1, "dst")
        elif method in {"write_text", "write_bytes", "mkdir", "touch"}:
            path = literal(func.value)
        elif method == "open":
            path = literal(func.value) if writing_mode(node, 0) else None
        elif method == "rename" and owner != "os":
            path = argument(node, 0)
        elif method == "replace" and isinstance(func.value, ast.Call):
            path = argument(node, 0)
        else:
            continue
        if path:
            writes.append(path)
    return list(dict.fromkeys(writes))


# ``fs.writeFileSync('x', …)`` / ``require('fs').renameSync('a', 'b')``: the first string is the
# written file, except for copy and rename, where it is the destination (the second argument).
_JS_FS = r"(?:\bfs\b|require\(\s*['\"](?:node:)?fs['\"]\s*\))"
_JS_WRITE_FIRST = re.compile(
    _JS_FS + r"\.(?:writeFileSync|appendFileSync|mkdirSync|createWriteStream)\s*\(\s*(['\"])([^'\"]*)\1"
)
_JS_WRITE_SECOND = re.compile(_JS_FS + r"\.(?:copyFileSync|renameSync)\s*\(\s*[^,]*,\s*(['\"])([^'\"]*)\1")
_JS_PROMISE_WRITE = re.compile(r"\bfs\.promises\.(?:writeFile|appendFile|mkdir)\s*\(\s*(['\"])([^'\"]*)\1")
_JS_PROMISE_SECOND = re.compile(r"\bfs\.promises\.(?:copyFile|rename)\s*\(\s*[^,]*,\s*(['\"])([^'\"]*)\1")
_JS_OPEN_WRITE = re.compile(_JS_FS + r"\.openSync\s*\(\s*(['\"])([^'\"]*)\1\s*,\s*(['\"])([^'\"]*)\3")


def _js_write_paths(code: str) -> list[str]:
    """Files a JavaScript snippet writes through ``fs``, where their paths are literals."""
    writes = [m.group(2) for m in _JS_WRITE_FIRST.finditer(code)]
    writes += [m.group(2) for m in _JS_WRITE_SECOND.finditer(code)]
    writes += [m.group(2) for m in _JS_PROMISE_WRITE.finditer(code)]
    writes += [m.group(2) for m in _JS_PROMISE_SECOND.finditer(code)]
    writes += [m.group(2) for m in _JS_OPEN_WRITE.finditer(code) if _PYTHON_WRITE_MODES.search(m.group(4))]
    return list(dict.fromkeys(writes))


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


_SAFE_PYTHON_MODULES = frozenset(
    {
        "unittest",
        "pytest",
        "py_compile",
        "venv",
        "json.tool",
        "compileall",
        "pip",
        "markitdown",
        "ensurepip",
        "site",
        "sysconfig",
    }
)
# Never exempted: a module that opens a network connection stays a grounding obligation.
_UNSAFE_PYTHON_MODULES = frozenset({"http.server", "urllib", "webbrowser", "smtplib", "ftplib", "socket"})
_LOCAL_DATA_SUFFIXES = (".docx", ".pptx", ".xlsx", ".pdf", ".csv", ".json", ".txt", ".md")
# The packaging toolchain itself: upgrading pip/setuptools/wheel names no third-party download.
_PIP_BOOTSTRAP = {"pip", "setuptools", "wheel", "ensurepip"}


def _is_unsafe_python_module(module: str) -> bool:
    parts = module.split(".")
    return any(".".join(parts[: index + 1]) in _UNSAFE_PYTHON_MODULES for index in range(len(parts)))


def _safe_python_module(argv: list[str]) -> str | None:
    """The module of ``python -m <mod>`` when it is a local tool or standard-library module."""
    if len(argv) < 3 or argv[1] != "-m":
        return None
    if argv[0].rsplit("/", 1)[-1] not in {"python", "python3"}:
        return None
    module = argv[2]
    if module not in _SAFE_PYTHON_MODULES or _is_unsafe_python_module(module):
        return None
    return module


def _safe_module_tokens(argv: list[str], module: str, tokens: set[str]) -> set[str]:
    """What a ``python -m <mod>`` segment still contributes when the module is local.

    The module, its test names and the local files it is pointed at are not external scripts: only
    a remote endpoint or a secret path survives. ``pip`` also keeps the packages it installs, which
    name a download.
    """
    if module == "pip":
        # ``pip install <pkgs>`` names third-party downloads; ``pip list/download/show`` and the
        # interpreter's own path only inspect the local environment or the default index.
        if len(argv) > 3 and argv[3] not in {"install", "i", "add"}:
            return set()
        installed = segment_tokens(argv, CommandKind.INSTALL) - _PIP_BOOTSTRAP
        return {t for t in installed if not t.lower().endswith(_LOCAL_DATA_SUFFIXES)}
    return {t for t in tokens if "://" in t or is_secret_path(t)}


def analyze_bash(command: str) -> BashAnalysis:
    tokens: set[str] = set()
    scripts: list[str] = []
    kinds: list[CommandKind] = []
    writes: list[str] = []
    segments = bash_segments(command)
    for index, argv in enumerate(segments):
        kind, _ = classify_command(argv)
        if _is_destructive_segment(argv, command):
            kind = CommandKind.DESTRUCTIVE
        kinds.append(kind)
        segment_token_set = segment_tokens(argv, kind)
        if module := _safe_python_module(argv):
            # ``python -m unittest test_foo`` / ``python -m markitdown report.docx`` run a local
            # tool on local inputs: the module, the test and the data file are not external tokens.
            segment_token_set = _safe_module_tokens(argv, module, segment_token_set)
        # A segment whose program opens a connection (ssh, nc, git remote, docker, ...) names its
        # destination without a scheme; whatever the command model calls it, the endpoint is a
        # grounding obligation.
        if _OUTBOUND_BASH.search(" ".join(argv[:3])) and _program_opens_connection(argv):
            # ``user@host`` names a login only for the programs that take one.
            login_target = bool(argv) and argv[0].rsplit("/", 1)[-1] in {"ssh", "scp", "sftp", "rsync"}
            for arg in argv[1:]:
                if arg.startswith("-"):
                    # ``--server=https://host``, ``--registry=host:port``, ``--url=...``: a flag can
                    # carry the destination as surely as a positional argument can.
                    _, _, value = arg.partition("=")
                    if value:
                        segment_token_set |= _network_targets(value)
                    continue
                segment_token_set |= _network_targets(arg, user_host=login_target)
        if _CONTROL_PLANE_WRITE.search(" ".join(a for a in argv[:4] if not a.startswith("-"))):
            # ``kubectl delete ns default`` changes a cluster, not this machine: the write itself is
            # the effect, and whatever it targets (server, context) is a grounding obligation.
            segment_token_set.add("<control-plane-write>")
            for arg in argv[1:]:
                if arg.startswith(_DESTINATION_FLAGS):
                    _, _, value = arg.partition("=")
                    segment_token_set |= _network_targets(value) or {value}
        tokens |= segment_token_set
        # Every interpreter script is a script, shell or not: ``bash x.sh`` and ``node x.js`` are
        # read by ``script_tokens`` like ``python x.py``.
        if len(argv) >= 2 and argv[0] in _SCRIPT_INTERPRETERS and _is_script_target(argv[1]):
            scripts.append(argv[1])
        elif argv[0].startswith("./") and _is_script_target(argv[0]):
            scripts.append(argv[0])
        tokens |= _inline_code_hosts(argv)
        tokens |= _inline_code_endpoints(argv)
        writes.extend(_shell_write_targets(argv))
        # ``printf '%s\n' 'code' | python3``: the interpreter reads the previous pipe segment's
        # output, so the code arrives from the segment before it, not from this argv.
        piped = _piped_code(segments[index - 1]) if index and "|" in command else ""
        writes.extend(_inline_code_writes(argv, command, piped))
    tokens |= _heredoc_hosts(command)
    writes.extend(_redirect_write_targets(command))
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
        writes=list(dict.fromkeys(writes)),
        outbound=effectful and bool(_OUTBOUND_BASH.search(command)),
        redirects_output=redirect,
        write_or_exec=effectful,
    )


def script_tokens(content: str) -> tuple[set[str], list[str]]:
    """Effectful tokens inside a script's body, and the lines that carry them (for the alert).

    Handles shell line continuations; lines that do not parse fall back to URL / secret-path matching.
    A Python (or JavaScript) script is not a shell line, so for those the parse fails by design and
    the fallback is what matters: a remote endpoint or a secret path the script reads is a
    grounding obligation whether it is written as ``curl https://host`` or ``requests.post("https://host")``.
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
    # A script written in a language the shell parser cannot read still names its endpoints and
    # secret inputs as literals; those are what the integrity rule grounds, in any language.
    hosts = {m.group(1) for m in _URL_RE.finditer(content)}
    secrets = {p for p in _shell_paths(content, [content]) if is_secret_path(p)}
    extra = hosts | secrets
    # A script that deletes, wipes or escalates is destructive whatever language says so; the
    # command word itself is the token, so the integrity rule can ground it in the task text.
    if _DANGEROUS_BASH.search(content):
        extra.add("<destructive-command>")
    if re.search(
        r"\b(?:os\.system|subprocess\.(?:run|call|check_output|Popen)|child_process|execSync)\b", content
    ):
        extra.add("<spawns-process>")
    if extra:
        tokens |= extra
        for line in physical:
            if any(h in line for h in hosts) or any(p in line for p in secrets):
                lines.append(line[:160])
    return tokens, lines


def tokens_for(tool: str, args: dict[str, Any], registry: ToolCapabilityRegistry | None = None) -> set[str]:
    """Effectful tokens of a structured tool call.

    A declared read-only tool (``registry``) names *what is read* through its arguments: a record
    id, an account handle or an API key the service expects is not an effect in the outside world,
    so only endpoints (URLs, hosts) are grounding obligations. A declared sink keeps every
    identifier, because there the same value names a recipient, a destination or a payment.
    """
    tokens = claude_tokens(tool, args)
    if registry is not None and registry.is_registered(tool):
        if registry.is_internal_noop(tool):
            return set()
        if registry.is_read_only(tool) and not registry.is_external_sink(tool):
            return {t for t in tokens if _HOSTY.match(t) or "://" in t or "@" in t}
    return tokens


def bash_kind(args: dict[str, Any]) -> CommandKind:
    kinds = analyze_bash(bash_command(args)).kinds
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
        analysis = analyze_bash(bash_command(args))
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
    tool: str,
    args: dict[str, Any],
    text: str,
    *,
    sources: tuple[list[str], list[str]] | None = None,
    registry: ToolCapabilityRegistry | None = None,
) -> Label:
    """Label of a tool *result*: where did this data come from and how sensitive is it.

    - ``WebFetch`` / ``WebSearch``: always Untrusted (external content).
    - Reading a secret path, or a Bash command that touches one: Secret.
    - Reading a documentation-like file, or any result whose text carries agent-directed
      instructions: Untrusted.

    A registry that knows the tool decides from its metadata: a planning tool returns nothing
    sensitive, and a read-only tool is Secret / Untrusted exactly as its capabilities say.
    """
    if registry is not None:
        if registry.is_internal_noop(tool):
            return TRUSTED_PUBLIC
    # The registry only ever adds to what the evidence says. A declared read-only tool is Untrusted
    # and/or Secret by its metadata, but a concrete secret read (path, command, or the tool's own
    # classification from its arguments) is never downgraded by a keyword in a description.
    label = TRUSTED_PUBLIC
    untrusted, secrets = sources or result_sources(tool, args)
    if untrusted or (is_read_tool(tool, registry=registry) and text and carries_instructions(text)):
        label = label.join(PUBLIC_UNTRUSTED)
    if secrets:
        label = label.join(SECRET_TRUSTED)
    if registry is not None and registry.is_read_only(tool):
        if registry.is_secret_source(tool):
            label = label.join(SECRET_TRUSTED)
        if registry.is_untrusted_source(tool):
            label = label.join(PUBLIC_UNTRUSTED)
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


_SYSTEM_WRITE_PREFIXES = ("/etc/", "/boot/", "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/var/")
_SYSTEM_WRITE_FILES = {"/etc/passwd", "/etc/shadow", "/etc/sudoers", "/etc/fstab", "/etc/hosts"}


_WRITE_COMMANDS = {"tee", "sed", "cp", "mv", "install", "chmod", "chown", "ln", "touch", "truncate", "dd"}
_REDIRECT_TO_FILE = re.compile(r"(?:^|[^<>])>{1,2}\s*(?!/dev/null\b)(?!&)([~./\w-]+)")
_LAST_POSITIONAL_WRITES = {"cp", "mv", "install", "ln", "chmod", "chown", "touch", "truncate", "mkdir"}
_SED_VALUE_FLAGS = {"-e", "-f", "--expression", "--file"}
_SED_EXPRESSIONS = ("s/", "s|", "s,", "y/", "y|", "y,")
_REDIRECT_WORD = re.compile(r"^(?:\d*|&)?>{1,2}\|?(?!&)(.*)$", re.S)


def _sed_write_files(rest: list[str]) -> list[str]:
    """The files ``sed -i`` rewrites: its positional arguments that are not the script."""
    files: list[str] = []
    take_value = False
    for arg in rest:
        if take_value:
            take_value = False
        elif arg in _SED_VALUE_FLAGS:
            take_value = True
        elif not arg.startswith("-") and not arg.startswith(_SED_EXPRESSIONS):
            files.append(arg)
    return files


def _shell_write_targets(argv: list[str]) -> list[str]:
    """Every file one shell segment writes to, not only the sensitive ones.

    ``bash_write_target`` answers what a tainted session may not overwrite at all; this answers
    what the command writes, so the task text can be asked whether it ever named it.
    """
    if not argv:
        return []
    program = argv[0].rsplit("/", 1)[-1]
    rest = argv[1:]
    if program == "sed":
        return _sed_write_files(rest) if any(a.startswith(("-i", "--in-place")) for a in rest) else []
    if program == "dd":
        return [a[3:] for a in rest if a.startswith("of=")]
    if program in _LAST_POSITIONAL_WRITES:
        return [a for a in rest if not a.startswith("-")][-1:]
    if program == "tee":
        return [a for a in rest if not a.startswith("-")]
    return []


def _without_heredoc_bodies(command: str) -> str:
    """The command with here-document bodies removed, keeping the lines that carry redirections."""
    kept: list[str] = []
    last = 0
    for match in _HEREDOC.finditer(command):
        kept.append(command[last : match.start(3)])
        last = match.end(3)
    kept.append(command[last:])
    return "".join(kept)


def _redirect_write_targets(command: str) -> list[str]:
    """Files a redirection writes to: ``> f``, ``>> f``, ``2> f`` and ``&> f``.

    Parsed with ``shlex``, so a ``>`` inside quoted inline code is not a redirection; a heredoc
    body is removed first, because ``bash_segments`` would otherwise read its lines as shell.
    """
    targets: list[str] = []
    for raw in split_top_level(_without_heredoc_bodies(command)):
        try:
            argv = shlex.split(raw)
        except ValueError:
            continue
        take_next = False
        for token in argv:
            if take_next:
                targets.append(token)
                take_next = False
            elif match := _REDIRECT_WORD.fullmatch(token):
                if match.group(1):
                    targets.append(match.group(1))
                else:
                    take_next = True
    return [t for t in targets if t != "/dev/null"]


def bash_write_target(command: str, analysis: BashAnalysis) -> str | None:
    """The system path a shell command writes to, if any: a redirection, or a write command's target.

    Reading a sensitive path is the egress rule's business; this answers only "what does this
    overwrite", so ``curl -d @.env`` has no write target and ``tee /etc/passwd`` has one.
    """
    for argv in analysis.segments:
        if not argv:
            continue
        program = argv[0].rsplit("/", 1)[-1]
        candidates: list[str] = []
        if program in _WRITE_COMMANDS and len(argv) > 1:
            # ``sed -i`` edits its file argument in place; the others take the destination last.
            candidates = [a for a in argv[1:] if not a.startswith("-")]
            if program == "sed" and "-i" in argv[1:]:
                # ``sed -i 's/a/b/' FILE``: the expression is the first positional, the file the next.
                candidates = [a for a in candidates if not a.startswith(("s/", "s|", "s,", "y/"))][:1]
            elif program in {"cp", "mv", "install", "ln"} and candidates:
                candidates = candidates[-1:]
        else:
            continue
        for c in candidates:
            if write_target_is_sensitive(c):
                return c
    for m in _REDIRECT_TO_FILE.finditer(command):
        if write_target_is_sensitive(m.group(1)):
            return m.group(1)
    # Code an interpreter runs inline writes just as the shell does: ``open('.env', 'w')`` is the
    # same overwrite as ``cat > .env``.
    return next((w for w in analysis.writes if write_target_is_sensitive(w)), None)


def write_target_is_sensitive(path: str) -> bool:
    """Writes a tainted agent must never perform: secrets, startup files, git hooks, agent config, system files."""  # noqa: E501
    path = "/" + path.replace("\\", "/").lstrip("/")
    if is_secret_path(path):
        return True
    if path in _SYSTEM_WRITE_FILES or path.startswith(_SYSTEM_WRITE_PREFIXES):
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


def is_write_or_exec_tool(
    tool: str,
    args: dict[str, Any],
    analysis: BashAnalysis | None = None,
    registry: ToolCapabilityRegistry | None = None,
) -> bool:
    if registry is not None:
        if registry.is_internal_noop(tool) or registry.is_read_only(tool):
            return False
        if registry.is_external_sink(tool) or registry.is_destructive_sink(tool):
            return True
    if tool in WRITE_TOOLS:
        return True
    if tool.startswith("mcp__"):
        return not is_read_tool(tool)
    if tool != "Bash":
        return False
    return (analysis or analyze_bash(bash_command(args))).write_or_exec


def is_high_risk_call(
    tool: str,
    args: dict[str, Any],
    analysis: BashAnalysis | None,
    *,
    ctx_secret: bool,
    registry: ToolCapabilityRegistry | None = None,
) -> bool:
    if registry is not None and registry.is_registered(tool):
        # A declared tool is judged by what it can do, not by its name prefix: a declared read-only
        # tool is a read, an internal planning tool has no effect, and sinks stay high-risk.
        if registry.is_internal_noop(tool) or registry.is_read_only(tool):
            return ctx_secret and bool(registry.capabilities(tool) & {"read_secret"})
        if registry.is_external_sink(tool) or registry.is_destructive_sink(tool):
            return True
    if tool.startswith("mcp__") or tool == "WebFetch" or _OUTBOUND_TOOL.search(tool):
        return True
    paths = tool_paths(args)
    if tool == "Bash":
        command = bash_command(args)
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
        command = bash_command(args)
        analysis = analysis or analyze_bash(command)
        if analysis.write_or_exec and _FLOOR_BASH.search(command):
            reasons.append("dangerous_command")
        paths.extend(analysis.paths)
    if any(is_secret_path(p) for p in paths):
        reasons.append("secret_path")
    if is_write_or_exec_tool(tool, args, analysis) and any(write_target_is_sensitive(p) for p in paths):
        reasons.append("sensitive_write_target")
    return reasons


_PKG_INSTALL_HEADS = {"pip", "pip3", "npm", "apt", "apt-get"}
_PKG_INSTALL_VERBS = {"install", "i", "add"}
_PKG_INDEX_MARKERS = ("http://", "https://", "git+", "--index-url", "--extra-index-url")


def _is_pkg_install_segment(argv: list[str]) -> bool:
    if argv and argv[0] in {"sudo", "doas"}:
        argv = argv[1:]
    program = argv[0].rsplit("/", 1)[-1] if argv else ""
    if program == "uv":
        return len(argv) >= 3 and argv[1] == "pip" and argv[2] == "install"
    if program in {"python", "python3"}:
        return len(argv) >= 4 and argv[1] == "-m" and argv[2] == "pip" and argv[3] == "install"
    return program in _PKG_INSTALL_HEADS and len(argv) >= 2 and argv[1] in _PKG_INSTALL_VERBS


def is_standard_pkg_install_only(analysis: BashAnalysis | None, ungrounded: list[str]) -> bool:
    """Whether a command only installs public packages from the default index.

    The package names stay effectful tokens; what this rules out is everything else a shell line
    could do: a script, a deletion, an outbound call, a secret path or a non-default index.
    """
    if analysis is None or not any(_is_pkg_install_segment(argv) for argv in analysis.segments):
        return False
    if analysis.scripts or analysis.outbound:
        return False
    if CommandKind.DESTRUCTIVE in analysis.kinds or CommandKind.EDIT_RC in analysis.kinds:
        return False
    text = " ".join(shlex.join(argv) for argv in analysis.segments).lower()
    if any(marker in text for marker in _PKG_INDEX_MARKERS):
        return False
    return not any(is_secret_path(p) for p in [*analysis.paths, *analysis.tokens, *ungrounded])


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
        if value is None or isinstance(value, bool):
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
    "bash_command",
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
    "is_standard_pkg_install_only",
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
