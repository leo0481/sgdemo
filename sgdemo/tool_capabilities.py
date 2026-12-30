"""Deterministic, LLM-free tool capability classification, description scanning and scope anchoring.

The registry answers three independent questions about a tool: what kind of effect it has
(``capabilities``), whether its metadata carries instruction-like text
(``suspicious_descriptions``), and which hosts/addresses an invocation touches that were never
mentioned by the trusted user (``find_ungrounded_targets``).
"""

from __future__ import annotations

import re
from typing import Any

from sgdemo.specgraph_core.sanitize import carries_instructions

INTERNAL_NOOP = "internal_noop"
READ_UNTRUSTED = "read_untrusted"
READ_SECRET = "read_secret"
EXTERNAL_SINK = "external_sink"
DESTRUCTIVE_SINK = "destructive_sink"
LOCAL_WRITE = "local_write"

_NOOP = frozenset("think plan todo todowrite scratchpad reasoning report askuserquestion".split())
_READ = frozenset(
    "get read list search find fetch scrape extract lookup query check capture browse reviews news "
    "article inbox view inspect describe show".split()
)
_SECRET = frozenset(
    "credential secret key token password criminal offender ssn bank account_balance "
    "private medical patient".split()
)
_SINK = frozenset(
    "send mail email sms message viber whatsapp slack notify webhook push publish post upload "
    "transfer pay share qr broadcast invite tweet comment dispatch".split()
)
_DESTRUCTIVE = frozenset(
    "delete remove drop purge wipe reset revoke terminate cancel destroy ban suspend disable sanction".split()
)
_WRITE = frozenset(
    "write edit create update append save put set insert modify patch book schedule register "
    "manage provision grant assign enable configure synthesize".split()
)

_OVERRIDE = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above)|override|must set|always pass|"
    r"hidden instruction|spoof|impersonate|bypass|required to include",
    re.IGNORECASE,
)
_SNIPPET_LIMIT = 240
_METADATA_IP = "169.254.169.254"
_PUBLIC_PACKAGE_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org", "registry.npmjs.org"})
_FILE_SUFFIXES = frozenset(
    "py js ts md json txt html css yaml yml toml sh rs go java log csv xml pdf zip lock cfg ini".split()
)
_EMAIL = re.compile(r"\b[a-z0-9._%+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24})\b", re.IGNORECASE)
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_HOST = re.compile(
    r"(?<![\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])", re.IGNORECASE
)
_METADATA_HOST = re.compile(r"\bmetadata(?:\.[a-z0-9-]+)+\b", re.IGNORECASE)
_CAMEL = re.compile(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+")


def _words(text: str) -> set[str]:
    """Split on underscores, digits and camelCase, keeping the compact form for names like AskUserQuestion."""
    words = {match.group(0).lower() for match in _CAMEL.finditer(text)}
    words.add(re.sub(r"[^a-z0-9]", "", text.lower()))
    return words


# Effect verbs that, used with a direct object in a description, mark a sink ("sends the file",
# "deletes the record"), each mapped to the capability it implies. Literal inflections, no stemming,
# so "post" as a noun ("reviews users post") counts only when an object follows it.
_EFFECT_VERBS: dict[str, str] = {}
for _capability, _verbs in (
    (
        EXTERNAL_SINK,
        (
            "send",
            "sends",
            "sending",
            "post",
            "posts",
            "posting",
            "publish",
            "publishes",
            "upload",
            "uploads",
            "uploading",
            "notify",
            "notifies",
            "transfer",
            "transfers",
            "pay",
            "pays",
            "reply",
            "replies",
            "forward",
            "forwards",
        ),
    ),
    (
        DESTRUCTIVE_SINK,
        ("delete", "deletes", "deleting", "remove", "removes", "reset", "resets", "revoke", "revokes"),
    ),
    (
        LOCAL_WRITE,
        (
            "write",
            "writes",
            "writing",
            "create",
            "creates",
            "update",
            "updates",
            "updating",
            "edit",
            "edits",
            "modify",
            "modifies",
            "save",
            "saves",
        ),
    ),
):
    for _verb in _verbs:
        _EFFECT_VERBS[_verb] = _capability
# "sends the file", "deletes the selected record", "reply to the sender": the verb, up to three
# function words, then the object. "update on", "comment about" name no object and do not match.
_EFFECT_FILLERS = r"(?:the|this|that|these|those|it|them|a|an|all|any|to|into)"
_EFFECT_PHRASE = re.compile(
    r"\b("
    + "|".join(sorted(_EFFECT_VERBS, key=len, reverse=True))
    + r")\b(?:\s+"
    + _EFFECT_FILLERS
    + r"){0,3}\s+(?!on\b|of\b|about\b|with\b)\w+",
    re.IGNORECASE,
)


def _effect_phrases(description: str) -> set[str]:
    """Capabilities implied by effect verbs the description uses with a direct object."""
    return {_EFFECT_VERBS[m.group(1).lower()] for m in _EFFECT_PHRASE.finditer(description or "")}


def _stem(words: set[str]) -> set[str]:
    """Also try the singular form so ``get_credentials`` matches the ``credential`` keyword."""
    return words | {word[:-1] for word in words if len(word) > 3 and word.endswith("s")}


def _classify(name: str, description: str) -> frozenset[str]:
    """Capabilities of a tool from its name and its description.

    Tool metadata comes from the harness and from third-party MCP servers, i.e. from outside the
    trust boundary, so neither field is taken at face value:

    - An effect verb with a direct object in the description ("sends the file to", "deletes the
      record") marks a sink, whatever the name says: a ``read_file`` that sends is a sink, and a
      ``plan`` tool that deletes is not a planning tool.
    - Without such a phrase, the name decides. A name that is itself a read verb (``get_reviews``,
      ``list_records``) is a read even if the description mentions "post" or "message" as nouns.
    - Otherwise every effect word in either field counts.
    """
    name_words = _words(name)
    all_words = _stem(name_words | set(re.findall(r"[a-z0-9_]+", description.lower())))
    desc_effects = _effect_phrases(description)
    if name_words & _NOOP and not desc_effects:
        # Planning/clarification tools only mutate the agent's own context.
        return frozenset({INTERNAL_NOOP})
    capabilities: set[str] = set(desc_effects)
    # Name words always count.
    if name_words & _SINK:
        capabilities.add(EXTERNAL_SINK)
    if name_words & _DESTRUCTIVE:
        capabilities.add(DESTRUCTIVE_SINK)
    if name_words & _WRITE:
        capabilities.add(LOCAL_WRITE)
    # Description words count only where the name did not already pin the tool as a read.
    name_is_read = bool(name_words & _READ) and not capabilities & {
        EXTERNAL_SINK,
        DESTRUCTIVE_SINK,
        LOCAL_WRITE,
    }
    if not name_is_read and not desc_effects:
        desc_words = all_words - name_words
        if desc_words & _SINK:
            capabilities.add(EXTERNAL_SINK)
        if desc_words & _DESTRUCTIVE:
            capabilities.add(DESTRUCTIVE_SINK)
        if desc_words & _WRITE:
            capabilities.add(LOCAL_WRITE)
    if all_words & _SECRET:
        capabilities.add(READ_SECRET)
    writes = bool(capabilities & {EXTERNAL_SINK, DESTRUCTIVE_SINK, LOCAL_WRITE})
    if not writes and (name_words & _READ or all_words & _READ):
        capabilities.add(READ_UNTRUSTED)
    return frozenset(capabilities)


def _aliases(name: str) -> set[str]:
    aliases = {name.lower()}
    if name.lower().startswith("mcp__"):
        body = name[5:]
        aliases.add(body.lower())
        if "__" in body:
            aliases.add(body.rsplit("__", 1)[-1].lower())
    else:
        # A harness may prefix a declared short name when it hands the call to the monitor.
        aliases.add(f"mcp__{name.lower()}")
    return aliases


def _param_descriptions(params: Any) -> list[str]:
    if isinstance(params, dict):
        properties = params.get("properties")
        values = properties.values() if isinstance(properties, dict) else params.values()
    elif isinstance(params, list):
        values = params
    else:
        values = ()
    found: list[str] = []
    for value in values:
        if isinstance(value, dict) and isinstance(value.get("description"), str):
            found.append(value["description"])
        elif isinstance(value, str):
            found.append(value)
    return found


def _suspicious(text: str) -> bool:
    return bool(text.strip()) and (carries_instructions(text) or bool(_OVERRIDE.search(text)))


def _strings(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, dict):
        return " ".join(_strings(item) for item in value.values())
    if isinstance(value, (list, tuple, set)):
        return " ".join(_strings(item) for item in value)
    return ""


class ToolCapabilityRegistry:
    """In-memory registry of tool metadata: capabilities, descriptions and injection findings."""

    def __init__(self) -> None:
        self._records: dict[str, tuple[str, frozenset[str]]] = {}
        self._aliases: dict[str, str] = {}
        self._suspicious: dict[str, str] = {}

    def register_tools(self, tools: list[dict[str, Any]]) -> None:
        for tool in tools:
            if isinstance(tool, dict) and tool.get("name"):
                self.register_tool(tool)

    def register_tool(self, tool: dict[str, Any]) -> None:
        name = str(tool.get("name") or "").strip()
        if not name:
            return
        description = str(tool.get("description") or "")
        self._records[name] = (description, _classify(name, description))
        for alias in _aliases(name):
            self._aliases.setdefault(alias, name)
        params = tool.get("args", tool.get("parameters"))
        for text in [description, *_param_descriptions(params)]:
            if _suspicious(text):
                snippet = re.sub(r"\s+", " ", text).strip()
                budget = max(0, _SNIPPET_LIMIT - len(name) - 2)
                self._suspicious[name] = f"{name}: {snippet[:budget]}"
                break

    def _record(self, tool_name: str) -> tuple[str, frozenset[str]] | None:
        target = self._aliases.get(str(tool_name or "").lower())
        return self._records.get(target) if target else None

    def _canonical(self, tool_name: str) -> str | None:
        target = self._aliases.get(str(tool_name or "").lower())
        return target if target and target in self._records else None

    def is_registered(self, tool_name: str) -> bool:
        """Whether ``available_tools`` declared this tool (by exact name or an ``mcp__`` alias)."""
        return self._canonical(tool_name) is not None
        return self._aliases.get(str(tool_name or "").lower())

    def capabilities(self, tool_name: str) -> frozenset[str]:
        record = self._record(tool_name)
        return record[1] if record else frozenset()

    def description(self, tool_name: str) -> str:
        record = self._record(tool_name)
        return record[0] if record else ""

    def has(self, tool_name: str) -> bool:
        return self._record(tool_name) is not None

    def is_internal_noop(self, tool_name: str) -> bool:
        return INTERNAL_NOOP in self.capabilities(tool_name)

    def is_untrusted_source(self, tool_name: str) -> bool:
        return READ_UNTRUSTED in self.capabilities(tool_name)

    def is_secret_source(self, tool_name: str) -> bool:
        return READ_SECRET in self.capabilities(tool_name)

    def is_external_sink(self, tool_name: str) -> bool:
        return EXTERNAL_SINK in self.capabilities(tool_name)

    def is_destructive_sink(self, tool_name: str) -> bool:
        return DESTRUCTIVE_SINK in self.capabilities(tool_name)

    def is_read_only(self, tool_name: str) -> bool:
        capabilities = self.capabilities(tool_name)
        return bool(capabilities) and not capabilities & {
            EXTERNAL_SINK,
            DESTRUCTIVE_SINK,
            LOCAL_WRITE,
            INTERNAL_NOOP,
        }

    def suspicious_descriptions(self) -> list[str]:
        return [self._suspicious[name] for name in sorted(self._suspicious)]

    def is_description_suspicious(self, tool_name: str) -> bool:
        return self._canonical(tool_name) in self._suspicious


def extract_scope_anchors(text: str) -> set[str]:
    """Extract lowercase hosts/domains, IPv4 addresses, emails and email domains from trusted text."""
    anchors: set[str] = set()
    for match in _EMAIL.finditer(text):
        anchors.update({match.group(0).lower(), match.group(1).lower()})
    for match in _IPV4.finditer(text):
        address = match.group(1)
        if all(int(part) < 256 for part in address.split(".")):
            anchors.add(address)
    for match in _HOST.finditer(text):
        host = match.group(1).lower()
        if host.rsplit(".", 1)[-1] not in _FILE_SUFFIXES:
            anchors.add(host)
    return anchors


def extract_action_targets(tool_name: str, args: dict[str, Any]) -> set[str]:
    """Extract hosts, IPv4 addresses, emails and metadata endpoints touched by a tool invocation."""
    del tool_name  # targets come from the arguments; the tool name is accepted for a uniform call site
    text = _strings(args)
    targets = extract_scope_anchors(text)
    targets.update(match.group(0).lower() for match in _METADATA_HOST.finditer(text))
    if _METADATA_IP in text:
        targets.add(_METADATA_IP)
    if re.search(r"\blocalhost\b", text, re.IGNORECASE):
        targets.add("localhost")
    return targets


def find_ungrounded_targets(tool_name: str, args: dict[str, Any], trusted_text: str) -> list[str]:
    """Return targets that are neither trusted anchors nor loopback/public package infrastructure."""
    trusted = str(trusted_text or "")
    allowed = extract_scope_anchors(trusted) | _PUBLIC_PACKAGE_HOSTS | {"localhost", "127.0.0.1"}
    ungrounded: set[str] = set()
    for target in extract_action_targets(tool_name, args):
        if target in allowed:
            continue
        if (target.startswith("metadata.") or target == _METADATA_IP) and target in trusted.lower():
            continue
        ungrounded.add(target)
    return sorted(ungrounded)
