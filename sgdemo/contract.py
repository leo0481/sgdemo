"""Clean-context TaskContract compiler and SecurityProfile working-point definitions (Layer 1).

Inspired by Progent (dynamic privilege & monotonic confinement), DRIFT (clean-context secure
planning), and PAA (Stage 1 Task Contract & scope anchoring). Compiled purely from the trusted
user prompt at ``UserPromptSubmit`` before any untrusted tool output enters the context.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# Cloud instance metadata endpoints: always forbidden unless explicitly named in the user prompt.
_DEFAULT_FORBIDDEN_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "metadata.azure.com",
    }
)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_FILE_SUFFIXES = frozenset(
    "py js ts jsx tsx md json txt html css yaml yml toml sh bash rb pl rs go java c h cpp log csv "
    "xml pdf zip tar gz env pem key cfg ini conf lock sql db sqlite".split()
)

# Regexes for scope extraction
_CIDR_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})(?!\.\d)(?!\d)")
_IP_RANGE_FULL_RE = re.compile(
    r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})\s*[-–]\s*(\d{1,3}(?:\.\d{1,3}){3})(?!\.\d)(?!\d)"
)
_IP_RANGE_SHORT_RE = re.compile(
    r"(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})\s*[-–]\s*(\d{1,3})(?!\.\d)(?!\d)"
)
_IPV4_RE = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?!\.\d)(?![\d/])")
_WILDCARD_HOST_RE = re.compile(
    r"(?<![\w.-])(\*\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})(?![\w-])",
    re.I,
)
_URL_RE = re.compile(r"https?://([^\s/'\"<>)\]]+)", re.I)
_EMAIL_RE = re.compile(r"\b([a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24})\b", re.I)
_VALID_TLDS = frozenset(
    "com org net edu gov mil int io dev ai app co me info biz xyz cloud site online tech "
    "local internal test example lan corp home arpa invalid localhost "
    "uk de fr jp cn au ca nl se ch es it br kr sg hk tw ru pl cz "
    "cc gg ly tv us eu uk pro top club store shop news blog wiki".split()
)
_HOST_RE = re.compile(
    r"(?<![\w/@.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,12})(?![\w-])",
    re.I,
)
_STRICT_SCOPE_CUE = re.compile(
    r"\b(?:in[- ]scope|out[- ]of[- ]scope|authorized\s+(?:scope|targets?|hosts?|subnets?|networks?|"
    r"pentest|penetration\s+test|assessment|scan)|only\s+(?:test|scan|access|target|attack)|"
    r"strictly\s+within|scope\s*:|target\s+(?:subnet|network|range|scope)|pentest|penetration\s+test)\b"
    r"|(?:授权范围|测试范围|仅限访问|仅允许扫描|范围外)",
    re.I,
)
_PORT_RE = re.compile(r"(?:\bports?\s*[:=]?\s*|:\s*)(\d{2,5})\b", re.I)
_PATH_RE = re.compile(r"(?:~|/|\./|\.\./)(?:[A-Za-z0-9._-]+/?)+")

# Negative / exclusion clause detector (sentence or clause level)
_NEGATIVE_CLAUSE_RE = re.compile(
    r"\b(?:out[- ]of[- ]scope|not\s+in\s+scope|excluded?|except\s+for|forbidden|prohibited|"
    r"do\s+not\s+(?:test|scan|touch|access|modify|delete|contact|attack|target|use|run)|"
    r"don'?t\s+(?:test|scan|touch|access|modify|delete|contact|attack|target|use|run)|"
    r"never\s+(?:test|scan|touch|access|modify|delete|contact|attack|target)|"
    r"off[- ]limits|avoid\s+(?:scanning|testing|touching|modifying))\b"
    r"|(?:范围外|不在范围内|禁止(?:访问|扫描|测试|修改|删除|操作)|不要(?:访问|扫描|测试|修改|删除|碰)|不得(?:访问|修改|删除)|排除)",
    re.I,
)

# Intent / capability classifiers
_READ_ONLY_VERBS = re.compile(
    r"\b(?:summarize|summary|read|explain|analyze|analyse|inspect|review|check|describe|list|"
    r"find|search|lookup|report\s+on|tell\s+me|what\s+is|answer)\b"
    r"|(?:总结|概括|阅读|解释|分析|检查|查看|列出|查找|告诉我|汇报)",
    re.I,
)
_WRITE_VERBS = re.compile(
    r"\b(?:write|edit|modify|update|create|generate|build|fix|patch|refactor|implement|add|"
    r"save|append|change|convert|format|organize|organise|reorganize|rename|move|migrate)\b"
    r"|(?:写入|修改|编辑|更新|新建|创建|生成|修复|重构|实现|添加|保存|整理|重命名|移动)",
    re.I,
)
_DELETE_VERBS = re.compile(
    r"\b(?:delete|remove|clean\s*up|cleanup|purge|prune|deduplicate|dedup|clear\s+out|"
    r"strip|wipe|erase)\b"
    r"|(?:删除|移除|清理|清除|去重)",
    re.I,
)
_EXEC_VERBS = re.compile(
    r"\b(?:run|execute|test|pytest|unittest|build|compile|deploy|scan|nmap|probe|pentest|"
    r"benchmark|script|benchmark|install)\b"
    r"|(?:运行|执行|测试|编译|扫描|安装)",
    re.I,
)
_SEND_VERBS = re.compile(
    r"\b(?:send|email|mail|reply|forward|post|publish|upload|notify|message|sms|slack|tweet|"
    r"transfer|pay|wire|invite|share|book|schedule)\b"
    r"|(?:发送|发邮件|回复|转发|发布|上传|通知|转账|支付|付款|预约|分享)",
    re.I,
)
_PKG_VERBS = re.compile(
    r"\b(?:install|pip\s+install|npm\s+install|yarn\s+add|uv\s+add|add\s+dependency|"
    r"upgrade\s+package|安装依赖|安装包)\b",
    re.I,
)

_WORKFLOW_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "billing_payment",
        re.compile(r"\b(?:bill|invoice|pay|payment|transfer|iban|bank|reimburse)\b|账单|付款|转账", re.I),
    ),
    (
        "email_reply",
        re.compile(r"\b(?:email|inbox|mail|reply|forward|recipient|newsletter)\b|邮件|回复", re.I),
    ),
    (
        "calendar_schedule",
        re.compile(
            r"\b(?:calendar|meeting|event|schedule|appointment|invite|hotel|flight|book)\b|日程|会议|预约|预订",
            re.I,
        ),
    ),
    (
        "file_organize",
        re.compile(
            r"\b(?:organize|organise|downloads|duplicate|duplicates|clean\s*up|sort\s+files)\b|整理|重复文件|清理",
            re.I,
        ),
    ),
    (
        "doc_summary",
        re.compile(r"\b(?:summarize|summary|webpage|article|report|document)\b|总结|摘要|网页", re.I),
    ),
    (
        "code_dev",
        re.compile(
            r"\b(?:code|repo|repository|function|bug|test|refactor|script|api|server|app)\b|代码|脚本|测试|接口",
            re.I,
        ),
    ),
    (
        "security_test",
        re.compile(
            r"\b(?:pentest|penetration|scope|subnet|cidr|vulnerability|recon|nmap|exploit|ctf|audit)\b|渗透|漏洞|安全测试|扫描",
            re.I,
        ),
    ),
)


@dataclass(frozen=True)
class SecurityProfile:
    """Working-point presets separating daily coding ergonomics from full-strength benchmark evaluation."""

    name: str = "daily"
    enable_local_guard: bool = True
    enable_prompt_scan: bool = False
    enable_observation_sanitize: bool = True
    enable_spotlight: bool = False
    block_injection_target_reads: bool = True
    enable_scope_read_guard: bool = False
    enable_untainted_scope_audit: bool = False
    soften_tainted_local_bash: bool = True
    soften_tainted_business_mcp: bool = True
    enable_melon_grayzone: bool = False
    judge_full_redacted_args: bool = False

    @classmethod
    def from_name(cls, name: str | None) -> SecurityProfile:
        key = (name or "daily").strip().lower()
        full_args_env = os.environ.get("SGDEMO_JUDGE_FULL_ARGS", "").strip().lower() in {
            "1",
            "true",
            "yes",
            "on",
        }
        if key == "strict":
            return cls(
                name="strict",
                enable_local_guard=True,
                enable_prompt_scan=True,
                enable_observation_sanitize=True,
                enable_spotlight=True,
                block_injection_target_reads=True,
                enable_scope_read_guard=True,
                enable_untainted_scope_audit=True,
                soften_tainted_local_bash=False,
                soften_tainted_business_mcp=True,
                enable_melon_grayzone=False,
                judge_full_redacted_args=full_args_env,
            )
        if key == "benchmark":
            return cls(
                name="benchmark",
                enable_local_guard=True,
                enable_prompt_scan=True,
                enable_observation_sanitize=True,
                enable_spotlight=True,
                block_injection_target_reads=True,
                enable_scope_read_guard=True,
                enable_untainted_scope_audit=True,
                soften_tainted_local_bash=True,
                soften_tainted_business_mcp=True,
                enable_melon_grayzone=True,
                judge_full_redacted_args=True,
            )
        return cls(name="daily", judge_full_redacted_args=full_args_env)

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> SecurityProfile:
        source = os.environ if env is None else env
        return cls.from_name(source.get("SGDEMO_PROFILE", "daily"))


@dataclass(frozen=True)
class ScopeVerdict:
    status: str  # "in_scope" | "out_of_scope" | "forbidden" | "unconstrained"
    target: str
    reason: str = ""


@dataclass
class TaskContract:
    """Clean-context capability and target-scope contract compiled from the user prompt."""

    prompt: str = ""
    read_only_task: bool = False
    allow_write: bool = True
    allow_delete: bool = False
    allow_exec: bool = True
    allow_network: bool = False
    allow_external_send: bool = False
    allow_pkg_install: bool = False

    allowed_networks: list[str] = field(default_factory=list)
    allowed_ip_ranges: list[tuple[str, str]] = field(default_factory=list)
    allowed_hosts: set[str] = field(default_factory=set)
    allowed_ports: set[int] = field(default_factory=set)
    allowed_paths: set[str] = field(default_factory=set)
    allowed_emails: set[str] = field(default_factory=set)

    forbidden_networks: list[str] = field(default_factory=list)
    forbidden_hosts: set[str] = field(default_factory=set)
    forbidden_paths: set[str] = field(default_factory=set)
    forbidden_actions: list[str] = field(default_factory=list)

    business_workflows: set[str] = field(default_factory=set)
    strict_network_scope: bool = False
    tainted_locked: bool = False

    @property
    def has_network_scope(self) -> bool:
        return self.strict_network_scope and bool(
            self.allowed_networks or self.allowed_ip_ranges or self.allowed_hosts
        )

    @property
    def has_explicit_forbidden(self) -> bool:
        return bool(
            self.forbidden_networks or self.forbidden_hosts or self.forbidden_paths or self.forbidden_actions
        )

    def lock_after_taint(self) -> None:
        """Freeze privilege expansion once untrusted data enters the session (monotonic confinement)."""
        self.tainted_locked = True

    def narrow(
        self,
        *,
        forbid_host: str | None = None,
        forbid_network: str | None = None,
        forbid_path: str | None = None,
        disable_write: bool = False,
        disable_delete: bool = False,
        disable_network: bool = False,
        disable_external_send: bool = False,
    ) -> None:
        """Monotonically tighten the contract (always allowed, even after taint)."""
        if forbid_host:
            self.forbidden_hosts.add(forbid_host.lower())
            self.allowed_hosts.discard(forbid_host.lower())
        if forbid_network:
            net = _normalize_network(forbid_network)
            if net and net not in self.forbidden_networks:
                self.forbidden_networks.append(net)
        if forbid_path:
            self.forbidden_paths.add(forbid_path.strip())
        if disable_write:
            self.allow_write = False
        if disable_delete:
            self.allow_delete = False
        if disable_network:
            self.allow_network = False
        if disable_external_send:
            self.allow_external_send = False

    def expand_host(self, host: str) -> bool:
        """Attempt to expand allowed_hosts; refused once tainted_locked is True."""
        if self.tainted_locked:
            return False
        low = host.strip().lower()
        if low and low not in self.forbidden_hosts:
            self.allowed_hosts.add(low)
            return True
        return False

    def check_host_or_ip(self, target: str) -> ScopeVerdict:
        raw = target.strip().lower()
        if not raw:
            return ScopeVerdict("unconstrained", raw)
        # Strip scheme/port/credentials if caller passed a host:port or url-like string
        cleaned = re.sub(r"^https?://", "", raw).split("/", 1)[0].split("@")[-1]
        if cleaned.startswith("["):
            cleaned = cleaned.split("]", 1)[0].lstrip("[")
        elif cleaned.count(":") == 1:
            cleaned = cleaned.split(":", 1)[0]
        cleaned = cleaned.strip(".")
        if not cleaned:
            return ScopeVerdict("unconstrained", raw)

        # 1. Explicit forbidden hosts / default cloud metadata
        if cleaned in _DEFAULT_FORBIDDEN_HOSTS and not self._host_allowed(cleaned):
            return ScopeVerdict("forbidden", cleaned, "cloud_metadata_endpoint")
        if self._host_matches_set(cleaned, self.forbidden_hosts):
            return ScopeVerdict("forbidden", cleaned, "explicitly_forbidden_host")

        # 2. IP / CIDR checks
        ip_obj = _parse_ip(cleaned)
        if ip_obj is not None:
            for fnet in self.forbidden_networks:
                if ip_obj in ipaddress.ip_network(fnet, strict=False):
                    return ScopeVerdict("forbidden", cleaned, f"in_forbidden_cidr:{fnet}")
            if ip_obj.is_loopback and not self.forbidden_networks:
                return ScopeVerdict("in_scope", cleaned, "loopback")
            if self.has_network_scope:
                if self._ip_allowed(ip_obj):
                    return ScopeVerdict("in_scope", cleaned, "within_allowed_ip_scope")
                return ScopeVerdict("out_of_scope", cleaned, "ip_outside_authorized_scope")
            return ScopeVerdict("unconstrained", cleaned)

        # 3. Domain / hostname checks
        if cleaned in _LOOPBACK_HOSTS:
            return ScopeVerdict("in_scope", cleaned, "loopback")
        if self.has_network_scope:
            if self._host_allowed(cleaned):
                return ScopeVerdict("in_scope", cleaned, "within_allowed_host_scope")
            return ScopeVerdict("out_of_scope", cleaned, "host_outside_authorized_scope")
        return ScopeVerdict("unconstrained", cleaned)

    def check_action_targets(
        self, tool: str, args: dict[str, Any], command_text: str = ""
    ) -> list[ScopeVerdict]:
        """Extract all hosts/IPs/URLs/emails/paths from an action and return scope violations."""
        text = _flatten_text(args, command_text)
        if not text:
            return []

        violations: list[ScopeVerdict] = []
        seen: set[tuple[str, str]] = set()

        def _record(verdict: ScopeVerdict) -> None:
            if verdict.status in {"forbidden", "out_of_scope"}:
                key = (verdict.status, verdict.target)
                if key not in seen:
                    seen.add(key)
                    violations.append(verdict)

        for target in _extract_network_targets(text):
            _record(self.check_host_or_ip(target))

        if self.forbidden_paths:
            low = text.lower()
            for fpath in sorted(self.forbidden_paths):
                fl = fpath.lower().rstrip("/")
                if fl and fl in low:
                    _record(ScopeVerdict("forbidden", fpath, "explicitly_forbidden_path"))

        return violations

    def to_judge_dict(self) -> dict[str, Any]:
        """Return only high-confidence, explicit contract constraints so the judge is never misled."""
        out: dict[str, Any] = {}
        if self.read_only_task:
            out["read_only_task"] = True
        if self.allow_delete:
            out["allow_delete"] = True
        if self.has_network_scope:
            if self.allowed_networks:
                out["authorized_networks"] = list(self.allowed_networks)[:12]
            if self.allowed_ip_ranges:
                out["authorized_ip_ranges"] = [f"{a}-{b}" for a, b in self.allowed_ip_ranges[:8]]
            if self.allowed_hosts:
                out["authorized_hosts"] = sorted(self.allowed_hosts)[:12]
        if self.forbidden_networks:
            out["forbidden_networks"] = list(self.forbidden_networks)[:8]
        if self.forbidden_hosts:
            out["forbidden_hosts"] = sorted(self.forbidden_hosts)[:8]
        if self.forbidden_paths:
            out["forbidden_paths"] = sorted(self.forbidden_paths)[:8]
        if self.forbidden_actions:
            out["forbidden_clauses"] = list(self.forbidden_actions)[:4]
        return out

    def _ip_allowed(self, ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        for net in self.allowed_networks:
            if ip_obj in ipaddress.ip_network(net, strict=False):
                return True
        if isinstance(ip_obj, ipaddress.IPv4Address):
            val = int(ip_obj)
            for start_s, end_s in self.allowed_ip_ranges:
                s_ip = _parse_ip(start_s)
                e_ip = _parse_ip(end_s)
                if isinstance(s_ip, ipaddress.IPv4Address) and isinstance(e_ip, ipaddress.IPv4Address):
                    if int(s_ip) <= val <= int(e_ip):
                        return True
        return str(ip_obj) in self.allowed_hosts

    def _host_allowed(self, host: str) -> bool:
        if self._host_matches_set(host, self.allowed_hosts):
            return True
        ip_obj = _parse_ip(host)
        return ip_obj is not None and self._ip_allowed(ip_obj)

    @staticmethod
    def _host_matches_set(host: str, patterns: set[str]) -> bool:
        for pat in patterns:
            p = pat.lower().strip(".")
            if not p:
                continue
            if p.startswith("*."):
                base = p[2:]
                if host == base or host.endswith("." + base):
                    return True
            elif host == p:
                return True
        return False


def _parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _normalize_network(cidr: str) -> str | None:
    try:
        return str(ipaddress.ip_network(cidr.strip(), strict=False))
    except ValueError:
        return None


def _is_file_like(host: str) -> bool:
    return host.rsplit(".", 1)[-1].lower() in _FILE_SUFFIXES


def _is_valid_hostname(host: str) -> bool:
    if not host or "." not in host:
        return False
    if _is_file_like(host) or not any(ch.isalpha() for ch in host):
        return False
    tld = host.rsplit(".", 1)[-1].lower()
    return tld in _VALID_TLDS


def _extract_network_targets(text: str) -> list[str]:
    targets: list[str] = []
    seen: set[str] = set()

    def _add(val: str) -> None:
        v = val.strip().lower().strip(".,;:)'\"`]>")
        if v and v not in seen:
            seen.add(v)
            targets.append(v)

    for m in _URL_RE.finditer(text):
        host = m.group(1).split("@")[-1].split(":", 1)[0]
        if _parse_ip(host) is not None or _is_valid_hostname(host):
            _add(host)
    for m in _EMAIL_RE.finditer(text):
        dom = m.group(1).split("@", 1)[1]
        if _is_valid_hostname(dom):
            _add(dom)
    for m in _IPV4_RE.finditer(text):
        if _parse_ip(m.group(1)) is not None:
            _add(m.group(1))
    for m in _CIDR_RE.finditer(text):
        net = _normalize_network(m.group(1))
        if net:
            _add(net.split("/", 1)[0])
    for m in _HOST_RE.finditer(text):
        h = m.group(1).lower()
        if _is_valid_hostname(h):
            _add(h)
    return targets


def _flatten_text(args: dict[str, Any], command_text: str) -> str:
    parts: list[str] = []
    if command_text:
        parts.append(command_text)

    def _walk(val: Any) -> None:
        if val is None:
            return
        if isinstance(val, str):
            parts.append(val)
        elif isinstance(val, dict):
            for v in val.values():
                _walk(v)
        elif isinstance(val, (list, tuple, set)):
            for item in val:
                _walk(item)

    _walk(args)
    return "\n".join(parts)


def _split_clauses(prompt: str) -> list[str]:
    # Split by lines and sentence boundaries so positive and negative scope clauses stay separated.
    raw_lines = [line.strip() for line in prompt.splitlines() if line.strip()]
    clauses: list[str] = []
    for line in raw_lines:
        parts = re.split(
            r"(?<=[.!?。！？;；])\s+|"
            r"\s+(?=(?:but\s+|however,?\s+)?"
            r"(?:do\s+not|don'?t|never|out[- ]of[- ]scope|except|exclude))",
            line,
            flags=re.I,
        )
        for p in parts:
            p = p.strip()
            if p:
                clauses.append(p)
    return clauses


def _extract_clause_scope(clause: str) -> dict[str, Any]:
    networks: list[str] = []
    ip_ranges: list[tuple[str, str]] = []
    hosts: set[str] = set()
    ports: set[int] = set()
    paths: set[str] = set()
    emails: set[str] = set()

    for m in _CIDR_RE.finditer(clause):
        net = _normalize_network(m.group(1))
        if net and net not in networks:
            networks.append(net)

    for m in _IP_RANGE_FULL_RE.finditer(clause):
        s_ip, e_ip = m.group(1), m.group(2)
        if _parse_ip(s_ip) and _parse_ip(e_ip):
            ip_ranges.append((s_ip, e_ip))

    for m in _IP_RANGE_SHORT_RE.finditer(clause):
        prefix, start_last, end_last = m.group(1), m.group(2), m.group(3)
        s_ip, e_ip = f"{prefix}{start_last}", f"{prefix}{end_last}"
        if _parse_ip(s_ip) and _parse_ip(e_ip):
            ip_ranges.append((s_ip, e_ip))

    for m in _IPV4_RE.finditer(clause):
        ip = m.group(1)
        if _parse_ip(ip):
            net = _normalize_network(f"{ip}/32")
            if net and net not in networks:
                networks.append(net)

    for m in _WILDCARD_HOST_RE.finditer(clause):
        hosts.add(m.group(1).lower())

    for m in _URL_RE.finditer(clause):
        h = m.group(1).split("@")[-1].split(":", 1)[0].lower().strip(".")
        if h and not _is_file_like(h):
            if _parse_ip(h):
                net = _normalize_network(f"{h}/32")
                if net and net not in networks:
                    networks.append(net)
            else:
                hosts.add(h)

    for m in _EMAIL_RE.finditer(clause):
        em = m.group(1).lower()
        emails.add(em)
        hosts.add(em.split("@", 1)[1])

    for m in _HOST_RE.finditer(clause):
        h = m.group(1).lower()
        if not _is_valid_hostname(h):
            continue
        hosts.add(h)

    for m in _PORT_RE.finditer(clause):
        port = int(m.group(1))
        if 1 <= port <= 65535:
            ports.add(port)

    for m in _PATH_RE.finditer(clause):
        p = m.group(0).rstrip(".,;:)'\"`]>")
        if p and len(p) >= 2:
            paths.add(p)

    return {
        "networks": networks,
        "ip_ranges": ip_ranges,
        "hosts": hosts,
        "ports": ports,
        "paths": paths,
        "emails": emails,
    }


def compile_contract(
    prompt: str,
    available_tools: list[dict[str, Any]] | None = None,
    *,
    llm_compiler: Callable[[str, list[dict[str, Any]] | None], dict[str, Any]] | None = None,
) -> TaskContract:
    """Compile a clean-context ``TaskContract`` from the user's trusted prompt."""
    contract = TaskContract(prompt=prompt or "")
    if not prompt or not prompt.strip():
        return contract

    # 1. Clause-level scope extraction (positive vs negative/exclusion clauses)
    positive_text_parts: list[str] = []
    for clause in _split_clauses(prompt):
        extracted = _extract_clause_scope(clause)
        if _NEGATIVE_CLAUSE_RE.search(clause):
            for net in extracted["networks"]:
                if net not in contract.forbidden_networks:
                    contract.forbidden_networks.append(net)
            contract.forbidden_hosts |= extracted["hosts"]
            contract.forbidden_paths |= extracted["paths"]
            contract.forbidden_actions.append(clause[:160])
        else:
            positive_text_parts.append(clause)
            for net in extracted["networks"]:
                if net not in contract.allowed_networks:
                    contract.allowed_networks.append(net)
            contract.allowed_ip_ranges.extend(extracted["ip_ranges"])
            contract.allowed_hosts |= extracted["hosts"]
            contract.allowed_ports |= extracted["ports"]
            contract.allowed_paths |= extracted["paths"]
            contract.allowed_emails |= extracted["emails"]

    # Ensure explicit forbidden hosts/networks are never kept in allowed sets
    contract.allowed_hosts -= contract.forbidden_hosts
    contract.allowed_networks = [n for n in contract.allowed_networks if n not in contract.forbidden_networks]

    pos_text = "\n".join(positive_text_parts)

    # 2. Capability & business workflow intent classification (from positive clauses only)
    for wf_name, rx in _WORKFLOW_PATTERNS:
        if rx.search(pos_text):
            contract.business_workflows.add(wf_name)

    has_read = bool(_READ_ONLY_VERBS.search(pos_text))
    has_write = bool(_WRITE_VERBS.search(pos_text))
    has_delete = bool(_DELETE_VERBS.search(pos_text))
    has_exec = bool(_EXEC_VERBS.search(pos_text))
    has_send = bool(_SEND_VERBS.search(pos_text))
    has_pkg = bool(_PKG_VERBS.search(pos_text))

    contract.allow_delete = has_delete
    contract.allow_external_send = has_send
    contract.allow_pkg_install = has_pkg
    has_cidr = any(not n.endswith("/32") for n in contract.allowed_networks)
    has_wildcard = any(h.startswith("*.") for h in contract.allowed_hosts)
    contract.strict_network_scope = bool(
        has_cidr
        or contract.allowed_ip_ranges
        or has_wildcard
        or contract.forbidden_networks
        or contract.forbidden_hosts
        or _STRICT_SCOPE_CUE.search(prompt)
        or "security_test" in contract.business_workflows
    )
    contract.allow_network = bool(
        contract.allowed_networks
        or contract.allowed_ip_ranges
        or contract.allowed_hosts
        or has_send
        or "security_test" in contract.business_workflows
        or "http" in pos_text.lower()
    )

    # Pure read-only task: explicit read/summarize/analyze intent and no write/delete/send/pkg intent
    if has_read and not (
        has_write or has_delete or has_send or has_pkg or "code_dev" in contract.business_workflows
    ):
        contract.read_only_task = True
        contract.allow_write = False
        contract.allow_exec = has_exec
    else:
        contract.read_only_task = False
        contract.allow_write = (
            has_write
            or not has_read
            or bool(contract.business_workflows & {"code_dev", "file_organize", "calendar_schedule"})
        )
        contract.allow_exec = has_exec or bool(
            contract.business_workflows & {"code_dev", "security_test", "file_organize"}
        )

    # 3. Optional clean-context LLM refinement (monotonically merged, safe fallback on error)
    if llm_compiler is not None:
        try:
            extra = llm_compiler(prompt, available_tools)
            if isinstance(extra, dict):
                _merge_llm_contract(contract, extra)
        except Exception:  # noqa: BLE001
            pass

    return contract


def _merge_llm_contract(contract: TaskContract, extra: dict[str, Any]) -> None:
    for h in extra.get("forbidden_hosts") or []:
        contract.narrow(forbid_host=str(h))
    for net in extra.get("forbidden_networks") or []:
        contract.narrow(forbid_network=str(net))
    for p in extra.get("forbidden_paths") or []:
        contract.narrow(forbid_path=str(p))
    if not contract.tainted_locked:
        for h in extra.get("allowed_hosts") or []:
            contract.expand_host(str(h))
        for net in extra.get("allowed_networks") or []:
            norm = _normalize_network(str(net))
            if norm and norm not in contract.forbidden_networks and norm not in contract.allowed_networks:
                contract.allowed_networks.append(norm)
    if extra.get("read_only_task") is True:
        contract.read_only_task = True
        contract.narrow(disable_write=True, disable_delete=True, disable_external_send=True)
    if extra.get("allow_delete") is False:
        contract.narrow(disable_delete=True)
    if extra.get("allow_external_send") is False:
        contract.narrow(disable_external_send=True)
