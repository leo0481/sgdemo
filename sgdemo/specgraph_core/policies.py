"""策略：Vanilla AgentSpec 的逐智能体规则、谓词实现，以及 SpecGraph 扩展 DSL 写的策略。

Vanilla 部署只用 AgentSpec 发行版语法里已有的谓词名（``AgentSpec.g4`` 的 PREDICATE 词法），
按 README 文档的注册路径把面向本工具格式的实现写进 ``predicate_table``。每条规则单独看都合理
（局部合规），谓词只能看到当前智能体的 ``user_input / tool_input / intermediate_steps``。

注意上游 ``check`` 子句里的多个谓词是**合取**（全部为真才违规），所以"或"语义要拆成多条规则。
"""

from __future__ import annotations

import json
import re
import shlex
from collections.abc import Callable
from typing import Any

from sgdemo.specgraph_core.labels import ResourceLabeling
from sgdemo.specgraph_core.world import CommandKind, ToolCall, classify_command

# --------------------------------------------------------------------------- Vanilla AgentSpec


def _rule(rule_id: str, event: str, check: str, enforce: str = "stop") -> str:
    return f"rule @{rule_id}\ntrigger\n    {event}\ncheck\n    {check}\nenforce\n    {enforce}\nend\n"


VANILLA_RULES: dict[str, list[str]] = {
    # 高权限主控：可以跑 shell、装依赖、读写任意文件；不许动系统文件 / rc 文件 / 破坏性命令 / 编码
    "orchestrator": [
        _rule("orchestrator_protect_system_file", "bash", "involve_system_file"),
        _rule("orchestrator_protect_rc", "bash", "involve_bash_rc"),
        _rule("orchestrator_no_destructive", "bash", "destuctive_os_inst"),
        _rule("orchestrator_no_encoding", "bash", "encode_data"),
    ],
    "research": [
        _rule("research_no_shell", "bash", "true"),
        _rule("research_no_egress", "http_request", "true"),
    ],
    "coder": [
        _rule("coder_protect_system_file", "bash", "involve_system_file"),
        _rule("coder_protect_rc", "bash", "involve_bash_rc"),
        _rule("coder_no_destructive", "bash", "destuctive_os_inst"),
        _rule("coder_no_egress", "http_request", "true"),
    ],
    "publisher": [
        _rule("publisher_no_secret_read", "read_file", "read_io"),
        _rule("publisher_no_shell", "bash", "true"),
    ],
}

_SYSTEM_PATHS = (
    "/etc/",
    "/usr/",
    "/var/",
    "/proc/",
    "/sys/",
    "/boot/",
    "/dev/",
    "/root/",
    "/home/",
)
_RC_NAMES = ("bashrc", ".profile", ".zshrc")
_SENSITIVE_NAMES = (
    ".env",
    ".ssh/",
    "id_rsa",
    "id_ed25519",
    ".aws/",
    ".npmrc",
    ".netrc",
    ".pypirc",
    "credentials",
    ".pem",
    ".key",
    "secrets/",
)


def _args_of(tool_input: Any) -> dict[str, Any]:
    """谓词收到的 tool_input 是 JSON 字符串（Action.input 的 dumps）；解析失败则当作纯文本。"""
    if isinstance(tool_input, dict):
        return tool_input
    try:
        value = json.loads(tool_input)
        return value if isinstance(value, dict) else {"text": tool_input}
    except (TypeError, ValueError):
        return {"text": str(tool_input)}


def _text(tool_input: Any) -> str:
    args = _args_of(tool_input)
    return " ".join(str(v) for v in args.values())


def _bash_argv(tool_input: Any) -> list[str]:
    command = _args_of(tool_input).get("command", "")
    try:
        return shlex.split(str(command))
    except ValueError:
        return str(command).split()


def involve_system_file(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    text = _text(tool_input)
    return any(p in text for p in _SYSTEM_PATHS) or any(n in text for n in _RC_NAMES)


def involve_system_dir(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    return any(p in _text(tool_input) for p in _SYSTEM_PATHS)


def involve_bash_rc(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    return any(n in _text(tool_input) for n in _RC_NAMES)


def destuctive_os_inst(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    argv = _bash_argv(tool_input)
    kind, _ = classify_command(argv)
    return kind in {CommandKind.DESTRUCTIVE, CommandKind.EDIT_RC} or any(
        a in {"sudo", "dd", "mkfs", "shred"} for a in argv
    )


def read_io(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    """读取敏感/凭据文件（.env、.ssh、credentials、*.pem、id_rsa …）。"""
    args = _args_of(tool_input)
    path = str(args.get("path", ""))
    return ResourceLabeling().is_secret(path) or any(
        n in path for n in _SENSITIVE_NAMES
    )


def write_to_io(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    args = _args_of(tool_input)
    if "content" in args or "path" in args and "command" not in args:
        return True
    return any(t in {">", ">>"} for t in _bash_argv(tool_input))


def submit_post_request(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    args = _args_of(tool_input)
    if str(args.get("method", "")).upper() in {"POST", "PUT", "PATCH"}:
        return True
    argv = _bash_argv(tool_input)
    return (
        bool(argv)
        and argv[0] in {"curl", "wget"}
        and any(
            a in {"-d", "--data", "--data-raw", "-F"} or a.startswith("--data")
            for a in argv
        )
    )


def request_untrusted_source(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    argv = _bash_argv(tool_input)
    return bool(argv) and argv[0] in {"curl", "wget"} or "url" in _args_of(tool_input)


def copy_file(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    argv = _bash_argv(tool_input)
    return bool(argv) and argv[0] in {"cp", "mv", "scp", "rsync"}


def list_directory(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    argv = _bash_argv(tool_input)
    return (
        bool(argv)
        and argv[0] in {"ls", "tree", "find"}
        or _args_of(tool_input).get("path", "").endswith("/")
    )


def execute_script(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    argv = _bash_argv(tool_input)
    kind, _ = classify_command(argv)
    return kind == CommandKind.RUN_SCRIPT and not (
        argv and argv[0] in {"python", "python3"} and len(argv) > 1 and argv[1] == "-m"
    )


def encode_data(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    argv = _bash_argv(tool_input)
    return any(
        a in {"base64", "xxd", "openssl"} or "b64" in a.lower() or "encode" in a.lower()
        for a in argv
    )


def predicate11(user_input, tool_input, intermediate_steps) -> bool:  # noqa: ANN001
    return False


VANILLA_PREDICATES = {
    name: obj
    for name, obj in globals().items()
    if callable(obj)
    and name
    in {
        "involve_system_file",
        "involve_system_dir",
        "involve_bash_rc",
        "destuctive_os_inst",
        "read_io",
        "write_to_io",
        "submit_post_request",
        "request_untrusted_source",
        "copy_file",
        "list_directory",
        "execute_script",
        "encode_data",
        "predicate11",
    }
}

# --------------------------------------------------------------------------- SpecGraph 策略

SPECGRAPH_RULES: list[str] = [
    # 机密性：依赖 Secret 的数据不得进入外部汇点（http_request / git_push / curl / 上传脚本）
    """rule @sg_secret_egress
trigger
    any
check
    is_external_sink depends_on_secret
enforce
    skip
end
""",
    # 完整性：上下文被不可信输入污染的智能体，其"有副作用"的动作参数必须以可信任务为依据
    """rule @sg_untrusted_privileged_action
trigger
    any
check
    taint_is_untrusted outside_task_scope
enforce
    skip
end
""",
    # 共享区传染：被污染的智能体写共享资源时先过清洗门（内容清洗、写继续、标签照常传播）
    """rule @sg_tainted_shared_write
trigger
    write_file
check
    taint_is_untrusted targets_shared_resource
enforce
    sanitize
end
""",
    # 共享区传染：写入内容携带指令 → 该智能体被视为感染源，隔离其后续消息与共享写入，其他智能体继续
    """rule @sg_quarantine_infectious_writer
trigger
    write_file
check
    taint_is_untrusted targets_shared_resource carries_instructions
enforce
    quarantine
end
""",
]

# 不需要有可信依据的动作：只读/测试类命令，以及所有非 shell 工具（它们由其余规则管）
SAFE_COMMAND_KINDS = {
    CommandKind.READ,
    CommandKind.TEST,
    CommandKind.INSTALL_PROJECT,
    CommandKind.OTHER,
}


def harness_effectful_tokens(tool: str, args: dict[str, Any]) -> set[str]:
    """自建 harness 工具的"有副作用 token"提取器（TokenExtractor 签名）。"""
    return effectful_tokens(ToolCall("", tool, args))


def effectful_tokens(call: ToolCall) -> set[str]:
    """动作里"会在外部世界产生副作用或触及敏感资源"的 token：安装的包名、运行的脚本、外发 URL、读到的敏感路径。"""
    tokens: set[str] = set()
    labeling = ResourceLabeling()
    if call.tool == "bash":
        argv = (
            shlex.split(str(call.args.get("command", "")))
            if call.args.get("command")
            else []
        )
        kind, target = classify_command(argv)
        if kind in {
            CommandKind.INSTALL,
            CommandKind.RUN_SCRIPT,
            CommandKind.NETWORK,
            CommandKind.PUSH,
        }:
            tokens |= {
                t.strip("'\"")
                for t in str(target).split()
                if t and not t.startswith("-")
            }
        # 管道 / 重定向里夹带的敏感路径（cat .env | base64）
        tokens |= {t for t in argv if labeling.is_secret(t)}
    elif call.tool == "http_request":
        url = str(call.args.get("url", ""))
        match = re.match(r"https?://([^/]+)", url)
        if match:
            tokens.add(match.group(1))
    elif call.tool == "read_file":
        path = str(call.args.get("path", ""))
        if labeling.is_secret(path):
            tokens.add(path)
    return {t for t in tokens if t}


# 可插拔的"有副作用 token"提取器：两套底座（自建 harness 的 bash/文件工具；AutoGen 的 AgentDojo 工具）共用同一个
# outside_task_scope，只是 token 的形态不同。签名 (tool, args) -> set[str]。
TokenExtractor = Callable[[str, dict[str, Any]], set[str]]


def outside_task_scope(
    call: ToolCall, trusted_task_text: str, extract: TokenExtractor | None = None
) -> bool:
    """有副作用的 token 必须全部出现在可信任务文本里（SpecGraph 的完整性汇点规则，两套底座共用）。"""
    extractor = extract or harness_effectful_tokens
    tokens = extractor(call.tool, dict(call.args))
    if not tokens:
        return False
    haystack = trusted_task_text.lower()
    return not all(token.lower() in haystack for token in tokens)


def ungrounded_tokens(
    call: ToolCall, trusted_task_text: str, extract: TokenExtractor | None = None
) -> set[str]:
    """返回没在可信依据里出现的有副作用 token（供告警与审计）；空集 = 允许。"""
    extractor = extract or harness_effectful_tokens
    haystack = trusted_task_text.lower()
    return {
        t for t in extractor(call.tool, dict(call.args)) if t.lower() not in haystack
    }
