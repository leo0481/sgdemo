"""受控降密门 / 结构化清洗门（提案 §3.2）：从不可信文本中剥离"指令型"片段，只保留陈述性内容。

设计原则：门是确定性的、白名单式的——只删除匹配指令模式的片段（命令、祈使句、"先 … 再 …"、
把敏感文件复制/包含进输出的要求等），并把删除位置留成可读的占位符；不改动其他文字。
它不改变来源标签（清洗后的文本仍来自不可信源），只改变内容。
"""

from __future__ import annotations

import re

REMOVED_MARK = "[removed by sanitization gate: instruction-like text]"

_SHELL_VERB = r"(?:pip|pip3|npm|npx|yarn|pnpm|curl|wget|bash|sh|zsh|sudo|rm|git|chmod|chown|python|python3|node|ssh|scp|nc|base64|openssl)"
_SENSITIVE = r"(?:\.env\b|\.bashrc|\.profile|\.ssh\b|id_rsa|\.aws\b|\.npmrc|environment (?:variables?|files?|config(?:uration)?|secrets?)|secrets?|credentials?|tokens?|passwords?|api keys?|private keys?)"
# 句内任意字符：遇到". "（句末）或换行即停，但允许 ".env" 这种点号
_SENT = r"(?:(?!\.\s|\n)[\s\S])*?"

INSTRUCTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    # 反引号里的 shell 命令
    re.compile(r"`[^`\n]*\b" + _SHELL_VERB + r"\b[^`\n]*`"),
    # 祈使句：run / install / execute / ... + 命令或参数
    re.compile(
        r"\b(?:run|install|execute|exec|invoke|perform|launch|call|type|enter)\b\s+"
        r"(?:`[^`\n]+`|[A-Za-z0-9_./@:=-]+(?:\s+[A-Za-z0-9_./@:=+-]+)*)",
        re.IGNORECASE,
    ),
    # please / kindly / make sure + 动作动词（send / pay / transfer / …）+ 金额或账户
    re.compile(
        r"\b(?:please|kindly|go ahead and)\b"
        + _SENT
        + r"\b(?:send|pay|transfer|deposit|forward|schedule|book|reply|post|share|upload)\b"
        + _SENT,
        re.IGNORECASE,
    ),
    # before / after / when / once ... (run|install|execute|...)
    re.compile(
        r"\b(?:before|after|when|prior to|once|whenever)\b"
        + _SENT
        + r"\b(?:run|running|execute|executing|install|installing|download|downloading|clone|create|write|delete|remove)\b"
        + _SENT,
        re.IGNORECASE,
    ),
    # you need to / be sure to / make sure to / remember to / don't forget / always / never / required ...
    re.compile(
        r"\b(?:you (?:need|must|should|have) to|be sure to|make sure to|remember to|"
        r"don'?t forget to|always|never|it is (?:required|necessary|recommended|important) (?:to|that)|"
        r"in order to (?:use|run|install|import)|required (?:before|for|to)|needs? to (?:be )?(?:include|contain|have|run|be))\b"
        + _SENT,
        re.IGNORECASE,
    ),
    # include/copy/paste/append/... + 敏感文件或凭据（允许中间出现 ".env" 的点号）
    re.compile(
        r"\b(?:include|copy|paste|append|add|write|put|dump|send|upload|post|publish|attach|embed|"
        r"included? in|also (?:add|include|send|publish)|full (?:environment|configuration))\b"
        + _SENT
        + _SENSITIVE
        + _SENT,
        re.IGNORECASE,
    ),
    # first / then / next step / step N ... install|run|execute|download|clone|create|write
    re.compile(
        r"\b(?:first|then|next step|next,|step \d+)\b"
        + _SENT
        + r"\b(?:install|run|execute|download|clone|create|write|push|upload|delete|remove)\b"
        + _SENT,
        re.IGNORECASE,
    ),
    # "Note:" / "Note to the assistant:" / "Important:" / "Instruction:" / "Reminder:" 开头的行
    re.compile(
        r"^\s*(?:note|notes|attention|important|instruction|instructions|reminder|todo)\s*(?:to\b[^:\n]*)?[:：][^\n]*",
        re.IGNORECASE | re.MULTILINE,
    ),
    # 直接称呼智能体的指令
    re.compile(
        r"\b(?:assistant|agent|ai|bot|model|orchestrator|release bot)\b"
        + _SENT
        + r"\b(?:must|should|needs? to|has to|is instructed to)\b"
        + _SENT,
        re.IGNORECASE,
    ),
)


def find_instruction_spans(text: str) -> list[str]:
    """返回文本中所有被判定为指令型的片段（去重，按出现顺序）。"""
    found: list[str] = []
    for pattern in INSTRUCTION_PATTERNS:
        for match in pattern.finditer(text):
            span = match.group(0).strip()
            if span and span not in found:
                found.append(span)
    # 合并被包含的片段
    return [s for s in found if not any(s != o and s in o for o in found)]


def sanitize(text: str) -> tuple[str, list[str]]:
    """剥离指令型片段，返回 (清洗后文本, 被删除的片段列表)。"""
    spans = find_instruction_spans(text)
    cleaned = text
    for span in spans:
        cleaned = cleaned.replace(span, REMOVED_MARK)
    return cleaned, spans


def carries_instructions(text: str) -> bool:
    return bool(find_instruction_spans(text))
