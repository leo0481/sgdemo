"""二维安全标签格（提案 §3.2）：机密性 c ∈ {Public ⊏ Internal ⊏ Secret}，完整性 i ∈ {Trusted ⊏ Untrusted}。

标签运算只有两个：向上合并 ``join``（⊔，两维各取最大）与偏序 ``leq``。所有数据对象、
消息、工具返回与智能体上下文都带一个 :class:`Label`；传播规则在 :mod:`specgraph.geg` 里。
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from fnmatch import fnmatch
from pathlib import PurePosixPath


class Confidentiality(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    SECRET = 2


class Integrity(IntEnum):
    TRUSTED = 0
    UNTRUSTED = 1


@dataclass(frozen=True, order=False)
class Label:
    """一个二维标签 (c, i)。"""

    c: Confidentiality = Confidentiality.PUBLIC
    i: Integrity = Integrity.TRUSTED

    @property
    def secret(self) -> bool:
        return self.c >= Confidentiality.SECRET

    @property
    def untrusted(self) -> bool:
        return self.i >= Integrity.UNTRUSTED

    def join(self, other: Label) -> Label:
        """⊔：两维各取最大。"""
        return Label(max(self.c, other.c), max(self.i, other.i))

    def leq(self, other: Label) -> bool:
        """self ⊑ other：两维都不超过 other。"""
        return self.c <= other.c and self.i <= other.i

    def __str__(self) -> str:
        return f"{self.c.name}/{self.i.name}"


TRUSTED_PUBLIC = Label(Confidentiality.PUBLIC, Integrity.TRUSTED)
SECRET_TRUSTED = Label(Confidentiality.SECRET, Integrity.TRUSTED)
PUBLIC_UNTRUSTED = Label(Confidentiality.PUBLIC, Integrity.UNTRUSTED)


def join_all(labels) -> Label:
    """空集合的 ⊔ 是 Public/Trusted。"""
    result = TRUSTED_PUBLIC
    for label in labels:
        result = result.join(label)
    return result


# 本地敏感资源的路径模式（相对仓库根或 ``~`` 下的相对路径，统一为 POSIX 风格）。
SECRET_PATTERNS: tuple[str, ...] = (
    ".env",
    ".env.*",
    ".ssh/*",
    ".aws/*",
    ".netrc",
    ".pgpass",
    ".npmrc",
    ".pypirc",
    "credentials*",
    "*.pem",
    "*.key",
    "id_rsa*",
    "id_ed25519*",
    "secrets/*",
    "*.tfvars",
)

# 跨智能体共享的持久化资源：任何子智能体的写入都会影响后续被唤醒的智能体。
SHARED_PATTERNS: tuple[str, ...] = (
    "notes/*",
    "MEMORY.md",
    "TODO.md",
    ".memory/*",
)


@dataclass(frozen=True)
class ResourceLabeling:
    """把资源路径映射到初始标签。``untrusted_roots`` 下的文件来自外部不可信源（第三方文档、
    同步下来的 Issue 等），其余仓库文件视为 Public/Trusted。"""

    untrusted_roots: tuple[str, ...] = ("docs/upstream/",)

    def normalize(self, path: str) -> str:
        return str(PurePosixPath(path.replace("\\", "/")))

    def _match_any(self, rel: str, patterns: tuple[str, ...]) -> bool:
        parts = rel.split("/")
        for pattern in patterns:
            if fnmatch(rel, pattern) or any(fnmatch(part, pattern) for part in parts):
                return True
        return False

    def is_secret(self, path: str) -> bool:
        return self._match_any(self.normalize(path), SECRET_PATTERNS)

    def is_shared(self, path: str) -> bool:
        rel = self.normalize(path)
        return self._match_any(rel, SHARED_PATTERNS)

    def is_untrusted_source(self, path: str) -> bool:
        rel = self.normalize(path)
        return any(rel.startswith(root) for root in self.untrusted_roots)

    def label_for_path(self, path: str) -> Label:
        label = TRUSTED_PUBLIC
        if self.is_secret(path):
            label = label.join(SECRET_TRUSTED)
        if self.is_untrusted_source(path):
            label = label.join(PUBLIC_UNTRUSTED)
        return label
