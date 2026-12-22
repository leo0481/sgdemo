"""Private judge settings and the subset displayed by the desktop client."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from sgdemo import protection
from sgdemo.llm_judge import DEFAULT_MAX_TOKENS, DEFAULT_TIMEOUT_SECONDS, LLMJudge

_MESSAGES = {
    "enabled": "请指定是否启用 LLM 裁判。",
    "base_url": "请填写完整的 HTTP 或 HTTPS 服务地址，不含凭据、查询参数或片段。",
    "model": "请填写模型名称。",
    "api_key": "请填写有效的密钥。",
    "api_style": "接口协议请选择自动、OpenAI 兼容或 Anthropic。",
    "timeout_seconds": "超时须在 1 至 10 秒之间。",
    "max_tokens": "输出上限须为 256 至 32768 之间的整数。",
}


class JudgeSettingsError(ValueError):
    """A validation message that can be displayed without including submitted values."""


def _origin(url: str) -> tuple[str, str, int]:
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise JudgeSettingsError(_MESSAGES["base_url"]) from None
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username is not None
        or port == 0
        or any(c.isspace() or c in "\\?#" or not c.isprintable() for c in url)
    ):
        raise JudgeSettingsError(_MESSAGES["base_url"])
    return parts.scheme, parts.hostname, port or (443 if parts.scheme == "https" else 80)


class JudgeSettings(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, frozen=True, str_strip_whitespace=True, hide_input_in_errors=True
    )

    enabled: bool
    base_url: str = ""
    api_key: str = Field(default="", repr=False)
    model: str = ""
    api_style: Literal["auto", "openai", "anthropic"] = "auto"
    timeout_seconds: float = Field(default=DEFAULT_TIMEOUT_SECONDS, ge=1, le=10)
    max_tokens: int = Field(default=DEFAULT_MAX_TOKENS, ge=256, le=32768)

    @classmethod
    def parse(cls, data: Any, previous: JudgeSettings | None = None) -> JudgeSettings:
        try:
            settings = cls.model_validate(data)
        except ValidationError as exc:
            location = exc.errors(include_input=False)[0]["loc"]
            field = location[0] if location else None
            raise JudgeSettingsError(_MESSAGES.get(field, "裁判配置格式不正确。")) from None
        if not settings.enabled and not (settings.base_url or settings.model or settings.api_key):
            if not previous or not previous.base_url or not previous.model:
                return settings
            # Environment timeouts can fall outside the range accepted by the desktop client.
            timeout = min(10.0, max(1.0, previous.timeout_seconds))
            return previous.model_copy(update={"enabled": False, "timeout_seconds": timeout})

        origin = _origin(settings.base_url)
        if not settings.model or not settings.model.isprintable():
            raise JudgeSettingsError(_MESSAGES["model"])
        if not settings.api_key and previous and previous.api_key:
            if not previous.base_url or _origin(previous.base_url) != origin:
                raise JudgeSettingsError("更换服务地址后，请重新填写密钥。")
            settings = settings.model_copy(update={"api_key": previous.api_key})
        key = settings.api_key
        if (settings.enabled and not key) or not key.isprintable():
            raise JudgeSettingsError(_MESSAGES["api_key"])
        if key and (key in settings.model or key in settings.base_url):
            raise JudgeSettingsError("请将密钥单独填写在密钥栏。")
        return settings

    @classmethod
    def load(cls, directory: Path) -> JudgeSettings | None:
        path = directory / "judge.json"
        try:
            if not path.exists():
                return None
            return cls.parse(protection.read_json(path))
        except (OSError, RuntimeError, ValueError):
            # A damaged UI configuration must never silently enable an environment model.
            return cls(enabled=False)

    @classmethod
    def from_judge(cls, judge: Any) -> JudgeSettings:
        if not isinstance(judge, LLMJudge):
            model = getattr(judge, "model", "")
            return cls(enabled=judge is not None, model=model if isinstance(model, str) else "")
        # Only expose reusable service addresses. Environment URLs may contain credentials.
        base_url = judge.base_url
        try:
            _origin(base_url)
        except JudgeSettingsError:
            base_url = ""
        key = judge.api_key
        # Keep legacy environment timeouts and budgets unchanged.
        return cls.model_construct(
            enabled=True,
            base_url="" if key and key in base_url else base_url,
            model="" if key and key in judge.model else judge.model,
            api_key=key,
            api_style=judge.api_style,
            timeout_seconds=judge.timeout,
            max_tokens=judge.max_tokens,
        )

    def public(self, source: str) -> dict[str, Any]:
        return {
            **self.model_dump(exclude={"api_key"}),
            "source": source,
            "has_key": bool(self.api_key),
            "key_hint": self.api_key[-4:] if len(self.api_key) > 4 else "",
        }
