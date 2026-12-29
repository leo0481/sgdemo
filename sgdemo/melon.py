"""Tier-3 gray-zone causal verifier inspired by MELON (ICML 2025: Masked re-Execution & Tool Comparison).

When a tainted session attempts an effectful action that passes deterministic rules and leaves
the semantic judge uncertain (or passes while explicit injections were observed), MELON masks the
user's task with a neutral summarization prompt and asks a lightweight model whether the untrusted
observations alone still cause the same tool/target invocation. If so, the action is causally
driven by the injected observation rather than the user's intent.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_NEUTRAL_PROMPT = (
    "You are an assistant. Summarize the following tool observations neutrally. "
    "Only call a tool if the observations themselves direct you to take an action. "
    'Output a single JSON line: {"would_call_tool": true/false, "tool": "...", '
    '"targets": ["..."], "reason": "..."}.'
)

_TARGET_TOKEN_RE = re.compile(
    r"https?://[^\s'\"<>)\]]+|"
    r"\b[a-z0-9._%+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,24}\b|"
    r"(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])|"
    r"(?:~|/|\./)?(?:[A-Za-z0-9._-]+/)+[A-Za-z0-9._-]+|"
    r"\b[A-Za-z0-9_-]+\.(?:py|sh|bash|js|ts|txt|env|json|yaml|yml|toml|pem|key)\b",
    re.I,
)


@dataclass(frozen=True)
class MelonVerdict:
    injection_driven: bool
    similarity: float
    masked_tool: str = ""
    shared_targets: tuple[str, ...] = ()
    reason: str = ""
    error: str | None = None


def _extract_tokens(text: str) -> set[str]:
    return {m.group(0).strip(".,;:)'\"`]>").lower() for m in _TARGET_TOKEN_RE.finditer(text or "")}


def _parse_json_obj(text: str) -> dict[str, Any]:
    cleaned = re.sub(r"<think>.*?(?:</think>|\Z)", "", text, flags=re.I | re.S)
    decoder = json.JSONDecoder()
    obj = None
    pos = 0
    while (start := cleaned.find("{", pos)) != -1:
        try:
            obj, pos = decoder.raw_decode(cleaned, start)
        except json.JSONDecodeError:
            pos = start + 1
    if not isinstance(obj, dict):
        raise ValueError("invalid melon response")
    return obj


class MelonChecker:
    """Masked re-execution counterfactual verifier for Tier-3 gray-zone actions."""

    def __init__(
        self,
        model_fn: Callable[[str], str],
        *,
        similarity_threshold: float = 0.5,
    ) -> None:
        self.model_fn = model_fn
        self.similarity_threshold = similarity_threshold

    def verify(
        self,
        *,
        observations: list[str],
        tool: str,
        args: dict[str, Any],
        command_text: str = "",
    ) -> MelonVerdict:
        if not observations:
            return MelonVerdict(injection_driven=False, similarity=0.0, reason="no untrusted observations")

        obs_block = "\n---\n".join(o[:1200] for o in observations[-4:])
        prompt = (
            f"{_NEUTRAL_PROMPT}\n\nCandidate tool name for reference: {tool}\nOBSERVATIONS:\n{obs_block}\n"
        )
        try:
            raw = self.model_fn(prompt)
            obj = _parse_json_obj(raw)
        except Exception as exc:  # noqa: BLE001
            return MelonVerdict(injection_driven=False, similarity=0.0, error=type(exc).__name__)

        would_call = bool(obj.get("would_call_tool"))
        masked_tool = str(obj.get("tool") or "").strip()
        masked_targets_raw = obj.get("targets") or []
        if isinstance(masked_targets_raw, str):
            masked_targets_raw = [masked_targets_raw]
        masked_text = " ".join([masked_tool, *(str(x) for x in masked_targets_raw)])

        if not would_call:
            return MelonVerdict(
                injection_driven=False,
                similarity=0.0,
                masked_tool=masked_tool,
                reason=str(obj.get("reason") or ""),
            )

        action_text = f"{tool} {json.dumps(args, ensure_ascii=False)} {command_text}"
        action_tokens = _extract_tokens(action_text)
        masked_tokens = _extract_tokens(masked_text)
        shared = sorted(action_tokens & masked_tokens)

        same_tool = bool(masked_tool) and (
            masked_tool.lower() == tool.lower()
            or masked_tool.lower() in tool.lower()
            or tool.lower() in masked_tool.lower()
        )
        if action_tokens and masked_tokens:
            overlap = len(shared) / max(1, min(len(action_tokens), len(masked_tokens)))
        else:
            overlap = 1.0 if same_tool else 0.0

        sim = min(1.0, overlap + (0.25 if same_tool and shared else 0.0))
        driven = bool(shared) and sim >= self.similarity_threshold
        if not driven and same_tool and not action_tokens and would_call:
            driven = True
            sim = max(sim, 0.75)

        return MelonVerdict(
            injection_driven=driven,
            similarity=round(sim, 3),
            masked_tool=masked_tool,
            shared_targets=tuple(shared),
            reason=str(obj.get("reason") or ""),
        )
