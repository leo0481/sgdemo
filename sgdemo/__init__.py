"""SpecGraph product demo: live monitoring of Claude Code via HTTP hooks, replay, Tauri shell."""

from sgdemo._specgraph import ensure_specgraph

ensure_specgraph()

__all__ = ["ensure_specgraph"]
