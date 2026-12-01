"""SpecGraph product demo: live monitoring of Claude Code via HTTP hooks, replay, Tauri shell."""

from sgdemo._specgraph import ensure_specgraph

__version__ = "0.1.0"

ensure_specgraph()

__all__ = ["__version__", "ensure_specgraph"]
