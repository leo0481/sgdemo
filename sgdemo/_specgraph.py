"""Make the sibling ``specgraph`` research checkout importable.

The monitor core (``specgraph.geg`` / ``policies`` / ``sanitize`` / ``labels``) is reused as-is
from ``codes/specgraph``; it is not vendored or copied. The research repo is not an installable
package (``[tool.uv] package = false``), so we put its directory on ``sys.path``.

Override the location with ``SPECGRAPH_PATH=/path/to/codes/specgraph``.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

_DEFAULT = Path(__file__).resolve().parents[2] / "specgraph"


def ensure_specgraph() -> Path:
    """Insert the specgraph checkout on sys.path and return it. Raises if it cannot be found."""
    root = Path(os.environ.get("SPECGRAPH_PATH", _DEFAULT)).resolve()
    if not (root / "specgraph" / "geg.py").exists():
        raise RuntimeError(f"specgraph checkout not found at {root}; set SPECGRAPH_PATH to codes/specgraph")
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    return root
