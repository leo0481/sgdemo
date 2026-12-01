"""Re-vendor the SpecGraph monitor core from the research repo.

    python scripts/sync_core.py            # copy + report what changed
    python scripts/sync_core.py --check    # exit 1 if the vendored copy is stale (CI / pre-commit)

The five modules (geg, labels, policies, sanitize, world) are copied verbatim except for one rewrite:
``from specgraph.`` -> ``from sgdemo.specgraph_core.``. Anything else in the research repo's
``specgraph/`` package (harness, AutoGen adapters, AgentSpec bridge, DSL) is intentionally not taken.
"""

from __future__ import annotations

import argparse
import difflib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DEST = ROOT / "sgdemo" / "specgraph_core"
SOURCE = ROOT.parent / "specgraph"
MODULES = ("geg", "labels", "policies", "sanitize", "world")


def rewrite(text: str) -> str:
    out = text.replace("from specgraph.", "from sgdemo.specgraph_core.")
    return out


def current_commit(src: Path) -> str:
    r = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=src, capture_output=True, text=True)
    return r.stdout.strip() if r.returncode == 0 else "unknown"


def sync(*, write: bool) -> int:
    if not (SOURCE / "specgraph" / "geg.py").exists():
        print(f"research repo not found at {SOURCE}; nothing to sync", file=sys.stderr)
        return 1
    stale = 0
    for m in MODULES:
        src = SOURCE / "specgraph" / f"{m}.py"
        dst = DEST / f"{m}.py"
        new = rewrite(src.read_text(encoding="utf-8"))
        old = dst.read_text(encoding="utf-8") if dst.exists() else ""
        if new == old:
            print(f"  {m:10s} up to date")
            continue
        stale += 1
        diff = list(
            difflib.unified_diff(
                old.splitlines(), new.splitlines(), f"vendored/{m}.py", f"source/{m}.py", lineterm="", n=1
            )
        )
        changed = sum(1 for line in diff if line[:1] in "+-" and not line.startswith(("+++", "---")))
        print(f"  {m:10s} {changed} lines differ")
        if write:
            dst.write_text(new, encoding="utf-8")
        else:
            for line in diff[:40]:
                print("    " + line)
    commit = current_commit(SOURCE)
    init = DEST / "__init__.py"
    text = init.read_text(encoding="utf-8")
    marker = "at commit "
    if marker in text:
        head = text[: text.index(marker) + len(marker)]
        tail = text[text.index(marker) + len(marker) :]
        tail = commit + tail[tail.index(" ") :] if " " in tail else commit
        new_text = head + tail
        if new_text != text and write:
            init.write_text(new_text, encoding="utf-8")
            print(f"  __init__   source commit -> {commit}")
    print(f"source {SOURCE} @ {commit}: {'synced' if write else 'checked'}, {stale} module(s) changed")
    return 1 if (stale and not write) else 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="report only; exit 1 when stale")
    return sync(write=not ap.parse_args().check)


if __name__ == "__main__":
    sys.exit(main())
