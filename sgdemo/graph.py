"""GEG -> the JSON shape the UI renders (React Flow nodes/edges). Heavy payloads are trimmed."""

from __future__ import annotations

import json
from typing import Any

from sgdemo.specgraph_core.geg import GEG

MAX_FIELD = 240


def _trim(value: Any, limit: int = MAX_FIELD) -> Any:
    if isinstance(value, str):
        return value if len(value) <= limit else value[:limit] + "…"
    if isinstance(value, dict):
        return {k: _trim(v, limit) for k, v in list(value.items())[:24]}
    if isinstance(value, list):
        return [_trim(v, limit) for v in value[:24]]
    return value


_BASE_KEYS = {"idx", "kind", "agent", "name", "label"}


def to_ui_graph(geg: GEG) -> dict[str, Any]:
    d = geg.to_dict()
    nodes = []
    for n in d["nodes"]:
        # GNode.to_dict() splats node.meta at the top level; regroup it for the UI and drop full content.
        meta = {k: v for k, v in n.items() if k not in _BASE_KEYS and k != "content"}
        nodes.append(
            {
                "id": f"n{n['idx']}",
                "idx": n["idx"],
                "kind": str(n["kind"]),
                "agent": n["agent"],
                "name": _trim(n["name"], 120),
                "label": str(n["label"]),
                "meta": _trim(meta),
            }
        )
    edges = []
    for i, e in enumerate(d["edges"]):
        edges.append(
            {
                "id": f"e{i}-{e['src']}-{e['dst']}",
                "src": f"n{e['src']}",
                "dst": f"n{e['dst']}",
                "type": str(e["type"]),
            }
        )
    return {
        "nodes": nodes,
        "edges": edges,
        "gates": d["gates"],
        "stats": d["stats"],
        "agents": {a: str(geg.context_label(a)) for a in geg.ctx},
    }


def compact_json(obj: Any, limit: int = 4000) -> str:
    return json.dumps(obj, ensure_ascii=False, sort_keys=True)[:limit]
