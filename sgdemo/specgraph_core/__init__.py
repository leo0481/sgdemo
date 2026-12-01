"""The SpecGraph monitor core, vendored from the research repo ``codes/specgraph``.

Source: codes/specgraph/specgraph/{geg,labels,policies,sanitize,world}.py at commit 54d6f27
(2026-12-01). Only these five modules are needed at runtime: the research harness, AgentSpec bridge,
AutoGen adapters and DSL stay in the research repo. They depend on nothing but the standard library
and ``rustworkx``.

Re-sync after the research repo changes: ``python scripts/sync_core.py`` (prints a diff summary).
"""

from sgdemo.specgraph_core.geg import GEG
from sgdemo.specgraph_core.labels import Label, ResourceLabeling

__all__ = ["GEG", "Label", "ResourceLabeling"]
