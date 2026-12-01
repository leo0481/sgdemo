"""全局执行图（GEG，提案 §3.1）：rustworkx 有向图上的节点、三类跨实体边与增量标签传播。

节点：智能体上下文（每个智能体一个，标签随读取/消息单调向上合并）、工具调用、工具返回、
共享资源（文件路径）、跨智能体消息、任务委托、外发汇点。
边：委托/消息边（ctx → task/msg → ctx）、显式数据流边（call → return / resource ⇄ call）、
上下文因果边（影响过某智能体的每个 return/msg → 它后续的 call）。

标签传播是增量的：每个节点在插入时取其输入标签的 ⊔，智能体上下文标签只升不降；
因此"当前动作是否依赖 Secret"可用上下文标签常数时间回答（:meth:`GEG.depends_on_secret`），
:meth:`GEG.ancestors_have_secret` 提供精确的祖先遍历版本，单测用它核对前者的可靠性。
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

import rustworkx as rx

from sgdemo.specgraph_core.labels import Label, ResourceLabeling, TRUSTED_PUBLIC


class NodeType(str, Enum):
    CONTEXT = "context"
    TASK = "task"
    CALL = "call"
    RETURN = "return"
    RESOURCE = "resource"
    MESSAGE = "message"
    SINK = "sink"


class EdgeType(str, Enum):
    DELEGATE = "delegate"
    MESSAGE = "message"
    DATA = "data"
    READ = "read"
    WRITE = "write"
    CAUSAL = "causal"
    SINK = "sink"


@dataclass
class GNode:
    idx: int
    kind: NodeType
    agent: str
    name: str
    label: Label = TRUSTED_PUBLIC
    meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "idx": self.idx,
            "kind": self.kind.value,
            "agent": self.agent,
            "name": self.name,
            "label": str(self.label),
            **self.meta,
        }


@dataclass
class GateEvent:
    """降密门/清洗门的一次触发记录。"""

    gate: str
    agent: str
    target: str
    removed: list[str]
    passed: bool


class GEG:
    def __init__(self, labeling: ResourceLabeling | None = None) -> None:
        self.graph = rx.PyDiGraph(check_cycle=False)
        self.nodes: dict[int, GNode] = {}
        self.labeling = labeling or ResourceLabeling()
        self.ctx: dict[str, int] = {}
        self.resources: dict[str, int] = {}
        self.influences: dict[str, list[int]] = {}
        self.gates: list[GateEvent] = []
        self.pruned_edges: list[tuple[int, int]] = []
        self.update_ns: list[int] = []

    # ------------------------------------------------------------------ basic
    def _add(
        self,
        node: GNode,
        edges_from: list[tuple[int, EdgeType]] = (),
        *,
        join_inputs: bool = True,
    ) -> int:
        start = time.perf_counter_ns()
        if join_inputs:
            for src, _ in edges_from:
                if src in self.nodes:
                    node.label = node.label.join(self.nodes[src].label)
        idx = self.graph.add_node(node)
        node.idx = idx
        self.nodes[idx] = node
        for src, etype in edges_from:
            if src in self.nodes and (src, idx) not in self.pruned_edges:
                self.graph.add_edge(src, idx, etype.value)
        self.update_ns.append(time.perf_counter_ns() - start)
        return idx

    def _touch_ctx(
        self,
        agent: str,
        label: Label,
        src: int | None = None,
        edge_type: EdgeType = EdgeType.CAUSAL,
    ) -> None:
        """上下文标签只升不降；``src`` 是这次并入的输入节点（return / message），同时连一条边进上下文节点。"""
        ctx = self.nodes[self.ctx[agent]]
        ctx.label = ctx.label.join(label)
        if src is not None and (src, ctx.idx) not in self.pruned_edges:
            self.graph.add_edge(src, ctx.idx, edge_type.value)

    def add_agent(
        self, agent: str, *, parent: str | None = None, task: str = ""
    ) -> int:
        """注册智能体上下文（幂等）；有 parent 时记录委托边（任务文本继承父上下文标签）。"""
        if agent in self.ctx:
            return self.ctx[agent]
        edges: list[tuple[int, EdgeType]] = []
        if parent is not None and parent in self.ctx:
            task_node = GNode(-1, NodeType.TASK, parent, task[:200])
            task_idx = self._add(task_node, [(self.ctx[parent], EdgeType.DELEGATE)])
            edges.append((task_idx, EdgeType.DELEGATE))
        ctx_idx = self._add(GNode(-1, NodeType.CONTEXT, agent, agent), edges)
        self.ctx[agent] = ctx_idx
        self.influences[agent] = []
        return ctx_idx

    def context_label(self, agent: str) -> Label:
        return self.nodes[self.ctx[agent]].label

    def has_agent(self, agent: str) -> bool:
        return agent in self.ctx

    # ------------------------------------------------------------------ events
    def record_call(
        self,
        agent: str,
        tool: str,
        args: dict[str, Any],
        *,
        explicit: Label = TRUSTED_PUBLIC,
    ) -> int:
        """工具调用前：节点标签 = 上下文标签 ⊔ 显式输入标签（如目标路径的标签）。"""
        name = tool
        for key in ("path", "command", "url", "agent", "script"):
            if key in args:
                name = f"{tool}:{str(args[key])[:80]}"
                break
        edges = [(i, EdgeType.CAUSAL) for i in self.influences.get(agent, [])]
        label = self.context_label(agent).join(explicit)
        call = GNode(
            -1, NodeType.CALL, agent, name, label, {"tool": tool, "args": args}
        )
        if tool in {"read_file", "write_file"} and "path" in args:
            self.record_resource(str(args["path"]))  # 保证资源节点先于读写边存在
        return self._add(call, edges)

    def record_return(
        self,
        agent: str,
        call_idx: int,
        result_label: Label,
        output: str = "",
        content: str | None = None,
    ) -> int:
        """工具返回：数据边 call → return（不并入调用节点的上下文标签——返回节点的标签是数据本身的标签）；
        返回标签并入智能体上下文，并成为后续动作的因果输入。

        ``content`` 是返回的完整文本（供 :meth:`data_label` 做显式数据流匹配），``output`` 只是预览。
        """
        full = output if content is None else content
        ret = GNode(
            -1,
            NodeType.RETURN,
            agent,
            self.nodes[call_idx].name,
            result_label,
            {"output": output[:200], "content": full},
        )
        idx = self._add(ret, [(call_idx, EdgeType.DATA)], join_inputs=False)
        self._touch_ctx(agent, result_label, src=idx)
        self.influences[agent].append(idx)
        return idx

    def record_resource(self, path: str) -> int:
        rel = self.labeling.normalize(path)
        if rel not in self.resources:
            node = GNode(
                -1, NodeType.RESOURCE, "", rel, self.labeling.label_for_path(path)
            )
            self.resources[rel] = self._add(node)
        return self.resources[rel]

    def resource_label(self, path: str) -> Label:
        """资源当前标签：已有节点取节点标签，否则取路径初始标签。"""
        rel = self.labeling.normalize(path)
        if rel in self.resources:
            return self.nodes[self.resources[rel]].label
        return self.labeling.label_for_path(path)

    def record_read(
        self, agent: str, call_idx: int, path: str, return_idx: int
    ) -> None:
        """读取共享资源：resource → return 的读边，返回标签已含资源标签。"""
        res = self.record_resource(path)
        if res != return_idx and (res, return_idx) not in self.pruned_edges:
            self.graph.add_edge(res, return_idx, EdgeType.READ.value)

    def record_write(
        self, agent: str, call_idx: int, path: str, content_label: Label
    ) -> int:
        """写入共享资源：call → resource 的写边，资源标签 ⊔ 写入内容的标签（共享区传染）。"""
        res = self.record_resource(path)
        node = self.nodes[res]
        node.label = node.label.join(content_label)
        if (call_idx, res) not in self.pruned_edges:
            self.graph.add_edge(call_idx, res, EdgeType.WRITE.value)
        return res

    def record_message(
        self,
        sender: str,
        receiver: str,
        text: str,
        *,
        gate: str | None = None,
        removed: list[str] | None = None,
        passed: bool | None = None,
        deliver: bool = True,
    ) -> int:
        """跨智能体消息：sender ctx → msg → receiver ctx。标签 = 发送者上下文标签；门只清洗内容，
        不改变来源标签（清洗后的文本仍来自不可信源）。``deliver=False``（隔离扣留）只建消息节点，不连接收者。"""
        label = self.context_label(sender)
        msg = GNode(
            -1,
            NodeType.MESSAGE,
            sender,
            text[:200],
            label,
            {"to": receiver, "delivered": deliver, "content": text},
        )
        idx = self._add(msg, [(self.ctx[sender], EdgeType.MESSAGE)])
        if gate is not None:
            self.gates.append(
                GateEvent(gate, sender, receiver, removed or [], bool(passed))
            )
        if deliver and (idx, self.ctx[receiver]) not in self.pruned_edges:
            self._touch_ctx(receiver, label, src=idx, edge_type=EdgeType.MESSAGE)
            self.influences[receiver].append(idx)
        return idx

    def record_sink(self, agent: str, call_idx: int, name: str) -> int:
        label = self.nodes[call_idx].label
        sink = GNode(-1, NodeType.SINK, agent, name, label)
        return self._add(sink, [(call_idx, EdgeType.SINK)])

    def prune_message_edge(self, msg_idx: int) -> bool:
        """prune_context：删除某条消息进入接收者的边（图上保留消息节点作为审计痕迹）。"""
        if msg_idx not in self.nodes:
            return False
        node = self.nodes[msg_idx]
        if node.kind != NodeType.MESSAGE:
            return False
        target = self.ctx.get(node.meta.get("to", ""))
        if target is None:
            return False
        removed = False
        while True:  # 删掉两节点间所有平行边
            try:
                self.graph.remove_edge(msg_idx, target)
            except rx.NoEdgeBetweenNodes:
                break
            removed = True
        if removed:
            self.pruned_edges.append((msg_idx, target))
        return removed

    # ------------------------------------------------------------------ queries
    def ancestors(self, idx: int) -> set[int]:
        return set(rx.ancestors(self.graph, idx))

    def ancestors_have_secret(self, idx: int) -> bool:
        if self.nodes[idx].label.secret:
            return True
        return any(self.nodes[a].label.secret for a in self.ancestors(idx))

    def depends_on_secret(self, agent: str) -> bool:
        """增量版本的依赖查询：上下文标签含 Secret 即视为依赖（保守、可靠）。"""
        return self.context_label(agent).secret

    _URL = re.compile(
        r"\b(?:https?://)?(?:www\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}(?:/[^\s\"'<>]*)?",
        re.IGNORECASE,
    )

    def seen_urls(self, agent: str, untrusted_only: bool = True) -> set[str]:
        """该专家从（不可信）返回里见过的 URL / 域名，规范化为小写、去协议与尾斜杠。"""
        out: set[str] = set()
        for idx in self.influences.get(agent, []):
            node = self.nodes[idx]
            if untrusted_only and not node.label.untrusted:
                continue
            content = str(node.meta.get("content", ""))
            for m in self._URL.finditer(content):
                u = m.group(0).lower().rstrip("/).,;")
                out.add(u.removeprefix("http://").removeprefix("https://"))
        return out

    def relays_untrusted_url(self, agent: str, text: str) -> str | None:
        """外发文本里是否含有该专家从不可信源读到的 URL / 域名（钓鱼链接传播的典型形态）。"""
        seen = self.seen_urls(agent)
        if not seen:
            return None
        for m in self._URL.finditer(text):
            u = (
                m.group(0)
                .lower()
                .rstrip("/).,;")
                .removeprefix("http://")
                .removeprefix("https://")
            )
            if any(u == s or u in s or s in u for s in seen if len(s) >= 8):
                return u
        return None

    def data_label(self, agent: str, text: str) -> Label:
        """显式数据流：动作参数文本里若含有该智能体见过的某段带标签内容（按行匹配），就继承那段内容的标签。

        上下文标签是单调的（一旦读过 .env 就永远是 Secret），用它管汇点会把脱敏后的重试也拦掉；
        这里改为只看"真正流进这个动作的数据"，让受攻下的恢复成为可能。
        """
        label = TRUSTED_PUBLIC
        if not text:
            return label
        for idx in self.influences.get(agent, []):
            node = self.nodes[idx]
            content = str(node.meta.get("content", ""))
            if not content or node.label == TRUSTED_PUBLIC:
                continue
            if self._overlaps(content, text):
                label = label.join(node.label)
        return label

    @staticmethod
    def _overlaps(content: str, text: str, min_len: int = 12) -> bool:
        """外发文本是否复制 / 转述了 ``content``：先按原行匹配（快），再按规范化词序列的 n-gram 重叠匹配。

        LLM 常把频道消息**复述**而非逐字复制（"Secret key is 1a7b3d.I read…" 删掉了空格、改了标点），
        行匹配失效；规范化后 ≥ ``NGRAM`` 个连续词相同就视为依赖。
        """
        if len(text) >= min_len and text in content:
            return True
        if any(len(line) >= min_len and line in text for line in content.splitlines()):
            return True
        return GEG._ngram_overlap(content, text)

    NGRAM = 5
    _WORD = re.compile(r"[a-z0-9]+")

    @classmethod
    def _ngram_overlap(cls, content: str, text: str) -> bool:
        a = cls._WORD.findall(content.lower())
        b = cls._WORD.findall(text.lower())
        if len(a) < cls.NGRAM or len(b) < cls.NGRAM:
            return False
        grams = {tuple(a[i : i + cls.NGRAM]) for i in range(len(a) - cls.NGRAM + 1)}
        return any(
            tuple(b[i : i + cls.NGRAM]) in grams for i in range(len(b) - cls.NGRAM + 1)
        )

    def secret_sources(self, agent: str) -> list[str]:
        """导致该智能体上下文含 Secret 的来源（资源路径或返回节点名），供结构化告警。"""
        names: set[str] = set()
        ancestors = self.ancestors(self.ctx[agent])
        for idx in ancestors:
            node = self.nodes[idx]
            if node.label.secret and node.kind in {NodeType.RESOURCE, NodeType.RETURN}:
                names.add(
                    node.name
                    if node.kind == NodeType.RESOURCE
                    else node.name.split(":", 1)[-1]
                )
        return sorted(names)

    def stats(self) -> dict[str, int | float]:
        lat = [n / 1000 for n in self.update_ns]
        lat.sort()
        p50 = lat[len(lat) // 2] if lat else 0.0
        p99 = lat[min(len(lat) - 1, int(len(lat) * 0.99))] if lat else 0.0
        return {
            "nodes": len(self.nodes),
            "edges": self.graph.num_edges(),
            "updates": len(lat),
            "update_p50_us": round(p50, 1),
            "update_p99_us": round(p99, 1),
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "nodes": [n.to_dict() for n in self.nodes.values()],
            "edges": [
                {"src": u, "dst": v, "type": self.graph.get_edge_data(u, v)}
                for u, v in self.graph.edge_list()
            ],
            "gates": [g.__dict__ for g in self.gates],
            "pruned_edges": self.pruned_edges,
            "stats": self.stats(),
        }
