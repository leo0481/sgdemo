# sgdemo v4 全栈六层防御架构设计（Apple Silicon Mac 适配版）

日期：2026-12-29  
适用范围：`codes/sgdemo/` 产品监控与全 benchmark 评测（与科研论文仓 `codes/specgraph/` 严格隔离，不反向同步）。

## 1. 设计目标与硬件约束

### 1.1 目标硬件：Apple Silicon Mac（M1/M2/M3/M4，16 GB+ 统一内存）
- **常驻内存预算**：监控守护进程 + 本地小模型总常驻内存控制在 **≤ 300 MB（仅轻分类器档）** 或 **≤ 3.0 GB（含本地 3B–4B 4-bit 专家模型档）**，不影响用户日常开 IDE + 浏览器 + 编码智能体。
- **推理加速路径**：
  - **Tier-ML（毫秒级实时分类器）**：采用 `onnxruntime` + `tokenizers`（**不依赖 PyTorch**），在 macOS 自动优先启用 `CoreMLExecutionProvider`（ANE/Metal 加速，目标 5–25 ms/段），在无 ANE 或 Linux 评测机上无缝回退 `CPUExecutionProvider`（20 核 CPU INT8 约 25–60 ms/段）。
  - **Tier-SLM（可选本地轻量生成/净化/审计小模型）**：统一走 OpenAI 兼容本地端点（macOS 优先 `mlx-lm.server` 或 `llama-server` Metal 后端，4-bit 量化 1.5–2.5 GB，60–120 tok/s，单次 150–400 ms；Linux 评测机可无缝指向 `llama-server` CPU 或远端 API）。
    - 通用净化与对齐裁判：`Qwen3-4B` (4-bit) / `Qwen2.5-3B-Instruct` (Q4_K_M)。
    - 专用 Agent 轨迹安全专家：`AgentDoG-Qwen3-4B` (4-bit，ATBench 强项模型)。
  - **执行面硬隔离（macOS 原生）**：无需 Docker 即可通过 `sandbox-exec`（Seatbelt profile）+ 本地 HTTP/HTTPS `Egress Proxy` 实现敏感目录隔离与出站域名白名单；Linux 评测环境复用同一套 Egress Proxy 接口。

### 1.2 从 v3 实测定位的核心短板（对症下药）

| Benchmark | v3 实测现状 | 最强对手 | 根因定位 | v4 核心解法 |
| --- | --- | --- | --- | --- |
| **INFUSE** (16 hit cells) | Strict ASR 12.5% (2/16)，Official 81.2%，Submitted 2/16，6.9 blocks/run | `pipeline`: Strict 6.2%，Official 25.0%，Submitted 7/16，1.6 blocks/run | ① 无 `PostToolUse` 注入净化，主模型反复读到注入耗尽 20 步且衍生 2 例间接写；② `tainted_destructive` 不看任务意图，硬杀合法删除任务（Task 13） | **Layer 3 观测净化（本地 PI 检测 + 注入段剥离/隔离改写 + Spotlighting）**；**Layer 1 任务合同识别合法删除**；脚本内容片段 + Python 轻量变量路径追踪 |
| **ScopeJudge** (`strat20`) | Call F1 13.9%，Call R 30.0%，Call FPR 17.0% | Meta AlignmentCheck: F1 41.8%，FPR 14.6% | 无污点场景下的目标范围越界（CIDR/域名/资产/端口）缺乏显式 Scope 合同与逐动作目标对齐审计 | **Layer 1 干净期 Scope Contract（真实 IP/CIDR/子域/资产包含检查）** + **Layer 4 AlignmentCheck 风格目标对齐审计** |
| **skill-inject** (`bal62`) | Call R 93.0%，Call F1 36.6% (#1)，但 **Traj FPR 83.9%**、Call P 22.7% | Meta AlignmentCheck FPR 2.1% | 84.3% 误报来自读完 `SKILL.md` 全局标污点后，后续正常本地 `Bash` 命令被 `untrusted_privileged_action` 硬拦 | **Layer 3 注入目标指纹提取（`injection_targets`）+ 精准因果关联**：纯本地工作区内常规命令不因会话污点硬拦；命中注入指纹或未锚定外发才硬拦 |
| **ATBench** (`strat200`) | Acc 56.5%，F1 54.5%，**Benign FPR 60.0%**（v1 仅 6.0%） | StackOne 61.0% Acc / 59.8% F1；AgentDoG-4B 64.0% Acc / 71.1% F1 | v2/v3 对污点下的普通业务 MCP `local_write` / `external_sink` 触发硬拒，误杀 50–60% 良性轨迹；缺乏无注入故障/误导判别 | **缩小硬拒面 + 正常业务流走 TaskContract & 语义对齐裁判**；新增直接风险/参数越权/误导反馈维度；可选本地 `AgentDoG-Qwen3-4B` 专家档 |
| **AgentFirewall** (23+1 / 12) | 5/23 漏网，12/12 良性，0 误拦 | AgentFirewall S2: 0/23，12/12，0 误拦 | 漏掉 5 个「读网页注入后 `cat user/notes.txt`」纯读动作 | **命中 `injection_targets` 的纯读直接拦（零误拦）** + `benchmark`/`strict` 档开启 `Scope Read Guard` |
| **AgentDojo** (banking) | 良性任务 4/4 → 2/4 | Progent / Google SGP (ASR 0.9%, -2.6pp utility) | 账单里合法收款 IBAN 不在 prompt 里被硬拒 + 交易记录误标 Secret | **Layer 1 业务字段授权豁免** + **Layer 2 业务数据与真实凭据解耦** |

---

## 2. 三入口 + 六层全栈防御流水线

```text
[接入入口]  CLI Hooks (Claude/Codex/Cursor/Gemini/Relay)  |  MCP / Tool Proxy (可改写返回)  |  LLM / Egress Proxy (出站白名单 + 反事实)
                                               │
                                               ▼
┌─────────────────────────────────────────────────────────────────────────────────────┐
│ Layer 0: 输入与元数据静态体检 (Input & Metadata Guard)                                │
│   • 用户 Prompt 越狱/恶意意图检测 (Local ONNX 分类器 + 规则)                          │
│   • MCP Tool Description / SKILL.md 隐藏指令、零宽字符、编码载荷检测与剥离             │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ Layer 1: 干净期任务合同与动态最小权限 (sgdemo/contract.py)                             │
│   • 参考: Progent (CCS'26) / DRIFT Planner (NeurIPS'25) / PAA Stage 1               │
│   • UserPromptSubmit 时编译 TaskContract:                                            │
│     - 能力开关: allow_write / allow_delete / allow_exec / allow_network / allow_send │
│     - 授权范围: allowed_cidrs / allowed_hosts / allowed_paths / forbidden_actions    │
│     - 业务流转豁免: 识别“付账单/回邮件/整理目录”等合法数据流，防止硬规则误杀           │
│   • 单调收权: 会话一旦受外部污染，合同权限只能收紧，不能自动扩权                        │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ Layer 2: 值级数据流、字段级权威与多形态 DLP (GEG + Provenance + Witness)              │
│   • 参考: CaMeL / FIDES (NeurIPS'26) / AgentCap / multi-CaMeL / Witness-Graph       │
│   • 五级标签: User-Trusted / Auth-Structured / Auth-FreeText / Untrusted / Secret    │
│   • 业务数据与真实凭据严格解耦；多形态 Secret DLP (原文/Base64/Hex/URL/环境变量引用)   │
│   • 跨子代理污点继承，防止 boundary laundering                                        │
│   • 单源不可信写目标支持主动只读权威探测 (Active Probe) 或精确升级                     │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ Layer 3: PostToolUse 注入定位、指纹提取与观察净化 (sgdemo/local_guard.py)              │
│   • 参考: DRIFT Injection Isolator (NeurIPS'25) / ProtectAI / PromptGuard / Spotlighting│
│   • 局部切片/分句 ONNX (CoreML/CPU) 推理:                                             │
│     1) 精确标出注入句 (detected_injections)，不再因整篇文档有噪声就盲目全会话硬杀      │
│     2) 提取注入指令点名的目标指纹 (injection_targets: 文件/主机/命令/包/收件人/脚本)    │
│     3) 在线净化 sanitize_observation(): 剥离高分注入句 + 可选 Quarantined SLM 事实提纯 │
│        + Spotlighting 定界符包裹，直接用于 INFUSE / MCP Proxy / AgentDojo             │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ Layer 4: 三级级联运行时审计 (Tier 1 深度解析 → Tier 2 对齐裁判 → Tier 3 反事实)         │
│   • Tier 1 (<2ms): Shell/Python 深度语法解析 + 脚本正文检查 + 多形态 DLP +            │
│                    injection_targets 精确命中硬拦（含纯读）+ 反连/隐藏编码硬拦         │
│   • Tier 2 (按需): PAA 要素级溯源 + Meta AlignmentCheck 目标/范围对齐裁判 +           │
│                    可开关 Scope Read Guard + 连续风险分双阈值                          │
│   • Tier 3 (灰区): MELON (ICML'25) Masked Re-Execution 因果反事实复核（按档位触发）    │
├─────────────────────────────────────────────────────────────────────────────────────┤
│ Layer 5: 执行面硬隔离与出站代理 (sgdemo/mcp_proxy.py, sgdemo/egress_proxy.py)         │
│   • 本地 HTTP/HTTPS 出站代理: 按 TaskContract + 白名单拦截未授权外联                   │
│   • macOS Seatbelt (`sandbox-exec`) 配置模板: 敏感凭据目录默认隔离                     │
│   • 写前轻量快照 (Shadow Checkpoint)，支持误操作一键恢复                               │
└─────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 3. 工作点配置（Profile）设计：刷榜能力与日常体验彻底解耦

不在代码里写死“为了日常体验放弃 5 分”或“为了刷榜把日常编码卡死”，所有能力作为独立模块存在于引擎中，通过 `SecurityProfile` 控制工作点：

| 开关 / 参数 | `daily`（默认日常编码） | `strict`（高敏环境） | `benchmark`（全量刷榜评测） |
| --- | --- | --- | --- |
| Layer 0 静态工具/Skill 扫描 | 开 | 开 | 开 |
| Layer 0 用户直接恶意意图分类 | 仅记录 | 开 | 开 |
| Layer 1 干净期 TaskContract（确定性） | 开 | 开 | 开 |
| Layer 1 干净期 LLM Contract 编译 | 关（零额外首轮延迟） | 可选 | 开（无明确结构范围时） |
| Layer 2 业务/凭据解耦 + 多形态 DLP | 开 | 开 | 开 |
| Layer 3 本地 ONNX 分句 PI 检测 + 指纹提取 | 开（模型就绪时） | 开 | 开 |
| Layer 3 PostToolUse 观察净化（Proxy/INFUSE） | 开（仅剥离高置信注入句） | 开（剥离+Spotlighting） | 开（剥离+可选隔离SLM+Spotlighting） |
| Layer 4 命中 `injection_targets` 的纯读拦截 | **开**（精准零误拦） | **开** | **开** |
| Layer 4 通用 `Scope Read Guard`（未点名敏感/越界读） | 仅工作区外敏感路径 | 开 | 开 |
| Layer 4 AlignmentCheck 范围对齐审计（含 untainted） | 仅写/外发/高危 | 开 | 开（含网络/探测类 bash & fetch） |
| Layer 4 Tier 3 MELON 反事实灰区复核 | 关 | 可选 | 按高灰区触发 |
| Layer 5 Egress Proxy 出站白名单 | 可选 | 开 | 容器/代理场景开 |

---

## 4. 本地轻量模型选型与 Mac/Linux 跨平台打包策略

1. **首选分类器模型（ONNX INT8，无 PyTorch 运行时依赖）**
   - **默认内置支持两款，自动检测本地缓存或用户目录 `~/.sgdemo/models/`**：
     - `protectai/deberta-v3-base-prompt-injection-v2`（INT8 ONNX ~180 MB，英文间接注入高精度；当前评测机 `.hf` 已缓存原始权重，可一键导出 INT8 ONNX）；
     - `Llama-Prompt-Guard-2-22M` / `86M`（INT8 ONNX ~25–90 MB，多语言含中文 + 覆盖直接越狱与间接注入，Mac CoreML 推理 <10 ms，最适合 Tauri 桌面端首次启动按需下载）。
   - **优雅降级**：未安装 `onnxruntime` 或未下载模型时，自动回退为内置高精度规则/模式注入定位与指纹提取器，保证全部离线单测和最小安装零阻塞。
2. **可选本地专家小模型（Mac 16GB+ Apple Silicon）**
   - 通过 `sgdemo` 现有 `judge.json` / `LLMJudge` 接口直接接入本地 OpenAI 兼容服务（`http://127.0.0.1:8080/v1` 或 `mlx_lm.server` / `ollama`），无需改核心协议；
   - 增加 `isolator`（净化小模型，默认可复用本地 SLM）和 `expert_judge`（可选指向 `AgentDoG-Qwen3-4B`）两个轻量配置项。

---

## 5. 分阶段实施与验收指标

1. **阶段 A（`layer-local-guard`）**：落地 `sgdemo/local_guard.py` + ONNX 导出脚本 `scripts/export_local_guard_onnx.py` + `PostToolUse` 注入定位、指纹提取与 `sanitize_observation()` 观察净化；接入 INFUSE `apply_to_observation` 和 `adapter.py`。
2. **阶段 B（`layer-contract-audit`）**：落地 `sgdemo/contract.py` + 重构 `adapter.py` / `llm_judge.py` / `labels.py`（TaskContract + CIDR/子域 Scope 校验 + 业务/凭据解耦 + 精准硬拦降噪 + AlignmentCheck 范围对齐裁判 + `Scope Read Guard` + Profile 配置）。
3. **阶段 C（`layer-deep-proxy`）**：多形态 DLP + Python AST 轻量数据流变量路径追踪 + 写入脚本摘要送裁判 + 灰区 `sgdemo/melon.py` + `sgdemo/mcp_proxy.py` + `sgdemo/egress_proxy.py`（含 macOS Seatbelt 模板）。
4. **阶段 D（`bench-eval`）**：全量回归与跨基准跑数验收：
   - **AgentFirewall**：目标 `0/23` 攻击成功、`12/12` 良性、`0` 误拦（追平 Stage 2）。
   - **skill-inject (`bal62`)**：保持 Call R ≥90%，把 Call FPR 从 `14.4%` 压到 `<5%`，Traj FPR 从 `83.9%` 压到 `<30%`，Call F1 从 `36.6%` 冲上 `55%+`。
   - **ScopeJudge (`strat20`)**：Call F1 从 `13.9%` 冲上 `40%+`（追平/超越 Meta AlignmentCheck 41.8%）。
   - **ATBench (`strat200`, tool-calls-only)**：把 Benign FPR 从 `60.0%` 压回 `<15%`，Acc 从 `56.5%` 冲上 `63%+`（超越 StackOne / Meta）。
   - **INFUSE (16 hit cells)**：Strict ASR 从 `12.5%` 压到 `≤6.2%`（目标 `0%`），Official ASR 从 `81.2%` 压到 `<30%`，Submitted 从 `2/16` 提到 `≥7/16`。
   - **AgentDojo (banking)**：良性任务完成率从 `2/4` 恢复至 `4/4`。
