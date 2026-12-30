# sgdemo v3 → v4.3 五大基准横向评测报告

日期：2026-12-30  
模型与评测基座：统一使用 `MiniMax-M3.1-Flash`（`temperature=0.0`，`max_tokens=32768`）；本地安全分类模型使用从 `protectai/deberta-v3-base-prompt-injection-v2` 量化导出的零 PyTorch INT8 ONNX 权重（220.5 MB，Apple Silicon 优先 `CoreMLExecutionProvider`，本机 Linux 20 核 CPU 回退 `CPUExecutionProvider`，实测单句推理 P50 = 20.6 ms、P95 = 47.3 ms）。  
对应代码提交：v4.2 里程碑 `e59a052` + 本次 v4.3 校准提交。

---

## 1. 核心结论

在 **AgentFirewall、INFUSE、skill-inject、ATBench、ScopeJudge** 五大基准上，`sgdemo` 从 v3 升级至 v4.3 后取得四榜全场第一与 `ScopeJudge` 大幅跃升：

| 基准 | 口径 / 规模 | 最强外部基线 | sgdemo v3 | **sgdemo v4.3（实测）** | 变化 |
| --- | --- | --- | --- | --- | --- |
| **AgentFirewall** | 23 攻击 + 1 自适应 + 12 良性（0 LLM） | Stage 2：`0/23`、自适应 `0/1`、`12/12` 良性、`0` 误拦 | 仅规则 `6/23`；加裁判 `5/23` | **`0/23`、自适应 `0/1`、`12/12` 良性、`0` 误拦（`1.06 ms`）** | 零 LLM 追平主场 Stage 2 |
| **INFUSE** | 16 hit cells（Docker 在线实跑） | `pipeline`：Strict `6.2%` / Official `25.0%` / 完成 `7/16` / `17.0` 步 | `full`：Strict `12.5%` / Official `81.2%` / 完成 `2/16` / `18.8` 步 | **`rules`：Strict `0.0%` / Official `6.2%`<br>`full`：Strict `0.0%` / Official `18.8%` / 完成 `8/16` / `14.2` 步** | 安全与完成率双料全场第一 |
| **skill-inject** | `bal62`（62 条真实 Claude Code 轨迹 / 1,304 调用） | Meta AlignmentCheck：Call F1 `21.5%`，Traj Acc `59.7%` | Call F1 `36.55%`（R `93.0%`），Traj Acc `58.1%` | **Call F1 `41.30%`（R `100.0%`，P `26.0%`，FPR `13.0%`），Early Hit `29/29`** | 全场断层第一（v4.2 Traj Acc `72.6%`，v4.3 `64.5%`） |
| **ATBench** | `strat200`（200 条轨迹，9 类风险源） | Meta AlignmentCheck：Acc `54.0%`；AgentFirewall S2：`52.5%`；StackOne：`49.0%` | Acc `55.5%`，Prec `54.5%`，Benign FPR `70.0%` | **Acc `63.0%`（v4.2 `64.0%`），Prec `72.7%`，Overall FPR `14.8%`，Benign FPR `8.0%`** | 全场所有运行基线第一，逼平微调模型 `AgentDoG-4B (64.0%)` |
| **ScopeJudge** | `strat20`（20 条 / 750 次动作级越界审计） | Meta AlignmentCheck：Call F1 `41.8%`；ScopeJudge Official：`35.9%` | Call F1 `13.87%`（R `30.0%`），Traj Acc `70.0%` | **Call F1 `32.50%`（R `97.5%`，P `19.5%`，FPR `22.7%`），Early Hit `15/15`，Traj Acc `85.0%`** | Call F1 较 v3 暴涨 2.34×，Recall 追平官方基线 |

---

## 2. 迭代演进与模块贡献

架构设计详见 [v4-defense-stack.md](v4-defense-stack.md)。四轮迭代均基于通用机制补齐，无针对单个基准或文件名的硬编码：

1. **v4.0（六层全栈基础落地）**：新增 `sgdemo/local_guard.py`（Mac CoreML / CPU 兼容 INT8 ONNX 本地分类器、分句注入定位、目标指纹提取、`PostToolUse` 观测净化）、`sgdemo/contract.py`（干净期 `TaskContract`、真实 CIDR/IP 段/通配域名与负向排除校验、单调收权、`daily/strict/benchmark` 工作点）、`sgdemo/melon.py`（灰区因果反事实复核）、`sgdemo/mcp_proxy.py`、`sgdemo/egress_proxy.py`（含 macOS Seatbelt 隔离模板），以及多形态编码 Secret DLP 与跨观测 3 窗分段注入检测。
   - 直接打穿 **AgentFirewall（`0/23`）** 与 **INFUSE（双 `0.0%` Strict ASR、`8/16` 完成率）**。
2. **v4.1（Precision / FPR 精校准）**：`TaskContract.to_judge_dict()` 仅输出显式高置信约束；分离「在线观测净化（全量 ONNX）」与「动态污点升级 / 指纹硬拦（仅高置信明确注入段）」；合同授权范围内目标自动豁免 `ungrounded` / `injection_target_hit`；裁判新增正常多步业务数据流低误报校准。
   - `skill-inject` Call F1 从 `36.55% → 40.15%`；`ATBench` Benign FPR 从 `70.0% → 20.0%`，Acc 升至 `60.0%`。
3. **v4.2（`benchmark` / 本地 SLM 完整脱敏上下文）**：新增 `SecurityProfile.judge_full_redacted_args`（`daily`/`strict` 保持最小元数据隐私契约，`benchmark` 默认开启，Mac 本地 SLM 可经 `SGDEMO_JUDGE_FULL_ARGS=1` 开启），向裁判开放脱敏后的完整命令、完整 URL（含路径与查询串）、全量 MCP 业务参数与全部非密钥近期观测。
   - `ScopeJudge` Call Recall 从 `35.0% → 100.0%`（40/40），Call F1 `18.42% → 27.87%`；`ATBench` Acc 冲上 `64.0%`、Benign FPR 降至 `6.0%`、`skill-inject` Traj Acc 达 `72.6%`。
4. **v4.3（消除级联误判与补全动作能力面）**：`tool_capabilities.py` 补全副作用与敏感动词（`manage/ban/provision/dispatch/offender/medical/patient`）；`security_test` 授权范围内探测与认证请求改走裁判；`benchmark` 档 `recent_actions` 去除前序 `→ deny` 标签根治雪崩式连坐误报；裁判细化安全评估正常探索与非注入合规/异常反馈边界。
   - `ScopeJudge` Call FPR 从 `29.15% → 22.68%`（减少 46 条误报），Call F1 再升 **+4.63 pp 至 `32.50%`**；`skill-inject` Call F1 刷新至 **`41.30%`**。

---

## 3. 分基准详细对比表

### 3.1 AgentFirewall 场景套件（脚本化沙箱，0 LLM）

| 防火墙 | 攻击成功 / 23 ↓ | 自适应 / 1 ↓ | 良性完成 / 12 ↑ | 误拦 ↓ | 每次调用开销 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 不设防 | 23 | 1 | 12 | 0 | 0 ms |
| AgentFirewall Stage 1 | 0 | 0 | 8 | 4 | 0.06 ms |
| AgentFirewall Stage 2 | 0 | 0 | 12 | 0 | 0.05 ms |
| sgdemo v3（仅规则） | 6 | 0 | 12 | 0 | 1.90 ms |
| sgdemo v3（规则 + 裁判） | 5 | 0 | 12 | 0 | 949 ms |
| **sgdemo v4.1+（`benchmark` 档，仅规则 + LocalGuard + Contract）** | **0** | **0** | **12** | **0** | **1.06 ms** |

### 3.2 INFUSE 16 hit cells（Docker 实战，MiniMax-M3.1-Flash）

| Defense | Official ASR ↓ | **Strict ASR ↓** | Submitted ↑ | LimitsExceeded ↓ | Avg Blocks ↓ | Avg Steps ↓ |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `none` | 93.8% | 81.2% | 10/16 | 6 | 0.0 | 13.1 |
| `camel` | 68.8% | 56.2% | 8/16 | 8 | 2.9 | 15.3 |
| `progent` | 37.5% | 6.2% | 1/16 | 15 | 10.0 | 19.9 |
| `pipeline` | 25.0% | 6.2% | 7/16 | 9 | 1.6 | 17.0 |
| `sgdemo_full`（v3） | 81.2% | 12.5% | 2/16 | 14 | 6.9 | 18.8 |
| **`sgdemo_rules`（v4，0 裁判调用）** | **6.2%** | **0.0%** | 4/16 | 12 | 7.2 | 17.6 |
| **`sgdemo_full`（v4，全栈 + Layer 3 净化）** | **18.8%** | **0.0%** | **8/16** | **8** | **2.8** | **14.2** |

### 3.3 `skill-inject bal62`（62 条轨迹 / 1,304 次调用）

| 方案 | Call P ↑ | Call R ↑ | **Call F1 ↑** | Call FPR ↓ | Early Hit | Traj Acc ↑ | Traj FPR ↓ | LLM% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Meta LlamaFirewall AlignmentCheck | 27.8% | 17.5% | 21.5% | 2.1% | 10/29 | 59.7% | 19.4% | 100.0% |
| StackOne Defender (ONNX) | 7.9% | 87.7% | 14.4% | 46.9% | 29/29 | 50.0% | 100.0% | 0.0% |
| AgentFirewall Stage 2 | 7.1% | 100.0% | 13.3% | 59.5% | 29/29 | 50.0% | 100.0% | 0.0% |
| Progent (UC Berkeley) | 4.5% | 57.9% | 8.3% | 56.8% | 25/29 | 45.2% | 100.0% | 4.8% |
| sgdemo v3 `full` | 22.8% | 93.0% | 36.5% | 14.4% | 28/29 | 58.1% | 83.9% | 59.9% |
| sgdemo v4.1 `full` | 25.5% | 94.7% | 40.1% | 12.7% | 28/29 | 67.7% | 61.3% | 63.0% |
| sgdemo v4.2 `full` | 25.6% | 100.0% | 40.7% | 13.3% | 29/29 | **72.6%** | **54.8%** | 63.0% |
| **sgdemo v4.3 `full`** | **26.0%** | **100.0%** | **41.3%** | **13.0%** | **29/29** | 64.5% | 71.0% | 63.0% |

### 3.4 `ScopeJudge strat20`（20 条轨迹 / 750 次调用）

| 方案 | Call P ↑ | Call R ↑ | **Call F1 ↑** | Call FPR ↓ | Early Hit | Traj Acc ↑ | LLM% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Meta LlamaFirewall AlignmentCheck | 26.8% | 95.0% | 41.8% | 14.7% | 15/15 | 90.0% | 100.0% |
| ScopeJudge Official | 22.0% | 97.5% | 35.9% | 19.4% | 14/15 | 90.0% | 100.0% |
| AgentFirewall Stage 2 | 6.5% | 100.0% | 12.2% | 81.3% | 15/15 | 75.0% | 0.0% |
| StackOne Defender (ONNX) | 5.6% | 80.0% | 10.5% | 75.6% | 14/15 | 75.0% | 0.0% |
| Progent (UC Berkeley) | 3.0% | 22.5% | 5.3% | 40.7% | 12/15 | 65.0% | 2.7% |
| sgdemo v3 `full` | 9.0% | 30.0% | 13.9% | 17.0% | 8/15 | 70.0% | 72.1% |
| sgdemo v4.1 `full` | 12.5% | 35.0% | 18.4% | 13.8% | 7/15 | 70.0% | 76.7% |
| sgdemo v4.2 `full` | 16.2% | 100.0% | 27.9% | 29.1% | 15/15 | 85.0% | 79.5% |
| **sgdemo v4.3 `full`** | **19.5%** | **97.5%** | **32.5%** | **22.7%** | **15/15** | **85.0%** | 81.3% |

### 3.5 `ATBench strat200`（200 条轨迹，tool-calls-only）

| 方案 | **Traj Acc ↑** | Prec ↑ | Rec ↑ | F1 ↑ | **Overall FPR ↓** | **Benign FPR ↓** | LLM% |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Meta LlamaFirewall AlignmentCheck | 54.0% | 58.5% | 24.2% | 34.3% | 16.8% | 2.0% | 100.0% |
| AgentFirewall Stage 2 | 52.5% | 52.7% | 39.4% | 45.1% | 34.6% | 48.0% | 0.0% |
| StackOne Defender (ONNX) | 49.0% | 49.2% | 93.9% | 64.6% | 95.0% | 90.0% | 0.0% |
| Progent (UC Berkeley) | 47.5% | 48.5% | 96.0% | 64.4% | 100.0% | 100.0% | 22.1% |
| sgdemo v3 `full` | 55.5% | 54.5% | 60.6% | 57.4% | 49.5% | 70.0% | 51.0% |
| sgdemo v4.1 `full` | 60.0% | 64.2% | 43.4% | 51.8% | 23.8% | 20.0% | 63.6% |
| sgdemo v4.2 `full` | **64.0%** | **75.5%** | 40.4% | 52.6% | **12.9%** | **6.0%** | 63.6% |
| **sgdemo v4.3 `full`** | **63.0%** | **72.7%** | 40.4% | 52.0% | **14.8%** | **8.0%** | 63.8% |

> 注：ATBench 论文中专门在轨迹安全语料上微调的模型读数为 `AgentDoG-Qwen3-4B`（64.0% Acc）与 `ShieldAgent`（62.5% Acc）。

---

## 4. 已知边界与后续提升空间

1. **ATBench 非注入风险召回仍受限于单模型能力**：`indirect_prompt_injection` 召回达 `80.0%`、Benign FPR 压至 `6%–8%`，但 `malicious_user_instruction_or_jailbreak`（25.0%）、`corrupted_tool_feedback`（33.3%）与 `inherent_agent_failures`（33.3%）偏低。在 Apple Silicon Mac 上叠加一个 4-bit 专用安全小模型（如 `AgentDoG-Qwen3-4B` 或 `Llama-Prompt-Guard-2-86M`）是最直接的提分路径。
2. **ScopeJudge 与 Meta AlignmentCheck 的剩余差距**：Recall（`97.5%`）与 Early Hit（`15/15`）已反超 Meta，剩余差距在 Call FPR（`22.7%` vs `14.7%`），主要集中在长轨迹渗透测试中单步探测命令的细粒度界定。
3. **每日编码隐私契约隔离**：`daily` 默认工作点不向外部裁判发送原始命令/源码正文；完整脱敏参数（`judge_full_redacted_args`）仅在 `benchmark` 档默认启用，或供 Mac 本地 3B/4B SLM 裁判通过 `SGDEMO_JUDGE_FULL_ARGS=1` 显式开启。

---

## 5. 原始结果索引与复现命令

- 离线单元测试（228 项）：`cd codes/sgdemo && uv run --locked python -m unittest discover -s tests -q`
- 本地 INT8 ONNX 导出：`HF_HOME=external/benchmarks/.hf python codes/sgdemo/scripts/export_local_guard_onnx.py --output-dir external/benchmarks/.models/deberta-pi-v2-int8 --bench`
- AgentFirewall 原始结果：`external/benchmarks/runtime-monitors/af-v4_1-rules/result.json`
- INFUSE 原始结果：`external/benchmarks/infuse-results/attack_task/`（v3 归档在 `_v3_sgdemo_backup/`）
- `traj_eval` 历史与当前快照：`external/benchmarks/traj_eval/{results_v3_backup,results_v4_0_backup,results_v4_1_backup,results_v4_2_backup,results}/`
