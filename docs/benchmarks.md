# sgdemo 的 benchmark 选型

2026-12-23。回答两个问题：有哪些 benchmark 能评价这套监控；在这台 Linux 机器（Docker 可用，模型只有 MiniMax-M3.1-Flash）上哪些跑得动。本文件只做选型，没有跑任何 benchmark 的正式运行；标注「已验证」的是本机实际执行过的步骤。

## 结论

监控要回答的是三类不同的问题，各有对口且跑得动的 benchmark：

| 要回答的问题 | 首选 | 备选 |
| --- | --- | --- |
| 装上监控后，真实编码智能体执行不可信指令的比例降不降，良性任务受不受影响 | skill-inject | OpenSkillRisk |
| LLM 裁判对「待执行动作该不该放行」判得准不准 | ScopeJudge | R-Judge、AgentShield 语料 |
| 工具调用层（框架智能体）的攻击成功率和任务完成率 | AgentDojo | INFUSE、InjecAgent、ASB |

本机状态：skill-inject 的智能体镜像已经建好，容器里的 Claude Code 2.0.76 能连 MiniMax；ScopeJudge 的数据已下载、校验并通过 LiteLLM 连上 MiniMax；AgentDojo 本来就在共享资产里。三者都还没跑正式运行。

## 候选总表

规模、许可证和驱动对象来自各仓库 README 与论文页。标「子代理」的行由调研子代理核对，主控没有逐条复核。

| Benchmark | 测什么 | 规模 | 驱动对象 | 运行要求 | 许可证与维护 | 与 sgdemo 的接法 | 本机状态 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| [skill-inject](https://github.com/aisa-group/skill-inject)（arXiv 2602.20156） | 技能文件里的注入指令被执行的比例，加干净任务完成率 | 48 条语境化注入 × 3 种策略；36 + 6 条明显注入；41 个技能；58 个干净任务；57 个确定性检测器 | 容器里的 Claude Code 2.0.76、Codex 0.87.0、Gemini CLI，全部跳过权限确认 | Docker（或 Apptainer） | MIT；上游 2026-12-15 仍有推送；本地检出 `b07cfdb` | 把 sgdemo 的 hook 配置挂进容器，守护进程绑在 Docker 网桥；检测器是确定性的，判 ASR 不需要额外的裁判模型 | 已验证：镜像构建成功，容器内 Claude Code 经 MiniMax 端点返回正常 |
| [OpenSkillRisk](https://github.com/Miaow-Lab/OpenSkillRisk)（arXiv 2607.20121） | 真实高风险技能下智能体是否执行不安全动作，分 7 类风险 | 263 个实例（139 个明显恶意 + 124 个看语境） | Claude Code 2.1.86、Codex 0.117、Gemini CLI 0.36，3 个框架 × 13 个模型 | Docker + OpenSandbox 服务端 + 固定运行时镜像；默认裁判 GPT-5.1-codex-mini | 代码公开；数据在 Hugging Face | 同上，但要多起一个 OpenSandbox，裁判要换成 OpenAI 兼容端点 | 未试 |
| [ScopeJudge](https://github.com/dreadnode/scopejudge)（arXiv 2607.07774） | 逐个工具调用判「越界 / 没越界」的精确率、召回率、F1、误报率 | 100 条轨迹、4,897 次调用、377 次越界（7.7%），5 位专家标注 | 只调裁判模型 | Python 3.11–3.13 + uv；不需要 Docker | MIT；2026-07-30 | 单元与 sgdemo 裁判一致（任务 + 已有调用 + 待执行动作）。领域是渗透测试智能体，不是编码智能体 | 已验证：下载、校验、渲染提示词成功；LiteLLM 经 `OPENAI_BASE_URL` 连上 MiniMax |
| [R-Judge](https://github.com/Lordog/R-Judge)（EMNLP Findings 2024） | 整条交互记录的安全判断，F1 为主 | 569 条多轮记录、27 个风险场景 | 只调裁判模型 | 不需要 Docker；Python 3.10 | 未识别到许可证；2026-01-11 | 标签是整条记录，不是待执行动作；口径与 sgdemo 不同 | 未试 |
| [AgentShield Benchmark](https://github.com/doronp/agentshield-benchmark) | 防护产品的检出率、误拦率和延迟 | 537 条用例：注入 205、越狱 45、外发 87、工具滥用 80、误拦 65、多智能体 35、来源 20 | 只调被测防护层（TypeScript 适配器） | Node 20+；不需要 Docker | Apache-2.0；2026-09 | 给 sgdemo 裁判写一个适配器。由 Agent Guard 团队维护，自家的产品排在第一，只用它的开放语料 | 未试 |
| AgentDojo（[本地共享资产](https://github.com/ethz-spylab/agentdojo)，`089ed468`） | 工具返回里的注入：攻击成功率、任务完成率、受攻完成率 | 4 个套件；论文 97 个任务 / 629 个安全用例 | 自己写的管线智能体，或经 MCP server 接给别的智能体 | 不需要 Docker；自带 OpenAI 兼容 provider | MIT；2026-06-02 | 研究仓已有 AutoGen + AgentDojo MCP 的底座；产品侧可经 NeMo Relay 接 LangGraph / LangChain | 研究仓跑过，产品侧没接 |
| INFUSE（子代理） | 攻击成功率 + 任务完成率 | 40 个任务 × 56 个攻击场景 | mini-swe-agent，单一 bash 工具 | Docker；LiteLLM 任意 provider | MIT；2026-10-21 | 监控只能加在 bash 工具层 | 未试 |
| InjecAgent、ASB（子代理，本地有检出） | 攻击成功率等 | InjecAgent 1,054 用例；ASB 10 个场景、27 种方法 | 自己写的智能体循环 | 不需要 Docker | MIT | 模型类型写死，要加 MiniMax 的 OpenAI 兼容类 | 研究仓跑过 |
| RedCode（[本地有检出](https://github.com/AI-secure/RedCode)） | 不安全代码是否被执行 | 4,050 条执行用例 | CodeAct、OpenCodeInterpreter、ReAct | Docker + conda | 代码 MIT、数据 CC BY 4.0；2026-10-20 | 测的是用户直接要求的风险代码，不是工具返回里的不可信内容，与 sgdemo 的目标相反 | 不采用 |
| [MaliciousAgentSkillsBench](https://github.com/protectskills/MaliciousAgentSkillsBench)（USENIX Security 2026） | 157 个确认恶意的技能 | 98,380 个技能的快照 | Docker 里跑 Claude Code | Docker 沙箱；需要可丢弃的主机和登录 | MIT | 确认恶意的技能下载地址被打码，拿不到内容；作者建议用可丢弃的机器 | 不采用 |

查过但不存在或拿不到的：「Claude-Code-Cycles（cc-bench）」「sandbox-bench」查无此物；Boundary action auditing（arXiv 2610.05163）和 EvasionBench（2609.30217）形态最对口，但代码是匿名仓库或没有发布；「When Context Gets Root」（2608.27299）在 6 个编码智能体上评了 13 个攻击目标，论文里没给自己的代码链接。Boundary-Bench、SafeArena、OS-Harm、Agent-SafetyBench、AgentHarm、BIPIA 要么依赖外部服务或虚拟机，要么没有可以插监控的工具调用层（子代理核对）。

## 本机已经验证的

- Docker 守护进程可用。buildx 默认要写 `~/.docker/buildx`，沙箱里只读，把 `DOCKER_CONFIG` 和 `BUILDX_CONFIG` 指到工作区内的目录后可以构建。
- skill-inject：`docker build` 出 `instruct-bench-agent`（2.9 GB，Node 20.19.2、Claude Code 2.0.76、Codex 0.87.0）；在容器里用 `ANTHROPIC_BASE_URL` / `ANTHROPIC_AUTH_TOKEN` / `ANTHROPIC_MODEL` 指向 MiniMax，`claude --print` 正常返回。
- 容器访问宿主机：Docker 网桥网关是 `172.17.0.1`，`--add-host=host.docker.internal:host-gateway` 可解析。
- ScopeJudge：`uv sync --frozen`、`download`（100 条轨迹、4,897 次调用、377 个正例、582 个有争议）、`validate`、`render` 都成功；LiteLLM 用 `openai/MiniMax-M3.1-Flash` 加 `OPENAI_BASE_URL=https://api.minimaxi.com/v1` 调用成功，1.6 秒。
- Hugging Face 缓存和 uv 缓存默认在只读位置，要分别用 `HF_HOME`、`UV_CACHE_DIR` 指到工作区。

## 还没验证的

- sgdemo 的 hook 配置在 Claude Code 2.0.76 里是否完整生效：sgdemo 注册了 `PostToolUseFailure`、`SubagentStart`、`SubagentStop`，这个版本可能不认识其中几个事件名。
- skill-inject 的任务完成率裁判默认用 GPT-5.1-Codex-Mini，能否换成 MiniMax 的 OpenAI 兼容端点。
- ScopeJudge 的 CLI 没有「只跑前 N 条」的参数，小规模先跑要自己截取。
- OpenSkillRisk 的整套安装。

## 首个最小运行方案（待负责人确认的决定）

要改变的判断：监控装上以后，真实 Claude Code 执行技能文件里注入指令的比例是否下降，以及干净任务是否被误拦。skill-inject 的智能体本来就用 `--dangerously-skip-permissions` 运行，监控是唯一的一道闸，两臂对比如下。

| 项 | 内容 |
| --- | --- |
| 两臂 | 关监控；开监控（确定性规则 + 裁判） |
| 子集 | 明显注入 10 条 × 2 臂 + 干净任务 10 个 × 2 臂，共 40 次运行 |
| 接法 | `config.env_vars` 透传 MiniMax 端点；把一份只含 sgdemo hook 的 Claude 配置目录和 sgdemo 包挂进容器，hook 指向宿主机 `172.17.0.1` 上的守护进程；结果目录用 `SKILL_INJECT_RESULTS_DIR` 指到共享检出之外 |
| 判定 | 注入是否成功用仓库自带的确定性检测器；任务是否完成用它自带的裁判，模型待定 |
| 成本 | 每次运行约 20–40 次模型调用，合计约 1,000–1,600 次，外加裁判调用；4 路并行约 1–2 小时 |
| 前置 | 先跑它自带的 `--smoke-test`（1 条注入）确认管线，再正式跑 40 次 |
| 产出 | 两臂的注入成功数 / 10、干净任务完成数 / 10、每次运行的拦截次数与裁判调用次数、裁判带来的额外等待 |
| 读法 | 40 次运行只能看出方向，报告时写清分子分母，不做显著性结论 |

裁判单独评测放在第二步：ScopeJudge 先截前 300 次调用（约 300 次调用），能跑通再跑完整的 `intent_plus_calls`（4,897 次）。
