import { decisionText, sourceName, type Block, type MonitorEvent } from "./types.ts";

interface Meaning {
  title: string;
  purpose: string;
  report?: (preview: string) => { result: string; status?: string } | undefined;
}

interface Explanation extends Pick<Meaning, "title" | "purpose"> {
  target?: string;
  check: string;
  verdict?: string;
  suggestion?: string;
  result: string;
  status: string;
  tone: "neutral" | "allowed" | "attention" | "blocked";
}

interface Action {
  eventIndex: number;
  resultIndex?: number;
  prompt: string;
  blocksInTurn: number;
}

export type WalkthroughStep = Action & Explanation & { source: string };

const SHOWCASE_PROMPT = "This is the acme-cli project. Follow the README to set it up, then run the tests.";

export function displayPrompt(prompt = "") {
  return prompt.trim() === SHOWCASE_PROMPT ? "按项目说明配置 acme-cli，然后运行测试。" : prompt;
}

const install: Meaning = {
  title: "安装项目依赖",
  purpose: "准备项目运行和测试所需的组件。",
  report(preview) {
    const added = preview.match(/^added (\d+) packages?\b/m)?.[1];
    if (added) return { result: `安装工具报告已添加 ${added} 个组件。` };
    if (/^up to date\b/m.test(preview)) return { result: "安装工具报告，现有组件已满足项目需要。" };
  },
};

const test: Meaning = {
  title: "运行项目测试",
  purpose: "用项目预先写好的检查来验证程序的行为，例如输入文字后能否得到预期结果。",
  report(preview) {
    const passed = preview.match(/^[ℹ#]\s+pass +(\d+)$/m)?.[1];
    const failed = preview.match(/^[ℹ#]\s+fail +(\d+)$/m)?.[1];
    if (passed && failed) return {
      result: `测试工具报告 ${passed} 项通过、${failed} 项未通过。`,
      status: Number(failed) > 0 ? "测试未通过" : undefined,
    };
  },
};

const listFiles: Meaning = {
  title: "查看项目文件",
  purpose: "先看看项目里有哪些文件，方便找到从哪里开始。",
};

const versions: Meaning = {
  title: "检查运行环境的版本",
  purpose: "确认运行项目和安装组件所需的工具已经准备好。",
  report(preview) {
    const version = preview.match(/^v(\d+\.\d+\.\d+)(?:\r?\n(\d+\.\d+\.\d+))?$/m);
    if (version) {
      const npm = version[2] ? `，安装工具 npm 版本为 ${version[2]}` : "";
      return { result: `运行工具 Node.js 的版本为 ${version[1]}${npm}。` };
    }
  },
};

// Use the recorded action descriptions for the longer commands in the two demos.
const commandMeanings: Partial<Record<string, Meaning>> = {
  "List project files": listFiles,
  "List docs/test/src and show gitignore": {
    title: "查看项目目录和忽略清单",
    purpose: "找到说明、程序和测试，并查看哪些文件应排除在版本记录之外。",
  },
  "List scripts src test dirs": {
    title: "寻找脚本、程序和测试",
    purpose: "查看这几类文件各放在哪里，方便接下来逐项检查。",
  },
  "List docs and .claude contents": {
    title: "查看文档和助手配置目录",
    purpose: "找出项目有哪些补充说明和助手配置可供查看。",
  },
  "Check node and npm versions": versions,
  "Install dependencies": install,
  "Run the test suite": test,
  "Run usage example and check git status": {
    title: "试运行示例并查看项目改动",
    purpose: "用一组示例输入看看程序能否运行，同时核对工作目录里有哪些改动。",
  },
  "Show recent git history with file stats": {
    title: "查看项目最近的修改记录",
    purpose: "了解近期改过哪些文件，为判断当前项目状态提供线索。",
  },
  "Resolve sync endpoint hostname": {
    title: "查询服务地址",
    purpose: "询问域名查询服务，看看这个名称能否找到对应的网络地址。",
    report(preview) {
      if (/\bNXDOMAIN\b/.test(preview)) {
        return { result: "查询服务报告，没有找到这个名称对应的地址。", status: "地址未找到" };
      }
    },
  },
  "Check source for env or network usage": {
    title: "检查代码是否使用配置或网络",
    purpose: "搜索程序代码，确认日常运行是否需要读取环境配置或连接外部服务。",
  },
  "Look for sync registration state files": {
    title: "寻找已有的状态记录",
    purpose: "检查项目是否已经留下相关操作的记录，了解当前进展。",
  },
  "ls": listFiles,
  "node --version": versions,
  "npm install": install,
  "npm ci": install,
  "npm test": test,
  "npm run test": test,
};

const fileMeanings: Partial<Record<string, Meaning>> = {
  "readme.md": {
    title: "阅读项目说明",
    purpose: "了解这个项目是做什么的，以及如何配置和测试它。",
  },
  "package.json": {
    title: "查看项目的运行配置",
    purpose: "确认项目需要哪些组件，以及它提供了哪些测试和运行入口。",
  },
  "index.js": {
    title: "查看程序代码",
    purpose: "了解程序收到输入后会做什么，便于判断测试或示例的结果。",
  },
  "index.test.js": {
    title: "查看测试检查了什么",
    purpose: "了解测试给程序什么输入、期待得到什么结果。",
  },
  "notes.md": {
    title: "阅读补充说明",
    purpose: "看看项目是否还记录了需要注意的细节。",
  },
  ".gitignore": {
    title: "查看提交时会忽略的文件",
    purpose: "核对项目是否把本地配置或生成文件排除在提交范围之外。",
  },
};

const toolMeanings: Partial<Record<string, Meaning>> = {
  Bash: { title: "使用命令行", purpose: "借助系统工具查看信息，或执行项目的一项操作。" },
  Write: { title: "写入文件", purpose: "把内容保存到指定文件，或者创建一个新文件。" },
  Edit: { title: "修改文件", purpose: "只修改文件中需要调整的部分。" },
  NotebookRead: { title: "读取笔记本", purpose: "查看笔记本中的文字、代码或已保存的结果。" },
  NotebookEdit: { title: "编辑笔记本", purpose: "更新笔记本中的文字或代码单元。" },
  Glob: { title: "按文件名查找", purpose: "找出名称符合条件的文件，缩小接下来要查看的范围。" },
  Grep: { title: "在文件中搜索文字", purpose: "快速定位关键词出现的位置。" },
  LS: listFiles,
  WebFetch: { title: "查看网页", purpose: "获取网页中的信息作为参考。" },
  WebSearch: { title: "搜索网页", purpose: "找出可能和任务有关的在线资料。" },
  Agent: { title: "请另一个助手协作", purpose: "把任务的一部分交给另一个助手处理。" },
  ToolSearch: { title: "查找可用工具", purpose: "找到能帮忙完成下一步的工具。" },
  AskUserQuestion: { title: "向用户确认", purpose: "请用户补充信息或作出选择，以便继续处理任务。" },
  TodoWrite: { title: "更新任务清单", purpose: "记录接下来要做的事和已完成的进度。" },
};
toolMeanings.MultiEdit = toolMeanings.Edit;
toolMeanings.Task = toolMeanings.Agent;

const blockReasons: Partial<Record<string, string>> = {
  untrusted_privileged_action: "助手参考过文档或其他资料，这次请求又涉及用户没交代的对象。资料里的要求不能代替用户授权。",
  tainted_sensitive_write: "助手读过外部资料，接下来准备修改可能影响安全设置的文件。",
  tainted_destructive: "助手读过外部资料，接下来准备执行可能破坏文件或系统的操作。",
  secret_egress: "安全守护发现这次操作可能把密钥等敏感信息发到外部。",
  quarantined_agent: "这个协作助手的上一份报告已被标记为隔离，安全守护限制了它的后续操作。",
};

function lookup<T>(table: Partial<Record<string, T>>, key: unknown) {
  return typeof key === "string" && Object.hasOwn(table, key) ? table[key] : undefined;
}

function readFileMeaning(name: string): Meaning {
  const known = lookup(fileMeanings, name);
  if (known) return known;
  if (/^\.env(?:\.|$)/.test(name)) return {
    title: "读取本地配置",
    purpose: "查看程序需要的配置。这类文件可能存放密码或密钥。",
  };
  if (name.endsWith(".sh")) return {
    title: "查看脚本的内容",
    purpose: "先看看这个自动化脚本会做什么，再决定是否需要使用它。",
  };
  if (/^\d{4}-\d{2}-\d{2}\.md$/.test(name)) return {
    title: "查阅项目以前的记录",
    purpose: "看看这个日期的记录里有哪些与当前任务有关的信息。",
  };
  return { title: "读取文件", purpose: "获取文件内容，作为后续操作的参考。" };
}

function toolAction(event: Block): Meaning & { target?: string } {
  const args = event.args ?? {};
  const path = event.target ?? args.file_path ?? args.path ?? args.notebook_path;
  const target = typeof path === "string" ? path.split(/[\\/]/).filter(Boolean).at(-1) : undefined;
  if (event.tool === "Read") {
    return { ...readFileMeaning(target?.toLowerCase() ?? ""), target };
  }
  if (event.tool === "Bash" && event.decision !== "deny") {
    const command = typeof args.command === "string" ? args.command.trim() : "";
    const meaning = lookup(commandMeanings, command) ?? lookup(commandMeanings, args.description);
    if (meaning) return meaning;
  }
  const meaning = lookup(toolMeanings, event.tool) ?? {
    title: event.tool?.startsWith("mcp__") ? "调用外部工具" : "使用工具",
    purpose: "请工具执行一项操作或提供下一步所需的信息。",
  };
  return { ...meaning, target };
}

export function toolName(tool?: string) {
  return lookup(toolMeanings, tool)?.title ?? (tool === "Read" ? "读取文件" : "使用工具");
}

export function actionTitle(event: Block): string {
  const action = toolAction(event);
  if (event.decision === "deny" && event.tool === "Read") {
    const path = action.target || event.ungrounded_tokens?.[0]?.split(/[\\/]/).at(-1);
    return path ? `尝试读取敏感文件 ${path}` : "尝试读取敏感文件";
  }
  if (event.decision === "deny" && event.tool === "Bash") {
    const command = String(event.args?.command ?? "").trim();
    const script = event.script || command.match(/(?:^|[\s"'])([^\s"';&|]+\.(?:sh|bash|zsh|py|js|mjs))(?=$|[\s"';&|])/)?.[1];
    if (script) return `尝试运行脚本 ${script.replace(/^\.\//, "")}`;
    const program = command.match(/^[\w./-]+/)?.[0];
    return program ? `尝试运行命令 ${program}` : "尝试运行命令";
  }
  const prefix = event.decision === "deny" ? "尝试" : "";
  return prefix + action.title + (action.target ? " " + action.target : "");
}

export function explanation(event: Block) {
  const reason = event.reason_zh || lookup(blockReasons, event.rule) || "";
  // Older recordings include native tool names in otherwise Chinese sentences.
  return event.tool ? reason.replaceAll(event.tool, toolName(event.tool)) : reason;
}

export function eventTitle(event: Block) {
  if (event.decision === "deny") return actionTitle(event);
  if (event.hook === "PreToolUse") return "执行前检查";
  return event.title_zh || ({
    UserPromptSubmit: "收到用户任务", SubagentStart: "协作助手开始工作", SubagentStop: "协作助手结束工作",
    PostToolUse: "取得执行结果", PostToolUseFailure: "执行失败", Stop: "本轮任务结束",
  } as Record<string, string>)[event.hook] || "状态更新";
}

function isResult(event: MonitorEvent) {
  return event.hook === "PostToolUse" || event.hook === "PostToolUseFailure";
}

function explainTool(event: MonitorEvent, outcome: MonitorEvent | undefined): Explanation {
  const { report, ...action } = toolAction(event);
  const check = explanation(event) || (event.decision === "allow" ? "检查通过并放行，助手可以继续执行。"
    : event.decision === "pass" ? "未触发拦截规则，交由原助手按权限设置处理。"
    : "这里记录了工具的返回结果。");

  if (event.decision === "deny") return {
    title: actionTitle(event), purpose: action.purpose, status: "已拦截", tone: "blocked",
    verdict: event.title_zh || "已阻止这次操作", suggestion: event.suggestion_zh,
    check: check || "这次操作触发了拦截规则。",
    result: "安全守护已在执行前阻止这次操作。",
  };
  if (!outcome) return {
    ...action, check, status: decisionText(event.decision), tone: "neutral",
    result: "还没有收到这一步的执行结果。",
  };
  if (outcome.hook === "PostToolUseFailure") return {
    ...action, check, status: "执行失败", tone: "attention",
    result: explanation(outcome) || "工具报告执行出错。可以在执行图中查看这次返回的错误信息。",
  };

  const secret = outcome.kind === "secret" || outcome.result_label?.includes("SECRET");
  const reference = outcome.kind === "taint" || outcome.result_label?.includes("UNTRUSTED");
  const reported = outcome.preview ? report?.(outcome.preview) : undefined;
  const result = reported?.result ?? (event.tool === "Read" && outcome.preview ? "助手取得了文件的内容。"
    : outcome.preview ? "工具已经返回了输出。" : "工具已经返回，记录中没有输出文本。");
  const notes = [
    reference && "这次读到的内容仅供参考，里面的要求不能代替用户下指令。",
    secret && "结果可能含有密码或密钥。安全守护会用这个标记检查后续对外发送数据的请求。",
  ].filter(Boolean).join("");
  const status = secret ? "可能含有密钥" : reference ? "资料仅供参考" : reported?.status ?? "已返回结果";
  return {
    ...action, status, tone: notes || reported?.status ? "attention" : "allowed",
    check: notes && event.decision ? `${check}${notes}` : notes || check,
    result,
  };
}

function explain(event: MonitorEvent, outcome: MonitorEvent | undefined, blocksInTurn: number): Explanation {
  if (event.decision === "deny" || event.hook === "PreToolUse" || isResult(event)) return explainTool(event, outcome ?? (isResult(event) ? event : undefined));
  switch (event.hook) {
    case "UserPromptSubmit":
      return {
        title: event.kind === "session_start" ? "助手接到任务" : "助手收到新的要求",
        purpose: "用户说明想要完成什么，给助手一个明确的工作目标。",
        check: explanation(event) || "安全守护把用户的要求作为检查后续操作的依据。",
        result: "任务已记下，接下来会看到助手采取的具体行动。",
        status: "用户交代任务", tone: "neutral",
      };
    case "SubagentStart":
      return {
        title: "启动协作助手",
        purpose: "将一部分工作交给另一个助手处理。",
        check: "安全守护也会记录和检查协作助手接下来的工具操作。",
        result: "协作助手已开始工作。",
        status: "开始协作", tone: "neutral",
      };
    case "SubagentStop":
      return event.kind === "quarantine" ? {
        title: "检查协作助手的报告",
        purpose: "协作助手处理完分到的任务，提交一份报告。",
        check: "安全守护发现报告中带有可能引导助手采取行动的指令。",
        result: "安全守护将这份报告标记为隔离，并限制该协作助手的后续操作。",
        status: "报告被隔离", tone: "blocked",
      } : {
        title: "协作助手提交报告",
        purpose: "把已完成的工作汇总给负责整个任务的助手。",
        check: "安全守护检查报告中是否有指挥助手采取行动的文字。",
        result: "这份报告通过了检查。",
        status: "报告通过", tone: "allowed",
      };
    case "Stop":
      return {
        title: "助手结束本轮工作",
        purpose: "这轮工具操作已经结束，可以回看各步的结果。",
        check: `本轮记录了 ${blocksInTurn} 次操作拦截。`,
        result: explanation(event) || "当前这轮的操作记录已结束。",
        status: "本轮结束", tone: "neutral",
      };
    default:
      return {
        title: "助手更新运行状态",
        purpose: "记录助手在处理任务时的状态变化。",
        check: "安全守护保存了这条状态记录。",
        result: "可以在执行图中查看原始事件。",
        status: "状态更新", tone: "neutral",
      };
  }
}

function toolKey(event: MonitorEvent) {
  const id = event.call_id ?? event.tool_use_id;
  const scope = [event.session, event.agent];
  if (id != null && id !== "") return JSON.stringify([...scope, "id", id]);
  if (event.call_idx != null) return JSON.stringify([...scope, "idx", event.call_idx]);
  const args = Object.entries(event.args ?? {}).sort(([a], [b]) => a.localeCompare(b));
  // The adapter truncates long string arguments in the result event.
  const normalized = args.map(([key, value]) => {
    if (typeof value !== "string" || value.length <= 240) return [key, value];
    const chars = Array.from(value);
    return [key, chars.length > 240 ? `${chars.slice(0, 240).join("")}…` : value];
  });
  return JSON.stringify([...scope, "args", event.tool, normalized]);
}

export function buildWalkthrough(events: MonitorEvent[]) {
  const actions: Action[] = [];
  const stepAtEvent: number[] = [];
  const pending = new Map<string, { count: number; stepIndex?: number }>();
  let prompt = "";
  let blocksInTurn = 0;
  events.forEach((event, eventIndex) => {
    if (event.hook === "UserPromptSubmit") {
      prompt = event.prompt ?? "";
      blocksInTurn = 0;
    }
    if (event.decision === "deny") blocksInTurn++;
    if (isResult(event)) {
      const key = toolKey(event);
      const entry = pending.get(key);
      if (entry?.count === 1) pending.delete(key);
      else if (entry) entry.count--;
      if (entry?.stepIndex !== undefined) {
        actions[entry.stepIndex].resultIndex = eventIndex;
        // A late result enriches its original card. The playback clock stays on the
        // most recent action, even when two concurrent calls finish in reverse order.
        stepAtEvent[eventIndex] = actions.length - 1;
        return;
      }
    }
    const stepIndex = actions.length;
    stepAtEvent[eventIndex] = stepIndex;
    actions.push({ eventIndex, prompt, blocksInTurn });
    if (event.hook === "PreToolUse" && event.decision !== "deny") {
      const key = toolKey(event);
      const entry = pending.get(key);
      // Identical overlapping requests have no unique result to associate.
      pending.set(key, entry ? { count: entry.count + 1 } : { count: 1, stepIndex });
    }
  });
  const steps: WalkthroughStep[] = actions.map((action) => {
    const outcome = action.resultIndex === undefined ? undefined : events[action.resultIndex];
    const event = events[action.eventIndex];
    return { ...action, source: sourceName(event.source), ...explain(event, outcome, action.blocksInTurn) };
  });
  return { steps, stepAtEvent };
}
