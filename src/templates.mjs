/**
 * Idempotent workspace initializer and Antigravity `.agents/hooks.json` generator.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureMailboxDirs, sanitizeBadge } from "./mailbox-core.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const VENDORED_RUNTIME_FILES = [
  "safety-guard.mjs",
  "progress-gate.mjs",
  "mailbox-core.mjs",
  "hooks-runner.mjs",
];
const OBSOLETE_VENDORED_FILES = ["gmail-notify.mjs", "mcp-server.mjs"];

const PRE_TOOL_MATCHER = "run_command|bash|shell|.*run_checks.*|.*apply_edits.*";
const POST_TOOL_MATCHER = ".*(?:write|edit|replace|command|apply_edits).*";

function sanitizeCliBadgeArg(rawBadge, workspaceDir) {
  const base = sanitizeBadge(rawBadge, workspaceDir);
  const safe = base.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^_+|_+$/g, "");
  return safe || "WORKSPACE";
}

/**
 * Generate a < 2KB routing-style AGENTS.md template for a grepos workspace.
 */
export function buildAgentsTemplate(badge) {
  const label = sanitizeBadge(badge);
  return `# AGENTS.md — ${label}

> Managed with \`grepos\` zero-server \`.mailbox/\` asynchronous workflow. Keep this routing file under 2 KB.

## 1. Repository Role & Guardrails
- **Workspace Badge**: \`${label}\`
- **Scope**: Stay strictly within this workspace unless explicitly instructed otherwise.
- **Safety**: Never bulk-kill processes by name (\`taskkill /IM\`, \`Stop-Process -Name\`, \`pkill\`), tamper with system proxy settings, or push/publish without explicit approval.

## 2. Verification Gate
- Run the repository's syntax checks and unit tests before reporting completion.
- Keep commits local unless explicitly asked to push.

## 3. Asynchronous Mailbox Protocol (\`.mailbox/\`)
- Read **only** the assigned \`.mailbox/NNN_<slug>.task.md\`. **Never** scan \`.mailbox/archive/\`.
- **No Bare Stop**: Never stop mid-task after reporting progress or asking the user to reply "continue" without writing \`.reply.md\`; finish end-to-end with \`Status: DONE\`, or write \`Status: BLOCKED\` immediately on genuine human gates (login/QR/CAPTCHA/KYC/payment/approval).
- Write a concise \`<= 30\`-line \`.mailbox/NNN_<slug>.reply.md\` containing \`Status: DONE | BLOCKED\`, \`Gmail: SENT\`, changed files, verified test results, and open questions.
- Send the \`<= 30\`-line reply body as a plain-text self-email via your built-in Gmail tool with exact subject \`[GREPOS-REPLY] [${label}] <replyFile> | Status=<DONE|BLOCKED>\`.
- Move the consumed \`.task.md\` into \`.mailbox/archive/\`.
`;
}

/**
 * Generate a sanitized generic `.mailbox/ARCHITECT.md` bootstrap protocol for
 * Gemini Desktop architect conversations (stored inside `.mailbox/` so Antigravity
 * executors never misload architect read-only rules).
 */
export function buildArchitectTemplate(badge = "") {
  const label = badge && String(badge).trim() ? sanitizeBadge(badge) : "<BADGE>";
  return `# Gemini 桌面端总架构师就位协议 (\`ARCHITECT.md\`)

> **双端统一会话命名（强烈建议）**：
> - **Gemini 桌面端总脑**首句发送：**\`[${label} 总脑] 读 .mailbox/ARCHITECT.md 就位\`**
> - **Antigravity 执行官**常驻会话钉选：**\`/rename [${label}] Executor\`**（Sidecar 自动唤醒优先按 \`[${label}]\` 标题精确匹配会话）
> （注：本文件存放在 \`.mailbox/ARCHITECT.md\` 而非根目录 \`GEMINI.md\`，以防执行 Agent 误加载总架构师的只读约束。）

## 1. 你的角色与首轮动作
你是当前已挂载工作区的**总架构师**，与 Antigravity IDE / \`agy\` 中的**执行官 Agent** 通过当前工作区顶层唯一的 \`.mailbox/\` 异步协作。
- **首轮就位动作**：只读读取工作区根目录的 \`AGENTS.md\` 以及 \`.mailbox/\` 顶层文件列表（若存在 \`.mailbox/ROADMAP*.md\` 一并读取；**严禁**扫描 \`.mailbox/archive/\` 历史归档或全量遍历源码树），以 **\`[${label} 总脑]\`** 开头，用 **不超过 4 行** 汇报当前工作区定位与待办状态。

## 2. 四条协作铁律
1. **极速响应与禁 Canvas**：全程禁用 Canvas 侧边栏，所有方案、分析与口令一律在对话中用紧凑 Markdown 直出；纯方案探讨若无需查证具体源码，**零工具调用直接快回**。
2. **严格写盘门控**：探讨与诊断阶段严格只输出分析判断，未经用户明确发出「派单 / 发单」指令，**绝不擅自修改业务源码**，也不要在主对话里替执行 Agent 逐行手改大文件。
3. **派单规范**：用户拍板派单时，向顶层 \`.mailbox/\` 写入递增编号的 \`NNN_<slug>.task.md\`（写清背景目标、涉及文件、红线约束与可执行验收命令，硬限回执 \`<= 30\` 行且禁贴长日志/Diff）。Sidecar 将自动唤醒对应常驻会话；执行完成后，执行官会自动通过内置 OAuth Gmail 自发 \`[GREPOS-REPLY] [${label}] <replyFile> | Status=<DONE|BLOCKED>\` 并在回执中标记 \`Gmail: SENT\`。
4. **看信闭环**：当用户发送「看信」或 Gmail 收到 \`[GREPOS-REPLY] [${label}]\` 通知时，读取顶层 \`.mailbox/*.reply.md\` 并按需抽检关键改动，确认通过后将该 \`.reply.md\` 移入 \`.mailbox/archive/\`（保持信箱顶层 \`0\` 残留），用不超过 10 行汇报验收结论。
`;
}

/**
 * Idempotently ensure `.mailbox/ARCHITECT.md` exists without overwriting user edits.
 */
export function ensureArchitectDoc(workspaceDir, options = {}) {
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const mailboxDir = path.join(rootDir, ".mailbox");
  const architectPath = path.join(mailboxDir, "ARCHITECT.md");
  if (!fs.existsSync(mailboxDir)) {
    if (options.onlyIfMailboxExists) {
      return { path: architectPath, action: "skipped" };
    }
    ensureMailboxDirs(rootDir);
  }
  const existed = fs.existsSync(architectPath);
  if (existed && !options.force) {
    return { path: architectPath, action: "kept" };
  }
  fs.writeFileSync(architectPath, buildArchitectTemplate(options.badge), "utf8");
  return { path: architectPath, action: existed ? "overwritten" : "created" };
}

/**
 * Build a zero-metacharacter cross-platform hook command string compatible with
 * both Windows `cmd /c` and Unix `sh -c`, regardless of whether the hook runs
 * with CWD = `<workspace>/.agents` or `<workspace>`.
 */
export function buildHookCommand(eventSlug, badge, options = {}) {
  const mode = options.mode || "vendored";
  const safeBadge = sanitizeCliBadgeArg(badge, options.dir);

  if (mode === "global") {
    return `grepos hook ${eventSlug} --badge ${safeBadge}`;
  }

  if (mode === "linked") {
    const runnerPath = path.resolve(__dirname, "hooks-runner.mjs");
    return `node "${runnerPath}" ${eventSlug} --badge ${safeBadge}`;
  }

  // Default "vendored" mode: zero absolute paths, zero shell metacharacters, works in .agents/ or repo root.
  const loader =
    "var f=require('fs'),p=require('path'),u=require('url'),h=0;" +
    "for(var r of['grepos/hooks-runner.mjs','.agents/grepos/hooks-runner.mjs','../src/hooks-runner.mjs','src/hooks-runner.mjs']){" +
    "var s=p.resolve(r);if(f.existsSync(s)){h=1;import(u.pathToFileURL(s).href)" +
    ".then(function(m){return m.runHookCli(process.argv.slice(1))})" +
    ".catch(function(){process.stdout.write('{}')});break;}}" +
    "if(h===0)process.stdout.write('{}')";

  return `node -e "${loader}" -- ${eventSlug} --badge ${safeBadge}`;
}

/**
 * Build the Antigravity `.agents/hooks.json` named hook entry for `grepos`.
 */
export function buildGreposHookSpec(badge, options = {}) {
  return {
    enabled: true,
    SessionStart: [
      {
        type: "command",
        command: buildHookCommand("session-start", badge, options),
        timeout: 10,
      },
    ],
    PreToolUse: [
      {
        matcher: PRE_TOOL_MATCHER,
        hooks: [
          {
            type: "command",
            command: buildHookCommand("pre-tool-use", badge, options),
            timeout: 10,
          },
        ],
      },
    ],
    PostToolUse: [
      {
        matcher: POST_TOOL_MATCHER,
        hooks: [
          {
            type: "command",
            command: buildHookCommand("post-tool-use", badge, options),
            timeout: 10,
          },
        ],
      },
    ],
    Stop: [
      {
        type: "command",
        command: buildHookCommand("stop", badge, options),
        timeout: 10,
      },
    ],
  };
}

/**
 * Idempotently ensure `.mailbox/` is listed in `<workspace>/.gitignore`.
 */
export function ensureGitignoreMailbox(workspaceDir) {
  const gitignorePath = path.join(path.resolve(workspaceDir), ".gitignore");
  if (!fs.existsSync(gitignorePath)) {
    fs.writeFileSync(gitignorePath, ".mailbox/\n", "utf8");
    return { path: gitignorePath, action: "created" };
  }

  const content = fs.readFileSync(gitignorePath, "utf8");
  const lines = content.split(/\r?\n/).map((line) => line.trim());
  const alreadyIgnored = lines.some((line) => line === ".mailbox/" || line === ".mailbox" || line === "/.mailbox/");
  if (alreadyIgnored) {
    return { path: gitignorePath, action: "unchanged" };
  }

  const needsLeadingNewline = content.length > 0 && !content.endsWith("\n");
  const updated = `${content}${needsLeadingNewline ? "\n" : ""}.mailbox/\n`;
  fs.writeFileSync(gitignorePath, updated, "utf8");
  return { path: gitignorePath, action: "updated" };
}

/**
 * Install or update `.agents/hooks.json` (preserving unrelated named hooks).
 * In default `vendored` mode, copies the 3 zero-dependency runtime files into `.agents/grepos/`.
 */
export function installHooks(workspaceDir, options = {}) {
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const badge = sanitizeBadge(options.badge, rootDir);
  const mode = options.mode || "vendored";
  const agentsDir = path.join(rootDir, ".agents");
  const hooksJsonPath = path.join(agentsDir, "hooks.json");

  fs.mkdirSync(agentsDir, { recursive: true });

  const vendoredFiles = [];
  const isSelfRepo =
    path.resolve(rootDir, "src", "hooks-runner.mjs").toLowerCase() ===
    path.resolve(__dirname, "hooks-runner.mjs").toLowerCase();
  if (mode === "vendored" && !isSelfRepo) {
    const runtimeDir = path.join(agentsDir, "grepos");
    fs.mkdirSync(runtimeDir, { recursive: true });
    for (const fileName of VENDORED_RUNTIME_FILES) {
      const src = path.join(__dirname, fileName);
      const dst = path.join(runtimeDir, fileName);
      fs.copyFileSync(src, dst);
      vendoredFiles.push(path.relative(rootDir, dst));
    }
    for (const obsolete of OBSOLETE_VENDORED_FILES) {
      const oldPath = path.join(runtimeDir, obsolete);
      try {
        if (fs.existsSync(oldPath)) fs.unlinkSync(oldPath);
      } catch {
        // best-effort cleanup
      }
    }
  }

  let existing = {};
  let existed = false;
  if (fs.existsSync(hooksJsonPath)) {
    existed = true;
    try {
      const parsed = JSON.parse(fs.readFileSync(hooksJsonPath, "utf8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        existing = parsed;
      }
    } catch {
      existing = {};
    }
  }

  const merged = {
    ...existing,
    grepos: buildGreposHookSpec(badge, { mode, dir: rootDir }),
  };

  fs.writeFileSync(hooksJsonPath, `${JSON.stringify(merged, null, 2)}\n`, "utf8");

  const architect = ensureArchitectDoc(rootDir, {
    onlyIfMailboxExists: !options.ensureArchitect,
    badge,
  });

  return {
    workspaceDir: rootDir,
    badge,
    mode,
    hooksJsonPath,
    action: existed ? "updated" : "created",
    vendoredFiles,
    architect,
  };
}

/**
 * Idempotently initialize a grepos workspace:
 * - `.mailbox/archive/` & `.mailbox/ARCHITECT.md`
 * - `.gitignore` (appends `.mailbox/`)
 * - `AGENTS.md` (< 2KB routing template, only when absent unless forceAgents=true)
 * - `.agents/hooks.json` (plus `.agents/grepos/` runtime in vendored mode)
 */
export function initWorkspace(workspaceDir, options = {}) {
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const badge = sanitizeBadge(options.badge, rootDir);

  fs.mkdirSync(rootDir, { recursive: true });
  const mailbox = ensureMailboxDirs(rootDir);
  const architect = ensureArchitectDoc(rootDir, { badge });
  const gitignore = ensureGitignoreMailbox(rootDir);

  const agentsPath = path.join(rootDir, "AGENTS.md");
  const hadAgents = fs.existsSync(agentsPath);
  let agentsAction = "kept";
  if (!hadAgents || options.forceAgents) {
    fs.writeFileSync(agentsPath, buildAgentsTemplate(badge), "utf8");
    agentsAction = hadAgents ? "overwritten" : "created";
  }

  const hooks = installHooks(rootDir, { badge, mode: options.mode || "vendored" });

  return {
    workspaceDir: rootDir,
    badge,
    mailboxDir: mailbox.mailboxDir,
    archiveDir: mailbox.archiveDir,
    architect,
    gitignore,
    agents: { path: agentsPath, action: agentsAction },
    hooks,
  };
}
