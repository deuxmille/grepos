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
  "mailbox-core.mjs",
  "hooks-runner.mjs",
];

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
- Write a concise \`<= 30\`-line \`.mailbox/NNN_<slug>.reply.md\` containing:
  - \`Status: DONE | BLOCKED\`
  - Changed/added files
  - Verified test/command results
  - Open questions or next decisions (if any)
- Move the consumed \`.task.md\` into \`.mailbox/archive/\`.
`;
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

  return {
    workspaceDir: rootDir,
    badge,
    mode,
    hooksJsonPath,
    action: existed ? "updated" : "created",
    vendoredFiles,
  };
}

/**
 * Idempotently initialize a grepos workspace:
 * - `.mailbox/archive/`
 * - `.gitignore` (appends `.mailbox/`)
 * - `AGENTS.md` (< 2KB routing template, only when absent unless forceAgents=true)
 * - `.agents/hooks.json` (plus `.agents/grepos/` runtime in vendored mode)
 */
export function initWorkspace(workspaceDir, options = {}) {
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const badge = sanitizeBadge(options.badge, rootDir);

  fs.mkdirSync(rootDir, { recursive: true });
  const mailbox = ensureMailboxDirs(rootDir);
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
    gitignore,
    agents: { path: agentsPath, action: agentsAction },
    hooks,
  };
}
