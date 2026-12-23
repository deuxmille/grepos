import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { evaluateCommand, evaluateToolCall } from "../src/safety-guard.mjs";
import {
  buildWindowsNotificationScript,
  escapePowerShellSingleQuoted,
  escapeXml,
  findConversationInGeminiStore,
  formatReviewCommand,
  formatWakeupCommand,
  handleReplies,
  loadMailboxState,
  normalizeWakeupMode,
  pruneArchived,
  readMailboxConfig,
  recordConversationId,
  resolveConversationId,
} from "../src/mailbox-core.mjs";
import { processHookEvent } from "../src/hooks-runner.mjs";
import { buildAgentsTemplate, buildArchitectTemplate, ensureArchitectDoc, initWorkspace, installHooks } from "../src/templates.mjs";
import { formatStatusTable, scanStatus } from "../src/status.mjs";
import { dispatchTaskWakeup, scanAndDispatchOnce, startMailboxWatcher } from "../src/watcher.mjs";
import { installSidecar } from "../src/sidecar.mjs";
import { discoverGitRepos, mergeBookmarksXml, syncSourcetreeBookmarks } from "../src/sourcetree.mjs";
import {
  evaluateProgressGate,
  getCircuitStatus,
  recordProgressDispatch,
  resetCircuit,
} from "../src/progress-gate.mjs";
import {
  executeMcpTool,
  formatMcpResponse,
  installMcpConfigs,
} from "../src/mcp-server.mjs";
import {
  buildReplyEmailPayload,
  parseWindowsProxyRegistry,
  resolveProxyUrl,
  sendGmailReply,
  sendSmtpTlsMail,
  setupGmailConfig,
} from "../src/gmail-notify.mjs";
import net from "node:net";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

function makeTempDir(prefix = "grepos-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rmDirSafe(dirPath) {
  fs.rmSync(dirPath, { recursive: true, force: true });
}

// ---------------------------------------------------------------------------
// 1. safety-guard tests
// ---------------------------------------------------------------------------

test("safety-guard allows single-PID termination and read-only diagnostics", () => {
  const safeCommands = [
    "taskkill /PID 12345 /F",
    "taskkill /F /T /PID 4096",
    "Stop-Process -Id 12345 -Force",
    "Stop-Process -Id 9876",
    "Stop-Process 54321",
    "kill -9 12345",
    "netsh winhttp show proxy",
    'reg query "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyServer',
    'Get-ItemProperty "HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" -Name ProxyEnable',
    "node --test tests/grepos.test.mjs",
    'git commit -m "guard against taskkill /IM, Stop-Process -Name, pkill, shutdown, and ProxyServer"',
    'rg "Stop-Process -Name" src/',
    'echo "Do not run netsh winhttp set proxy"',
  ];

  for (const cmd of safeCommands) {
    const verdict = evaluateCommand(cmd);
    assert.equal(verdict.allowed, true, `Expected safe command to be allowed: ${cmd}`);
    assert.equal(verdict.decision, "allow");
  }
});

test("safety-guard blocks bulk process kills by name and UserOOBEBroker", () => {
  const blockedCommands = [
    "taskkill /F /IM node.exe",
    "taskkill.exe /im chrome.exe /t /f",
    "Stop-Process -Name node -Force",
    "Stop-Process -ProcessName python",
    "spps -n chrome",
    "Stop-Process node",
    "Get-Process node | Stop-Process -Force",
    "Get-Process | Where-Object { $_.CPU -gt 5 } | Stop-Process",
    "gps | spps",
    "pkill -f server.mjs",
    "killall node",
    "sudo pkill -9 python3",
    "Stop-Process -Name UserOOBEBroker -Force",
    "taskkill /PID 100 /F; rem UserOOBEBroker",
    'powershell -Command "Stop-Process -Name node -Force"',
    'cmd /c "taskkill /IM chrome.exe /F"',
    'bash -c "pkill node"',
    'echo "pkill node" | bash',
  ];

  for (const cmd of blockedCommands) {
    const verdict = evaluateCommand(cmd);
    assert.equal(verdict.allowed, false, `Expected dangerous command to be blocked: ${cmd}`);
    assert.equal(verdict.decision, "deny");
    assert.ok(verdict.reason && verdict.reason.length > 0);
  }
});

test("safety-guard blocks system power/session disruption and encoded wrapper bypasses", () => {
  const encodedShutdown = Buffer.from("shutdown /r /t 0", "utf16le").toString("base64");
  const blockedCommands = [
    "Restart-Computer -Force",
    "Stop-Computer",
    "shutdown /s /t 0",
    "shutdown -h now",
    "logoff",
    "logoff.exe 1",
    `powershell -NoProfile -EncodedCommand ${encodedShutdown}`,
  ];

  for (const cmd of blockedCommands) {
    const verdict = evaluateCommand(cmd);
    assert.equal(verdict.allowed, false, `Expected power/session command to be blocked: ${cmd}`);
    assert.equal(verdict.rule, "SYSTEM_POWER_OR_SESSION");
  }
});

test("safety-guard blocks Windows global proxy tampering", () => {
  const blockedCommands = [
    "netsh winhttp set proxy 127.0.0.1:7890",
    "netsh.exe winhttp reset proxy",
    "netsh winhttp import proxy source=ie",
    'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyEnable /t REG_DWORD /d 1 /f',
    'reg add "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v ProxyServer /t REG_SZ /d 127.0.0.1:8080 /f',
    'reg delete "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings" /v AutoConfigURL /f',
    "Set-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -Name ProxyServer -Value '127.0.0.1:8080'",
    "New-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -Name AutoConfigURL -Value 'http://example.com/proxy.pac'",
    "Remove-ItemProperty -Path 'HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings' -Name ProxyEnable",
  ];

  for (const cmd of blockedCommands) {
    const verdict = evaluateCommand(cmd);
    assert.equal(verdict.allowed, false, `Expected proxy command to be blocked: ${cmd}`);
    assert.equal(verdict.rule, "WINDOWS_PROXY_TAMPER");
  }
});

test("evaluateToolCall inspects run_command, run_checks arrays, and apply_edits verify", () => {
  assert.equal(
    evaluateToolCall("run_command", { CommandLine: "taskkill /IM node.exe /F" }).decision,
    "deny",
  );
  assert.equal(
    evaluateToolCall("mcp_agy-fast_fast_run_checks", {
      commands: [{ command: "node -v" }, { command: "netsh winhttp reset proxy" }],
    }).decision,
    "deny",
  );
  assert.equal(
    evaluateToolCall("mcp_agy-fast_fast_apply_edits", {
      verify: "npm test && shutdown /r /t 0",
    }).decision,
    "deny",
  );
  assert.equal(
    evaluateToolCall("mcp_agy-fast_fast_apply_edits", {
      verify: "node --test",
    }).decision,
    "allow",
  );
});

// ---------------------------------------------------------------------------
// 2. mailbox-core tests
// ---------------------------------------------------------------------------

test("pruneArchived removes top-level leftover only when archive copy exists and is non-empty", () => {
  const dir = makeTempDir();
  try {
    const mb = path.join(dir, ".mailbox");
    const arch = path.join(mb, "archive");
    fs.mkdirSync(arch, { recursive: true });

    fs.writeFileSync(path.join(mb, "001_done.reply.md"), "Status: DONE\n", "utf8");
    fs.writeFileSync(path.join(arch, "001_done.reply.md"), "Status: DONE\n", "utf8");

    // Empty archive file must NOT cause top-level deletion
    fs.writeFileSync(path.join(mb, "002_empty_arch.reply.md"), "Status: DONE\n", "utf8");
    fs.writeFileSync(path.join(arch, "002_empty_arch.reply.md"), "", "utf8");

    // Unarchived active file must remain
    fs.writeFileSync(path.join(mb, "003_active.task.md"), "# Active task\n", "utf8");

    const { pruned } = pruneArchived(dir);
    assert.deepEqual(pruned, ["001_done.reply.md"]);
    assert.equal(fs.existsSync(path.join(mb, "001_done.reply.md")), false);
    assert.equal(fs.existsSync(path.join(mb, "002_empty_arch.reply.md")), true);
    assert.equal(fs.existsSync(path.join(mb, "003_active.task.md")), true);
  } finally {
    rmDirSafe(dir);
  }
});

test("handleReplies deduplicates by SHA-256, auto-archives matching task, and notifies on changes", () => {
  const dir = makeTempDir();
  try {
    const mb = path.join(dir, ".mailbox");
    const arch = path.join(mb, "archive");
    fs.mkdirSync(arch, { recursive: true });

    fs.writeFileSync(path.join(mb, "001_demo.task.md"), "# Task 001\n", "utf8");
    fs.writeFileSync(path.join(mb, "001_demo.reply.md"), "Status: DONE\nInitial receipt\n", "utf8");

    const notifications = [];
    const notifyFn = (event) => notifications.push(event);

    // First scan: archives task, notifies once
    const first = handleReplies(dir, { badge: "ACME", notifyFn });
    assert.deepEqual(first.archivedTasks, ["001_demo.task.md"]);
    assert.equal(first.notified.length, 1);
    assert.equal(
      first.notified[0].command,
      "看信：[ACME] 已完成回单 001_demo.reply.md，请审阅并归档。",
    );
    assert.equal(notifications.length, 1);
    assert.equal(fs.existsSync(path.join(mb, "001_demo.task.md")), false);
    assert.equal(fs.existsSync(path.join(arch, "001_demo.task.md")), true);
    assert.equal(fs.existsSync(path.join(mb, ".state.json")), true);

    // Second scan with identical content: skipped via SHA-256
    const second = handleReplies(dir, { badge: "ACME", notifyFn });
    assert.equal(second.notified.length, 0);
    assert.deepEqual(second.skipped, ["001_demo.reply.md"]);
    assert.equal(notifications.length, 1);

    // Modify reply content: SHA-256 changes -> notifies again
    fs.writeFileSync(path.join(mb, "001_demo.reply.md"), "Status: DONE\nUpdated receipt\n", "utf8");
    const third = handleReplies(dir, { badge: "ACME", notifyFn });
    assert.equal(third.notified.length, 1);
    assert.equal(notifications.length, 2);
    assert.notEqual(first.notified[0].sha256, third.notified[0].sha256);
  } finally {
    rmDirSafe(dir);
  }
});

test("XML and PowerShell single-quote escaping harden Windows Toast and clipboard script", () => {
  assert.equal(escapeXml(`A & B <tag> "q" 's'`), "A &amp; B &lt;tag&gt; &quot;q&quot; &apos;s&apos;");
  assert.equal(escapePowerShellSingleQuoted("it's $(evil)\nline2"), "it''s $(evil) line2");

  const cmd = formatReviewCommand("ACME's<1>&2", "001_a'b<c>.reply.md");
  const script = buildWindowsNotificationScript({
    title: "[ACME's<1>&2] grepos",
    body: "001_a'b<c>.reply.md",
    clipboardText: cmd,
  });

  // Single quotes doubled inside PowerShell single-quoted string
  assert.match(script, /Set-Clipboard -Value '看信：\[ACME''s<1>&2\] 已完成回单 001_a''b<c>\.reply\.md，请审阅并归档。'/);
  // XML special chars escaped in Toast XML, and single quotes escaped for PS literal
  assert.match(script, /&amp;/);
  assert.match(script, /&lt;1&gt;/);
  assert.match(script, /&apos;/);
  assert.doesNotMatch(script, /<text>\[ACME's<1>/);
});

// ---------------------------------------------------------------------------
// 3. init, install-hooks, status, and live hooks.json protocol tests
// ---------------------------------------------------------------------------

test("initWorkspace is idempotent, generates <2KB AGENTS.md, and installHooks preserves user hooks", () => {
  const dir = makeTempDir();
  try {
    const first = initWorkspace(dir, { badge: "ACME-SHOP" });
    assert.equal(first.gitignore.action, "created");
    assert.equal(first.agents.action, "created");
    assert.equal(first.hooks.action, "created");

    const agentsContent = fs.readFileSync(path.join(dir, "AGENTS.md"), "utf8");
    assert.ok(Buffer.byteLength(agentsContent, "utf8") < 2048, "AGENTS.md template must be < 2KB");
    assert.ok(Buffer.byteLength(buildAgentsTemplate("QUANT-ENGINE"), "utf8") < 2048);

    assert.equal(fs.existsSync(path.join(dir, ".mailbox", "archive")), true);
    assert.equal(fs.existsSync(path.join(dir, ".agents", "hooks.json")), true);
    assert.equal(fs.existsSync(path.join(dir, ".agents", "grepos", "hooks-runner.mjs")), true);

    // Customize AGENTS.md and add a custom hook in .agents/hooks.json
    fs.writeFileSync(path.join(dir, "AGENTS.md"), "# Custom AGENTS\n", "utf8");
    const hooksPath = path.join(dir, ".agents", "hooks.json");
    const currentHooks = JSON.parse(fs.readFileSync(hooksPath, "utf8"));
    currentHooks["custom-linter"] = { enabled: true, Stop: [] };
    fs.writeFileSync(hooksPath, JSON.stringify(currentHooks, null, 2), "utf8");

    // Second init must NOT overwrite AGENTS.md, must NOT duplicate .gitignore entry, and must preserve custom hook
    const second = initWorkspace(dir, { badge: "ACME-SHOP" });
    assert.equal(second.gitignore.action, "unchanged");
    assert.equal(second.agents.action, "kept");
    assert.equal(fs.readFileSync(path.join(dir, "AGENTS.md"), "utf8"), "# Custom AGENTS\n");

    const gitignoreLines = fs.readFileSync(path.join(dir, ".gitignore"), "utf8").trim().split(/\r?\n/);
    assert.equal(gitignoreLines.filter((l) => l === ".mailbox/").length, 1);

    const updatedHooks = JSON.parse(fs.readFileSync(hooksPath, "utf8"));
    assert.ok(updatedHooks["custom-linter"], "Existing unrelated hooks must be preserved");
    assert.ok(updatedHooks.grepos?.SessionStart?.length === 1);
    assert.ok(updatedHooks.grepos?.PreToolUse?.length === 1);
    assert.ok(updatedHooks.grepos?.PostToolUse?.length === 1);
    assert.ok(updatedHooks.grepos?.Stop?.length === 1);

    // installHooks alone updates badge without touching AGENTS.md
    const reinstalled = installHooks(dir, { badge: "ACME-V2" });
    assert.equal(reinstalled.action, "updated");
    assert.equal(fs.readFileSync(path.join(dir, "AGENTS.md"), "utf8"), "# Custom AGENTS\n");
    const afterReinstall = JSON.parse(fs.readFileSync(hooksPath, "utf8"));
    assert.match(afterReinstall.grepos.Stop[0].command, /--badge ACME-V2/);
  } finally {
    rmDirSafe(dir);
  }
});

test("processHookEvent and live generated .agents/hooks.json conform to Antigravity protojson", () => {
  const dir = makeTempDir();
  try {
    initWorkspace(dir, { badge: "QUANT-ENGINE" });
    const mb = path.join(dir, ".mailbox");
    const arch = path.join(mb, "archive");
    fs.writeFileSync(path.join(mb, "001_old.reply.md"), "old\n", "utf8");
    fs.writeFileSync(path.join(arch, "001_old.reply.md"), "old\n", "utf8");
    fs.writeFileSync(path.join(mb, "002_active.task.md"), "# Task 002\n", "utf8");

    // In-process SessionStart
    const startRes = processHookEvent("SessionStart", { cwd: dir }, { badge: "QUANT-ENGINE" });
    assert.ok(Array.isArray(startRes.injectSteps));
    assert.match(startRes.injectSteps[0].systemMessage.systemMessage, /002_active\.task\.md/);
    assert.equal(fs.existsSync(path.join(mb, "001_old.reply.md")), false);

    // Execute ACTUAL commands generated in .agents/hooks.json via OS shell from `.agents/` CWD
    const hooksConfig = JSON.parse(fs.readFileSync(path.join(dir, ".agents", "hooks.json"), "utf8"));
    const env = { ...process.env, GREPOS_NO_NOTIFY: "1" };

    // Live PreToolUse deny
    const preCmd = hooksConfig.grepos.PreToolUse[0].hooks[0].command;
    const preDenyRun = spawnSync(preCmd, {
      shell: true,
      cwd: path.join(dir, ".agents"),
      input: JSON.stringify({
        hookEventName: "PreToolUse",
        cwd: dir,
        toolCall: { id: "t1", name: "run_command", args: { CommandLine: "taskkill /IM node.exe /F" } },
      }),
      encoding: "utf8",
      env,
    });
    assert.equal(preDenyRun.status, 0, preDenyRun.stderr);
    const preDenyJson = JSON.parse(preDenyRun.stdout.trim());
    assert.equal(preDenyJson.decision, "deny");
    assert.match(preDenyJson.reason, /BULK_PROCESS_KILL/);

    // Live PreToolUse allow (tested from workspace root CWD as well)
    const preAllowRun = spawnSync(preCmd, {
      shell: true,
      cwd: dir,
      input: JSON.stringify({
        hookEventName: "PreToolUse",
        cwd: dir,
        toolCall: { id: "t2", name: "run_command", args: { CommandLine: "taskkill /PID 1234 /F" } },
      }),
      encoding: "utf8",
      env,
    });
    assert.equal(preAllowRun.status, 0, preAllowRun.stderr);
    assert.deepEqual(JSON.parse(preAllowRun.stdout.trim()), { decision: "allow" });

    // Live Stop hook -> archives task & returns valid Stop protojson {"decision":""}
    fs.writeFileSync(path.join(mb, "002_active.reply.md"), "Status: DONE\n", "utf8");
    const stopCmd = hooksConfig.grepos.Stop[0].command;
    const stopRun = spawnSync(stopCmd, {
      shell: true,
      cwd: path.join(dir, ".agents"),
      input: JSON.stringify({ hookEventName: "Stop", cwd: dir, terminationReason: "NO_TOOL_CALL" }),
      encoding: "utf8",
      env,
    });
    assert.equal(stopRun.status, 0, stopRun.stderr);
    assert.deepEqual(JSON.parse(stopRun.stdout.trim()), { decision: "" });
    assert.equal(fs.existsSync(path.join(mb, "002_active.task.md")), false);
    assert.equal(fs.existsSync(path.join(arch, "002_active.task.md")), true);
  } finally {
    rmDirSafe(dir);
  }
});

test("scanStatus summarizes multiple workspaces without scanning .mailbox/archive/", () => {
  const root = makeTempDir("grepos-root-");
  try {
    const repoA = path.join(root, "acme-shop");
    const repoB = path.join(root, "quant-engine");
    initWorkspace(repoA, { badge: "ACME" });
    initWorkspace(repoB, { badge: "QUANT" });

    fs.writeFileSync(path.join(repoA, ".mailbox", "001_cart.task.md"), "# Task\n", "utf8");
    fs.writeFileSync(path.join(repoA, ".mailbox", "archive", "000_old.task.md"), "# Old\n", "utf8");
    fs.writeFileSync(path.join(repoB, ".mailbox", "002_risk.reply.md"), "Status: DONE\n", "utf8");

    const report = scanStatus({ root });
    assert.equal(report.totals.workspaces, 2);
    assert.equal(report.totals.tasks, 1);
    assert.equal(report.totals.replies, 1);

    const table = formatStatusTable(report);
    assert.match(table, /acme-shop/);
    assert.match(table, /quant-engine/);
    assert.match(table, /001_cart\.task\.md/);
    assert.match(table, /002_risk\.reply\.md/);
    assert.doesNotMatch(table, /000_old\.task\.md/);
  } finally {
    rmDirSafe(root);
  }
});

// ---------------------------------------------------------------------------
// 3b. conversationId persistence/fallback, ARCHITECT.md, watcher, sidecar, sourcetree
// ---------------------------------------------------------------------------

test("hooks-runner records conversationId and resolveConversationId falls back to local Gemini SQLite", async () => {
  const tmp = makeTempDir("grepos-conv-");
  try {
    const ws = path.join(tmp, "acme-shop");
    initWorkspace(ws, { badge: "ACME" });

    // ARCHITECT.md created by initWorkspace and never overwritten when user customizes it
    const archPath = path.join(ws, ".mailbox", "ARCHITECT.md");
    assert.equal(fs.existsSync(archPath), true);
    fs.writeFileSync(archPath, "# Custom Architect\n", "utf8");
    assert.equal(ensureArchitectDoc(ws).action, "kept");
    assert.equal(fs.readFileSync(archPath, "utf8"), "# Custom Architect\n");

    // Prepare mock ~/.gemini store with SQLite + annotations + project json
    const fakeGemini = path.join(tmp, "fake-gemini");
    const appData = path.join(fakeGemini, "antigravity");
    const annDir = path.join(appData, "annotations");
    const projDir = path.join(fakeGemini, "config", "projects");
    fs.mkdirSync(annDir, { recursive: true });
    fs.mkdirSync(projDir, { recursive: true });

    const { pathToFileURL } = await import("node:url");
    const wsUri = pathToFileURL(ws).href;
    fs.writeFileSync(
      path.join(projDir, "proj-acme.json"),
      JSON.stringify({ id: "proj-acme", projectResources: { resources: [{ folderUri: wsUri }] } }),
      "utf8",
    );

    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(path.join(appData, "conversation_summaries.db"));
    db.exec(`
      CREATE TABLE conversation_summaries (
        conversation_id text PRIMARY KEY,
        title text NOT NULL DEFAULT "",
        workspace_uris text NOT NULL,
        project_id text NOT NULL DEFAULT "",
        parent_conversation_id text NOT NULL DEFAULT "",
        nesting_depth integer NOT NULL DEFAULT 0,
        last_modified_time datetime NOT NULL,
        killed numeric NOT NULL DEFAULT 0
      );
    `);
    const ins = db.prepare(
      "INSERT INTO conversation_summaries (conversation_id, title, workspace_uris, project_id, parent_conversation_id, nesting_depth, last_modified_time, killed) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    // Archived newest -> must be excluded
    ins.run("conv-archived", "Archived", JSON.stringify([wsUri]), "proj-acme", "", 0, "2026-12-23 16:00:00+00:00", 0);
    // Subagent -> must be excluded
    ins.run("conv-subagent", "Sub", JSON.stringify([wsUri]), "proj-acme", "conv-pinned", 1, "2026-12-23 15:59:00+00:00", 0);
    // Unpinned newer
    ins.run("conv-unpinned", "Unpinned", JSON.stringify([wsUri]), "proj-acme", "", 0, "2026-12-23 15:50:00+00:00", 0);
    // Pinned slightly older -> must win because pinned=true
    ins.run("conv-pinned", "Pinned Executor", JSON.stringify([wsUri]), "proj-acme", "", 0, "2026-12-23 15:40:00+00:00", 0);
    db.close();

    fs.writeFileSync(path.join(annDir, "conv-archived.pbtxt"), 'title:"Archived" archived:true pinned:true', "utf8");
    fs.writeFileSync(path.join(annDir, "conv-pinned.pbtxt"), 'title:"Pinned Executor" pinned:true', "utf8");

    // Fallback resolves pinned unarchived conversation and caches it in .state.json
    const discovered = await findConversationInGeminiStore(ws, { geminiDir: fakeGemini, allowHttp: false });
    assert.equal(discovered?.conversationId, "conv-pinned");
    assert.equal(discovered?.pinned, true);

    const resolved1 = await resolveConversationId(ws, { geminiDir: fakeGemini, allowHttp: false });
    assert.equal(resolved1?.conversationId, "conv-pinned");
    assert.equal(loadMailboxState(ws).conversationId, "conv-pinned");

    // Hook event updates conversationId in .state.json while preserving existing keys
    processHookEvent(
      "PreToolUse",
      {
        cwd: ws,
        conversationId: "conv-from-hook",
        toolCall: { id: "t1", name: "run_command", args: { CommandLine: "node -v" } },
      },
      { badge: "ACME" },
    );
    assert.equal(loadMailboxState(ws).conversationId, "conv-from-hook");

    // Explicit .mailbox/config.json conversationId has highest priority
    fs.writeFileSync(
      path.join(ws, ".mailbox", "config.json"),
      JSON.stringify({ conversationId: "conv-explicit" }),
      "utf8",
    );
    const resolvedExplicit = await resolveConversationId(ws, { geminiDir: fakeGemini, allowHttp: false });
    assert.equal(resolvedExplicit?.conversationId, "conv-explicit");
    assert.equal(resolvedExplicit?.source, "config");
  } finally {
    rmDirSafe(tmp);
  }
});

test("watcher deduplicates tasks by SHA-256, respects wakeupMode, and cascades agentapi -> agy fallback", async () => {
  const root = makeTempDir("grepos-watch-");
  try {
    const wsAuto = path.join(root, "acme-shop");
    const wsNotify = path.join(root, "quant-engine");
    initWorkspace(wsAuto, { badge: "ACME" });
    initWorkspace(wsNotify, { badge: "QUANT" });
    recordConversationId(wsAuto, "conv-acme-1");
    fs.writeFileSync(path.join(wsNotify, ".mailbox", "config.json"), JSON.stringify({ wakeupMode: "notify" }), "utf8");

    const taskAuto = path.join(wsAuto, ".mailbox", "001_checkout.task.md");
    const replyAuto = path.join(wsAuto, ".mailbox", "001_checkout.reply.md");
    fs.writeFileSync(taskAuto, "# Task 001\n", "utf8");
    // Archived task must never be dispatched
    fs.writeFileSync(path.join(wsAuto, ".mailbox", "archive", "000_old.task.md"), "# Old\n", "utf8");
    // Task that already has a top-level reply must be skipped
    fs.writeFileSync(path.join(wsAuto, ".mailbox", "002_done.task.md"), "# Already done\n", "utf8");
    fs.writeFileSync(path.join(wsAuto, ".mailbox", "002_done.reply.md"), "Status: DONE\n", "utf8");

    const taskNotify = path.join(wsNotify, ".mailbox", "001_risk.task.md");
    fs.writeFileSync(taskNotify, "# Risk check\n", "utf8");

    const execCalls = [];
    const notifications = [];
    const fakeAgentApi = { bin: "fake-ls.exe", prefixArgs: ["agentapi"] };

    const scan1 = await scanAndDispatchOnce(root, {
      agentApi: fakeAgentApi,
      agyBin: "",
      execFileFn: async (bin, args) => {
        execCalls.push({ bin, args });
        return { ok: true, code: 0, stdout: "", stderr: "" };
      },
      notifyFn: (evt) => notifications.push(evt),
    });

    assert.equal(execCalls.length, 1);
    assert.deepEqual(execCalls[0].args, [
      "agentapi",
      "send-message",
      "--as-user",
      "conv-acme-1",
      formatWakeupCommand(taskAuto, replyAuto),
    ]);
    assert.equal(notifications.length, 1);
    assert.match(notifications[0].command, /001_risk\.task\.md/);
    assert.equal(scan1.results.reduce((n, r) => n + r.dispatched.length, 0), 2);

    // Second scan with unchanged content must NOT re-dispatch
    const scan2 = await scanAndDispatchOnce(root, {
      agentApi: fakeAgentApi,
      agyBin: "",
      execFileFn: async () => {
        throw new Error("Should not re-dispatch identical SHA-256");
      },
      notifyFn: () => {
        throw new Error("Should not re-notify identical SHA-256");
      },
    });
    assert.equal(scan2.results.reduce((n, r) => n + r.dispatched.length, 0), 0);

    // Fallback test: --as-user fails -> plain agentapi fails -> falls back to agy CLI
    const agyCalls = [];
    const fallbackOutcome = await dispatchTaskWakeup(
      {
        workspaceDir: wsAuto,
        taskFile: "003_fallback.task.md",
        taskPath: path.join(wsAuto, ".mailbox", "003_fallback.task.md"),
        replyPath: path.join(wsAuto, ".mailbox", "003_fallback.reply.md"),
        badge: "ACME",
        prompt: "run 003",
        config: { wakeupMode: "auto" },
      },
      {
        agentApi: fakeAgentApi,
        agyBin: "fake-agy.exe",
        execFileFn: async () => ({ ok: false, code: 1, stdout: "", stderr: "unavailable" }),
        spawnAgyFn: async (bin, args, cwd) => {
          agyCalls.push({ bin, args, cwd });
          return { ok: true };
        },
        disableNotifications: true,
      },
    );
    assert.equal(fallbackOutcome.ok, true);
    assert.equal(fallbackOutcome.method, "agy-conversation");
    assert.equal(agyCalls.length, 1);
    assert.deepEqual(agyCalls[0].args, ["--conversation", "conv-acme-1", "-p", "run 003"]);

    // Live fs.watch smoke test picks up newly dropped task file and closes cleanly
    const liveDispatched = [];
    const watcher = await startMailboxWatcher(root, {
      debounceMs: 40,
      sweepMs: 0,
      minCooldownMs: 0,
      logger: () => {},
      dispatchFn: async (info) => {
        liveDispatched.push(info.taskFile);
        return { ok: true, method: "mock", conversationId: info.conversationId };
      },
    });
    try {
      fs.writeFileSync(path.join(wsAuto, ".mailbox", "004_live.task.md"), "# Live task\n", "utf8");
      const deadline = Date.now() + 2500;
      while (!liveDispatched.includes("004_live.task.md") && Date.now() < deadline) {
        await new Promise((r) => setTimeout(r, 50));
      }
      assert.ok(liveDispatched.includes("004_live.task.md"), "fs.watch should dispatch newly created task");
    } finally {
      watcher.close();
    }
  } finally {
    rmDirSafe(root);
  }
});

test("installSidecar writes sidecar.json, backs up config.json, and merges without clobbering existing settings", () => {
  const tmp = makeTempDir("grepos-sidecar-");
  try {
    const watchRoot = path.join(tmp, "workspaces");
    const configDir = path.join(tmp, "gemini-config");
    fs.mkdirSync(watchRoot, { recursive: true });
    fs.mkdirSync(configDir, { recursive: true });

    const originalConfig = {
      plugins: { "sample-plugin": { enabled: true } },
      sidecars: { "other-sidecar": { enabled: false, projectId: "proj-1" } },
      userSettings: { fontSize: 16 },
    };
    const configPath = path.join(configDir, "config.json");
    fs.writeFileSync(configPath, JSON.stringify(originalConfig, null, 2), "utf8");

    const res = installSidecar({
      root: watchRoot,
      configDir,
      nodePath: "node",
      greposBinPath: path.join(REPO_ROOT, "bin", "grepos.mjs"),
      now: new Date(2026, 11, 23, 23, 45, 0),
    });

    assert.equal(fs.existsSync(res.sidecarJsonPath), true);
    assert.equal(fs.existsSync(res.backupPath), true);
    assert.deepEqual(JSON.parse(fs.readFileSync(res.backupPath, "utf8")), originalConfig);

    const manifest = JSON.parse(fs.readFileSync(res.sidecarJsonPath, "utf8"));
    assert.equal(manifest.display_name, "Grepos Mailbox Auto-Wakeup");
    assert.equal(manifest.restart_policy, "always");
    assert.equal(manifest.command, "node");
    assert.deepEqual(manifest.args.slice(1), ["watch", "--root", watchRoot]);

    const merged = JSON.parse(fs.readFileSync(configPath, "utf8"));
    assert.deepEqual(merged.plugins, originalConfig.plugins);
    assert.deepEqual(merged.userSettings, originalConfig.userSettings);
    assert.deepEqual(merged.sidecars["other-sidecar"], originalConfig.sidecars["other-sidecar"]);
    assert.equal(merged.sidecars["grepos-mailbox"].enabled, true);
  } finally {
    rmDirSafe(tmp);
  }
});

test("sourcetree discovers repos up to depth 3, backs up bookmarks.xml, and idempotently merges grepos folder", () => {
  const tmp = makeTempDir("grepos-st-");
  try {
    const root = path.join(tmp, "workspace-root");
    fs.mkdirSync(path.join(root, "acme-shop", "core", ".git"), { recursive: true });
    fs.mkdirSync(path.join(root, "acme-shop", "app"), { recursive: true });
    fs.writeFileSync(path.join(root, "acme-shop", "app", ".git"), "gitdir: ../.git/worktrees/app\n", "utf8");
    fs.mkdirSync(path.join(root, "quant-engine", ".git"), { recursive: true });
    fs.mkdirSync(path.join(root, "deep", "l2", "l3", ".git"), { recursive: true });
    // Depth 4 must be ignored when maxDepth=3
    fs.mkdirSync(path.join(root, "deep2", "l2", "l3", "l4", ".git"), { recursive: true });

    const repos = discoverGitRepos(root, { maxDepth: 3 });
    assert.deepEqual(
      repos.map((r) => r.relPath),
      ["acme-shop/app", "acme-shop/core", "deep/l2/l3", "quant-engine"],
    );

    const originalXml = [
      '<?xml version="1.0" encoding="utf-8"?>',
      '<ArrayOfTreeViewNode xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">',
      '  <TreeViewNode xsi:type="BookmarkNode">',
      "    <Level>0</Level>",
      "    <IsExpanded>false</IsExpanded>",
      "    <IsLeaf>true</IsLeaf>",
      "    <Name>existing-repo</Name>",
      "    <Children />",
      "    <CanSelect>true</CanSelect>",
      "    <HasError>false</HasError>",
      "    <Path>C:\\example\\existing-repo</Path>",
      "    <RepoType>Git</RepoType>",
      "  </TreeViewNode>",
      "</ArrayOfTreeViewNode>",
    ].join("\r\n");

    const bookmarksPath = path.join(tmp, "bookmarks.xml");
    fs.writeFileSync(bookmarksPath, originalXml, "utf8");

    const first = syncSourcetreeBookmarks({
      root,
      bookmarksPath,
      checkRunningFn: () => false,
      now: new Date(2026, 11, 23, 23, 50, 0),
    });
    assert.equal(first.action, "added");
    assert.equal(first.sourcetreeRunning, false);
    assert.equal(fs.existsSync(first.backupPath), true);
    assert.equal(fs.readFileSync(first.backupPath, "utf8"), originalXml);

    const xmlAfterFirst = fs.readFileSync(bookmarksPath, "utf8");
    assert.match(xmlAfterFirst, /<Name>existing-repo<\/Name>/);
    assert.match(xmlAfterFirst, /<TreeViewNode xsi:type="BookmarkFolderNode">/);
    assert.match(xmlAfterFirst, /<Name>grepos<\/Name>/);
    assert.match(xmlAfterFirst, /<Name>acme-shop<\/Name>/);
    assert.match(xmlAfterFirst, /<Name>quant-engine<\/Name>/);

    // Second sync replaces existing grepos folder idempotently (still exactly 1 <Name>grepos</Name>)
    const second = syncSourcetreeBookmarks({
      root,
      bookmarksPath,
      checkRunningFn: () => false,
      now: new Date(2026, 11, 23, 23, 51, 0),
    });
    assert.equal(second.action, "updated");
    const xmlAfterSecond = fs.readFileSync(bookmarksPath, "utf8");
    assert.equal((xmlAfterSecond.match(/<Name>grepos<\/Name>/g) || []).length, 1);
    assert.match(xmlAfterSecond, /<Name>existing-repo<\/Name>/);

    // Also verify mergeBookmarksXml handles self-closing empty root
    const emptyMerged = mergeBookmarksXml(
      '<?xml version="1.0" encoding="utf-8"?>\n<ArrayOfTreeViewNode xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" />',
      "grepos",
      repos,
    );
    assert.equal(emptyMerged.action, "created");
    assert.match(emptyMerged.xml, /<\/ArrayOfTreeViewNode>/);
  } finally {
    rmDirSafe(tmp);
  }
});

test("wakeupMode supports aliases and fails closed to notify on unknown values or malformed config", async () => {
  assert.equal(normalizeWakeupMode(undefined), "auto");
  assert.equal(normalizeWakeupMode(null), "auto");
  assert.equal(normalizeWakeupMode(""), "auto");
  assert.equal(normalizeWakeupMode("   "), "auto");
  assert.equal(normalizeWakeupMode("AUTO"), "auto");
  assert.equal(normalizeWakeupMode("notify"), "notify");
  assert.equal(normalizeWakeupMode("NOTIFY"), "notify");
  assert.equal(normalizeWakeupMode("confirm"), "notify");
  assert.equal(normalizeWakeupMode(" Confirm "), "notify");
  assert.equal(normalizeWakeupMode("manual"), "notify");
  assert.equal(normalizeWakeupMode("MANUAL"), "notify");
  assert.equal(normalizeWakeupMode("prompt"), "notify");
  assert.equal(normalizeWakeupMode("off"), "notify");
  assert.equal(normalizeWakeupMode(false), "notify");
  assert.equal(normalizeWakeupMode(true), "notify");
  assert.equal(normalizeWakeupMode(0), "notify");
  assert.equal(normalizeWakeupMode({}), "notify");

  const dir = makeTempDir("grepos-cfg-");
  try {
    const mb = path.join(dir, ".mailbox");
    fs.mkdirSync(mb, { recursive: true });
    const cfgPath = path.join(mb, "config.json");

    // Missing config.json -> default "auto"
    assert.equal(readMailboxConfig(dir).wakeupMode, "auto");

    // Valid aliases
    for (const alias of ["confirm", "manual", "NOTIFY", "prompt"]) {
      fs.writeFileSync(cfgPath, JSON.stringify({ wakeupMode: alias }), "utf8");
      assert.equal(readMailboxConfig(dir).wakeupMode, "notify", `Expected "${alias}" -> "notify"`);
    }

    // Malformed JSON -> Fail-Closed "notify"
    fs.writeFileSync(cfgPath, "{ wakeupMode: broken json", "utf8");
    assert.equal(readMailboxConfig(dir).wakeupMode, "notify");

    // Non-object JSON -> Fail-Closed "notify"
    for (const raw of ["[]", '"auto"', "null", "123"]) {
      fs.writeFileSync(cfgPath, raw, "utf8");
      assert.equal(readMailboxConfig(dir).wakeupMode, "notify", `Expected non-object ${raw} -> "notify"`);
    }

    // dispatchTaskWakeup itself also applies normalizeWakeupMode (aliases + Fail-Closed)
    for (const rawMode of ["confirm", "manual", "prompt", false]) {
      const notified = [];
      const res = await dispatchTaskWakeup(
        {
          workspaceDir: dir,
          taskFile: "001_safe.task.md",
          taskPath: path.join(mb, "001_safe.task.md"),
          replyPath: path.join(mb, "001_safe.reply.md"),
          badge: "SAFE",
          prompt: "run safe",
          config: { wakeupMode: rawMode },
        },
        {
          agentApi: { bin: "should-not-run", prefixArgs: [] },
          execFileFn: async () => {
            throw new Error(`agentapi must NOT run for wakeupMode=${String(rawMode)}`);
          },
          notifyFn: (evt) => notified.push(evt),
        },
      );
      assert.equal(res.ok, true);
      assert.equal(res.method, "notify");
      assert.equal(notified.length, 1);
    }
  } finally {
    rmDirSafe(dir);
  }
});

test("syncSourcetreeBookmarks blocks when SourceTree.exe is running unless force=true", () => {
  const tmp = makeTempDir("grepos-st-guard-");
  try {
    const root = path.join(tmp, "repos");
    fs.mkdirSync(path.join(root, "acme-shop", ".git"), { recursive: true });

    const originalXml = [
      '<?xml version="1.0" encoding="utf-8"?>',
      '<ArrayOfTreeViewNode xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">',
      "</ArrayOfTreeViewNode>",
    ].join("\r\n");
    const bookmarksPath = path.join(tmp, "bookmarks.xml");
    fs.writeFileSync(bookmarksPath, originalXml, "utf8");

    // Default (force=false) while running -> blocked, untouched file, no .bak created
    const blocked = syncSourcetreeBookmarks({
      root,
      bookmarksPath,
      checkRunningFn: () => true,
      now: new Date(2026, 11, 23, 23, 55, 0),
    });
    assert.equal(blocked.action, "blocked-running");
    assert.equal(blocked.sourcetreeRunning, true);
    assert.equal(blocked.backupPath, "");
    assert.equal(fs.readFileSync(bookmarksPath, "utf8"), originalXml);
    const bakFilesAfterBlock = fs.readdirSync(tmp).filter((f) => f.includes(".bak."));
    assert.equal(bakFilesAfterBlock.length, 0);

    // Explicit force=true while running -> creates backup and writes merged XML
    const forced = syncSourcetreeBookmarks({
      root,
      bookmarksPath,
      checkRunningFn: () => true,
      force: true,
      now: new Date(2026, 11, 23, 23, 56, 0),
    });
    assert.equal(forced.action, "added");
    assert.equal(forced.sourcetreeRunning, true);
    assert.equal(fs.existsSync(forced.backupPath), true);
    assert.match(fs.readFileSync(bookmarksPath, "utf8"), /<Name>acme-shop<\/Name>/);
  } finally {
    rmDirSafe(tmp);
  }
});

// ---------------------------------------------------------------------------
// 3c. v0.3.0 ProgressGate, MCP stdio server, [BADGE] title matching, Gmail notify
// ---------------------------------------------------------------------------

test("ProgressGate blocks BLOCKED/NEEDS_HUMAN replies, retries, maxAutoRounds, no-progress, oscillation, and cooldown", async () => {
  const dir = makeTempDir("grepos-pg-");
  try {
    initWorkspace(dir, { badge: "ACME" });
    const mb = path.join(dir, ".mailbox");
    const toastCalls = [];
    const notifyFn = (evt) => toastCalls.push(evt);

    // 1. Cooldown throttles temporarily without opening circuit
    const snapA = { isGitRepo: true, headCommit: "aaa1111", shortHead: "aaa1111", workingTreeHash: "hashA", clean: true };
    const snapB = { isGitRepo: true, headCommit: "bbb2222", shortHead: "bbb2222", workingTreeHash: "hashB", clean: false };
    const snapC = { isGitRepo: true, headCommit: "ccc3333", shortHead: "ccc3333", workingTreeHash: "hashC", clean: false };

    const g0 = evaluateProgressGate(dir, "001_first.task.md", { snapshot: snapA, nowMs: 1000, minCooldownMs: 15000, notifyFn });
    assert.equal(g0.allowed, true);
    recordProgressDispatch(dir, { taskFile: "001_first.task.md", snapshot: snapA, nowMs: 1000 });

    const gCool = evaluateProgressGate(dir, "002_second.task.md", { snapshot: snapB, nowMs: 5000, minCooldownMs: 15000, notifyFn });
    assert.equal(gCool.allowed, false);
    assert.equal(gCool.code, "COOLDOWN");
    assert.equal(gCool.status, "CLOSED");
    assert.equal(toastCalls.length, 0);

    // 2. No-progress on retry of same numeric prefix 001_ -> opens circuit & notifies Toast once
    const gNoProg = evaluateProgressGate(dir, "001_retry.task.md", { badge: "ACME", snapshot: snapA, nowMs: 20000, minCooldownMs: 0, notifyFn });
    assert.equal(gNoProg.allowed, false);
    assert.equal(gNoProg.status, "OPEN");
    assert.equal(gNoProg.code, "NO_PROGRESS");
    assert.equal(toastCalls.length, 1);
    assert.match(toastCalls[0].title, /\[ACME\] CIRCUIT_OPEN:/);

    // Repeated evaluation while OPEN must NOT spam another Toast
    const gAlready = evaluateProgressGate(dir, "002_other.task.md", { snapshot: snapB, nowMs: 21000, minCooldownMs: 0, notifyFn });
    assert.equal(gAlready.code, "CIRCUIT_ALREADY_OPEN");
    assert.equal(toastCalls.length, 1);

    // 3. Reset clears circuit -> A->B->A oscillation triggers OSCILLATION
    resetCircuit(dir, { nowMs: 30000 });
    assert.equal(getCircuitStatus(dir).circuit.status, "CLOSED");
    fs.writeFileSync(path.join(mb, "config.json"), JSON.stringify({ maxTaskRetries: 5, maxAutoRounds: 10, minCooldownMs: 0 }), "utf8");
    recordProgressDispatch(dir, { taskFile: "004_a.task.md", snapshot: snapA, nowMs: 30001 });
    recordProgressDispatch(dir, { taskFile: "004_b.task.md", snapshot: snapB, nowMs: 30002 });
    const gOsc = evaluateProgressGate(dir, "004_c.task.md", { snapshot: snapA, nowMs: 30003, notifyFn });
    assert.equal(gOsc.allowed, false);
    assert.equal(gOsc.status, "OPEN");
    assert.equal(gOsc.code, "OSCILLATION");

    // 4. Same prefix retry limit > maxTaskRetries (default 2)
    resetCircuit(dir, { nowMs: 40000 });
    fs.writeFileSync(path.join(mb, "config.json"), JSON.stringify({ maxTaskRetries: 2, maxAutoRounds: 5, minCooldownMs: 0 }), "utf8");
    recordProgressDispatch(dir, { taskFile: "005_try1.task.md", snapshot: snapA, nowMs: 40001 });
    recordProgressDispatch(dir, { taskFile: "005_try2.task.md", snapshot: snapB, nowMs: 40002 });
    const gRetry = evaluateProgressGate(dir, "005_try3.task.md", { snapshot: snapC, nowMs: 40003, notifyFn });
    assert.equal(gRetry.allowed, false);
    assert.equal(gRetry.code, "MAX_TASK_RETRIES");

    // 5. maxAutoRounds breach & history cap (<= 10)
    resetCircuit(dir, { nowMs: 50000 });
    fs.writeFileSync(path.join(mb, "config.json"), JSON.stringify({ maxTaskRetries: 2, maxAutoRounds: 12, minCooldownMs: 0 }), "utf8");
    for (let i = 1; i <= 12; i += 1) {
      const prefix = String(i).padStart(3, "0");
      recordProgressDispatch(dir, {
        taskFile: `${prefix}_step.task.md`,
        snapshot: { isGitRepo: true, headCommit: `c${i}`, shortHead: `c${i}`, workingTreeHash: `h${i}`, clean: true },
        nowMs: 50000 + i,
      });
    }
    assert.equal(getCircuitStatus(dir).circuit.history.length, 10, "history must be capped at 10 entries");
    const gRounds = evaluateProgressGate(dir, "013_step.task.md", { snapshot: snapC, nowMs: 51000, notifyFn });
    assert.equal(gRounds.allowed, false);
    assert.equal(gRounds.code, "MAX_AUTO_ROUNDS");

    // 6. Status: BLOCKED / NEEDS_HUMAN reply opens circuit until reset
    resetCircuit(dir, { nowMs: 60000 });
    const blockedReplyPath = path.join(mb, "020_stuck.reply.md");
    fs.writeFileSync(blockedReplyPath, "# Reply\n\nStatus: NEEDS_HUMAN\nNeed approval\n", "utf8");
    const futureTime = new Date(Date.now() + 5000);
    fs.utimesSync(blockedReplyPath, futureTime, futureTime);
    const gBlocked = evaluateProgressGate(dir, "021_next.task.md", { snapshot: snapA, nowMs: Date.now() + 6000, notifyFn });
    assert.equal(gBlocked.allowed, false);
    assert.equal(gBlocked.code, "BLOCKED_REPLY");

    // Reset after blocked reply allows next dispatch cleanly
    resetCircuit(dir, { nowMs: Date.now() + 10000 });
    const gAfterReset = evaluateProgressGate(dir, "021_next.task.md", { snapshot: snapA, nowMs: Date.now() + 11000, notifyFn });
    assert.equal(gAfterReset.allowed, true);
  } finally {
    rmDirSafe(dir);
  }
});

test("grepos mcp server handles both NDJSON and Content-Length framing, enforces ProgressGate & path scope, and installMcpConfigs merges safely", async () => {
  const root = makeTempDir("grepos-mcp-root-");
  const fakeGemini = makeTempDir("grepos-mcp-gemini-");
  try {
    const ws = path.join(root, "acme-shop");
    initWorkspace(ws, { badge: "ACME" });
    fs.writeFileSync(path.join(ws, ".mailbox", "001_done.reply.md"), "# Reply 001\nStatus: DONE\n", "utf8");
    fs.writeFileSync(path.join(ws, ".mailbox", "archive", "000_secret.reply.md"), "ARCHIVE_ONLY\n", "utf8");

    // Path traversal & invalid filename rejection
    assert.throws(() => executeMcpTool(root, "grepos_read_replies", { workspace: "../outside" }), /escapes configured root/i);
    assert.throws(() => executeMcpTool(root, "grepos_dispatch_task", { workspace: "acme-shop", taskFile: "bad_name.md", content: "x" }), /must match NNN_/i);
    assert.throws(() => executeMcpTool(root, "grepos_archive_reply", { workspace: "acme-shop", replyFile: "archive/000_secret.reply.md" }), /bare filename/i);

    // Live subprocess test over stdio with BOTH NDJSON and Content-Length framing
    const req1 = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } }) + "\n";
    const notif = JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n";
    const req2 = JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n";
    const req3 = JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "grepos_read_replies", arguments: { workspace: "acme-shop" } } }) + "\n";
    const req4 = JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "grepos_archive_reply", arguments: { workspace: "acme-shop", replyFile: "001_done.reply.md" } } }) + "\n";
    const req5Body = JSON.stringify({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "grepos_dispatch_task",
        arguments: { workspace: "acme-shop", taskFile: "002_new_feature.task.md", content: "# Task 002\n" },
      },
    });
    const req5Lsp = formatMcpResponse(JSON.parse(req5Body), "content-length");
    const req6Lsp = formatMcpResponse({ jsonrpc: "2.0", id: 6, method: "ping" }, "content-length");

    const proc = spawnSync(process.execPath, [path.join(REPO_ROOT, "bin", "grepos.mjs"), "mcp", "--root", root], {
      input: req1 + notif + req2 + req3 + req4 + req5Lsp + req6Lsp,
      encoding: "utf8",
      env: { ...process.env, GREPOS_NO_NOTIFY: "1" },
    });
    assert.equal(proc.status, 0, proc.stderr);

    // First 4 responses are NDJSON lines, followed by 2 Content-Length responses
    const stdout = proc.stdout;
    const clStart = stdout.indexOf("Content-Length:");
    assert.ok(clStart > 0, `Expected Content-Length response in stdout: ${stdout}`);
    const ndjsonLines = stdout.slice(0, clStart).trim().split(/\r?\n/).map((l) => JSON.parse(l));
    assert.equal(ndjsonLines.length, 4);
    assert.equal(ndjsonLines[0].result.protocolVersion, "2025-03-26");
    assert.equal(ndjsonLines[1].result.tools.length, 5);
    const repliesPayload = JSON.parse(ndjsonLines[2].result.content[0].text);
    assert.equal(repliesPayload.replies.length, 1);
    assert.equal(repliesPayload.replies[0].file, "001_done.reply.md");
    assert.doesNotMatch(ndjsonLines[2].result.content[0].text, /ARCHIVE_ONLY/);
    const archPayload = JSON.parse(ndjsonLines[3].result.content[0].text);
    assert.equal(archPayload.archived, true);
    assert.equal(fs.existsSync(path.join(ws, ".mailbox", "archive", "001_done.reply.md")), true);

    // Parse the 2 Content-Length responses
    const clSection = stdout.slice(clStart);
    const clMatches = [...clSection.matchAll(/Content-Length:\s*(\d+)\r\n\r\n/g)];
    assert.equal(clMatches.length, 2);
    const resp5 = JSON.parse(clSection.slice(clMatches[0].index + clMatches[0][0].length, clMatches[0].index + clMatches[0][0].length + Number(clMatches[0][1])));
    assert.equal(resp5.id, 5);
    assert.equal(JSON.parse(resp5.result.content[0].text).dispatched, true);
    assert.equal(fs.existsSync(path.join(ws, ".mailbox", "002_new_feature.task.md")), true);

    // Pre-approved MCP task must NOT be double-counted or blocked by cooldown when watcher picks it up immediately
    const preEpoch = getCircuitStatus(ws).circuit.epochDispatches;
    assert.equal(preEpoch, 1);
    const watcherScan = await scanAndDispatchOnce(root, {
      dispatchFn: async () => ({ ok: true, method: "mock-agentapi", conversationId: "conv-1" }),
      disableNotifications: true,
    });
    assert.equal(watcherScan.results[0].dispatched.length, 1);
    assert.equal(getCircuitStatus(ws).circuit.epochDispatches, 1, "MCP pre-approved task must not double-count epochDispatches");

    // installMcpConfigs backs up and merges config/mcp_config.json, settings.json, and empty antigravity-ide/mcp_config.json
    fs.mkdirSync(path.join(fakeGemini, "config"), { recursive: true });
    fs.mkdirSync(path.join(fakeGemini, "antigravity"), { recursive: true });
    fs.mkdirSync(path.join(fakeGemini, "antigravity-ide"), { recursive: true });
    fs.writeFileSync(
      path.join(fakeGemini, "config", "mcp_config.json"),
      JSON.stringify({ mcpServers: { existing: { url: "http://127.0.0.1:9999/mcp" } } }, null, 2),
      "utf8",
    );
    fs.writeFileSync(path.join(fakeGemini, "settings.json"), JSON.stringify({ ide: { hasSeenNudge: true } }, null, 2), "utf8");
    fs.writeFileSync(path.join(fakeGemini, "antigravity-ide", "mcp_config.json"), "", "utf8");

    const installed = installMcpConfigs({
      root,
      geminiDir: fakeGemini,
      nodePath: "node",
      now: new Date(2026, 11, 24, 1, 0, 0),
    });
    assert.equal(installed.updated.length, 4);
    const globalCfg = JSON.parse(fs.readFileSync(path.join(fakeGemini, "config", "mcp_config.json"), "utf8"));
    assert.ok(globalCfg.mcpServers.existing, "Existing MCP servers must be preserved");
    assert.deepEqual(globalCfg.mcpServers.grepos.args.slice(1), ["mcp", "--root", root]);
    const cliSettings = JSON.parse(fs.readFileSync(path.join(fakeGemini, "settings.json"), "utf8"));
    assert.equal(cliSettings.ide.hasSeenNudge, true);
    assert.ok(cliSettings.mcpServers.grepos);
    assert.equal(fs.existsSync(path.join(fakeGemini, "config", "mcp_config.json.bak.20261224T010000")), true);
  } finally {
    rmDirSafe(root);
    rmDirSafe(fakeGemini);
  }
});

test("dual-end [BADGE] ARCHITECT.md template and title-aware conversationId ranking", async () => {
  const archText = buildArchitectTemplate("ACME");
  assert.match(archText, /\[ACME 总脑\] 读 \.mailbox\/ARCHITECT\.md 就位/);
  assert.match(archText, /\/rename \[ACME\] Executor/);

  const tmp = makeTempDir("grepos-title-");
  try {
    const ws = path.join(tmp, "acme-shop");
    initWorkspace(ws, { badge: "ACME" });

    const fakeGemini = path.join(tmp, "gemini");
    const appData = path.join(fakeGemini, "antigravity");
    const annDir = path.join(appData, "annotations");
    fs.mkdirSync(annDir, { recursive: true });

    const { pathToFileURL } = await import("node:url");
    const wsUri = pathToFileURL(ws).href;
    const { DatabaseSync } = await import("node:sqlite");
    const db = new DatabaseSync(path.join(appData, "conversation_summaries.db"));
    db.exec(`
      CREATE TABLE conversation_summaries (
        conversation_id text PRIMARY KEY,
        title text NOT NULL DEFAULT "",
        workspace_uris text NOT NULL,
        project_id text NOT NULL DEFAULT "",
        parent_conversation_id text NOT NULL DEFAULT "",
        nesting_depth integer NOT NULL DEFAULT 0,
        last_modified_time datetime NOT NULL,
        killed numeric NOT NULL DEFAULT 0
      );
    `);
    const ins = db.prepare(
      "INSERT INTO conversation_summaries VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    );
    ins.run("conv-pinned-generic", "Random Pinned Chat", JSON.stringify([wsUri]), "", "", 0, "2026-12-24 00:50:00+00:00", 0);
    ins.run("conv-badge-match", "[ACME] Executor", JSON.stringify([wsUri]), "", "", 0, "2026-12-24 00:40:00+00:00", 0);
    ins.run("conv-session-match", "Custom Dedicated Runner", JSON.stringify([wsUri]), "", "", 0, "2026-12-24 00:30:00+00:00", 0);
    db.close();

    fs.writeFileSync(path.join(annDir, "conv-pinned-generic.pbtxt"), 'title:"Random Pinned Chat" pinned:true', "utf8");

    // 1. Without sessionName -> [ACME] title match beats generic pinned newer conversation
    const byBadge = await findConversationInGeminiStore(ws, { geminiDir: fakeGemini, badge: "ACME", allowHttp: false });
    assert.equal(byBadge?.conversationId, "conv-badge-match");

    // 2. With config.sessionName -> sessionName match beats [ACME] title match
    fs.writeFileSync(path.join(ws, ".mailbox", "config.json"), JSON.stringify({ sessionName: "Custom Dedicated Runner" }), "utf8");
    const bySession = await findConversationInGeminiStore(ws, { geminiDir: fakeGemini, badge: "ACME", allowHttp: false });
    assert.equal(bySession?.conversationId, "conv-session-match");
  } finally {
    rmDirSafe(tmp);
  }
});

test("gmail-notify parses Windows proxy registry, caps <=30-line payload, tunnels HTTP CONNECT, supports sendCommand, and deduplicates in handleReplies", async () => {
  // Registry parsing
  assert.equal(
    parseWindowsProxyRegistry("ProxyEnable    REG_DWORD    0x1\r\nProxyServer    REG_SZ    127.0.0.1:8080\r\n"),
    "http://127.0.0.1:8080",
  );
  assert.equal(
    parseWindowsProxyRegistry("ProxyEnable    REG_DWORD    0x1\r\nProxyServer    REG_SZ    http=127.0.0.1:8081;https=127.0.0.1:8082\r\n"),
    "http://127.0.0.1:8082",
  );
  assert.equal(
    parseWindowsProxyRegistry("ProxyEnable    REG_DWORD    0x0\r\nProxyServer    REG_SZ    127.0.0.1:8080\r\n"),
    "",
  );

  // Proxy precedence: config > env > registry
  assert.equal(
    resolveProxyUrl({ proxyUrl: "http://127.0.0.1:9001" }, { env: { HTTPS_PROXY: "http://127.0.0.1:9002" }, readRegistryFn: () => "http://127.0.0.1:9003" }),
    "http://127.0.0.1:9001",
  );
  assert.equal(
    resolveProxyUrl({}, { env: { HTTPS_PROXY: "http://127.0.0.1:9002" }, readRegistryFn: () => "http://127.0.0.1:9003" }),
    "http://127.0.0.1:9002",
  );
  assert.equal(
    resolveProxyUrl({}, { env: {}, readRegistryFn: () => "http://127.0.0.1:9003" }),
    "http://127.0.0.1:9003",
  );

  // Payload subject & <=30-line cap
  const longContent = ["Status: BLOCKED", ...Array.from({ length: 45 }, (_, i) => `line ${i + 2}`)].join("\n");
  const payload = buildReplyEmailPayload({ badge: "ACME", replyFile: "004_test.reply.md", content: longContent });
  assert.equal(payload.subject, "[GREPOS-REPLY] [ACME] 004_test.reply.md | Status=BLOCKED");
  assert.equal(payload.body.trimEnd().split("\n").length, 30);

  const tmp = makeTempDir("grepos-gmail-");
  try {
    // setupGmailConfig idempotency
    const cfgPath = path.join(tmp, "grepos-gmail.json");
    assert.equal(setupGmailConfig({ configPath: cfgPath }).action, "created");
    assert.equal(JSON.parse(fs.readFileSync(cfgPath, "utf8")).enabled, false);
    assert.equal(setupGmailConfig({ configPath: cfgPath }).action, "kept");

    // External sendCommand hook
    const capturePath = path.join(tmp, "captured.json");
    const sendRes = await sendGmailReply(
      { badge: "ACME", replyFile: "000_gmail_smoke_test.reply.md", content: "Status: DONE\nhello\n" },
      {
        config: {
          enabled: true,
          user: "bot@example.com",
          to: "owner@example.com",
          sendCommand: [
            process.execPath,
            "-e",
            `const fs=require('fs');const body=fs.readFileSync(0,'utf8');fs.writeFileSync(${JSON.stringify(capturePath)}, JSON.stringify({to:process.env.GREPOS_EMAIL_TO,subject:process.env.GREPOS_EMAIL_SUBJECT,body}));`,
          ],
        },
      },
    );
    assert.equal(sendRes.ok, true);
    assert.equal(sendRes.transport, "send-command");
    const captured = JSON.parse(fs.readFileSync(capturePath, "utf8"));
    assert.equal(captured.to, "owner@example.com");
    assert.equal(captured.subject, "[GREPOS-REPLY] [ACME] 000_gmail_smoke_test.reply.md | Status=DONE");

    // Verify HTTP CONNECT wire framing against a local loopback proxy server
    let receivedConnect = "";
    const proxyServer = net.createServer((socket) => {
      socket.once("data", (buf) => {
        receivedConnect = buf.toString("latin1");
        socket.end("HTTP/1.1 407 Proxy Auth Required\r\n\r\n");
      });
    });
    await new Promise((resolve) => proxyServer.listen(0, "127.0.0.1", resolve));
    const { port: proxyPort } = proxyServer.address();
    try {
      await assert.rejects(
        () =>
          sendSmtpTlsMail({
            host: "smtp.example.com",
            port: 465,
            user: "bot@example.com",
            appPassword: "dummy-password",
            to: "owner@example.com",
            subject: "Test",
            body: "Hi",
            proxyUrl: `http://127.0.0.1:${proxyPort}`,
            timeoutMs: 3000,
          }),
        /Proxy CONNECT rejected: HTTP\/1\.1 407/,
      );
      assert.match(receivedConnect, /^CONNECT smtp\.example\.com:465 HTTP\/1\.1\r\nHost: smtp\.example\.com:465\r\n\r\n/);
    } finally {
      proxyServer.close();
    }

    // handleReplies deduplicates emailedReplies by SHA-256
    const ws = path.join(tmp, "ws");
    initWorkspace(ws, { badge: "ACME" });
    fs.writeFileSync(path.join(ws, ".mailbox", "005_done.reply.md"), "Status: DONE\nfirst\n", "utf8");
    const emailed = [];
    handleReplies(ws, { badge: "ACME", disableNotifications: true, emailFn: (e) => emailed.push(e) });
    handleReplies(ws, { badge: "ACME", disableNotifications: true, emailFn: (e) => emailed.push(e) });
    assert.equal(emailed.length, 1, "Same reply SHA-256 must only email once");
    fs.writeFileSync(path.join(ws, ".mailbox", "005_done.reply.md"), "Status: DONE\nsecond\n", "utf8");
    handleReplies(ws, { badge: "ACME", disableNotifications: true, emailFn: (e) => emailed.push(e) });
    assert.equal(emailed.length, 2, "Updated reply SHA-256 must email again");
  } finally {
    rmDirSafe(tmp);
  }
});

// ---------------------------------------------------------------------------
// 4. Open-source zero-dependency & sensitive-word hygiene self-audit
// ---------------------------------------------------------------------------

test("repository passes zero-dependency and open-source sanitization self-audit", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  assert.equal(Object.keys(pkg.dependencies || {}).length, 0, "package.json must have 0 production dependencies");

  const skipDirs = new Set([".git", ".mailbox", "node_modules"]);
  const forbiddenPatterns = [
    { name: "WINDOWS_USER_HOME_PATH", re: /[A-Za-z]:\\+Users\\+(?!<USER>)[A-Za-z0-9._-]+/ },
    { name: "POSIX_USER_HOME_PATH", re: /\/(?:Users|home)\/(?!<USER>)[A-Za-z0-9._-]+/ },
    { name: "PERSONAL_EMAIL", re: /[a-zA-Z0-9._%+-]+@(?:gmail|qq|163|126|foxmail|hotmail|outlook|yahoo)\.[a-z]{2,}/i },
    { name: "PC_HOSTNAME", re: /\b(?:DESKTOP|LAPTOP)-[A-Z0-9]{5,}\b/i },
    { name: "PRIVATE_KEY_HEADER", re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/ },
    { name: "API_TOKEN", re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b|\bAIza[0-9A-Za-z\-_]{35}\b|\bsk-[A-Za-z0-9]{20,}\b|\bAKIA[0-9A-Z]{16}\b/ },
    { name: "LOCAL_PRIVATE_PORT", re: /\blocalhost:3000\b/i },
  ];

  const violations = [];
  function walk(currentDir) {
    for (const entry of fs.readdirSync(currentDir, { withFileTypes: true })) {
      if (skipDirs.has(entry.name)) continue;
      const full = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        walk(full);
        continue;
      }
      const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
      const content = fs.readFileSync(full, "utf8");
      const lines = content.split(/\r?\n/);
      for (let i = 0; i < lines.length; i += 1) {
        const line = lines[i];
        // Skip the regex definition lines inside this audit test itself
        if (rel === "tests/grepos.test.mjs" && line.includes("re: /")) continue;
        for (const rule of forbiddenPatterns) {
          if (rule.re.test(line)) {
            violations.push(`${rel}:L${i + 1} [${rule.name}]`);
          }
        }
      }
    }
  }

  walk(REPO_ROOT);
  assert.deepEqual(violations, [], `Sanitization audit failed: ${violations.join(", ")}`);
});
