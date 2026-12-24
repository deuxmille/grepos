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
  extractReplyStatus,
  findConversationInGeminiStore,
  formatReviewCommand,
  formatWakeupCommand,
  handleReplies,
  loadMailboxState,
  normalizeWakeupMode,
  parseReplyStatusHeader,
  pruneArchived,
  readConversationRunStatus,
  readMailboxConfig,
  recordConversationId,
  resolveConversationId,
  sha256File,
} from "../src/mailbox-core.mjs";
import { processHookEvent } from "../src/hooks-runner.mjs";
import { buildAgentsTemplate, buildArchitectTemplate, ensureArchitectDoc, initWorkspace, installHooks } from "../src/templates.mjs";
import { formatStatusTable, scanStatus } from "../src/status.mjs";
import {
  dispatchTaskWakeup,
  processWorkspaceReplyBackfill,
  processWorkspaceStalledTasks,
  scanAndDispatchOnce,
  startMailboxWatcher,
} from "../src/watcher.mjs";
import { installSidecar } from "../src/sidecar.mjs";
import { discoverGitRepos, mergeBookmarksXml, syncSourcetreeBookmarks } from "../src/sourcetree.mjs";
import {
  evaluateProgressGate,
  findBlockedReply,
  getCircuitStatus,
  recordProgressDispatch,
  resetCircuit,
} from "../src/progress-gate.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..");

function makeTempDir(prefix = "grepos-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function rmDirSafe(dirPath) {
  fs.rmSync(dirPath, { recursive: true, force: true });
}

async function loadNodeSqlite() {
  try {
    const mod = await import("node:sqlite");
    return mod.DatabaseSync || null;
  } catch {
    return null;
  }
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

    // Live Stop hook -> default (gmailFallback=false) archives task and returns {"decision":""} cleanly
    fs.writeFileSync(path.join(mb, "002_active.reply.md"), "Status: DONE\n", "utf8");
    const stopCmd = hooksConfig.grepos.Stop[0].command;
    const stopDefaultRun = spawnSync(stopCmd, {
      shell: true,
      cwd: path.join(dir, ".agents"),
      input: JSON.stringify({ hookEventName: "Stop", cwd: dir, terminationReason: "NO_TOOL_CALL" }),
      encoding: "utf8",
      env,
    });
    assert.equal(stopDefaultRun.status, 0, stopDefaultRun.stderr);
    assert.deepEqual(JSON.parse(stopDefaultRun.stdout.trim()), { decision: "" });
    assert.equal(fs.existsSync(path.join(mb, "002_active.task.md")), false);
    assert.equal(fs.existsSync(path.join(arch, "002_active.task.md")), true);

    // With opt-in {"gmailFallback": true} -> emits one-shot Gmail gatekeeper continuation on run 1, then {"decision":""} on run 2
    fs.writeFileSync(path.join(mb, "config.json"), JSON.stringify({ gmailFallback: true }), "utf8");
    const stopRun1 = spawnSync(stopCmd, {
      shell: true,
      cwd: path.join(dir, ".agents"),
      input: JSON.stringify({ hookEventName: "Stop", cwd: dir, terminationReason: "NO_TOOL_CALL" }),
      encoding: "utf8",
      env,
    });
    assert.equal(stopRun1.status, 0, stopRun1.stderr);
    const stopOut1 = JSON.parse(stopRun1.stdout.trim());
    assert.equal(stopOut1.decision, "continue");
    assert.match(stopOut1.reason, /\[GREPOS-REPLY\] \[QUANT-ENGINE\] 002_active\.reply\.md \| Status=DONE/);

    // Second Stop on identical SHA-256 MUST return {"decision":""} (one-shot anti-loop guarantee)
    const stopRun2 = spawnSync(stopCmd, {
      shell: true,
      cwd: path.join(dir, ".agents"),
      input: JSON.stringify({ hookEventName: "Stop", cwd: dir, terminationReason: "NO_TOOL_CALL" }),
      encoding: "utf8",
      env,
    });
    assert.equal(stopRun2.status, 0, stopRun2.stderr);
    assert.deepEqual(JSON.parse(stopRun2.stdout.trim()), { decision: "" });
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

    const DatabaseSync = await loadNodeSqlite();
    if (DatabaseSync) {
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
    }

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
      formatWakeupCommand(taskAuto, replyAuto, { badge: "ACME" }),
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

test("ProgressGate allows unbounded forward progress with zero count caps while blocking BLOCKED_REPLY, NO_PROGRESS, A->B->C->A OSCILLATION, and 3s cooldown", async () => {
  const dir = makeTempDir("grepos-pg-");
  try {
    initWorkspace(dir, { badge: "ACME" });
    const mb = path.join(dir, ".mailbox");
    const toastCalls = [];
    const notifyFn = (evt) => toastCalls.push(evt);

    // Default cooldown is 3000ms and no count caps exist
    assert.equal(readMailboxConfig(dir).minCooldownMs, 3000);

    const makeSnap = (id) => ({
      isGitRepo: true,
      headCommit: `commit_${id}`,
      shortHead: `c_${id}`,
      workingTreeHash: `tree_${id}`,
      clean: false,
    });

    // 1. Default 3000ms cooldown throttles temporarily without opening circuit, then allows at >=3000ms
    const snapA = makeSnap("A");
    const snapB = makeSnap("B");
    const snapC = makeSnap("C");

    const g0 = evaluateProgressGate(dir, "001_first.task.md", { badge: "ACME", snapshot: snapA, nowMs: 1000, notifyFn });
    assert.equal(g0.allowed, true);
    recordProgressDispatch(dir, { taskFile: "001_first.task.md", snapshot: snapA, nowMs: 1000 });

    const gCool = evaluateProgressGate(dir, "002_second.task.md", { badge: "ACME", snapshot: snapB, nowMs: 2500, notifyFn });
    assert.equal(gCool.allowed, false);
    assert.equal(gCool.code, "COOLDOWN");
    assert.equal(gCool.status, "CLOSED");
    assert.equal(toastCalls.length, 0);

    const gAfterCool = evaluateProgressGate(dir, "002_second.task.md", { badge: "ACME", snapshot: snapB, nowMs: 4000, notifyFn });
    assert.equal(gAfterCool.allowed, true);

    // 2. Unbounded forward progress: 12 consecutive advancing task prefixes (001_..012_) -> 100% ALLOWED
    resetCircuit(dir, { nowMs: 10000 });
    for (let i = 1; i <= 12; i += 1) {
      const prefix = String(i).padStart(3, "0");
      const snap = makeSnap(`seq_${i}`);
      const verdict = evaluateProgressGate(dir, `${prefix}_milestone.task.md`, {
        badge: "ACME",
        snapshot: snap,
        nowMs: 10000 + i * 4000,
        notifyFn,
      });
      assert.equal(verdict.allowed, true, `Expected advancing prefix ${prefix}_ to be allowed`);
      recordProgressDispatch(dir, {
        taskFile: `${prefix}_milestone.task.md`,
        snapshot: snap,
        nowMs: 10000 + i * 4000,
      });
    }

    // 3. Unbounded forward progress on SAME prefix (6 consecutive retries on 006_ with distinct snapshots) -> 100% ALLOWED
    for (let r = 1; r <= 6; r += 1) {
      const snap = makeSnap(`006_pass_${r}`);
      const verdict = evaluateProgressGate(dir, `006_refine_pass_${r}.task.md`, {
        badge: "ACME",
        snapshot: snap,
        nowMs: 100000 + r * 4000,
        notifyFn,
      });
      assert.equal(verdict.allowed, true, `Expected forward-progress retry #${r} on 006_ to be allowed`);
      recordProgressDispatch(dir, {
        taskFile: `006_refine_pass_${r}.task.md`,
        snapshot: snap,
        nowMs: 100000 + r * 4000,
      });
    }
    assert.equal(getCircuitStatus(dir).circuit.status, "CLOSED");

    // 4. NO_PROGRESS on unchanged snapshot for same prefix -> trips OPEN & notifies Toast once
    const stagnantSnap = makeSnap("006_pass_6");
    const gNoProg = evaluateProgressGate(dir, "006_stagnant.task.md", {
      badge: "ACME",
      snapshot: stagnantSnap,
      nowMs: 200000,
      notifyFn,
    });
    assert.equal(gNoProg.allowed, false);
    assert.equal(gNoProg.status, "OPEN");
    assert.equal(gNoProg.code, "NO_PROGRESS");
    assert.equal(toastCalls.length, 1);
    assert.match(toastCalls[0].title, /\[ACME\] CIRCUIT_OPEN:/);

    // Repeated evaluation while OPEN must NOT spam another Toast
    const gAlready = evaluateProgressGate(dir, "007_other.task.md", {
      badge: "ACME",
      snapshot: snapB,
      nowMs: 205000,
      notifyFn,
    });
    assert.equal(gAlready.code, "CIRCUIT_ALREADY_OPEN");
    assert.equal(toastCalls.length, 1);

    // 5. Multi-step A -> B -> C -> A cycle triggers OSCILLATION
    resetCircuit(dir, { nowMs: 300000 });
    assert.equal(getCircuitStatus(dir).circuit.status, "CLOSED");
    recordProgressDispatch(dir, { taskFile: "004_a.task.md", snapshot: snapA, nowMs: 300001 });
    recordProgressDispatch(dir, { taskFile: "004_b.task.md", snapshot: snapB, nowMs: 305000 });
    recordProgressDispatch(dir, { taskFile: "004_c.task.md", snapshot: snapC, nowMs: 310000 });
    const gOsc = evaluateProgressGate(dir, "004_d.task.md", {
      badge: "ACME",
      snapshot: snapA,
      nowMs: 315000,
      notifyFn,
    });
    assert.equal(gOsc.allowed, false);
    assert.equal(gOsc.status, "OPEN");
    assert.equal(gOsc.code, "OSCILLATION");

    // 6. History cap holds 50 entries cleanly across long runs
    resetCircuit(dir, { nowMs: 400000 });
    for (let i = 1; i <= 55; i += 1) {
      recordProgressDispatch(dir, {
        taskFile: `${String(i).padStart(3, "0")}_long.task.md`,
        snapshot: makeSnap(`long_${i}`),
        nowMs: 400000 + i * 4000,
      });
    }
    assert.equal(getCircuitStatus(dir).circuit.history.length, 50, "history must cap at 50 entries");

    // 7. Status: BLOCKED / NEEDS_HUMAN reply opens circuit until reset
    resetCircuit(dir, { nowMs: 900000 });
    const blockedReplyPath = path.join(mb, "020_stuck.reply.md");
    fs.writeFileSync(blockedReplyPath, "# Reply\n\nStatus: NEEDS_HUMAN\nNeed approval\n", "utf8");
    const futureTime = new Date(Date.now() + 5000);
    fs.utimesSync(blockedReplyPath, futureTime, futureTime);
    const gBlocked = evaluateProgressGate(dir, "021_next.task.md", {
      badge: "ACME",
      snapshot: snapA,
      nowMs: Date.now() + 6000,
      notifyFn,
    });
    assert.equal(gBlocked.allowed, false);
    assert.equal(gBlocked.code, "BLOCKED_REPLY");

    // Reset after blocked reply allows next dispatch cleanly
    resetCircuit(dir, { nowMs: Date.now() + 10000 });
    const gAfterReset = evaluateProgressGate(dir, "021_next.task.md", {
      badge: "ACME",
      snapshot: snapA,
      nowMs: Date.now() + 11000,
      notifyFn,
    });
    assert.equal(gAfterReset.allowed, true);
  } finally {
    rmDirSafe(dir);
  }
});

test("Stop hook native Gmail gatekeeper is opt-in (default false), enforces one-shot anti-loop lock when enabled, respects Gmail: SENT, and termination guards", () => {
  const dir = makeTempDir("grepos-stop-gmail-");
  try {
    initWorkspace(dir, { badge: "ACME" });
    const mb = path.join(dir, ".mailbox");
    const cfgPath = path.join(mb, "config.json");
    const replyPath = path.join(mb, "005_feature.reply.md");

    // 1. Default config has gmailFallback=false; malformed config fails closed on wakeupMode while keeping gmailFallback=false
    assert.equal(readMailboxConfig(dir).gmailFallback, false);
    fs.writeFileSync(cfgPath, "{ broken json", "utf8");
    const brokenCfg = readMailboxConfig(dir);
    assert.equal(brokenCfg.wakeupMode, "notify");
    assert.equal(brokenCfg.gmailFallback, false);
    fs.unlinkSync(cfgPath);

    // 1b. Without explicit opt-in, Stop hook does NOT prompt for Gmail
    fs.writeFileSync(replyPath, "# Reply 005\nStatus: BLOCKED\nNeed decision\n", "utf8");
    const defaultStop = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true },
    );
    assert.deepEqual(defaultStop, { decision: "" });

    // 2. Opt-in via {"gmailFallback": true}: unemailed BLOCKED reply triggers Stop decision="continue" ONCE per SHA-256
    fs.writeFileSync(cfgPath, JSON.stringify({ gmailFallback: true }), "utf8");
    assert.equal(readMailboxConfig(dir).gmailFallback, true);
    const first = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true },
    );
    assert.equal(first.decision, "continue");
    assert.match(first.reason, /\[GREPOS-REPLY\] \[ACME\] 005_feature\.reply\.md \| Status=BLOCKED/);
    assert.match(first.reason, /Gmail: SENT/);

    // State immediately persisted BEFORE returning -> second Stop with same SHA-256 unconditionally stops
    const state = loadMailboxState(dir);
    assert.ok(state.gmailRemindedReplies["005_feature.reply.md"], "SHA-256 lock must persist immediately");
    const second = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true },
    );
    assert.deepEqual(second, { decision: "" });

    // 3. Reply already containing `Gmail: SENT` skips immediately (even with new SHA-256)
    fs.writeFileSync(replyPath, "# Reply 005\nStatus: DONE\nGmail: SENT\n", "utf8");
    const withMarker = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true },
    );
    assert.deepEqual(withMarker, { decision: "" });

    // 4. Explicit opt-out via `{"gmailFallback": false}` skips immediately
    fs.writeFileSync(cfgPath, JSON.stringify({ gmailFallback: false }), "utf8");
    fs.writeFileSync(replyPath, "# Reply 005\nStatus: DONE\nNo marker\n", "utf8");
    const optedOut = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true },
    );
    assert.deepEqual(optedOut, { decision: "" });

    // 5. Non-normal termination (USER_CANCELED, ERROR) or continuationActive=true never forces continue even when opted in
    fs.writeFileSync(cfgPath, JSON.stringify({ gmailFallback: true }), "utf8");
    fs.writeFileSync(replyPath, "# Reply 005\nStatus: DONE\nFresh edit\n", "utf8");
    assert.deepEqual(
      processHookEvent("Stop", { cwd: dir, terminationReason: "USER_CANCELED" }, { badge: "ACME", disableNotifications: true }),
      { decision: "" },
    );
    assert.deepEqual(
      processHookEvent("Stop", { cwd: dir, terminationReason: "NO_TOOL_CALL", continuationActive: true }, { badge: "ACME", disableNotifications: true }),
      { decision: "" },
    );
  } finally {
    rmDirSafe(dir);
  }
});

test("Sidecar reply backfill is opt-in (default false), waits for mtime >= 15s when enabled, uses workspace badge, deduplicates by SHA-256, and keeps default templates Gmail-free", async () => {
  // Default AGENTS.md stays < 2KB and zero-Gmail-friction out of the box
  const agents = buildAgentsTemplate("ACME");
  assert.ok(Buffer.byteLength(agents, "utf8") < 2048, "AGENTS.md must stay under 2KB");
  assert.doesNotMatch(agents, /\[GREPOS-REPLY\]/);
  assert.doesNotMatch(agents, /Gmail: SENT/);

  const arch = buildArchitectTemplate("ACME");
  assert.doesNotMatch(arch, /grepos_dispatch_task/);
  assert.match(arch, /\[GREPOS-REPLY\] \[ACME\]/);

  const tmp = makeTempDir("grepos-backfill-");
  try {
    const ws = path.join(tmp, "acme-shop");
    initWorkspace(ws, { badge: "ACME" });
    recordConversationId(ws, "conv-acme-bf");

    const mb = path.join(ws, ".mailbox");
    const cfgPath = path.join(mb, "config.json");
    const replyPath = path.join(mb, "004_done.reply.md");
    fs.writeFileSync(replyPath, "# Reply 004\nStatus: DONE\nReady\n", "utf8");

    const nowMs = Date.now();
    const oldTime = new Date(nowMs - 20000);
    fs.utimesSync(replyPath, oldTime, oldTime);
    const calls = [];
    const dispatchBackfillFn = async (info) => {
      calls.push(info);
      return { ok: true, method: "mock-backfill" };
    };

    // 0. Without opt-in (default gmailFallback=false) -> aged reply is NOT backfilled
    const defaultOffRes = await processWorkspaceReplyBackfill(ws, {
      nowMs,
      replyBackfillMinAgeMs: 15000,
      dispatchBackfillFn,
    });
    assert.equal(defaultOffRes.backfilled.length, 0);
    assert.equal(calls.length, 0);

    // Enable opt-in {"gmailFallback": true}
    fs.writeFileSync(cfgPath, JSON.stringify({ gmailFallback: true }), "utf8");

    // 1. Fresh reply (< 15s old) must NOT be backfilled yet (avoids racing Stop hook)
    const freshTime = new Date(nowMs - 1000);
    fs.utimesSync(replyPath, freshTime, freshTime);
    const freshRes = await processWorkspaceReplyBackfill(ws, {
      nowMs,
      replyBackfillMinAgeMs: 15000,
      dispatchBackfillFn,
    });
    assert.equal(freshRes.backfilled.length, 0);
    assert.equal(calls.length, 0);

    // 2. Reply >= 15s old -> backfilled once with badge ACME from .agents/hooks.json
    fs.utimesSync(replyPath, oldTime, oldTime);
    const agedRes = await processWorkspaceReplyBackfill(ws, {
      nowMs,
      replyBackfillMinAgeMs: 15000,
      dispatchBackfillFn,
    });
    assert.equal(agedRes.backfilled.length, 1);
    assert.equal(calls.length, 1);
    assert.equal(calls[0].conversationId, "conv-acme-bf");
    assert.equal(calls[0].subject, "[GREPOS-REPLY] [ACME] 004_done.reply.md | Status=DONE");

    // 3. Re-running with same SHA-256 is deduplicated (strictly 1 shot)
    const secondRes = await processWorkspaceReplyBackfill(ws, {
      nowMs: nowMs + 30000,
      replyBackfillMinAgeMs: 15000,
      dispatchBackfillFn,
    });
    assert.equal(secondRes.backfilled.length, 0);
    assert.equal(calls.length, 1);

    // 4. Reply with Gmail: SENT is skipped even when modified and aged
    fs.writeFileSync(replyPath, "# Reply 004\nStatus: DONE\nGmail: SENT\n", "utf8");
    fs.utimesSync(replyPath, oldTime, oldTime);
    const markedRes = await processWorkspaceReplyBackfill(ws, {
      nowMs,
      replyBackfillMinAgeMs: 15000,
      dispatchBackfillFn,
    });
    assert.equal(markedRes.backfilled.length, 0);
    assert.equal(calls.length, 1);
  } finally {
    rmDirSafe(tmp);
  }
});

test("dual-end [BADGE] ARCHITECT.md template and title-aware conversationId ranking", async () => {
  const archText = buildArchitectTemplate("ACME");
  assert.match(archText, /\[ACME 总脑\] 读 \.mailbox\/ARCHITECT\.md 就位/);
  assert.match(archText, /\/rename \[ACME\] Executor/);

  const DatabaseSync = await loadNodeSqlite();
  if (!DatabaseSync) return;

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

test("Stop hook anti-bare-stop guard enforces bounded 2-reminder cap, releases safely, stops once .reply.md exists, and wakeup/SessionStart inject no-bare-stop rule", () => {
  const dir = makeTempDir("grepos-no-bare-stop-");
  try {
    initWorkspace(dir, { badge: "ACME" });
    const mb = path.join(dir, ".mailbox");
    const taskFile = "007_multi_step.task.md";
    const replyFile = "007_multi_step.reply.md";
    const taskPath = path.join(mb, taskFile);
    const replyPath = path.join(mb, replyFile);
    fs.writeFileSync(taskPath, "# Task 007\nComplete all steps\n", "utf8");
    const sha = sha256File(taskPath);
    const stateKey = `${taskFile}:${sha}`;

    // 1. formatWakeupCommand defaults to zero-Gmail-friction + no-bare-stop rule; opt-in adds [GREPOS-REPLY]
    const wakeDefault = formatWakeupCommand(taskPath, replyPath, { badge: "ACME" });
    assert.match(wakeDefault, /禁裸停铁律/);
    assert.match(wakeDefault, /零回执停机/);
    assert.doesNotMatch(wakeDefault, /\[GREPOS-REPLY\]/);
    assert.doesNotMatch(wakeDefault, /Gmail: SENT/);

    const wakeOptIn = formatWakeupCommand(taskPath, replyPath, { badge: "ACME", gmailFallback: true });
    assert.match(wakeOptIn, /禁裸停铁律/);
    assert.match(wakeOptIn, /\[GREPOS-REPLY\] \[ACME\] 007_multi_step\.reply\.md \| Status=<DONE\|BLOCKED>/);
    assert.match(wakeOptIn, /Gmail: SENT/);

    const startRes = processHookEvent("SessionStart", { cwd: dir }, { badge: "ACME" });
    assert.match(startRes.injectSteps[0].systemMessage.systemMessage, /禁裸停铁律/);

    const agents = buildAgentsTemplate("ACME");
    assert.ok(Buffer.byteLength(agents, "utf8") < 2048, "AGENTS.md must remain under 2KB");
    assert.match(agents, /No Bare Stop/);

    // 2. Abnormal termination (USER_CANCELED) never blocks or increments reminders
    const canceled = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "USER_CANCELED" },
      { badge: "ACME", disableNotifications: true },
    );
    assert.deepEqual(canceled, { decision: "" });
    assert.equal(loadMailboxState(dir).stopReplyReminders[stateKey], undefined);

    // 3. 1st bare Stop -> decision="continue", count=1, exhausted=false
    const stop1 = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true, nowMs: 10000 },
    );
    assert.equal(stop1.decision, "continue");
    assert.match(stop1.reason, /\[grepos no-bare-stop 1\/2\]/);
    assert.match(stop1.reason, /零回执裸停/);
    assert.match(stop1.reason, /007_multi_step\.reply\.md/);
    const st1 = loadMailboxState(dir).stopReplyReminders[stateKey];
    assert.equal(st1.count, 1);
    assert.equal(st1.exhausted, false);

    // 4. 2nd bare Stop (even with continuationActive=true from Antigravity) -> decision="continue", count=2
    const stop2 = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL", continuationActive: true },
      { badge: "ACME", disableNotifications: true, nowMs: 20000 },
    );
    assert.equal(stop2.decision, "continue");
    assert.match(stop2.reason, /\[grepos no-bare-stop 2\/2\]/);
    const st2 = loadMailboxState(dir).stopReplyReminders[stateKey];
    assert.equal(st2.count, 2);
    assert.equal(st2.exhausted, false);

    // 5. 3rd bare Stop -> cap reached -> marks exhausted=true and releases {"decision":""} to prevent infinite loops
    const stop3 = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL", continuationActive: true },
      { badge: "ACME", disableNotifications: true, nowMs: 30000 },
    );
    assert.deepEqual(stop3, { decision: "" });
    const st3 = loadMailboxState(dir).stopReplyReminders[stateKey];
    assert.equal(st3.count, 2);
    assert.equal(st3.exhausted, true);
    assert.ok(st3.exhaustedAt);

    // 6. Once matching .reply.md (with Gmail: SENT) exists, Stop archives the task, prunes state, and never blocks
    fs.writeFileSync(replyPath, "# Reply 007\n\nStatus: DONE\nGmail: SENT\n", "utf8");
    const stopAfterReply = processHookEvent(
      "Stop",
      { cwd: dir, terminationReason: "NO_TOOL_CALL" },
      { badge: "ACME", disableNotifications: true, nowMs: 40000 },
    );
    assert.deepEqual(stopAfterReply, { decision: "" });
    assert.equal(fs.existsSync(taskPath), false);
    assert.equal(fs.existsSync(path.join(mb, "archive", taskFile)), true);
    assert.equal(loadMailboxState(dir).stopReplyReminders[stateKey], undefined);
  } finally {
    rmDirSafe(dir);
  }
});

test("Sidecar stalled-task fallback skips RUNNING sessions, nudges on forward progress, and fires one-time TASK_STALLED Toast on NO_PROGRESS or Stop exhaustion", async () => {
  const tmp = makeTempDir("grepos-stalled-");
  try {
    // 1. Verify readConversationRunStatus against temporary SQLite DB (Node 22+ built-in node:sqlite)
    const DatabaseSync = await loadNodeSqlite();
    if (DatabaseSync) {
      const fakeGemini = path.join(tmp, "gemini");
      const appData = path.join(fakeGemini, "antigravity");
      fs.mkdirSync(appData, { recursive: true });
      const db = new DatabaseSync(path.join(appData, "conversation_summaries.db"));
      db.exec(`
        CREATE TABLE conversation_summaries (
          conversation_id text PRIMARY KEY,
          status text NOT NULL DEFAULT "",
          not_fully_idle integer NOT NULL DEFAULT 0,
          last_modified_time text NOT NULL DEFAULT ""
        );
      `);
      db.prepare("INSERT INTO conversation_summaries VALUES (?, ?, ?, ?)").run(
        "conv-running",
        "CASCADE_RUN_STATUS_RUNNING",
        0,
        "2026-12-24 01:00:00+00:00",
      );
      db.prepare("INSERT INTO conversation_summaries VALUES (?, ?, ?, ?)").run(
        "conv-idle",
        "CASCADE_RUN_STATUS_IDLE",
        0,
        "2026-12-24 01:00:00+00:00",
      );
      db.close();

      assert.equal((await readConversationRunStatus("conv-running", { geminiDir: fakeGemini })).status, "CASCADE_RUN_STATUS_RUNNING");
      assert.equal((await readConversationRunStatus("conv-idle", { geminiDir: fakeGemini })).status, "CASCADE_RUN_STATUS_IDLE");
    }

    // 2. Set up workspace and dispatch a task at t=1000 with snapshot A
    const ws = path.join(tmp, "acme-shop");
    initWorkspace(ws, { badge: "ACME" });
    recordConversationId(ws, "conv-acme-stall");
    const taskFile = "008_pipeline.task.md";
    const taskPath = path.join(ws, ".mailbox", taskFile);
    fs.writeFileSync(taskPath, "# Task 008\nRun full pipeline\n", "utf8");

    const snapA = { isGitRepo: true, headCommit: "commit_A", shortHead: "c_A", workingTreeHash: "tree_A", clean: false };
    const snapB = { isGitRepo: true, headCommit: "commit_B", shortHead: "c_B", workingTreeHash: "tree_B", clean: false };

    const nudges = [];
    const toasts = [];
    const dispatchFn = async (info) => {
      nudges.push(info);
      return { ok: true, method: "mock-agentapi", conversationId: info.conversationId };
    };
    const notifyFn = (evt) => toasts.push(evt);

    // Simulate initial Sidecar dispatch at t=1000 with snapA
    recordProgressDispatch(ws, { taskFile, snapshot: snapA, nowMs: 1000 });
    const initState = loadMailboxState(ws);
    initState.dispatchedTasks[taskFile] = {
      sha256: sha256File(taskPath),
      dispatchedAt: new Date(1000).toISOString(),
      conversationId: "conv-acme-stall",
      method: "agentapi-as-user",
    };
    fs.writeFileSync(path.join(ws, ".mailbox", ".state.json"), JSON.stringify(initState, null, 2), "utf8");

    // 2a. Actively RUNNING conversation must NEVER be nudged or alerted even after idle grace
    const runCheck = await processWorkspaceStalledTasks(ws, {
      nowMs: 100000,
      stallIdleGraceMs: 60000,
      snapshot: snapA,
      getConversationStatusFn: async () => "CASCADE_RUN_STATUS_RUNNING",
      dispatchFn,
      notifyFn,
    });
    assert.equal(runCheck.nudged.length, 0);
    assert.equal(runCheck.stalled.length, 0);
    assert.equal(runCheck.skipped[0]?.reason, "conversation-running");
    assert.equal(toasts.length, 0);

    // 2b. IDLE past grace WITH forward progress (snapA -> snapB) -> safe continuation nudge
    const nudgeCheck = await processWorkspaceStalledTasks(ws, {
      nowMs: 70000,
      stallIdleGraceMs: 60000,
      snapshot: snapB,
      getConversationStatusFn: async () => "CASCADE_RUN_STATUS_IDLE",
      dispatchFn,
      notifyFn,
    });
    assert.equal(nudgeCheck.nudged.length, 1);
    assert.equal(nudgeCheck.stalled.length, 0);
    assert.equal(nudges.length, 1);
    assert.match(nudges[0].prompt, /\[grepos stall-recovery #1\]/);
    assert.match(nudges[0].prompt, /禁裸停铁律/);
    assert.equal(toasts.length, 0);

    // 2c. IDLE again past grace with NO further progress (stuck on snapB) -> ProgressGate NO_PROGRESS + ONE TASK_STALLED Toast
    const noProgCheck = await processWorkspaceStalledTasks(ws, {
      nowMs: 140000,
      stallIdleGraceMs: 60000,
      snapshot: snapB,
      getConversationStatusFn: async () => "CASCADE_RUN_STATUS_IDLE",
      dispatchFn,
      notifyFn,
    });
    assert.equal(noProgCheck.nudged.length, 0);
    assert.equal(noProgCheck.stalled.length, 1);
    assert.equal(getCircuitStatus(ws).circuit.status, "OPEN");
    assert.equal(toasts.length, 1);
    assert.equal(toasts[0].title, "[ACME] TASK_STALLED (no reply)");

    // 2d. Subsequent sweep does NOT re-spam TASK_STALLED Toast
    const repeatCheck = await processWorkspaceStalledTasks(ws, {
      nowMs: 220000,
      stallIdleGraceMs: 60000,
      snapshot: snapB,
      getConversationStatusFn: async () => "CASCADE_RUN_STATUS_IDLE",
      dispatchFn,
      notifyFn,
    });
    assert.equal(repeatCheck.stalled.length, 0);
    assert.equal(toasts.length, 1);

    // 3. Stop-hook exhausted takeover fires immediate one-time TASK_STALLED Toast (no 60s wait)
    const ws2 = path.join(tmp, "beta-core");
    initWorkspace(ws2, { badge: "BETA" });
    const t2 = path.join(ws2, ".mailbox", "009_stuck.task.md");
    fs.writeFileSync(t2, "# Task 009\n", "utf8");
    processHookEvent("Stop", { cwd: ws2, terminationReason: "NO_TOOL_CALL" }, { badge: "BETA", disableNotifications: true, nowMs: 1000 });
    processHookEvent("Stop", { cwd: ws2, terminationReason: "NO_TOOL_CALL", continuationActive: true }, { badge: "BETA", disableNotifications: true, nowMs: 2000 });
    processHookEvent("Stop", { cwd: ws2, terminationReason: "NO_TOOL_CALL", continuationActive: true }, { badge: "BETA", disableNotifications: true, nowMs: 3000 });

    const betaToasts = [];
    const exhaustedRes = await processWorkspaceStalledTasks(ws2, {
      nowMs: 4000,
      stallIdleGraceMs: 60000,
      getConversationStatusFn: async () => "CASCADE_RUN_STATUS_IDLE",
      dispatchFn,
      notifyFn: (evt) => betaToasts.push(evt),
    });
    assert.equal(exhaustedRes.stalled.length, 1);
    assert.equal(betaToasts.length, 1);
    assert.equal(betaToasts[0].title, "[BETA] TASK_STALLED (no reply)");
    assert.match(exhaustedRes.stalled[0].reason, /stop-hook reminder cap exhausted/);
  } finally {
    rmDirSafe(tmp);
  }
});

test("BLOCKED_REPLY and extractReplyStatus require line-anchored Status headers and ignore inline backticks, prose, and fenced code blocks", () => {
  const dir = makeTempDir("grepos-status-regex-");
  try {
    initWorkspace(dir, { badge: "ACME" });
    const mb = path.join(dir, ".mailbox");

    // 1. Real-world non-false-positive: Status: DONE header + inline backtick `Status: BLOCKED|NEEDS_HUMAN` in prose
    const doneWithProse = [
      "# Reply 006",
      "",
      "Status: DONE",
      "Gmail: SENT",
      "",
      "- Removed count caps while keeping `Status: BLOCKED|NEEDS_HUMAN` circuit breaker intact.",
      "- Documentation example: `Status: BLOCKED` is only for real human gates.",
      "```md",
      "Status: BLOCKED",
      "```",
    ].join("\n");

    assert.equal(parseReplyStatusHeader(doneWithProse)?.status, "DONE");
    assert.equal(extractReplyStatus(doneWithProse), "DONE");

    const replyPath = path.join(mb, "006_clean.reply.md");
    fs.writeFileSync(replyPath, doneWithProse, "utf8");
    assert.equal(findBlockedReply(dir, 0), null);

    const gateAllowed = evaluateProgressGate(dir, "007_next.task.md", {
      badge: "ACME",
      snapshot: { isGitRepo: false, headCommit: "", shortHead: "", workingTreeHash: "", clean: true },
      disableNotifications: true,
    });
    assert.equal(gateAllowed.allowed, true);
    assert.equal(gateAllowed.status, "CLOSED");

    // 2. Prose-only or fenced-only mentions without a header line must NOT trip BLOCKED_REPLY
    const proseOnly = [
      "# Notes",
      "- Keep `Status: BLOCKED|NEEDS_HUMAN` check strict.",
      "- `Status: BLOCKED` in inline code at bullet start.",
      "Status: `BLOCKED|NEEDS_HUMAN`",
      "```",
      "Status: NEEDS_HUMAN",
      "```",
    ].join("\n");
    assert.equal(parseReplyStatusHeader(proseOnly), null);
    fs.writeFileSync(replyPath, proseOnly, "utf8");
    assert.equal(findBlockedReply(dir, 0), null);

    // 3. Genuine line-anchored BLOCKED / NEEDS_HUMAN headers (plain, bulleted, bold, backticked single token) MUST trip
    const genuineHeaders = [
      "Status: BLOCKED",
      "- **Status**: NEEDS_HUMAN (awaiting approval)",
      "* **Status:** BLOCKED（需要扫码登录）",
      "Status: `BLOCKED` — waiting for payment",
    ];
    for (const headerLine of genuineHeaders) {
      const parsed = parseReplyStatusHeader(`# Reply\n\n${headerLine}\n`);
      assert.ok(
        parsed && (parsed.status === "BLOCKED" || parsed.status === "NEEDS_HUMAN"),
        `Expected blocked status header for: ${headerLine}`,
      );
    }

    fs.writeFileSync(replyPath, "# Reply 006\n\n- **Status:** BLOCKED（等待人工确认）\n", "utf8");
    assert.equal(findBlockedReply(dir, 0)?.status, "BLOCKED");
    const gateBlocked = evaluateProgressGate(dir, "007_next.task.md", {
      badge: "ACME",
      snapshot: { isGitRepo: false, headCommit: "", shortHead: "", workingTreeHash: "", clean: true },
      disableNotifications: true,
    });
    assert.equal(gateBlocked.allowed, false);
    assert.equal(gateBlocked.code, "BLOCKED_REPLY");
  } finally {
    rmDirSafe(dir);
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
