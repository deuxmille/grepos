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
  formatReviewCommand,
  handleReplies,
  pruneArchived,
} from "../src/mailbox-core.mjs";
import { processHookEvent } from "../src/hooks-runner.mjs";
import { buildAgentsTemplate, initWorkspace, installHooks } from "../src/templates.mjs";
import { formatStatusTable, scanStatus } from "../src/status.mjs";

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
