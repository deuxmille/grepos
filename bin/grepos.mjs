#!/usr/bin/env node
/**
 * grepos CLI — Zero-dependency asynchronous .mailbox/ workflow, Antigravity hooks,
 * Sidecar auto-wakeup daemon, ProgressGate circuit breaker, stdio MCP server,
 * proxy-aware Gmail fallback, and Sourcetree bookmark sync toolkit.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { initWorkspace, installHooks } from "../src/templates.mjs";
import { formatStatusTable, scanStatus } from "../src/status.mjs";
import { runHookCli } from "../src/hooks-runner.mjs";
import { discoverWatchWorkspaces, scanAndDispatchOnce, startMailboxWatcher } from "../src/watcher.mjs";
import { installSidecar } from "../src/sidecar.mjs";
import { syncSourcetreeBookmarks } from "../src/sourcetree.mjs";
import { getCircuitStatus, resetCircuit } from "../src/progress-gate.mjs";
import { installMcpConfigs, startMcpStdioServer } from "../src/mcp-server.mjs";
import { loadGmailConfig, sendGmailReply, setupGmailConfig } from "../src/gmail-notify.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function readVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));
    return pkg.version || "0.3.0";
  } catch {
    return "0.3.0";
  }
}

function printHelp() {
  const version = readVersion();
  process.stdout.write(`grepos v${version} — Zero-server .mailbox/ workflow, Antigravity hooks, Sidecar & MCP CLI

Usage:
  grepos init [--badge <BADGE>] [--dir <path>] [--mode vendored|global|linked]
  grepos install-hooks [--badge <BADGE>] [--dir <path>] [--mode vendored|global|linked] [--architect]
  grepos status [--root <grepos_root>] [--dir <path>] [--json]
  grepos watch --root <grepos_root> [--once] [--debounce <ms>] [--interval <ms>]
  grepos install-sidecar --root <grepos_root> [--id <sidecar_id>] [--config-dir <path>]
  grepos circuit [--status|--reset] [--dir <path>|--root <grepos_root>] [--json]
  grepos mcp [--root <grepos_root>]
  grepos install-mcp --root <grepos_root> [--gemini-dir <path>]
  grepos gmail-setup [--config <path>]
  grepos gmail-test [--badge <BADGE>] [--config <path>]
  grepos sourcetree --root <grepos_root> [--bookmarks <path>] [--folder <name>] [--max-depth <n>] [--force]
  grepos hook <session-start|pre-tool-use|post-tool-use|stop> [--badge <BADGE>] [--dir <path>]

Commands:
  init             Idempotently create .mailbox/archive/, .mailbox/ARCHITECT.md, .gitignore, <2KB AGENTS.md, and .agents/hooks.json.
  install-hooks    Install or update .agents/hooks.json (and missing .mailbox/ARCHITECT.md) without modifying AGENTS.md.
  status           Summarize pending .task.md and .reply.md files for one workspace or all repos under --root.
  watch            Watch <root>/*/.mailbox/*.task.md and wake matching Antigravity sessions under ProgressGate enforcement.
  install-sidecar  Install and enable the official Antigravity Sidecar (\`grepos-mailbox\`) with config.json backup.
  circuit          Inspect (\`--status\`) or reset (\`--reset\`) ProgressGate circuit breaker state for a workspace or root.
  mcp              Start the zero-dependency stdio MCP server scoped strictly to \`--root\`.
  install-mcp      Discover ~/.gemini/ MCP configs, back up originals, and merge \`mcpServers.grepos\`.
  gmail-setup      Create ~/.gemini/config/grepos-gmail.json template (\`enabled: false\`) if missing.
  gmail-test       Send a smoke-test \`[GREPOS-REPLY]\` email via configured proxy-aware SMTPS or \`sendCommand\`.
  sourcetree       Scan Git repos under --root (depth <= 3) and merge them into Sourcetree bookmarks.xml with backup.
  hook             Execute an Antigravity lifecycle hook handler (reads JSON payload from stdin).

Options:
  --badge <NAME>      Workspace label for notifications, session titles, and clipboard commands.
  --dir <PATH>        Target workspace directory (defaults to current working directory).
  --root <PATH>       Parent directory containing multiple workspaces.
  --mode <MODE>       Hook invocation mode: vendored (default), global, or linked.
  --architect         Ensure .mailbox/ARCHITECT.md exists during \`install-hooks\` even if .mailbox/ is new.
  --once              Run a single scan-and-dispatch pass for \`grepos watch\` and exit.
  --debounce <MS>     Debounce delay in ms for \`grepos watch\` (default: 350).
  --interval <MS>     Periodic sweep interval in ms for \`grepos watch\` (default: 5000; 0 disables).
  --id <ID>           Sidecar ID for \`install-sidecar\` (default: grepos-mailbox).
  --config-dir <PATH> Override Antigravity config directory (default: ~/.gemini/config).
  --gemini-dir <PATH> Override ~/.gemini root directory for \`install-mcp\`.
  --config <PATH>     Override grepos-gmail.json path for \`gmail-setup\` / \`gmail-test\`.
  --status            Show ProgressGate circuit status (default for \`grepos circuit\`).
  --reset             Reset ProgressGate circuit breaker to CLOSED.
  --bookmarks <PATH>  Override Sourcetree bookmarks.xml path.
  --folder <NAME>     Top-level Sourcetree folder name (default: grepos).
  --max-depth <N>     Maximum repo discovery depth for \`sourcetree\` (default: 3).
  --force             Allow \`sourcetree\` to write bookmarks.xml even while SourceTree.exe is running.
  --json              Output machine-readable JSON for \`status\` or \`circuit\`.
  -v, --version       Show CLI version.
  -h, --help          Show this help message.
`);
}

function parseOptions(argv) {
  const opts = {
    badge: "",
    dir: "",
    root: "",
    mode: "vendored",
    json: false,
    force: false,
    forceAgents: false,
    architect: false,
    once: false,
    statusFlag: false,
    resetFlag: false,
    debounce: undefined,
    interval: undefined,
    id: "",
    configDir: "",
    geminiDir: "",
    config: "",
    bookmarks: "",
    folder: "",
    maxDepth: undefined,
    positionals: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--badge" && i + 1 < argv.length) {
      opts.badge = argv[++i];
    } else if (arg.startsWith("--badge=")) {
      opts.badge = arg.slice("--badge=".length);
    } else if (arg === "--dir" && i + 1 < argv.length) {
      opts.dir = argv[++i];
    } else if (arg.startsWith("--dir=")) {
      opts.dir = arg.slice("--dir=".length);
    } else if (arg === "--root" && i + 1 < argv.length) {
      opts.root = argv[++i];
    } else if (arg.startsWith("--root=")) {
      opts.root = arg.slice("--root=".length);
    } else if (arg === "--mode" && i + 1 < argv.length) {
      opts.mode = argv[++i];
    } else if (arg.startsWith("--mode=")) {
      opts.mode = arg.slice("--mode=".length);
    } else if (arg === "--id" && i + 1 < argv.length) {
      opts.id = argv[++i];
    } else if (arg.startsWith("--id=")) {
      opts.id = arg.slice("--id=".length);
    } else if (arg === "--config-dir" && i + 1 < argv.length) {
      opts.configDir = argv[++i];
    } else if (arg.startsWith("--config-dir=")) {
      opts.configDir = arg.slice("--config-dir=".length);
    } else if (arg === "--gemini-dir" && i + 1 < argv.length) {
      opts.geminiDir = argv[++i];
    } else if (arg.startsWith("--gemini-dir=")) {
      opts.geminiDir = arg.slice("--gemini-dir=".length);
    } else if (arg === "--config" && i + 1 < argv.length) {
      opts.config = argv[++i];
    } else if (arg.startsWith("--config=")) {
      opts.config = arg.slice("--config=".length);
    } else if (arg === "--bookmarks" && i + 1 < argv.length) {
      opts.bookmarks = argv[++i];
    } else if (arg.startsWith("--bookmarks=")) {
      opts.bookmarks = arg.slice("--bookmarks=".length);
    } else if (arg === "--folder" && i + 1 < argv.length) {
      opts.folder = argv[++i];
    } else if (arg.startsWith("--folder=")) {
      opts.folder = arg.slice("--folder=".length);
    } else if (arg === "--debounce" && i + 1 < argv.length) {
      opts.debounce = Number(argv[++i]);
    } else if (arg.startsWith("--debounce=")) {
      opts.debounce = Number(arg.slice("--debounce=".length));
    } else if (arg === "--interval" && i + 1 < argv.length) {
      opts.interval = Number(argv[++i]);
    } else if (arg.startsWith("--interval=")) {
      opts.interval = Number(arg.slice("--interval=".length));
    } else if (arg === "--max-depth" && i + 1 < argv.length) {
      opts.maxDepth = Number(argv[++i]);
    } else if (arg.startsWith("--max-depth=")) {
      opts.maxDepth = Number(arg.slice("--max-depth=".length));
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--force") {
      opts.force = true;
    } else if (arg === "--force-agents") {
      opts.forceAgents = true;
    } else if (arg === "--architect") {
      opts.architect = true;
    } else if (arg === "--once") {
      opts.once = true;
    } else if (arg === "--status") {
      opts.statusFlag = true;
    } else if (arg === "--reset") {
      opts.resetFlag = true;
    } else if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else {
      opts.positionals.push(arg);
    }
  }

  return opts;
}

const VALID_MODES = new Set(["vendored", "global", "linked"]);

function formatCircuitTable(entries) {
  const pad = (s, w) => (s.length >= w ? s : s + " ".repeat(w - s.length));
  const rows = entries.map((e) => ({
    workspace: e.name,
    status: e.circuit.status,
    epoch: `${e.circuit.epochDispatches}/${e.thresholds.maxAutoRounds}`,
    retries: String(Object.keys(e.circuit.taskRetries || {}).length),
    reason: e.circuit.reason || "-",
  }));
  const headers = { workspace: "Workspace", status: "Circuit", epoch: "Epoch", retries: "Tracked", reason: "Reason" };
  const cols = ["workspace", "status", "epoch", "retries", "reason"];
  const widths = {};
  for (const col of cols) {
    widths[col] = Math.max(headers[col].length, ...rows.map((r) => r[col].length));
  }
  const fmt = (row) => cols.map((col) => pad(row[col], widths[col])).join(" | ");
  const div = cols.map((col) => "-".repeat(widths[col])).join("-+-");
  return [fmt(headers), div, ...rows.map(fmt)].join("\n") + "\n";
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    printHelp();
    return;
  }

  const command = argv[0];
  if (command === "-h" || command === "--help" || command === "help") {
    printHelp();
    return;
  }
  if (command === "-v" || command === "--version" || command === "version") {
    process.stdout.write(`${readVersion()}\n`);
    return;
  }

  if (command === "hook") {
    await runHookCli(argv.slice(1));
    return;
  }

  const opts = parseOptions(argv.slice(1));
  if (opts.help) {
    printHelp();
    return;
  }

  if (!VALID_MODES.has(opts.mode)) {
    throw new Error(`Invalid --mode "${opts.mode}". Expected one of: vendored, global, linked.`);
  }

  if (command === "init") {
    const targetDir = opts.dir || opts.positionals[0] || process.cwd();
    const res = initWorkspace(targetDir, {
      badge: opts.badge,
      mode: opts.mode,
      forceAgents: opts.forceAgents,
    });
    process.stdout.write(
      [
        `Initialized grepos workspace: ${res.workspaceDir}`,
        `  Badge:        ${res.badge}`,
        `  Mailbox:      ${path.relative(res.workspaceDir, res.archiveDir) || ".mailbox/archive"}`,
        `  ARCHITECT.md: ${res.architect.action}`,
        `  .gitignore:   ${res.gitignore.action}`,
        `  AGENTS.md:    ${res.agents.action}`,
        `  Hooks:        ${res.hooks.action} (${res.hooks.mode} mode)`,
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "install-hooks") {
    const targetDir = opts.dir || opts.positionals[0] || process.cwd();
    const res = installHooks(targetDir, {
      badge: opts.badge,
      mode: opts.mode,
      ensureArchitect: opts.architect,
    });
    process.stdout.write(
      [
        `Installed Antigravity hooks: ${res.hooksJsonPath}`,
        `  Workspace:    ${res.workspaceDir}`,
        `  Badge:        ${res.badge}`,
        `  Mode:         ${res.mode} (${res.action})`,
        `  ARCHITECT.md: ${res.architect.action}`,
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "status") {
    const report = scanStatus({
      root: opts.root || "",
      dir: opts.dir || opts.positionals[0] || process.cwd(),
    });
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(formatStatusTable(report));
    }
    return;
  }

  if (command === "circuit") {
    const targets = opts.root
      ? discoverWatchWorkspaces(opts.root)
      : [path.resolve(opts.dir || opts.positionals[0] || process.cwd())];
    if (targets.length === 0) {
      throw new Error(`No workspaces found under ${opts.root}`);
    }

    if (opts.resetFlag) {
      const results = targets.map((ws) => {
        const circuit = resetCircuit(ws);
        return { workspaceDir: ws, name: path.basename(ws), circuit };
      });
      if (opts.json) {
        process.stdout.write(`${JSON.stringify(results, null, 2)}\n`);
      } else {
        for (const r of results) {
          process.stdout.write(`Reset circuit breaker to CLOSED: ${r.name} (${r.workspaceDir})\n`);
        }
      }
      return;
    }

    const entries = targets.map((ws) => getCircuitStatus(ws));
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(entries, null, 2)}\n`);
    } else {
      process.stdout.write(formatCircuitTable(entries));
    }
    return;
  }

  if (command === "mcp") {
    const rootDir = opts.root || opts.dir || opts.positionals[0] || process.cwd();
    startMcpStdioServer(rootDir);
    return;
  }

  if (command === "install-mcp") {
    const rootDir = opts.root || opts.dir || opts.positionals[0] || process.cwd();
    const res = installMcpConfigs({
      root: rootDir,
      geminiDir: opts.geminiDir || undefined,
      greposBinPath: __filename,
    });
    const lines = [
      `Installed grepos MCP server (root: ${res.rootDir})`,
      `  command: ${res.serverEntry.command} ${res.serverEntry.args.join(" ")}`,
    ];
    if (res.updated.length === 0) {
      lines.push(`  updated: none (no MCP config directories found under ${res.geminiDir})`);
    } else {
      for (const item of res.updated) {
        lines.push(
          `  [${item.action}] ${item.path}${item.backupPath ? ` (backup: ${item.backupPath})` : ""}`,
        );
      }
    }
    process.stdout.write(`${lines.join("\n")}\n`);
    return;
  }

  if (command === "gmail-setup") {
    const res = setupGmailConfig({
      configPath: opts.config || undefined,
      force: opts.force,
    });
    process.stdout.write(
      [
        `Gmail notification config (${res.action}): ${res.configPath}`,
        "  Status: fill `user` + Gmail App Password (or `appPasswordFile` / `GREPOS_GMAIL_APP_PASSWORD`) and set `enabled: true`.",
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "gmail-test") {
    const cfg = loadGmailConfig({ configPath: opts.config || undefined });
    const badge = opts.badge || "GREPOS";
    const smokeBody = [
      "# Reply 000: Gmail Smoke Test",
      "",
      "Status: DONE",
      `- Badge: ${badge}`,
      `- Timestamp: ${new Date().toISOString()}`,
      "- Sent by `grepos gmail-test` via proxy-aware SMTPS.",
    ].join("\n");
    const res = await sendGmailReply(
      {
        badge,
        replyFile: "000_gmail_smoke_test.reply.md",
        content: smokeBody,
      },
      { config: cfg },
    );
    process.stdout.write(
      [
        `Sent Gmail smoke test (${res.transport})`,
        `  to:      ${res.to}`,
        `  subject: ${res.subject}`,
        res.proxy ? `  proxy:   ${res.proxy}` : "  proxy:   direct",
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "watch") {
    const rootDir = opts.root || opts.dir || opts.positionals[0] || process.cwd();
    if (opts.once) {
      const scan = await scanAndDispatchOnce(rootDir, {
        logger: (msg) => process.stdout.write(`${msg}\n`),
      });
      const dispatchedCount = scan.results.reduce((acc, r) => acc + r.dispatched.length, 0);
      process.stdout.write(
        `Scanned ${scan.results.length} workspace(s) under ${scan.rootDir}; dispatched ${dispatchedCount} task(s).\n`,
      );
      return;
    }

    const handle = await startMailboxWatcher(rootDir, {
      debounceMs: opts.debounce,
      sweepMs: opts.interval,
    });
    const shutdown = () => {
      handle.close();
      process.exit(0);
    };
    process.on("SIGINT", shutdown);
    process.on("SIGTERM", shutdown);
    return;
  }

  if (command === "install-sidecar") {
    const rootDir = opts.root || opts.dir || opts.positionals[0] || process.cwd();
    const res = installSidecar({
      root: rootDir,
      id: opts.id || undefined,
      configDir: opts.configDir || undefined,
      greposBinPath: __filename,
    });
    process.stdout.write(
      [
        `Installed Antigravity Sidecar: ${res.sidecarId}`,
        `  sidecar.json: ${res.sidecarJsonPath}`,
        `  config.json:  ${res.configJsonPath} (enabled: true)`,
        `  backup:       ${res.backupPath || "(new config.json created)"}`,
        `  watch root:   ${res.rootDir}`,
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "sourcetree") {
    const rootDir = opts.root || opts.dir || opts.positionals[0] || process.cwd();
    const res = syncSourcetreeBookmarks({
      root: rootDir,
      bookmarksPath: opts.bookmarks || undefined,
      folder: opts.folder || undefined,
      maxDepth: opts.maxDepth,
      force: opts.force,
    });
    if (res.action === "blocked-running") {
      process.stderr.write(
        [
          "grepos sourcetree: blocked because SourceTree.exe is currently running.",
          `  bookmarks: ${res.bookmarksPath} (left untouched; no backup created)`,
          "  action:    Close SourceTree completely and re-run, or pass --force to write anyway.",
        ].join("\n") + "\n",
      );
      process.exit(1);
    }
    const lines = [
      `Sourcetree bookmark sync (${res.action})`,
      `  root:      ${res.rootDir}`,
      `  folder:    ${res.folderName}`,
      `  repos:     ${res.repos.length} (${res.repos.map((r) => r.relPath).join(", ") || "none"})`,
      `  bookmarks: ${res.bookmarksPath || "(not found)"}`,
    ];
    if (res.backupPath) lines.push(`  backup:    ${res.backupPath}`);
    if (res.sourcetreeRunning) {
      lines.push(
        "  WARNING:   SourceTree.exe is currently running (--force used)! Close or restart SourceTree carefully so its in-memory bookmark tree does not overwrite bookmarks.xml on exit.",
      );
    }
    process.stdout.write(`${lines.join("\n")}\n`);
    return;
  }

  throw new Error(`Unknown command "${command}". Run \`grepos --help\` for usage.`);
}

main().catch((err) => {
  process.stderr.write(`grepos error: ${err?.message || err}\n`);
  process.exit(1);
});
