/**
 * Read-only mailbox status scanner for a single workspace or a multi-repo root.
 * Strictly inspects top-level `.mailbox/` files only (never scans `.mailbox/archive/`).
 */

import fs from "node:fs";
import path from "node:path";
import { listMailboxItems } from "./mailbox-core.mjs";

const SKIP_DIRS = new Set([".git", "node_modules", ".mailbox", ".agents", "dist", "build"]);

function hasGreposHooks(workspaceDir) {
  const hooksPath = path.join(workspaceDir, ".agents", "hooks.json");
  if (!fs.existsSync(hooksPath)) return false;
  try {
    const parsed = JSON.parse(fs.readFileSync(hooksPath, "utf8"));
    return Boolean(parsed && typeof parsed === "object" && parsed.grepos);
  } catch {
    return false;
  }
}

export function inspectWorkspaceStatus(workspaceDir) {
  const absDir = path.resolve(workspaceDir);
  const name = path.basename(absDir) || absDir;
  const { exists, tasks, replies } = listMailboxItems(absDir);
  const hooksInstalled = hasGreposHooks(absDir);
  const hasAgentsMd = fs.existsSync(path.join(absDir, "AGENTS.md"));

  let state = "IDLE";
  if (!exists) state = "NO_MAILBOX";
  else if (tasks.length > 0 && replies.length > 0) state = "TASK+REPLY";
  else if (replies.length > 0) state = "REVIEW_READY";
  else if (tasks.length > 0) state = "PENDING_TASK";

  return {
    name,
    path: absDir,
    mailboxExists: exists,
    hooksInstalled,
    hasAgentsMd,
    tasks,
    replies,
    state,
  };
}

export function scanStatus({ root, dir } = {}) {
  if (root) {
    const absRoot = path.resolve(root);
    if (!fs.existsSync(absRoot)) {
      throw new Error(`Root directory does not exist: ${absRoot}`);
    }

    const workspaces = [];
    if (fs.existsSync(path.join(absRoot, ".mailbox"))) {
      workspaces.push(inspectWorkspaceStatus(absRoot));
    }

    const entries = fs.readdirSync(absRoot, { withFileTypes: true });
    const childDirs = entries
      .filter((entry) => entry.isDirectory() && !entry.name.startsWith(".") && !SKIP_DIRS.has(entry.name))
      .map((entry) => entry.name)
      .sort();

    for (const child of childDirs) {
      workspaces.push(inspectWorkspaceStatus(path.join(absRoot, child)));
    }

    return {
      mode: "root",
      target: absRoot,
      workspaces,
      totals: summarizeTotals(workspaces),
    };
  }

  const targetDir = path.resolve(dir || process.cwd());
  if (!fs.existsSync(targetDir)) {
    throw new Error(`Workspace directory does not exist: ${targetDir}`);
  }
  const workspaces = [inspectWorkspaceStatus(targetDir)];
  return {
    mode: "single",
    target: targetDir,
    workspaces,
    totals: summarizeTotals(workspaces),
  };
}

function summarizeTotals(workspaces) {
  let tasks = 0;
  let replies = 0;
  let withMailbox = 0;
  let withHooks = 0;
  for (const ws of workspaces) {
    tasks += ws.tasks.length;
    replies += ws.replies.length;
    if (ws.mailboxExists) withMailbox += 1;
    if (ws.hooksInstalled) withHooks += 1;
  }
  return {
    workspaces: workspaces.length,
    withMailbox,
    withHooks,
    tasks,
    replies,
  };
}

function padCell(str, width) {
  const s = String(str);
  return s.length >= width ? s : s + " ".repeat(width - s.length);
}

export function formatStatusTable(report) {
  const rows = report.workspaces.map((ws) => ({
    workspace: ws.name,
    mailbox: ws.mailboxExists ? "yes" : "no",
    hooks: ws.hooksInstalled ? "yes" : "no",
    tasks: String(ws.tasks.length),
    replies: String(ws.replies.length),
    state: ws.state,
  }));

  const headers = {
    workspace: "Workspace",
    mailbox: "Mailbox",
    hooks: "Hooks",
    tasks: "Tasks",
    replies: "Replies",
    state: "State",
  };

  const cols = ["workspace", "mailbox", "hooks", "tasks", "replies", "state"];
  const widths = {};
  for (const col of cols) {
    widths[col] = Math.max(headers[col].length, ...rows.map((r) => r[col].length));
  }

  const formatRow = (row) => cols.map((col) => padCell(row[col], widths[col])).join(" | ");
  const divider = cols.map((col) => "-".repeat(widths[col])).join("-+-");

  const lines = [
    `grepos status (${report.target})`,
    "",
    formatRow(headers),
    divider,
  ];

  if (rows.length === 0) {
    lines.push("(no workspaces found)");
  } else {
    for (const row of rows) {
      lines.push(formatRow(row));
    }
  }

  lines.push("");
  lines.push(
    `Totals: ${report.totals.workspaces} workspace(s), ${report.totals.tasks} pending task(s), ${report.totals.replies} pending reply(s).`,
  );

  const pendingDetails = report.workspaces.filter((ws) => ws.tasks.length > 0 || ws.replies.length > 0);
  if (pendingDetails.length > 0) {
    lines.push("");
    lines.push("Pending items:");
    for (const ws of pendingDetails) {
      for (const task of ws.tasks) {
        lines.push(`  [TASK]  ${ws.name}/.mailbox/${task}`);
      }
      for (const reply of ws.replies) {
        lines.push(`  [REPLY] ${ws.name}/.mailbox/${reply}`);
      }
    }
  }

  return `${lines.join("\n")}\n`;
}
