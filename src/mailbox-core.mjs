/**
 * Zero-dependency asynchronous file mailbox core for `.mailbox/` & `.mailbox/archive/`.
 * Handles archive pruning, SHA-256 reply deduplication, task auto-archiving,
 * and async Windows native Toast + sound + clipboard notification.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

const STATE_FILE_NAME = ".state.json";
const WINDOWS_POWERSHELL_APP_ID =
  "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe";

export function getMailboxPaths(workspaceDir) {
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const mailboxDir = path.join(rootDir, ".mailbox");
  const archiveDir = path.join(mailboxDir, "archive");
  const stateFile = path.join(mailboxDir, STATE_FILE_NAME);
  return { rootDir, mailboxDir, archiveDir, stateFile };
}

export function ensureMailboxDirs(workspaceDir) {
  const paths = getMailboxPaths(workspaceDir);
  fs.mkdirSync(paths.archiveDir, { recursive: true });
  return paths;
}

export function sanitizeBadge(rawBadge, workspaceDir) {
  const fallback = path.basename(path.resolve(workspaceDir || process.cwd())) || "WORKSPACE";
  const cleaned = String(rawBadge || fallback)
    .trim()
    .replace(/^\[+|\]+$/g, "")
    .replace(/[\r\n\t]+/g, " ")
    .trim();
  return cleaned || "WORKSPACE";
}

export function formatReviewCommand(badge, replyFileName) {
  const cleanBadge = sanitizeBadge(badge);
  const cleanFile = path.basename(String(replyFileName || "").trim());
  return `看信：[${cleanBadge}] 已完成回单 ${cleanFile}，请审阅并归档。`;
}

/**
 * Strictly escape text for XML text nodes and attributes (Toast XML).
 */
export function escapeXml(value) {
  return String(value ?? "")
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F]/g, "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&apos;");
}

/**
 * Strictly escape text for PowerShell single-quoted string literals ('...').
 */
export function escapePowerShellSingleQuoted(value) {
  return String(value ?? "")
    .replace(/\r?\n/g, " ")
    .replace(/'/g, "''");
}

/**
 * List top-level `.task.md` and `.reply.md` files in `.mailbox/` ONLY.
 * Never scans `.mailbox/archive/`.
 */
export function listMailboxItems(workspaceDir) {
  const { mailboxDir } = getMailboxPaths(workspaceDir);
  if (!fs.existsSync(mailboxDir)) {
    return { exists: false, tasks: [], replies: [] };
  }
  let entries;
  try {
    entries = fs.readdirSync(mailboxDir, { withFileTypes: true });
  } catch {
    return { exists: false, tasks: [], replies: [] };
  }

  const tasks = [];
  const replies = [];
  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (entry.name.startsWith(".")) continue;
    if (entry.name.endsWith(".task.md")) tasks.push(entry.name);
    else if (entry.name.endsWith(".reply.md")) replies.push(entry.name);
  }
  tasks.sort();
  replies.sort();
  return { exists: true, tasks, replies };
}

/**
 * Delete top-level files in `.mailbox/` when a non-empty counterpart already
 * exists in `.mailbox/archive/<name>`.
 */
export function pruneArchived(workspaceDir) {
  const { mailboxDir, archiveDir } = getMailboxPaths(workspaceDir);
  const pruned = [];
  if (!fs.existsSync(mailboxDir) || !fs.existsSync(archiveDir)) {
    return { pruned };
  }

  let entries;
  try {
    entries = fs.readdirSync(mailboxDir, { withFileTypes: true });
  } catch {
    return { pruned };
  }

  for (const entry of entries) {
    if (!entry.isFile()) continue;
    if (entry.name.startsWith(".")) continue;
    const archivePath = path.join(archiveDir, entry.name);
    try {
      const st = fs.statSync(archivePath);
      if (st.isFile() && st.size > 0) {
        fs.unlinkSync(path.join(mailboxDir, entry.name));
        pruned.push(entry.name);
      }
    } catch {
      // Counterpart does not exist in archive/ or cannot be unlinked right now
    }
  }

  pruned.sort();
  return { pruned };
}

function loadState(stateFile) {
  try {
    if (fs.existsSync(stateFile)) {
      const parsed = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      if (parsed && typeof parsed === "object" && parsed.notifiedReplies && typeof parsed.notifiedReplies === "object") {
        return { version: 1, notifiedReplies: { ...parsed.notifiedReplies } };
      }
    }
  } catch {
    // Recover cleanly from corrupt state
  }
  return { version: 1, notifiedReplies: {} };
}

function saveState(stateFile, state) {
  const payload = `${JSON.stringify(state, null, 2)}\n`;
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  const tmpPath = `${stateFile}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmpPath, payload, "utf8");
    fs.renameSync(tmpPath, stateFile);
  } catch {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    try {
      fs.writeFileSync(stateFile, payload, "utf8");
    } catch {
      // fail-open on state write error
    }
  }
}

export function sha256File(filePath) {
  const buf = fs.readFileSync(filePath);
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function archiveMatchingTask(mailboxDir, archiveDir, replyFileName) {
  if (!replyFileName.endsWith(".reply.md")) return null;
  const stem = replyFileName.slice(0, -".reply.md".length);
  const taskFileName = `${stem}.task.md`;
  const srcPath = path.join(mailboxDir, taskFileName);
  if (!fs.existsSync(srcPath)) return null;

  fs.mkdirSync(archiveDir, { recursive: true });
  const dstPath = path.join(archiveDir, taskFileName);

  try {
    if (fs.existsSync(dstPath)) {
      const dstStat = fs.statSync(dstPath);
      if (dstStat.isFile() && dstStat.size > 0) {
        fs.unlinkSync(srcPath);
        return taskFileName;
      }
    }
    fs.renameSync(srcPath, dstPath);
    return taskFileName;
  } catch {
    try {
      fs.copyFileSync(srcPath, dstPath);
      fs.unlinkSync(srcPath);
      return taskFileName;
    } catch {
      return null;
    }
  }
}

/**
 * Build a Windows PowerShell 5.1 script that:
 * 1. Copies the exact review prompt to the clipboard via Set-Clipboard (lossless UTF-16).
 * 2. Plays a native system alert sound.
 * 3. Displays a native Windows Toast notification with strictly XML-escaped fields.
 */
export function buildWindowsNotificationScript({ title, body, clipboardText }) {
  const safeClipboard = escapePowerShellSingleQuoted(clipboardText);
  const xmlTitle = escapeXml(title);
  const xmlBody = escapeXml(body);
  const toastXml =
    `<toast><visual><binding template="ToastGeneric">` +
    `<text>${xmlTitle}</text><text>${xmlBody}</text>` +
    `</binding></visual><audio silent="true"/></toast>`;
  const safeToastXmlPs = escapePowerShellSingleQuoted(toastXml);
  const safeAppIdPs = escapePowerShellSingleQuoted(WINDOWS_POWERSHELL_APP_ID);

  return [
    "$ErrorActionPreference = 'SilentlyContinue'",
    `Set-Clipboard -Value '${safeClipboard}'`,
    "try { [System.Media.SystemSounds]::Asterisk.Play() } catch {}",
    "try {",
    "  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null",
    "  [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null",
    "  $doc = New-Object Windows.Data.Xml.Dom.XmlDocument",
    `  $doc.LoadXml('${safeToastXmlPs}')`,
    "  $toast = New-Object Windows.UI.Notifications.ToastNotification $doc",
    `  $notifier = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('${safeAppIdPs}')`,
    "  $notifier.Show($toast)",
    "} catch {}",
  ].join("\n");
}

function resolveWindowsPowerShell() {
  const sysRoot = process.env.SystemRoot || process.env.WINDIR;
  if (sysRoot) {
    const candidate = path.join(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
    if (fs.existsSync(candidate)) return candidate;
  }
  return "powershell.exe";
}

/**
 * Fire an asynchronous, non-blocking notification + clipboard copy.
 */
export function dispatchNotification({ badge, file, command, platform = process.platform }) {
  const title = `[${badge}] grepos 回单就绪`;
  const body = `${file}（已复制看信口令到剪贴板）`;

  if (platform === "win32") {
    const script = buildWindowsNotificationScript({ title, body, clipboardText: command });
    const encoded = Buffer.from(script, "utf16le").toString("base64");
    const psExe = resolveWindowsPowerShell();
    try {
      const child = spawn(
        psExe,
        ["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
        {
          detached: true,
          stdio: "ignore",
          windowsHide: true,
        },
      );
      child.unref();
      return { dispatched: true, platform: "win32" };
    } catch {
      return { dispatched: false, platform: "win32" };
    }
  }

  if (platform === "darwin") {
    try {
      const clip = spawn("pbcopy", [], { stdio: ["pipe", "ignore", "ignore"] });
      clip.stdin.end(command);
      clip.unref();
      const esc = (s) => String(s).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
      const notify = spawn(
        "osascript",
        ["-e", `display notification "${esc(body)}" with title "${esc(title)}" sound name "Glass"`],
        { detached: true, stdio: "ignore" },
      );
      notify.unref();
      return { dispatched: true, platform: "darwin" };
    } catch {
      return { dispatched: false, platform: "darwin" };
    }
  }

  return { dispatched: false, platform };
}

/**
 * Scan top-level `.mailbox/*.reply.md`:
 * - Archive matching top-level `.task.md` into `.mailbox/archive/` if still present.
 * - Deduplicate notifications by content SHA-256 in `.mailbox/.state.json`.
 * - Trigger async Toast + sound + clipboard copy for new or modified replies.
 */
export function handleReplies(workspaceDir, options = {}) {
  const { mailboxDir, archiveDir, stateFile } = getMailboxPaths(workspaceDir);
  const badge = sanitizeBadge(options.badge, workspaceDir);
  const notifyFn =
    options.disableNotifications || process.env.GREPOS_NO_NOTIFY === "1"
      ? null
      : typeof options.notifyFn === "function"
        ? options.notifyFn
        : dispatchNotification;

  const result = {
    badge,
    notified: [],
    skipped: [],
    archivedTasks: [],
  };

  const { exists, replies } = listMailboxItems(workspaceDir);
  if (!exists) return result;

  const state = loadState(stateFile);
  let stateDirty = false;

  // Prune stale state keys for replies that have already been removed/archived
  const activeReplySet = new Set(replies);
  for (const key of Object.keys(state.notifiedReplies)) {
    if (!activeReplySet.has(key)) {
      delete state.notifiedReplies[key];
      stateDirty = true;
    }
  }

  for (const replyFile of replies) {
    const archivedTask = archiveMatchingTask(mailboxDir, archiveDir, replyFile);
    if (archivedTask) result.archivedTasks.push(archivedTask);

    const fullPath = path.join(mailboxDir, replyFile);
    let digest;
    try {
      digest = sha256File(fullPath);
    } catch {
      continue;
    }

    const prev = state.notifiedReplies[replyFile];
    if (prev && prev.sha256 === digest) {
      result.skipped.push(replyFile);
      continue;
    }

    const command = formatReviewCommand(badge, replyFile);
    state.notifiedReplies[replyFile] = {
      sha256: digest,
      notifiedAt: new Date().toISOString(),
    };
    stateDirty = true;

    result.notified.push({ file: replyFile, sha256: digest, command });
  }

  if (stateDirty) {
    saveState(stateFile, state);
  }

  if (notifyFn) {
    for (const item of result.notified) {
      try {
        notifyFn({
          badge,
          file: item.file,
          command: item.command,
          sha256: item.sha256,
          workspaceDir: path.resolve(workspaceDir || process.cwd()),
        });
      } catch {
        // Notification errors must never fail the hook
      }
    }
  }

  return result;
}
