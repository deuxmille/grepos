/**
 * Zero-dependency asynchronous file mailbox core for `.mailbox/` & `.mailbox/archive/`.
 * Handles archive pruning, SHA-256 reply deduplication, task auto-archiving,
 * conversationId persistence & read-only Antigravity metadata resolution,
 * and async Windows native Toast + sound + clipboard notification.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";

const STATE_FILE_NAME = ".state.json";
const CONFIG_FILE_NAME = "config.json";
const WINDOWS_POWERSHELL_APP_ID =
  "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe";

export function getMailboxPaths(workspaceDir) {
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const mailboxDir = path.join(rootDir, ".mailbox");
  const archiveDir = path.join(mailboxDir, "archive");
  const stateFile = path.join(mailboxDir, STATE_FILE_NAME);
  const configFile = path.join(mailboxDir, CONFIG_FILE_NAME);
  return { rootDir, mailboxDir, archiveDir, stateFile, configFile };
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

export const GMAIL_SENT_MARKER_RE = /^Gmail\s*:\s*SENT\b/im;
export const DEFAULT_MAX_STOP_REPLY_REMINDERS = 2;
export const DEFAULT_STALL_IDLE_GRACE_MS = 60000;
export const DEFAULT_STALL_TIMEOUT_MS = 180000;
export const NO_BARE_STOP_RULE =
  "【禁裸停铁律】禁止在聊天框中仅汇报阶段进度、要求用户输入“继续”而零回执停机；" +
  "任务跨度大时须一气呵成跑通全部步骤并按规范产出 <=30 行 .reply.md（Status: DONE）与归档 .task.md；" +
  "仅在确遇不可绕过的人工门禁（登录/扫码/CAPTCHA/KYC/付款/审批）时，立即如实落盘 Status: BLOCKED 回执并列清门禁项。";

const REPLY_STATUS_HEADER_LINE_RE =
  /^\s*(?:[-*]\s*)?(?:\*\*Status:\*\*|\*\*Status\*\*\s*:|Status\s*:)\s*(.+?)\s*$/i;
const REPLY_STATUS_VALUE_RE =
  /^(?:\*\*)?(?:`([A-Za-z0-9_-]+)`|([A-Za-z0-9_-]+))(?:\*\*)?(?:$|\s|[—–\-:(,.)（，；：、])/;
const FENCE_LINE_RE = /^\s*(?:```|~~~)/;

/**
 * Parse the first line-anchored `Status: <VALUE>` header line from a reply file.
 * - Ignores fenced code blocks (``` / ~~~).
 * - Ignores mid-line prose mentions and inline-code documentation strings such as
 *   `` `Status: BLOCKED|NEEDS_HUMAN` `` or placeholder patterns like `DONE|BLOCKED`.
 */
export function parseReplyStatusHeader(content) {
  const lines = String(content || "").split(/\r?\n/);
  let inFence = false;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (FENCE_LINE_RE.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;

    const lineMatch = REPLY_STATUS_HEADER_LINE_RE.exec(line);
    if (!lineMatch) continue;

    const rawValue = lineMatch[1].trim();
    const valMatch = REPLY_STATUS_VALUE_RE.exec(rawValue);
    if (!valMatch) continue;

    const token = (valMatch[1] || valMatch[2] || "").trim().toUpperCase();
    if (!token) continue;

    return {
      status: token,
      raw: `Status: ${token}`,
      line: i + 1,
    };
  }
  return null;
}

export function extractReplyStatus(content) {
  const parsed = parseReplyStatusHeader(content);
  if (!parsed) return "DONE";
  if (parsed.status === "BLOCKED" || parsed.status === "NEEDS_HUMAN") return "BLOCKED";
  return parsed.status;
}

export function formatGmailReplySubject(badge, replyFileName, status = "DONE") {
  const cleanBadge = sanitizeBadge(badge);
  const cleanFile = path.basename(String(replyFileName || "reply.md").trim());
  const cleanStatus = String(status || "DONE").trim().toUpperCase() || "DONE";
  return `[GREPOS-REPLY] [${cleanBadge}] ${cleanFile} | Status=${cleanStatus}`;
}

/**
 * Resolve the effective workspace badge:
 * 1. Explicit badge argument (or `.mailbox/config.json` `badge`)
 * 2. `--badge <BADGE>` recorded in `.agents/hooks.json`
 * 3. Sanitized uppercased folder basename
 */
export function readWorkspaceBadge(workspaceDir, explicitBadge = "") {
  if (explicitBadge && String(explicitBadge).trim()) {
    return sanitizeBadge(explicitBadge, workspaceDir);
  }
  const rootDir = path.resolve(workspaceDir || process.cwd());
  const cfg = readMailboxConfig(rootDir);
  if (cfg.badge) return sanitizeBadge(cfg.badge, rootDir);

  const hooksPath = path.join(rootDir, ".agents", "hooks.json");
  try {
    if (fs.existsSync(hooksPath)) {
      const raw = fs.readFileSync(hooksPath, "utf8");
      const m = /--badge\s+([A-Za-z0-9._-]+)/.exec(raw);
      if (m && m[1]) return sanitizeBadge(m[1], rootDir);
    }
  } catch {
    // fallback to folder name
  }
  return sanitizeBadge(path.basename(rootDir).toUpperCase(), rootDir);
}

export function formatWakeupCommand(taskFilePath, replyFilePath, options = {}) {
  const taskPath = path.resolve(String(taskFilePath || ""));
  const replyPath = path.resolve(String(replyFilePath || ""));
  const gmailFallback = options.gmailFallback === true;
  if (!gmailFallback) {
    return `请严格阅读并执行 ${taskPath}，完成后写入 <=30 行 ${replyPath}（含 Status: DONE|BLOCKED）并归档任务单。${NO_BARE_STOP_RULE}`;
  }
  const inferredWs = path.dirname(path.dirname(taskPath));
  const badge = sanitizeBadge(options.badge || readWorkspaceBadge(inferredWs), inferredWs);
  const replyName = path.basename(replyPath);
  return (
    `请严格阅读并执行 ${taskPath}，完成后写入 <=30 行 ${replyPath}（含 Status: DONE|BLOCKED 与 Gmail: SENT）并归档任务单；` +
    `并用内置 Gmail 工具将回执全文以纯文本发给自己邮箱，标题严格为 [GREPOS-REPLY] [${badge}] ${replyName} | Status=<DONE|BLOCKED>。` +
    NO_BARE_STOP_RULE
  );
}

export function buildGmailReminderInstruction({ replyFile, subject }) {
  const cleanFile = path.basename(String(replyFile || "").trim());
  return (
    `[grepos gmail-gatekeeper] Top-level receipt .mailbox/${cleanFile} has not been emailed yet. ` +
    `Before finishing this turn: (1) use your built-in Gmail tool to send the full <=30-line text of .mailbox/${cleanFile} ` +
    `as a plain-text self-to-self email to the authenticated user's own Gmail address with exact subject "${subject}"; ` +
    `(2) append a line "Gmail: SENT" to .mailbox/${cleanFile}.`
  );
}

export function buildNoBareStopInstruction({
  taskFile,
  replyFile,
  badge,
  attempt = 1,
  maxAttempts = DEFAULT_MAX_STOP_REPLY_REMINDERS,
  gmailFallback = false,
}) {
  const cleanTask = path.basename(String(taskFile || "").trim());
  const cleanReply = path.basename(String(replyFile || "").trim());
  const cleanBadge = sanitizeBadge(badge);
  const gmailPart =
    gmailFallback === true
      ? `、附带 Gmail: SENT 并用内置 Gmail 工具发送纯文本自发邮件（标题严格为 [GREPOS-REPLY] [${cleanBadge}] ${cleanReply} | Status=<DONE|BLOCKED>）`
      : "";
  return (
    `[grepos no-bare-stop ${attempt}/${maxAttempts}] 检测到顶层未完结任务单 .mailbox/${cleanTask} 尚未产出对应回执 .mailbox/${cleanReply}。` +
    `严禁在聊天框汇报进度或输出“回复继续”后零回执裸停！` +
    `请立即继续完成剩余全部步骤，落盘 <=30 行 .mailbox/${cleanReply}（含 Status: DONE）${gmailPart}并将 .mailbox/${cleanTask} 归档至 .mailbox/archive/；` +
    `仅在确遇不可绕过的人工门禁（登录/扫码/CAPTCHA/KYC/付款/审批）时，立即如实落盘 Status: BLOCKED 回执并列清门禁项。`
  );
}

export function buildStallNudgePrompt({
  taskFilePath,
  replyFilePath,
  badge,
  nudgeAttempt = 1,
  gmailFallback = false,
}) {
  const taskPath = path.resolve(String(taskFilePath || ""));
  const replyPath = path.resolve(String(replyFilePath || ""));
  const replyName = path.basename(replyPath);
  const cleanBadge = sanitizeBadge(badge);
  const gmailPart =
    gmailFallback === true
      ? `（含 Status: DONE|BLOCKED 与 Gmail: SENT）并用内置 Gmail 工具以纯文本发给自己邮箱，标题严格为 [GREPOS-REPLY] [${cleanBadge}] ${replyName} | Status=<DONE|BLOCKED>`
      : "（含 Status: DONE|BLOCKED）";
  return (
    `[grepos stall-recovery #${nudgeAttempt}] 检测到已投递任务 ${taskPath} 对应会话已停滞且尚未生成回执 ${replyPath}。` +
    `请基于当前仓库进度立即继续完成剩余步骤，落盘 <=30 行 ${replyPath}${gmailPart}并归档任务单；` +
    `如确遇不可绕过的人工门禁，请立即落盘 Status: BLOCKED 回执。${NO_BARE_STOP_RULE}`
  );
}

/**
 * Strictly escape text for XML text nodes and attributes (Toast XML & bookmarks.xml).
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
 * Normalize a local filesystem path or `file://` URI for cross-platform equality checks.
 */
export function normalizeWorkspacePath(input) {
  const raw = String(input || "").trim();
  if (!raw) return "";
  let fsPath = raw;
  if (/^file:\/\//i.test(raw)) {
    try {
      fsPath = fileURLToPath(raw);
    } catch {
      fsPath = decodeURIComponent(raw.replace(/^file:\/\/\/?/i, ""));
      if (/^[A-Za-z]:/.test(fsPath) === false && process.platform !== "win32") {
        fsPath = `/${fsPath}`;
      }
    }
  }
  const resolved = path.resolve(fsPath).replace(/[\\/]+$/, "");
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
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

function defaultState() {
  return {
    version: 1,
    conversationId: "",
    conversationUpdatedAt: "",
    notifiedReplies: {},
    dispatchedTasks: {},
    gmailRemindedReplies: {},
    stopReplyReminders: {},
    stalledTasks: {},
    circuit: {
      status: "CLOSED",
      reason: "",
      openedAt: "",
      epochDispatches: 0,
      lastDispatchAtMs: 0,
      taskRetries: {},
      history: [],
      resetAtMs: 0,
      notifiedOpenedAt: "",
    },
  };
}

function loadStateFromFile(stateFile) {
  const base = defaultState();
  try {
    if (fs.existsSync(stateFile)) {
      const parsed = JSON.parse(fs.readFileSync(stateFile, "utf8"));
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return {
          ...base,
          ...parsed,
          version: 1,
          conversationId: typeof parsed.conversationId === "string" ? parsed.conversationId.trim() : "",
          conversationUpdatedAt:
            typeof parsed.conversationUpdatedAt === "string" ? parsed.conversationUpdatedAt : "",
          notifiedReplies:
            parsed.notifiedReplies && typeof parsed.notifiedReplies === "object"
              ? { ...parsed.notifiedReplies }
              : {},
          dispatchedTasks:
            parsed.dispatchedTasks && typeof parsed.dispatchedTasks === "object"
              ? { ...parsed.dispatchedTasks }
              : {},
          gmailRemindedReplies:
            parsed.gmailRemindedReplies &&
            typeof parsed.gmailRemindedReplies === "object" &&
            !Array.isArray(parsed.gmailRemindedReplies)
              ? { ...parsed.gmailRemindedReplies }
              : {},
          stopReplyReminders:
            parsed.stopReplyReminders &&
            typeof parsed.stopReplyReminders === "object" &&
            !Array.isArray(parsed.stopReplyReminders)
              ? { ...parsed.stopReplyReminders }
              : {},
          stalledTasks:
            parsed.stalledTasks &&
            typeof parsed.stalledTasks === "object" &&
            !Array.isArray(parsed.stalledTasks)
              ? { ...parsed.stalledTasks }
              : {},
          circuit:
            parsed.circuit && typeof parsed.circuit === "object" && !Array.isArray(parsed.circuit)
              ? { ...base.circuit, ...parsed.circuit }
              : base.circuit,
        };
      }
    }
  } catch {
    // Recover cleanly from corrupt state
  }
  return base;
}

function saveStateToFile(stateFile, state) {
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

export function loadMailboxState(workspaceDir) {
  const { stateFile } = getMailboxPaths(workspaceDir);
  return loadStateFromFile(stateFile);
}

export function saveMailboxState(workspaceDir, state) {
  const { stateFile } = getMailboxPaths(workspaceDir);
  saveStateToFile(stateFile, state);
}

const NOTIFY_WAKEUP_ALIASES = new Set(["notify", "confirm", "manual"]);

/**
 * Normalize `.mailbox/config.json` `wakeupMode` with Fail-Closed semantics:
 * - Unconfigured (`undefined`, `null`, blank string) or `"auto"` -> `"auto"`
 * - `"notify"`, `"confirm"`, `"manual"` -> `"notify"`
 * - Any unknown string or non-string value -> Fail-Closed `"notify"`
 */
export function normalizeWakeupMode(raw) {
  if (raw === undefined || raw === null) return "auto";
  if (typeof raw !== "string") return "notify";
  const normalized = raw.trim().toLowerCase();
  if (!normalized || normalized === "auto") return "auto";
  if (NOTIFY_WAKEUP_ALIASES.has(normalized)) return "notify";
  return "notify";
}

function parseNonNegativeInt(val, fallback) {
  if (val === undefined || val === null || val === "") return fallback;
  const n = Number(val);
  if (!Number.isFinite(n) || n < 0) return fallback;
  return Math.trunc(n);
}

/**
 * Read optional `.mailbox/config.json` for a workspace.
 * - Missing file -> defaults `{ wakeupMode: "auto", gmailFallback: false, minCooldownMs: 3000, maxStopReplyReminders: 2, stallIdleGraceMs: 60000, stallTimeoutMs: 180000 }`.
 * - Existing file that fails JSON parsing or is not a plain object -> Fail-Closed `{ wakeupMode: "notify", gmailFallback: false }`.
 */
export function readMailboxConfig(workspaceDir) {
  const { configFile } = getMailboxPaths(workspaceDir);
  const defaults = {
    wakeupMode: "auto",
    gmailFallback: false,
    badge: "",
    conversationId: "",
    sessionName: "",
    model: "",
    minCooldownMs: 3000,
    maxStopReplyReminders: DEFAULT_MAX_STOP_REPLY_REMINDERS,
    stallIdleGraceMs: DEFAULT_STALL_IDLE_GRACE_MS,
    stallTimeoutMs: DEFAULT_STALL_TIMEOUT_MS,
  };
  const failClosed = {
    ...defaults,
    wakeupMode: "notify",
    gmailFallback: false,
  };
  if (!fs.existsSync(configFile)) return defaults;
  try {
    const parsed = JSON.parse(fs.readFileSync(configFile, "utf8"));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return failClosed;
    return {
      wakeupMode: normalizeWakeupMode(parsed.wakeupMode),
      gmailFallback: parsed.gmailFallback === true,
      badge: typeof parsed.badge === "string" ? parsed.badge.trim() : "",
      conversationId: typeof parsed.conversationId === "string" ? parsed.conversationId.trim() : "",
      sessionName: typeof parsed.sessionName === "string" ? parsed.sessionName.trim() : "",
      model: typeof parsed.model === "string" ? parsed.model.trim() : "",
      minCooldownMs: parseNonNegativeInt(parsed.minCooldownMs, defaults.minCooldownMs),
      maxStopReplyReminders: parseNonNegativeInt(
        parsed.maxStopReplyReminders,
        defaults.maxStopReplyReminders,
      ),
      stallIdleGraceMs: parseNonNegativeInt(parsed.stallIdleGraceMs, defaults.stallIdleGraceMs),
      stallTimeoutMs: parseNonNegativeInt(parsed.stallTimeoutMs, defaults.stallTimeoutMs),
    };
  } catch {
    return failClosed;
  }
}

/**
 * Persist the latest Antigravity conversationId into `.mailbox/.state.json`.
 * Only writes when `.mailbox/` exists (unless createIfMissing=true) and value changed.
 */
export function recordConversationId(workspaceDir, conversationId, options = {}) {
  const cleanId = String(conversationId || "").trim();
  if (!cleanId) return { updated: false, conversationId: "" };

  const { mailboxDir, stateFile } = getMailboxPaths(workspaceDir);
  if (!fs.existsSync(mailboxDir)) {
    if (!options.createIfMissing) return { updated: false, conversationId: "" };
    fs.mkdirSync(mailboxDir, { recursive: true });
  }

  const state = loadStateFromFile(stateFile);
  if (state.conversationId === cleanId && state.conversationUpdatedAt) {
    return { updated: false, conversationId: cleanId };
  }

  state.conversationId = cleanId;
  state.conversationUpdatedAt = new Date().toISOString();
  saveStateToFile(stateFile, state);
  return { updated: true, conversationId: cleanId };
}

function findMatchingProjectIds(geminiDir, normalizedTarget) {
  const matched = new Set();
  const projectsDir = path.join(geminiDir, "config", "projects");
  if (!fs.existsSync(projectsDir)) return matched;
  let entries;
  try {
    entries = fs.readdirSync(projectsDir, { withFileTypes: true });
  } catch {
    return matched;
  }

  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".json")) continue;
    try {
      const data = JSON.parse(fs.readFileSync(path.join(projectsDir, entry.name), "utf8"));
      const resources = data?.projectResources?.resources;
      if (!Array.isArray(resources)) continue;
      const hit = resources.some((res) => normalizeWorkspacePath(res?.folderUri) === normalizedTarget);
      if (hit && typeof data.id === "string" && data.id.trim()) {
        matched.add(data.id.trim());
      }
    } catch {
      // ignore malformed project files
    }
  }
  return matched;
}

function readAnnotationMeta(appDataDir, conversationId) {
  const annPath = path.join(appDataDir, "annotations", `${conversationId}.pbtxt`);
  try {
    if (!fs.existsSync(annPath)) return { archived: false, pinned: false, title: "" };
    const text = fs.readFileSync(annPath, "utf8");
    const titleMatch = /\btitle\s*:\s*"((?:\\.|[^"\\])*)"/.exec(text);
    const title = titleMatch ? titleMatch[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\") : "";
    return {
      archived: /\barchived\s*:\s*true\b/i.test(text),
      pinned: /\bpinned\s*:\s*true\b/i.test(text),
      title,
    };
  } catch {
    return { archived: false, pinned: false, title: "" };
  }
}

function candidateAppDataDirs(geminiDir, explicitAppDataDirs) {
  const list = [];
  const seen = new Set();
  const rawList = Array.isArray(explicitAppDataDirs)
    ? explicitAppDataDirs
    : [
        process.env.ANTIGRAVITY_APP_DATA_DIR || "",
        path.join(geminiDir, "antigravity"),
        path.join(geminiDir, "antigravity-ide"),
        path.join(geminiDir, "antigravity-cli"),
      ];

  for (const item of rawList) {
    if (!item || !String(item).trim()) continue;
    const resolved = path.resolve(String(item).trim());
    const key = process.platform === "win32" ? resolved.toLowerCase() : resolved;
    if (seen.has(key)) continue;
    seen.add(key);
    if (fs.existsSync(resolved)) list.push(resolved);
  }
  return list;
}

function rowMatchesWorkspace(row, normalizedTarget, matchingProjectIds) {
  if (row.project_id && matchingProjectIds.has(String(row.project_id).trim())) {
    return true;
  }
  if (!row.workspace_uris) return false;
  try {
    const uris = JSON.parse(row.workspace_uris);
    if (Array.isArray(uris)) {
      return uris.some((uri) => normalizeWorkspacePath(uri) === normalizedTarget);
    }
  } catch {
    // Fallback substring match if workspace_uris is non-JSON
    return normalizeWorkspacePath(row.workspace_uris) === normalizedTarget;
  }
  return false;
}

function scoreCandidateTitle(title, sessionName, badgeTag) {
  const lowerTitle = String(title || "").trim().toLowerCase();
  const lowerSession = String(sessionName || "").trim().toLowerCase();
  const lowerBadgeTag = String(badgeTag || "").trim().toLowerCase();

  let sessionMatch = 0;
  if (lowerSession && lowerTitle) {
    if (lowerTitle === lowerSession) sessionMatch = 2;
    else if (lowerTitle.includes(lowerSession)) sessionMatch = 1;
  }
  const badgeMatch = lowerBadgeTag && lowerTitle && lowerTitle.includes(lowerBadgeTag) ? 1 : 0;
  return { sessionMatch, badgeMatch };
}

function compareConversationCandidates(a, b, sessionName, badgeTag) {
  const sa = scoreCandidateTitle(a.title, sessionName, badgeTag);
  const sb = scoreCandidateTitle(b.title, sessionName, badgeTag);
  if (sa.sessionMatch !== sb.sessionMatch) return sb.sessionMatch - sa.sessionMatch;
  if (sa.badgeMatch !== sb.badgeMatch) return sb.badgeMatch - sa.badgeMatch;
  if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
  return String(b.lastModifiedTime || "").localeCompare(String(a.lastModifiedTime || ""));
}

/**
 * Read-only fallback lookup against local `%USERPROFILE%\.gemini\` Antigravity
 * SQLite summary index (`conversation_summaries.db`) + `annotations/*.pbtxt`
 * + `config/projects/*.json`.
 * Ranking priority:
 * 1. Exact/substring match on `config.sessionName` (if configured)
 * 2. `title` containing `[<effectiveBadge>]` (case-insensitive)
 * 3. `pinned: true`
 * 4. `lastModifiedTime DESC`
 */
export async function findConversationInGeminiStore(workspaceDir, options = {}) {
  const normalizedTarget = normalizeWorkspacePath(workspaceDir);
  if (!normalizedTarget) return null;

  const cfg = readMailboxConfig(workspaceDir);
  const sessionName = String(options.sessionName ?? cfg.sessionName ?? "").trim();
  const effectiveBadge = sanitizeBadge(options.badge || cfg.badge, workspaceDir);
  const badgeTag = `[${effectiveBadge}]`;

  const geminiDir = path.resolve(
    options.geminiDir || process.env.GEMINI_HOME || path.join(os.homedir(), ".gemini"),
  );
  const matchingProjectIds = findMatchingProjectIds(geminiDir, normalizedTarget);
  const appDataDirs = candidateAppDataDirs(geminiDir, options.appDataDirs);

  let DatabaseSync = null;
  try {
    const mod = await import("node:sqlite");
    DatabaseSync = mod.DatabaseSync;
  } catch {
    DatabaseSync = null;
  }

  const candidates = [];

  if (DatabaseSync) {
    for (const appDataDir of appDataDirs) {
      const dbPath = path.join(appDataDir, "conversation_summaries.db");
      if (!fs.existsSync(dbPath)) continue;
      let db;
      try {
        db = new DatabaseSync(dbPath, { open: true, readOnly: true });
        const rows = db
          .prepare(
            "SELECT conversation_id, title, workspace_uris, project_id, parent_conversation_id, nesting_depth, last_modified_time, killed FROM conversation_summaries WHERE (parent_conversation_id = '' OR parent_conversation_id IS NULL) AND nesting_depth = 0 AND killed = 0 ORDER BY last_modified_time DESC",
          )
          .all();

        for (const row of rows) {
          if (!row?.conversation_id) continue;
          if (!rowMatchesWorkspace(row, normalizedTarget, matchingProjectIds)) continue;
          const meta = readAnnotationMeta(appDataDir, row.conversation_id);
          if (meta.archived) continue;
          candidates.push({
            conversationId: String(row.conversation_id),
            title: String(meta.title || row.title || ""),
            projectId: String(row.project_id || ""),
            pinned: meta.pinned,
            lastModifiedTime: String(row.last_modified_time || ""),
            source: "gemini-sqlite",
          });
        }
      } catch {
        // Skip locked or incompatible DB cleanly
      } finally {
        try {
          if (db) db.close();
        } catch {
          // ignore
        }
      }
    }
  }

  if (candidates.length > 0) {
    candidates.sort((a, b) => compareConversationCandidates(a, b, sessionName, badgeTag));
    return candidates[0];
  }

  // Optional HTTP ConversationService fallback when running inside Antigravity without node:sqlite
  if (
    options.allowHttp !== false &&
    matchingProjectIds.size > 0 &&
    process.env.ANTIGRAVITY_LS_ADDRESS &&
    process.env.ANTIGRAVITY_CSRF_TOKEN &&
    typeof fetch === "function"
  ) {
    for (const projectId of matchingProjectIds) {
      try {
        const res = await fetch(
          `http://${process.env.ANTIGRAVITY_LS_ADDRESS}/product.v1.ConversationService/ListConversations`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "Connect-Protocol-Version": "1",
              "x-antigravity-csrf-token": process.env.ANTIGRAVITY_CSRF_TOKEN,
            },
            body: JSON.stringify({ projectId, includeArchived: false, pageSize: 20 }),
            signal: AbortSignal.timeout(3000),
          },
        );
        if (!res.ok) continue;
        const data = await res.json();
        const convs = Array.isArray(data?.conversations) ? data.conversations : [];
        const filtered = convs
          .filter((c) => c?.id && !c?.metadata?.parentConversationId && !c?.annotations?.archived)
          .map((c) => ({
            conversationId: String(c.id),
            title: String(c?.annotations?.title || c?.state?.summary || ""),
            projectId,
            pinned: Boolean(c?.annotations?.pinned),
            lastModifiedTime: String(c?.state?.updateTime || ""),
            source: "conversation-service",
          }))
          .sort((a, b) => compareConversationCandidates(a, b, sessionName, badgeTag));
        if (filtered.length > 0) {
          return filtered[0];
        }
      } catch {
        // fail open
      }
    }
  }

  return null;
}

/**
 * Resolve the target Antigravity conversationId for a workspace:
 * 1. `.mailbox/config.json` explicit `conversationId`
 * 2. `.mailbox/.state.json` `conversationId` (recorded by hooks)
 * 3. Read-only fallback lookup in `%USERPROFILE%\.gemini\` local Antigravity metadata
 */
export async function resolveConversationId(workspaceDir, options = {}) {
  const cfg = readMailboxConfig(workspaceDir);
  if (cfg.conversationId) {
    return { conversationId: cfg.conversationId, source: "config", pinned: true };
  }

  const state = loadMailboxState(workspaceDir);
  if (state.conversationId) {
    return { conversationId: state.conversationId, source: "state", pinned: false };
  }

  const discovered = await findConversationInGeminiStore(workspaceDir, options);
  if (discovered?.conversationId) {
    if (options.persistDiscovered !== false) {
      recordConversationId(workspaceDir, discovered.conversationId);
    }
    return discovered;
  }

  return null;
}

/**
 * Read-only lookup of an Antigravity conversation's live run status
 * (`CASCADE_RUN_STATUS_RUNNING` | `CASCADE_RUN_STATUS_IDLE` | `""`)
 * from local `conversation_summaries.db`.
 */
export async function readConversationRunStatus(conversationId, options = {}) {
  const cleanId = String(conversationId || "").trim();
  if (!cleanId) {
    return { status: "", notFullyIdle: false, lastModifiedTime: "", source: "" };
  }

  const geminiDir = path.resolve(
    options.geminiDir || process.env.GEMINI_HOME || path.join(os.homedir(), ".gemini"),
  );
  const appDataDirs = candidateAppDataDirs(geminiDir, options.appDataDirs);

  let DatabaseSync = null;
  try {
    const mod = await import("node:sqlite");
    DatabaseSync = mod.DatabaseSync;
  } catch {
    DatabaseSync = null;
  }

  if (DatabaseSync) {
    for (const appDataDir of appDataDirs) {
      const dbPath = path.join(appDataDir, "conversation_summaries.db");
      if (!fs.existsSync(dbPath)) continue;
      let db;
      try {
        db = new DatabaseSync(dbPath, { open: true, readOnly: true });
        let row = null;
        try {
          row = db
            .prepare(
              "SELECT status, not_fully_idle, last_modified_time FROM conversation_summaries WHERE conversation_id = ? LIMIT 1",
            )
            .get(cleanId);
        } catch {
          try {
            row = db
              .prepare(
                "SELECT status, last_modified_time FROM conversation_summaries WHERE conversation_id = ? LIMIT 1",
              )
              .get(cleanId);
          } catch {
            row = null;
          }
        }
        if (row && typeof row.status === "string" && row.status.trim()) {
          return {
            status: row.status.trim().toUpperCase(),
            notFullyIdle: Boolean(row.not_fully_idle),
            lastModifiedTime: String(row.last_modified_time || ""),
            source: "gemini-sqlite",
          };
        }
      } catch {
        // skip locked or incompatible DB cleanly
      } finally {
        try {
          if (db) db.close();
        } catch {
          // ignore
        }
      }
    }
  }

  return { status: "", notFullyIdle: false, lastModifiedTime: "", source: "" };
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
 * 1. Copies the exact command to the clipboard via Set-Clipboard (lossless UTF-16).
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
export function dispatchNotification({
  badge,
  file,
  command,
  title,
  body,
  platform = process.platform,
}) {
  const toastTitle = title || `[${badge}] grepos 回单就绪`;
  const toastBody = body || `${file}（已复制看信口令到剪贴板）`;

  if (platform === "win32") {
    const script = buildWindowsNotificationScript({
      title: toastTitle,
      body: toastBody,
      clipboardText: command,
    });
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
        [
          "-e",
          `display notification "${esc(toastBody)}" with title "${esc(toastTitle)}" sound name "Glass"`,
        ],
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

  const state = loadStateFromFile(stateFile);
  let stateDirty = false;

  // Prune stale state keys for replies that have already been removed/archived
  const activeReplySet = new Set(replies);
  for (const key of Object.keys(state.notifiedReplies)) {
    if (!activeReplySet.has(key)) {
      delete state.notifiedReplies[key];
      stateDirty = true;
    }
  }
  for (const key of Object.keys(state.gmailRemindedReplies)) {
    if (!activeReplySet.has(key)) {
      delete state.gmailRemindedReplies[key];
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
    saveStateToFile(stateFile, state);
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

/**
 * Find top-level `.mailbox/*.reply.md` files (never scanning `archive/`) that:
 * - belong to a workspace with opt-in `config.gmailFallback === true`,
 * - are at least `minAgeMs` old,
 * - do NOT already contain `Gmail: SENT`, and
 * - have not already been reminded for their current SHA-256 in `.state.json`.
 */
export function findUnemailedReplies(workspaceDir, options = {}) {
  const cfg = readMailboxConfig(workspaceDir);
  if (cfg.gmailFallback !== true) return [];

  const { mailboxDir, stateFile } = getMailboxPaths(workspaceDir);
  const { exists, replies } = listMailboxItems(workspaceDir);
  if (!exists || replies.length === 0) return [];

  const state = loadStateFromFile(stateFile);
  let stateDirty = false;
  const activeReplySet = new Set(replies);
  for (const key of Object.keys(state.gmailRemindedReplies)) {
    if (!activeReplySet.has(key)) {
      delete state.gmailRemindedReplies[key];
      stateDirty = true;
    }
  }
  if (stateDirty) {
    saveStateToFile(stateFile, state);
  }

  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const minAgeMs = Number.isFinite(options.minAgeMs) ? Math.max(0, options.minAgeMs) : 0;
  const effectiveBadge = readWorkspaceBadge(workspaceDir, options.badge || cfg.badge);
  const pending = [];

  for (const replyFile of replies) {
    const fullPath = path.join(mailboxDir, replyFile);
    let stat;
    let content;
    let digest;
    try {
      stat = fs.statSync(fullPath);
      if (!stat.isFile() || stat.size === 0) continue;
      if (minAgeMs > 0 && nowMs - stat.mtimeMs < minAgeMs) continue;
      const buf = fs.readFileSync(fullPath);
      digest = crypto.createHash("sha256").update(buf).digest("hex");
      content = buf.toString("utf8");
    } catch {
      continue;
    }

    if (GMAIL_SENT_MARKER_RE.test(content)) continue;
    if (state.gmailRemindedReplies[replyFile] === digest) continue;

    const status = extractReplyStatus(content);
    const subject = formatGmailReplySubject(effectiveBadge, replyFile, status);
    pending.push({
      file: replyFile,
      fullPath,
      sha256: digest,
      status,
      subject,
      badge: effectiveBadge,
      mtimeMs: stat.mtimeMs,
    });
  }

  return pending;
}

/**
 * One-shot anti-loop lock: persist `state.gmailRemindedReplies[replyFile] = sha256`
 * BEFORE returning a Stop continuation or dispatching a Sidecar backfill prompt.
 */
export function claimGmailReminderOnce(workspaceDir, replyFile, sha256) {
  const { stateFile } = getMailboxPaths(workspaceDir);
  const state = loadStateFromFile(stateFile);
  const cleanFile = path.basename(String(replyFile || "").trim());
  state.gmailRemindedReplies[cleanFile] = String(sha256 || "");
  saveStateToFile(stateFile, state);
  return state.gmailRemindedReplies;
}

/**
 * Find top-level `.mailbox/<stem>.task.md` files that have NO matching top-level
 * `<stem>.reply.md` (never scans `.mailbox/archive/`). Also prunes stale entries
 * from `state.stopReplyReminders` for tasks that are completed/archived/changed.
 */
export function findUnrepliedTasks(workspaceDir) {
  const { mailboxDir, stateFile } = getMailboxPaths(workspaceDir);
  const { exists, tasks, replies } = listMailboxItems(workspaceDir);
  if (!exists) return [];

  const replySet = new Set(replies);
  const state = loadStateFromFile(stateFile);
  const activeKeys = new Set();
  const unreplied = [];

  for (const taskFile of tasks) {
    const stem = taskFile.slice(0, -".task.md".length);
    const replyFile = `${stem}.reply.md`;
    if (replySet.has(replyFile)) continue;

    const fullPath = path.join(mailboxDir, taskFile);
    let stat;
    let digest;
    try {
      stat = fs.statSync(fullPath);
      if (!stat.isFile() || stat.size === 0) continue;
      digest = sha256File(fullPath);
    } catch {
      continue;
    }

    const key = `${taskFile}:${digest}`;
    activeKeys.add(key);
    const prev = state.stopReplyReminders[key];
    const count =
      typeof prev === "number"
        ? Math.max(0, Math.trunc(prev))
        : Number.isFinite(Number(prev?.count))
          ? Math.max(0, Math.trunc(Number(prev.count)))
          : 0;
    const exhausted = Boolean(prev && typeof prev === "object" && prev.exhausted);

    unreplied.push({
      file: taskFile,
      stem,
      replyFile,
      fullPath,
      sha256: digest,
      key,
      count,
      exhausted,
      mtimeMs: stat.mtimeMs,
    });
  }

  let stateDirty = false;
  for (const existingKey of Object.keys(state.stopReplyReminders)) {
    if (!activeKeys.has(existingKey)) {
      delete state.stopReplyReminders[existingKey];
      stateDirty = true;
    }
  }
  if (stateDirty) {
    saveStateToFile(stateFile, state);
  }

  return unreplied;
}

/**
 * Persist bounded `Stop` hook anti-bare-stop reminder counter into `.mailbox/.state.json`
 * (`stopReplyReminders["<taskFile>:<sha256>"]`) BEFORE returning a continuation decision.
 */
export function recordStopReplyReminder(
  workspaceDir,
  {
    taskFile,
    sha256,
    maxReminders = DEFAULT_MAX_STOP_REPLY_REMINDERS,
    exhaust = false,
    nowMs = Date.now(),
  },
) {
  const { stateFile } = getMailboxPaths(workspaceDir);
  const state = loadStateFromFile(stateFile);
  const cleanTask = path.basename(String(taskFile || "").trim());
  const cleanSha = String(sha256 || "").trim();
  const key = `${cleanTask}:${cleanSha}`;
  const prev =
    state.stopReplyReminders[key] && typeof state.stopReplyReminders[key] === "object"
      ? state.stopReplyReminders[key]
      : {};
  const prevCount =
    typeof state.stopReplyReminders[key] === "number"
      ? Math.max(0, Math.trunc(state.stopReplyReminders[key]))
      : Number.isFinite(Number(prev.count))
        ? Math.max(0, Math.trunc(Number(prev.count)))
        : 0;
  const iso = new Date(nowMs).toISOString();

  if (exhaust) {
    state.stopReplyReminders[key] = {
      taskFile: cleanTask,
      sha256: cleanSha,
      count: prevCount,
      max: maxReminders,
      exhausted: true,
      firstRemindedAt: prev.firstRemindedAt || iso,
      lastRemindedAt: prev.lastRemindedAt || iso,
      exhaustedAt: prev.exhaustedAt || iso,
    };
  } else {
    const nextCount = prevCount + 1;
    state.stopReplyReminders[key] = {
      taskFile: cleanTask,
      sha256: cleanSha,
      count: nextCount,
      max: maxReminders,
      exhausted: false,
      firstRemindedAt: prev.firstRemindedAt || iso,
      lastRemindedAt: iso,
      exhaustedAt: "",
    };
  }

  saveStateToFile(stateFile, state);
  return state.stopReplyReminders[key];
}
