/**
 * Zero-polling `.mailbox/*.task.md` watcher & Antigravity auto-wakeup runner.
 * Designed to run persistently as an Antigravity Sidecar (`grepos watch --root <dir>`).
 *
 * Strictly inspects top-level `.mailbox/` files only (NEVER scans `.mailbox/archive/`).
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile, spawn } from "node:child_process";
import {
  buildGmailReminderInstruction,
  claimGmailReminderOnce,
  dispatchNotification,
  findUnemailedReplies,
  formatWakeupCommand,
  getMailboxPaths,
  listMailboxItems,
  loadMailboxState,
  normalizeWakeupMode,
  readMailboxConfig,
  readWorkspaceBadge,
  resolveConversationId,
  sanitizeBadge,
  saveMailboxState,
  sha256File,
} from "./mailbox-core.mjs";
import {
  evaluateProgressGate,
  recordProgressDispatch,
} from "./progress-gate.mjs";

const SKIP_ROOT_DIRS = new Set([".git", "node_modules", ".mailbox", ".agents", "dist", "build"]);
const DEFAULT_DEBOUNCE_MS = 350;
const DEFAULT_SWEEP_MS = 5000;
const DEFAULT_REPLY_BACKFILL_MIN_AGE_MS = 15000;
const FAILED_RETRY_COOLDOWN_MS = 15000;

function execFileAsync(file, args, options = {}) {
  return new Promise((resolve) => {
    execFile(
      file,
      args,
      {
        encoding: "utf8",
        timeout: options.timeout ?? 15000,
        windowsHide: true,
        cwd: options.cwd,
        env: options.env,
      },
      (err, stdout, stderr) => {
        if (err) {
          resolve({
            ok: false,
            code: typeof err.code === "number" ? err.code : 1,
            stdout: String(stdout || ""),
            stderr: String(stderr || err.message || ""),
          });
          return;
        }
        resolve({
          ok: true,
          code: 0,
          stdout: String(stdout || ""),
          stderr: String(stderr || ""),
        });
      },
    );
  });
}

function findInPath(names) {
  const pathEnv = process.env.PATH || process.env.Path || "";
  const dirs = pathEnv.split(path.delimiter).filter(Boolean);
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      try {
        if (fs.existsSync(candidate) && fs.statSync(candidate).isFile()) {
          return candidate;
        }
      } catch {
        // skip unreadable PATH entry
      }
    }
  }
  return "";
}

function unwrapWindowsAgentApiBat(batPath) {
  try {
    const text = fs.readFileSync(batPath, "utf8");
    const match = /"([^"]+\.exe)"\s+agentapi\b/i.exec(text);
    if (match && match[1] && fs.existsSync(match[1])) {
      return {
        bin: match[1],
        prefixArgs: ["agentapi"],
        source: "bat-unwrapped",
      };
    }
  } catch {
    // ignore
  }
  return null;
}

/**
 * Locate Antigravity's built-in `agentapi` CLI.
 * Prefers `ANTIGRAVITY_AGENTAPI_EXE` (set directly in Sidecar environments) so
 * Unicode prompts are passed via `execFile` with zero shell-escaping risk.
 */
export function detectAgentApi(options = {}) {
  const envExe = options.agentapiExe ?? process.env.ANTIGRAVITY_AGENTAPI_EXE ?? "";
  if (envExe && fs.existsSync(envExe)) {
    return { bin: envExe, prefixArgs: ["agentapi"], source: "env" };
  }

  const geminiDir = path.resolve(
    options.geminiDir || process.env.GEMINI_HOME || path.join(os.homedir(), ".gemini"),
  );
  const binNames = process.platform === "win32" ? ["agentapi.exe", "agentapi.bat", "agentapi.cmd"] : ["agentapi"];

  const knownCandidates = [
    ...binNames.map((n) => path.join(geminiDir, "antigravity", "bin", n)),
    findInPath(binNames),
  ].filter(Boolean);

  for (const candidate of knownCandidates) {
    if (!fs.existsSync(candidate)) continue;
    if (process.platform === "win32" && /\.(?:bat|cmd)$/i.test(candidate)) {
      const unwrapped = unwrapWindowsAgentApiBat(candidate);
      if (unwrapped) return unwrapped;
      return {
        bin: process.env.ComSpec || "cmd.exe",
        prefixArgs: ["/d", "/c", candidate],
        source: "bat-cmd",
      };
    }
    return { bin: candidate, prefixArgs: [], source: "path" };
  }

  return null;
}

/**
 * Locate the `agy` CLI binary for fallback workspace wakeup.
 */
export function detectAgyCli(options = {}) {
  const envBin = options.agyBin ?? process.env.AGY_BIN ?? "";
  if (envBin && fs.existsSync(envBin)) return envBin;

  const binNames = process.platform === "win32" ? ["agy.exe", "agy.cmd"] : ["agy"];
  const fromPath = findInPath(binNames);
  if (fromPath) return fromPath;

  if (process.platform === "win32" && process.env.LOCALAPPDATA) {
    const localCandidate = path.join(process.env.LOCALAPPDATA, "agy", "bin", "agy.exe");
    if (fs.existsSync(localCandidate)) return localCandidate;
  }

  return "";
}

function spawnDetachedChecked(bin, args, cwd) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (res) => {
      if (settled) return;
      settled = true;
      resolve(res);
    };
    try {
      const child = spawn(bin, args, {
        cwd,
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      });
      child.once("error", (err) => done({ ok: false, error: err?.message || String(err) }));
      const timer = setTimeout(() => {
        child.unref();
        done({ ok: true, pid: child.pid });
      }, 150);
      timer.unref();
    } catch (err) {
      done({ ok: false, error: err?.message || String(err) });
    }
  });
}

/**
 * Wake a workspace's Antigravity conversation for a newly detected `.task.md`.
 *
 * Priority (when wakeupMode === "auto"):
 * 1. `agentapi send-message --as-user <conversationId> <prompt>` (fallback without `--as-user`)
 * 2. `agy --conversation <conversationId> -p <prompt>` or `agy -c -p <prompt>` in workspace CWD
 * 3. Native notification + clipboard copy fallback
 */
export async function dispatchTaskWakeup(
  { workspaceDir, taskFile, taskPath, replyPath, badge, prompt, config },
  options = {},
) {
  const wakeupMode = normalizeWakeupMode(config?.wakeupMode);
  const effectiveBadge = sanitizeBadge(config?.badge || badge, workspaceDir);
  const notifyFn =
    options.disableNotifications || process.env.GREPOS_NO_NOTIFY === "1"
      ? null
      : typeof options.notifyFn === "function"
        ? options.notifyFn
        : dispatchNotification;

  if (wakeupMode === "notify") {
    if (notifyFn) {
      notifyFn({
        badge: effectiveBadge,
        file: taskFile,
        command: prompt,
        title: `[${effectiveBadge}] grepos 新任务待执行`,
        body: `${taskFile}（已复制执行口令到剪贴板）`,
      });
    }
    return { ok: true, method: "notify", conversationId: "" };
  }

  const resolvedConv =
    typeof options.resolveConversationFn === "function"
      ? await options.resolveConversationFn(workspaceDir)
      : await resolveConversationId(workspaceDir, { geminiDir: options.geminiDir });
  const conversationId = resolvedConv?.conversationId || "";

  // Custom dispatcher injection for deterministic unit testing
  if (typeof options.dispatchFn === "function") {
    return options.dispatchFn({
      workspaceDir,
      taskFile,
      taskPath,
      replyPath,
      badge: effectiveBadge,
      prompt,
      conversationId,
      conversationSource: resolvedConv?.source || "",
      config,
    });
  }

  const execFn = typeof options.execFileFn === "function" ? options.execFileFn : execFileAsync;
  const agentApi = options.agentApi !== undefined ? options.agentApi : detectAgentApi(options);

  // Priority 1: Official Antigravity `agentapi send-message`
  if (agentApi && conversationId) {
    const asUserArgs = [
      ...agentApi.prefixArgs,
      "send-message",
      "--as-user",
      ...(config?.model ? [`--model=${config.model}`] : []),
      conversationId,
      prompt,
    ];
    const primary = await execFn(agentApi.bin, asUserArgs, { cwd: workspaceDir, timeout: 15000 });
    if (primary.ok) {
      return {
        ok: true,
        method: "agentapi-as-user",
        conversationId,
        conversationSource: resolvedConv?.source || "",
      };
    }

    // Fallback when running `grepos watch` outside a sidecar where `--as-user` is restricted
    const plainArgs = [...agentApi.prefixArgs, "send-message", conversationId, prompt];
    const secondary = await execFn(agentApi.bin, plainArgs, { cwd: workspaceDir, timeout: 15000 });
    if (secondary.ok) {
      return {
        ok: true,
        method: "agentapi",
        conversationId,
        conversationSource: resolvedConv?.source || "",
      };
    }
  }

  // Priority 2: `agy` CLI
  const agyBin = options.agyBin !== undefined ? options.agyBin : detectAgyCli(options);
  if (agyBin) {
    const agyArgs = conversationId
      ? ["--conversation", conversationId, "-p", prompt]
      : ["-c", "-p", prompt];
    const agyRes =
      typeof options.spawnAgyFn === "function"
        ? await options.spawnAgyFn(agyBin, agyArgs, workspaceDir)
        : await spawnDetachedChecked(agyBin, agyArgs, workspaceDir);
    if (agyRes.ok) {
      return {
        ok: true,
        method: conversationId ? "agy-conversation" : "agy-continue",
        conversationId,
        conversationSource: resolvedConv?.source || "",
      };
    }
  }

  // Priority 3: Graceful notification fallback when no agent channel is reachable
  if (notifyFn) {
    notifyFn({
      badge: effectiveBadge,
      file: taskFile,
      command: prompt,
      title: `[${effectiveBadge}] grepos 新任务（回退通知）`,
      body: `${taskFile}（未检测到唤醒通道，已复制执行口令）`,
    });
    return {
      ok: true,
      method: "notify-fallback",
      conversationId,
    };
  }

  return {
    ok: false,
    method: "unavailable",
    conversationId,
    error: "Neither agentapi nor agy CLI is available and notifications are disabled.",
  };
}

/**
 * List workspace directories under `rootDir` (including `rootDir` itself if it has `.mailbox/`).
 */
export function discoverWatchWorkspaces(rootDir) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) return [];

  const workspaces = [];
  if (fs.existsSync(path.join(absRoot, ".mailbox"))) {
    workspaces.push(absRoot);
  }

  let entries;
  try {
    entries = fs.readdirSync(absRoot, { withFileTypes: true });
  } catch {
    return workspaces;
  }

  for (const entry of entries) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith(".") || SKIP_ROOT_DIRS.has(entry.name)) continue;
    workspaces.push(path.join(absRoot, entry.name));
  }

  workspaces.sort();
  return workspaces;
}

/**
 * Scan a single workspace's top-level `.mailbox/*.task.md` once and dispatch any
 * un-dispatched tasks with SHA-256 deduplication persisted in `.mailbox/.state.json`.
 */
export async function processWorkspaceTasks(workspaceDir, options = {}, runtime = null) {
  const { mailboxDir } = getMailboxPaths(workspaceDir);
  const { exists, tasks, replies } = listMailboxItems(workspaceDir);
  const summary = {
    workspaceDir: path.resolve(workspaceDir),
    dispatched: [],
    blocked: [],
    skipped: [],
    failed: [],
  };
  if (!exists) return summary;

  const replySet = new Set(replies);
  const activeTaskSet = new Set(tasks);
  const state = loadMailboxState(workspaceDir);
  let stateDirty = false;

  // Prune stale dispatchedTasks entries whose files have been archived/deleted
  for (const key of Object.keys(state.dispatchedTasks)) {
    if (!activeTaskSet.has(key)) {
      delete state.dispatchedTasks[key];
      stateDirty = true;
    }
  }
  if (stateDirty) {
    saveMailboxState(workspaceDir, state);
  }

  const config = readMailboxConfig(workspaceDir);
  const badge = readWorkspaceBadge(workspaceDir, config.badge || options.badge);
  const log = typeof options.logger === "function" ? options.logger : () => {};

  for (const taskFile of tasks) {
    const stem = taskFile.slice(0, -".task.md".length);
    const replyFile = `${stem}.reply.md`;

    // Skip tasks that already have a top-level reply waiting for review
    if (replySet.has(replyFile)) {
      summary.skipped.push({ file: taskFile, reason: "reply-exists" });
      continue;
    }

    const taskPath = path.join(mailboxDir, taskFile);
    const replyPath = path.join(mailboxDir, replyFile);

    let stat;
    try {
      stat = fs.statSync(taskPath);
    } catch {
      continue;
    }
    if (!stat.isFile() || stat.size === 0) {
      summary.skipped.push({ file: taskFile, reason: "empty" });
      continue;
    }

    let digest;
    try {
      digest = sha256File(taskPath);
    } catch {
      continue;
    }

    const latestState = loadMailboxState(workspaceDir);
    const prev = latestState.dispatchedTasks[taskFile];
    if (prev && prev.sha256 === digest) {
      summary.skipped.push({ file: taskFile, reason: "already-dispatched" });
      continue;
    }

    const dedupeKey = `${summary.workspaceDir}::${taskFile}::${digest}`;
    if (runtime?.inFlight?.has(dedupeKey)) {
      summary.skipped.push({ file: taskFile, reason: "in-flight" });
      continue;
    }
    const retryUntil = runtime?.retryAfter?.get(dedupeKey) || 0;
    if (retryUntil > Date.now()) {
      summary.skipped.push({ file: taskFile, reason: "retry-cooldown" });
      continue;
    }

    if (runtime?.inFlight) runtime.inFlight.add(dedupeKey);
    const prompt = formatWakeupCommand(taskPath, replyPath, {
      badge,
      gmailFallback: config.gmailFallback,
    });

    try {
      const gate = evaluateProgressGate(summary.workspaceDir, taskFile, {
        badge,
        notifyFn: options.notifyFn,
        disableNotifications: options.disableNotifications,
        nowMs: options.nowMs,
        minCooldownMs: options.minCooldownMs,
      });

      if (!gate.allowed) {
        if (gate.code === "COOLDOWN") {
          summary.skipped.push({ file: taskFile, reason: "cooldown", retryAfterMs: gate.retryAfterMs });
          log(`[grepos watch] cooldown ${path.basename(summary.workspaceDir)}/.mailbox/${taskFile}: ${gate.reason}`);
        } else {
          summary.blocked.push({
            workspace: path.basename(summary.workspaceDir),
            file: taskFile,
            code: gate.code,
            reason: gate.reason,
          });
          log(`[grepos watch] CIRCUIT_OPEN ${path.basename(summary.workspaceDir)}/.mailbox/${taskFile}: ${gate.reason}`);
        }
        continue;
      }

      const outcome = await dispatchTaskWakeup(
        {
          workspaceDir: summary.workspaceDir,
          taskFile,
          taskPath,
          replyPath,
          badge,
          prompt,
          config,
        },
        options,
      );

      if (outcome.ok) {
        recordProgressDispatch(summary.workspaceDir, {
          taskFile,
          snapshot: gate.snapshot,
          nowMs: options.nowMs ?? Date.now(),
        });
        const refreshed = loadMailboxState(workspaceDir);
        refreshed.dispatchedTasks[taskFile] = {
          sha256: digest,
          dispatchedAt: new Date().toISOString(),
          conversationId: outcome.conversationId || refreshed.conversationId || "",
          method: outcome.method,
        };
        saveMailboxState(workspaceDir, refreshed);
        if (runtime?.retryAfter) runtime.retryAfter.delete(dedupeKey);

        const record = {
          workspace: path.basename(summary.workspaceDir),
          file: taskFile,
          sha256: digest,
          method: outcome.method,
          conversationId: outcome.conversationId || "",
        };
        summary.dispatched.push(record);
        log(
          `[grepos watch] dispatched ${record.workspace}/.mailbox/${taskFile} via ${record.method}` +
            (record.conversationId ? ` (conv=${record.conversationId})` : ""),
        );
      } else {
        if (runtime?.retryAfter) {
          runtime.retryAfter.set(dedupeKey, Date.now() + FAILED_RETRY_COOLDOWN_MS);
        }
        const fail = {
          workspace: path.basename(summary.workspaceDir),
          file: taskFile,
          method: outcome.method,
          error: outcome.error || "dispatch failed",
        };
        summary.failed.push(fail);
        log(`[grepos watch] failed ${fail.workspace}/.mailbox/${taskFile}: ${fail.error}`);
      }
    } finally {
      if (runtime?.inFlight) runtime.inFlight.delete(dedupeKey);
    }
  }

  return summary;
}

/**
 * Layer C — Sidecar one-shot backfill for already-finished top-level `.reply.md`
 * files (mtime >= 15s old) that lack `Gmail: SENT` and have not been reminded yet.
 * Persists `gmailRemindedReplies[replyFile] = sha256` BEFORE dispatching so each
 * SHA-256 is triggered strictly once.
 */
export async function processWorkspaceReplyBackfill(workspaceDir, options = {}, runtime = null) {
  const absWs = path.resolve(workspaceDir);
  const summary = { workspaceDir: absWs, backfilled: [], skipped: [] };
  const config = readMailboxConfig(absWs);
  if (config.gmailFallback === false) return summary;

  const badge = readWorkspaceBadge(absWs, config.badge || options.badge);
  const minAgeMs = Number.isFinite(options.replyBackfillMinAgeMs)
    ? Math.max(0, options.replyBackfillMinAgeMs)
    : DEFAULT_REPLY_BACKFILL_MIN_AGE_MS;

  const unemailed = findUnemailedReplies(absWs, {
    badge,
    minAgeMs,
    nowMs: options.nowMs,
  });
  if (unemailed.length === 0) return summary;

  const log = typeof options.logger === "function" ? options.logger : () => {};
  const resolvedConv =
    typeof options.resolveConversationFn === "function"
      ? await options.resolveConversationFn(absWs)
      : await resolveConversationId(absWs, { geminiDir: options.geminiDir, badge });
  const conversationId = resolvedConv?.conversationId || "";

  for (const item of unemailed) {
    const dedupeKey = `backfill::${absWs}::${item.file}::${item.sha256}`;
    if (runtime?.inFlight?.has(dedupeKey)) {
      summary.skipped.push({ file: item.file, reason: "in-flight" });
      continue;
    }

    const prompt = buildGmailReminderInstruction({ replyFile: item.file, subject: item.subject });

    // Custom injection path for deterministic unit tests
    if (typeof options.dispatchBackfillFn === "function") {
      if (runtime?.inFlight) runtime.inFlight.add(dedupeKey);
      try {
        claimGmailReminderOnce(absWs, item.file, item.sha256);
        const res = await options.dispatchBackfillFn({
          workspaceDir: absWs,
          replyFile: item.file,
          subject: item.subject,
          prompt,
          conversationId,
          badge,
        });
        summary.backfilled.push({
          workspace: path.basename(absWs),
          file: item.file,
          subject: item.subject,
          conversationId,
          method: res?.method || "mock-backfill",
        });
      } finally {
        if (runtime?.inFlight) runtime.inFlight.delete(dedupeKey);
      }
      continue;
    }

    const agentApi = options.agentApi !== undefined ? options.agentApi : detectAgentApi(options);
    if (!agentApi || !conversationId) {
      summary.skipped.push({ file: item.file, reason: !conversationId ? "no-conversation" : "no-agentapi" });
      continue;
    }

    if (runtime?.inFlight) runtime.inFlight.add(dedupeKey);
    try {
      // Strictly record one-shot SHA-256 lock BEFORE dispatching
      claimGmailReminderOnce(absWs, item.file, item.sha256);
      const execFn = typeof options.execFileFn === "function" ? options.execFileFn : execFileAsync;
      const asUserArgs = [
        ...agentApi.prefixArgs,
        "send-message",
        "--as-user",
        ...(config.model ? [`--model=${config.model}`] : []),
        conversationId,
        prompt,
      ];
      let res = await execFn(agentApi.bin, asUserArgs, { cwd: absWs, timeout: 15000 });
      let method = "agentapi-as-user";
      if (!res.ok) {
        const plainArgs = [...agentApi.prefixArgs, "send-message", conversationId, prompt];
        res = await execFn(agentApi.bin, plainArgs, { cwd: absWs, timeout: 15000 });
        method = "agentapi";
      }

      if (res.ok) {
        summary.backfilled.push({
          workspace: path.basename(absWs),
          file: item.file,
          subject: item.subject,
          conversationId,
          method,
        });
        log(
          `[grepos watch] gmail-backfill ${path.basename(absWs)}/.mailbox/${item.file} via ${method} (conv=${conversationId})`,
        );
      } else {
        log(`[grepos watch] gmail-backfill failed ${path.basename(absWs)}/.mailbox/${item.file}: ${res.stderr}`);
      }
    } finally {
      if (runtime?.inFlight) runtime.inFlight.delete(dedupeKey);
    }
  }

  return summary;
}

/**
 * Single-pass scan across all workspaces under `rootDir` (tasks + unemailed reply backfill).
 */
export async function scanAndDispatchOnce(rootDir, options = {}, runtime = null) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Watch root does not exist: ${absRoot}`);
  }
  const workspaces = discoverWatchWorkspaces(absRoot);
  const results = [];
  for (const ws of workspaces) {
    const res = await processWorkspaceTasks(ws, options, runtime);
    if (options.enableReplyBackfill !== false) {
      const bf = await processWorkspaceReplyBackfill(ws, options, runtime);
      res.backfilled = bf.backfilled;
    } else {
      res.backfilled = [];
    }
    results.push(res);
  }
  return { rootDir: absRoot, results };
}

/**
 * Start persistent `fs.watch`-driven multi-workspace mailbox watcher with:
 * - Immediate initial scan
 * - Per-workspace debounced `.mailbox/` watching (never scans `archive/`)
 * - Dynamic root watcher to automatically mount newly added workspaces
 * - Lightweight periodic sweep safety net against missed OS watch events
 */
export async function startMailboxWatcher(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) {
    throw new Error(`Watch root does not exist: ${absRoot}`);
  }

  const debounceMs = Number.isFinite(options.debounceMs) ? Math.max(0, options.debounceMs) : DEFAULT_DEBOUNCE_MS;
  const sweepMs = Number.isFinite(options.sweepMs) ? Math.max(0, options.sweepMs) : DEFAULT_SWEEP_MS;
  const log =
    typeof options.logger === "function"
      ? options.logger
      : (msg) => process.stdout.write(`${new Date().toISOString()} ${msg}\n`);

  const runtime = {
    inFlight: new Set(),
    retryAfter: new Map(),
  };

  const watchers = new Map(); // key -> FSWatcher
  const debounceTimers = new Map(); // workspaceDir -> Timeout
  let closed = false;

  const scheduleWorkspaceScan = (workspaceDir) => {
    if (closed) return;
    const key = path.resolve(workspaceDir);
    const prev = debounceTimers.get(key);
    if (prev) clearTimeout(prev);
    const timer = setTimeout(() => {
      debounceTimers.delete(key);
      if (closed) return;
      void processWorkspaceTasks(key, { ...options, logger: log }, runtime).catch((err) => {
        log(`[grepos watch] scan error (${key}): ${err?.message || err}`);
      });
    }, debounceMs);
    timer.unref?.();
    debounceTimers.set(key, timer);
  };

  const attachWorkspaceWatcher = (workspaceDir) => {
    if (closed) return;
    const absWs = path.resolve(workspaceDir);
    const { mailboxDir } = getMailboxPaths(absWs);
    const mbKey = `mb:${absWs}`;
    const wsKey = `ws:${absWs}`;

    if (fs.existsSync(mailboxDir)) {
      if (watchers.has(wsKey)) {
        try {
          watchers.get(wsKey).close();
        } catch {
          // ignore
        }
        watchers.delete(wsKey);
      }
      if (!watchers.has(mbKey)) {
        try {
          const w = fs.watch(mailboxDir, { persistent: true }, (_eventType, filename) => {
            const name = filename ? String(filename) : "";
            if (!name || name.endsWith(".task.md")) {
              scheduleWorkspaceScan(absWs);
            }
          });
          w.on("error", () => {
            watchers.delete(mbKey);
          });
          watchers.set(mbKey, w);
        } catch {
          // Directory may be transient; next sweep will re-attach
        }
      }
      return;
    }

    // Workspace exists without `.mailbox/` yet -> watch workspace root until `.mailbox/` appears
    if (!watchers.has(wsKey) && fs.existsSync(absWs)) {
      try {
        const w = fs.watch(absWs, { persistent: true }, (_eventType, filename) => {
          const name = filename ? String(filename) : "";
          if (!name || name === ".mailbox") {
            if (fs.existsSync(mailboxDir)) {
              attachWorkspaceWatcher(absWs);
              scheduleWorkspaceScan(absWs);
            }
          }
        });
        w.on("error", () => {
          watchers.delete(wsKey);
        });
        watchers.set(wsKey, w);
      } catch {
        // ignore
      }
    }
  };

  const syncWatchers = () => {
    if (closed) return;
    const currentWorkspaces = discoverWatchWorkspaces(absRoot);
    for (const ws of currentWorkspaces) {
      attachWorkspaceWatcher(ws);
    }
  };

  // Watch root directory for newly created workspaces
  let rootWatcher = null;
  try {
    rootWatcher = fs.watch(absRoot, { persistent: true }, () => {
      syncWatchers();
      for (const ws of discoverWatchWorkspaces(absRoot)) {
        scheduleWorkspaceScan(ws);
      }
    });
    rootWatcher.on("error", () => {
      // keep running on sweep fallback
    });
  } catch {
    // fallback to sweep
  }

  syncWatchers();
  log(`[grepos watch] watching ${absRoot} (${watchers.size} watcher(s) attached)`);

  // Initial startup scan
  const initialScan = await scanAndDispatchOnce(absRoot, { ...options, logger: log }, runtime);

  let sweepTimer = null;
  if (sweepMs > 0) {
    sweepTimer = setInterval(() => {
      if (closed) return;
      syncWatchers();
      void scanAndDispatchOnce(absRoot, { ...options, logger: log }, runtime).catch((err) => {
        log(`[grepos watch] sweep error: ${err?.message || err}`);
      });
    }, sweepMs);
  }

  const close = () => {
    if (closed) return;
    closed = true;
    if (sweepTimer) clearInterval(sweepTimer);
    for (const t of debounceTimers.values()) clearTimeout(t);
    debounceTimers.clear();
    if (rootWatcher) {
      try {
        rootWatcher.close();
      } catch {
        // ignore
      }
    }
    for (const w of watchers.values()) {
      try {
        w.close();
      } catch {
        // ignore
      }
    }
    watchers.clear();
  };

  return {
    rootDir: absRoot,
    initialScan,
    close,
  };
}
