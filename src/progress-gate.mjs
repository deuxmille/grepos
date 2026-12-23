/**
 * ProgressGate — deterministic forward-progress circuit breaker for `.mailbox/`.
 *
 * Persists `circuit` state inside `.mailbox/.state.json` and prevents infinite
 * retries, stagnant no-progress loops, A<->B state oscillations, and runaway
 * automated dispatch epochs.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  dispatchNotification,
  getMailboxPaths,
  listMailboxItems,
  loadMailboxState,
  readMailboxConfig,
  sanitizeBadge,
  saveMailboxState,
} from "./mailbox-core.mjs";

const MAX_HISTORY_ENTRIES = 10;
const BLOCKED_STATUS_RE = /Status\s*:\s*(?:BLOCKED|NEEDS_HUMAN)\b/i;

export function defaultCircuitState() {
  return {
    status: "CLOSED",
    reason: "",
    openedAt: "",
    epochDispatches: 0,
    lastDispatchAtMs: 0,
    taskRetries: {},
    history: [],
    resetAtMs: 0,
    notifiedOpenedAt: "",
    preApprovedTasks: {},
  };
}

export function normalizeCircuitState(raw) {
  const base = defaultCircuitState();
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return base;
  const status = String(raw.status || "CLOSED").toUpperCase() === "OPEN" ? "OPEN" : "CLOSED";
  const taskRetries =
    raw.taskRetries && typeof raw.taskRetries === "object" && !Array.isArray(raw.taskRetries)
      ? { ...raw.taskRetries }
      : {};
  const history = Array.isArray(raw.history) ? raw.history.slice(-MAX_HISTORY_ENTRIES) : [];
  const preApprovedTasks =
    raw.preApprovedTasks &&
    typeof raw.preApprovedTasks === "object" &&
    !Array.isArray(raw.preApprovedTasks)
      ? { ...raw.preApprovedTasks }
      : {};
  return {
    ...base,
    status,
    reason: typeof raw.reason === "string" ? raw.reason : "",
    openedAt: typeof raw.openedAt === "string" ? raw.openedAt : "",
    epochDispatches: Number.isFinite(Number(raw.epochDispatches))
      ? Math.max(0, Math.trunc(Number(raw.epochDispatches)))
      : 0,
    lastDispatchAtMs: Number.isFinite(Number(raw.lastDispatchAtMs))
      ? Math.max(0, Math.trunc(Number(raw.lastDispatchAtMs)))
      : 0,
    taskRetries,
    history,
    resetAtMs: Number.isFinite(Number(raw.resetAtMs))
      ? Math.max(0, Math.trunc(Number(raw.resetAtMs)))
      : 0,
    notifiedOpenedAt: typeof raw.notifiedOpenedAt === "string" ? raw.notifiedOpenedAt : "",
    preApprovedTasks,
  };
}

/**
 * Extract leading numeric task prefix (e.g. "004" from "004_foo.task.md").
 */
export function extractTaskPrefix(taskFileName) {
  const base = path.basename(String(taskFileName || "").trim());
  const m = /^(\d{1,6})_/.exec(base);
  return m ? m[1] : "";
}

/**
 * Capture deterministic Git repository snapshot `(headCommit, workingTreeHash)`.
 * Gracefully returns empty strings when the directory is not a Git repository.
 */
export function captureRepoSnapshot(workspaceDir) {
  const cwd = path.resolve(workspaceDir || process.cwd());
  const empty = {
    isGitRepo: false,
    headCommit: "",
    shortHead: "",
    workingTreeHash: "",
    clean: true,
  };
  if (!fs.existsSync(cwd)) return empty;

  const inside = spawnSync("git", ["rev-parse", "--is-inside-work-tree"], {
    cwd,
    encoding: "utf8",
    timeout: 3000,
    windowsHide: true,
  });
  if (inside.status !== 0 || String(inside.stdout || "").trim() !== "true") {
    return empty;
  }

  const headRes = spawnSync("git", ["rev-parse", "HEAD"], {
    cwd,
    encoding: "utf8",
    timeout: 3000,
    windowsHide: true,
  });
  const headCommit = headRes.status === 0 ? String(headRes.stdout || "").trim() : "";

  const shortRes = spawnSync("git", ["rev-parse", "--short", "HEAD"], {
    cwd,
    encoding: "utf8",
    timeout: 3000,
    windowsHide: true,
  });
  const shortHead = shortRes.status === 0 ? String(shortRes.stdout || "").trim() : headCommit.slice(0, 7);

  const statusRes = spawnSync("git", ["status", "--porcelain"], {
    cwd,
    encoding: "utf8",
    timeout: 3000,
    windowsHide: true,
  });
  const porcelain = statusRes.status === 0 ? String(statusRes.stdout || "") : "";
  const workingTreeHash = crypto.createHash("sha256").update(porcelain, "utf8").digest("hex");

  return {
    isGitRepo: true,
    headCommit,
    shortHead,
    workingTreeHash,
    clean: porcelain.trim().length === 0,
  };
}

/**
 * Check whether any top-level `.mailbox/*.reply.md` (modified after last reset)
 * contains `Status: BLOCKED` or `Status: NEEDS_HUMAN`. Never scans `.mailbox/archive/`.
 */
export function findBlockedReply(workspaceDir, resetAtMs = 0) {
  const { mailboxDir } = getMailboxPaths(workspaceDir);
  const { exists, replies } = listMailboxItems(workspaceDir);
  if (!exists || replies.length === 0) return null;

  const sortedByMtime = [];
  for (const file of replies) {
    const full = path.join(mailboxDir, file);
    try {
      const st = fs.statSync(full);
      sortedByMtime.push({ file, full, mtimeMs: st.mtimeMs });
    } catch {
      // skip
    }
  }
  sortedByMtime.sort((a, b) => b.mtimeMs - a.mtimeMs);

  for (const item of sortedByMtime) {
    if (resetAtMs > 0 && item.mtimeMs <= resetAtMs) continue;
    try {
      const text = fs.readFileSync(item.full, "utf8");
      const m = BLOCKED_STATUS_RE.exec(text);
      if (m) {
        return { file: item.file, match: m[0], mtimeMs: item.mtimeMs };
      }
    } catch {
      // skip unreadable file
    }
  }
  return null;
}

function notifyCircuitOpenOnce(workspaceDir, circuit, badge, taskFile, options = {}) {
  if (!circuit.openedAt || circuit.notifiedOpenedAt === circuit.openedAt) return false;
  const notifyFn =
    options.disableNotifications || process.env.GREPOS_NO_NOTIFY === "1"
      ? null
      : typeof options.notifyFn === "function"
        ? options.notifyFn
        : dispatchNotification;

  circuit.notifiedOpenedAt = circuit.openedAt;
  if (!notifyFn) return false;

  const cleanBadge = sanitizeBadge(badge, workspaceDir);
  try {
    notifyFn({
      badge: cleanBadge,
      file: taskFile || "circuit",
      command: `grepos circuit --reset --dir "${path.resolve(workspaceDir)}"`,
      title: `[${cleanBadge}] CIRCUIT_OPEN: ${circuit.reason}`,
      body: `已熔断暂停自动派单。人工核查后运行 grepos circuit --reset 恢复。`,
    });
    return true;
  } catch {
    return false;
  }
}

export function getCircuitStatus(workspaceDir) {
  const state = loadMailboxState(workspaceDir);
  const config = readMailboxConfig(workspaceDir);
  const circuit = normalizeCircuitState(state.circuit);
  return {
    workspaceDir: path.resolve(workspaceDir),
    name: path.basename(path.resolve(workspaceDir)),
    circuit,
    thresholds: {
      maxTaskRetries: config.maxTaskRetries,
      maxAutoRounds: config.maxAutoRounds,
      minCooldownMs: config.minCooldownMs,
    },
  };
}

export function resetCircuit(workspaceDir, options = {}) {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const state = loadMailboxState(workspaceDir);
  const next = defaultCircuitState();
  next.resetAtMs = nowMs;
  state.circuit = next;
  saveMailboxState(workspaceDir, state);
  return next;
}

/**
 * Open the circuit breaker immediately (e.g., when a BLOCKED reply arrives) and
 * persist into `.mailbox/.state.json`.
 */
export function openCircuit(workspaceDir, reason, options = {}) {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const state = loadMailboxState(workspaceDir);
  const circuit = normalizeCircuitState(state.circuit);
  if (circuit.status !== "OPEN") {
    circuit.status = "OPEN";
    circuit.reason = String(reason || "Circuit breaker opened");
    circuit.openedAt = new Date(nowMs).toISOString();
    circuit.notifiedOpenedAt = "";
  }
  const config = readMailboxConfig(workspaceDir);
  const badge = sanitizeBadge(options.badge || config.badge, workspaceDir);
  notifyCircuitOpenOnce(workspaceDir, circuit, badge, options.taskFile || "", options);
  state.circuit = circuit;
  saveMailboxState(workspaceDir, state);
  return circuit;
}

/**
 * Evaluate all ProgressGate rules before dispatching a task.
 * Flips `circuit.status = "OPEN"` and notifies once on hard-block triggers.
 */
export function evaluateProgressGate(workspaceDir, taskFile, options = {}) {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const state = loadMailboxState(workspaceDir);
  const config = readMailboxConfig(workspaceDir);
  const circuit = normalizeCircuitState(state.circuit);
  const badge = sanitizeBadge(options.badge || config.badge, workspaceDir);
  const prefix = extractTaskPrefix(taskFile);
  const snapshot = options.snapshot || captureRepoSnapshot(workspaceDir);

  const trip = (code, reason) => {
    circuit.status = "OPEN";
    circuit.reason = reason;
    if (!circuit.openedAt) circuit.openedAt = new Date(nowMs).toISOString();
    notifyCircuitOpenOnce(workspaceDir, circuit, badge, taskFile, options);
    state.circuit = circuit;
    saveMailboxState(workspaceDir, state);
    return {
      allowed: false,
      status: "OPEN",
      code,
      reason,
      circuit,
      snapshot,
      prefix,
    };
  };

  // Already open -> keep blocked without re-spamming Toast
  if (circuit.status === "OPEN") {
    notifyCircuitOpenOnce(workspaceDir, circuit, badge, taskFile, options);
    state.circuit = circuit;
    saveMailboxState(workspaceDir, state);
    return {
      allowed: false,
      status: "OPEN",
      code: "CIRCUIT_ALREADY_OPEN",
      reason: circuit.reason || "Circuit breaker is OPEN",
      circuit,
      snapshot,
      prefix,
    };
  }

  // 1. Blocked / Needs-Human reply check
  if (typeof options.replyText === "string" && BLOCKED_STATUS_RE.test(options.replyText)) {
    return trip("BLOCKED_REPLY", `Latest reply signaled ${BLOCKED_STATUS_RE.exec(options.replyText)[0]}`);
  }
  const blockedReply = findBlockedReply(workspaceDir, circuit.resetAtMs);
  if (blockedReply) {
    return trip("BLOCKED_REPLY", `Reply ${blockedReply.file} reported ${blockedReply.match}`);
  }

  // 2. Max consecutive automated dispatches in current epoch
  const maxAutoRounds = Number.isFinite(options.maxAutoRounds)
    ? options.maxAutoRounds
    : config.maxAutoRounds;
  if (circuit.epochDispatches >= maxAutoRounds) {
    return trip(
      "MAX_AUTO_ROUNDS",
      `Reached maxAutoRounds (${circuit.epochDispatches}/${maxAutoRounds}) without human reset`,
    );
  }

  // 3. Same numeric task prefix retry limit
  const maxTaskRetries = Number.isFinite(options.maxTaskRetries)
    ? options.maxTaskRetries
    : config.maxTaskRetries;
  const prevRetries = prefix ? Number(circuit.taskRetries[prefix] || 0) : 0;
  if (prefix && prevRetries >= maxTaskRetries) {
    return trip(
      "MAX_TASK_RETRIES",
      `Task prefix ${prefix}_ exceeded maxTaskRetries (${prevRetries + 1} > ${maxTaskRetries})`,
    );
  }

  // 4. No-progress / A<->B oscillation check on git snapshot
  if (prefix && prevRetries > 0 && snapshot.isGitRepo && (snapshot.headCommit || snapshot.workingTreeHash)) {
    const samePrefixHistory = circuit.history.filter(
      (h) => h && h.prefix === prefix && (h.headCommit || h.workingTreeHash),
    );
    if (samePrefixHistory.length > 0) {
      const lastEntry = samePrefixHistory[samePrefixHistory.length - 1];
      if (
        lastEntry.headCommit === snapshot.headCommit &&
        lastEntry.workingTreeHash === snapshot.workingTreeHash
      ) {
        return trip(
          "NO_PROGRESS",
          `No forward progress for task prefix ${prefix}_ (unchanged snapshot ${snapshot.shortHead || "HEAD"})`,
        );
      }
      const earlierMatch = samePrefixHistory
        .slice(0, -1)
        .find(
          (h) => h.headCommit === snapshot.headCommit && h.workingTreeHash === snapshot.workingTreeHash,
        );
      if (earlierMatch) {
        return trip(
          "OSCILLATION",
          `A<->B state oscillation detected for task prefix ${prefix}_ (reverted to snapshot ${snapshot.shortHead || "HEAD"})`,
        );
      }
    }
  }

  // 5. Minimum cooldown throttle (non-tripping)
  const minCooldownMs = Number.isFinite(options.minCooldownMs)
    ? options.minCooldownMs
    : config.minCooldownMs;
  if (minCooldownMs > 0 && circuit.lastDispatchAtMs > 0) {
    const elapsed = nowMs - circuit.lastDispatchAtMs;
    if (elapsed < minCooldownMs) {
      return {
        allowed: false,
        status: "CLOSED",
        code: "COOLDOWN",
        retryAfterMs: minCooldownMs - elapsed,
        reason: `Dispatch cooldown active (${minCooldownMs - elapsed}ms remaining)`,
        circuit,
        snapshot,
        prefix,
      };
    }
  }

  return {
    allowed: true,
    status: "CLOSED",
    code: "ALLOWED",
    reason: "",
    circuit,
    snapshot,
    prefix,
  };
}

/**
 * Record an approved dispatch in `.mailbox/.state.json` (history capped at 10).
 */
export function recordProgressDispatch(
  workspaceDir,
  { taskFile, snapshot, nowMs = Date.now(), preApprovedSha256 = "" },
) {
  const state = loadMailboxState(workspaceDir);
  const circuit = normalizeCircuitState(state.circuit);
  const prefix = extractTaskPrefix(taskFile);
  const snap = snapshot || captureRepoSnapshot(workspaceDir);

  circuit.epochDispatches += 1;
  circuit.lastDispatchAtMs = nowMs;
  if (prefix) {
    circuit.taskRetries[prefix] = Number(circuit.taskRetries[prefix] || 0) + 1;
  }
  circuit.history.push({
    prefix,
    taskFile: path.basename(String(taskFile || "")),
    headCommit: snap.headCommit || "",
    workingTreeHash: snap.workingTreeHash || "",
    dispatchedAtMs: nowMs,
  });
  if (circuit.history.length > MAX_HISTORY_ENTRIES) {
    circuit.history = circuit.history.slice(-MAX_HISTORY_ENTRIES);
  }
  if (preApprovedSha256) {
    circuit.preApprovedTasks[path.basename(String(taskFile || ""))] = {
      sha256: preApprovedSha256,
      approvedAtMs: nowMs,
    };
  }

  state.circuit = circuit;
  saveMailboxState(workspaceDir, state);
  return circuit;
}

/**
 * Consume an MCP pre-approval token if the exact file SHA-256 was already
 * validated and recorded by `grepos_dispatch_task`.
 */
export function consumePreApprovedTask(workspaceDir, taskFile, sha256) {
  const base = path.basename(String(taskFile || ""));
  const state = loadMailboxState(workspaceDir);
  const circuit = normalizeCircuitState(state.circuit);
  if (circuit.status === "OPEN") {
    return { preApproved: false, circuitOpen: true, circuit };
  }
  const entry = circuit.preApprovedTasks[base];
  if (entry && entry.sha256 === sha256) {
    delete circuit.preApprovedTasks[base];
    state.circuit = circuit;
    saveMailboxState(workspaceDir, state);
    return { preApproved: true, circuitOpen: false, circuit };
  }
  return { preApproved: false, circuitOpen: false, circuit };
}

/**
 * Record verified archive progress in `.mailbox/.state.json` when a reply is archived.
 */
export function recordArchiveProgress(workspaceDir, replyFile, options = {}) {
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const snap = options.snapshot || captureRepoSnapshot(workspaceDir);
  const state = loadMailboxState(workspaceDir);
  const circuit = normalizeCircuitState(state.circuit);
  state.lastArchivedReply = {
    file: path.basename(String(replyFile || "")),
    archivedAt: new Date(nowMs).toISOString(),
    headCommit: snap.headCommit || "",
    workingTreeHash: snap.workingTreeHash || "",
  };
  state.circuit = circuit;
  saveMailboxState(workspaceDir, state);
  return state.lastArchivedReply;
}
