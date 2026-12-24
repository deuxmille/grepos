/**
 * Antigravity native `.agents/hooks.json` runtime entrypoint.
 *
 * Strictly adheres to Antigravity's camelCase protojson I/O contract:
 * - SessionStart -> {} or { injectSteps: [{ systemMessage: { systemMessage } }] }
 * - PreToolUse   -> { decision: "allow" } or { decision: "deny", reason: "..." } (exit 0)
 * - PostToolUse  -> {}
 * - Stop         -> { decision: "" }
 */

import path from "node:path";
import { fileURLToPath } from "node:url";
import { evaluateToolCall } from "./safety-guard.mjs";
import {
  buildGmailReminderInstruction,
  buildNoBareStopInstruction,
  claimGmailReminderOnce,
  DEFAULT_MAX_STOP_REPLY_REMINDERS,
  findUnemailedReplies,
  findUnrepliedTasks,
  handleReplies,
  listMailboxItems,
  NO_BARE_STOP_RULE,
  pruneArchived,
  readMailboxConfig,
  recordConversationId,
  recordStopReplyReminder,
  sanitizeBadge,
} from "./mailbox-core.mjs";

const MAX_STDIN_BYTES = 512 * 1024;

function normalizeEventName(raw) {
  const key = String(raw || "")
    .trim()
    .toLowerCase()
    .replace(/[_-]/g, "");
  if (key === "sessionstart") return "SessionStart";
  if (key === "pretooluse") return "PreToolUse";
  if (key === "posttooluse") return "PostToolUse";
  if (key === "stop") return "Stop";
  return "";
}

function firstNonEmptyPath(list) {
  if (!Array.isArray(list)) return "";
  for (const item of list) {
    if (typeof item === "string" && item.trim()) return item.trim();
  }
  return "";
}

function resolveWorkspaceDir(payload, explicitDir) {
  if (explicitDir && String(explicitDir).trim()) {
    return path.resolve(String(explicitDir).trim());
  }
  const fromPayload =
    (typeof payload?.cwd === "string" && payload.cwd.trim()) ||
    firstNonEmptyPath(payload?.workspacePaths) ||
    firstNonEmptyPath(payload?.workspace_paths);
  if (fromPayload) return path.resolve(fromPayload);

  // Antigravity executes hooks with CWD set to `.agents/` containing `hooks.json`
  const cwd = process.cwd();
  const base = path.basename(cwd).toLowerCase();
  if (base === ".agents" || base === ".agent" || base === "_agents" || base === "_agent") {
    return path.dirname(cwd);
  }
  return cwd;
}

function extractConversationId(payload) {
  const candidates = [
    payload?.conversationId,
    payload?.sessionId,
    payload?.conversation_id,
    payload?.session_id,
    process.env.ANTIGRAVITY_CONVERSATION_ID,
  ];
  for (const item of candidates) {
    if (typeof item === "string" && item.trim()) return item.trim();
  }
  return "";
}

/**
 * Pure-ish event dispatcher for Antigravity lifecycle hooks.
 * Exported for deterministic unit testing without spawning subprocesses.
 */
export function processHookEvent(eventArg, payload = {}, options = {}) {
  const eventName = normalizeEventName(eventArg || payload?.hookEventName);
  const workspaceDir = resolveWorkspaceDir(payload, options.dir);
  const badge = sanitizeBadge(options.badge, workspaceDir);
  const conversationId = extractConversationId(payload);

  if (conversationId) {
    recordConversationId(workspaceDir, conversationId);
  }

  if (eventName === "SessionStart") {
    const { pruned } = pruneArchived(workspaceDir);
    const { exists, tasks, replies } = listMailboxItems(workspaceDir);
    if (!exists || (tasks.length === 0 && replies.length === 0 && pruned.length === 0)) {
      return {};
    }

    const lines = [`[grepos:${badge}] Mailbox startup check:`];
    if (pruned.length > 0) {
      lines.push(`- Pruned archived leftovers from .mailbox/: ${pruned.join(", ")}`);
    }
    if (tasks.length > 0) {
      lines.push(`- Pending tasks in .mailbox/: ${tasks.join(", ")}`);
      lines.push(
        "- Protocol: read ONLY the assigned .task.md, write <=30-line .reply.md, archive the task, and never scan .mailbox/archive/.",
      );
      lines.push(`- ${NO_BARE_STOP_RULE}`);
    }
    if (replies.length > 0) {
      lines.push(`- Unarchived replies awaiting review: ${replies.join(", ")}`);
    }

    return {
      injectSteps: [
        {
          systemMessage: {
            systemMessage: lines.join("\n"),
          },
        },
      ],
    };
  }

  if (eventName === "PreToolUse") {
    const tc = payload?.toolCall || {};
    const toolName = tc.name || payload?.tool_name || "";
    const args = tc.args ?? payload?.tool_input ?? {};
    const verdict = evaluateToolCall(toolName, args);
    if (!verdict.allowed) {
      return {
        decision: "deny",
        reason: `[grepos safety-guard:${verdict.rule}] ${verdict.reason}`,
      };
    }
    return { decision: "allow" };
  }

  if (eventName === "PostToolUse") {
    handleReplies(workspaceDir, {
      badge,
      notifyFn: options.notifyFn,
      disableNotifications: options.disableNotifications,
    });
    return {};
  }

  if (eventName === "Stop") {
    const cfg = readMailboxConfig(workspaceDir);
    const effectiveBadge = sanitizeBadge(cfg.badge || badge, workspaceDir);
    const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
    handleReplies(workspaceDir, {
      badge: effectiveBadge,
      notifyFn: options.notifyFn,
      disableNotifications: options.disableNotifications,
    });

    const termReason = String(payload?.terminationReason || "").trim().toUpperCase();
    const normalCompletion = !termReason || termReason === "NO_TOOL_CALL" || termReason === "TERMINAL_STEP_TYPE";
    if (!normalCompletion) {
      return { decision: "" };
    }

    // 1. Anti-bare-stop guard: block bare stop when top-level `<stem>.task.md` still lacks `<stem>.reply.md`.
    // Bounded per `<taskFile>:<sha256>` (default cap: 2 reminders) so deadlocks always release safely to Sidecar.
    const maxStopReminders = Number.isFinite(options.maxStopReplyReminders)
      ? Math.max(0, Math.trunc(options.maxStopReplyReminders))
      : Number.isFinite(cfg.maxStopReplyReminders)
        ? cfg.maxStopReplyReminders
        : DEFAULT_MAX_STOP_REPLY_REMINDERS;

    const unrepliedTasks = findUnrepliedTasks(workspaceDir);
    if (unrepliedTasks.length > 0 && maxStopReminders > 0) {
      const stopInstructions = [];
      for (const task of unrepliedTasks) {
        if (task.count < maxStopReminders) {
          const updated = recordStopReplyReminder(workspaceDir, {
            taskFile: task.file,
            sha256: task.sha256,
            maxReminders: maxStopReminders,
            exhaust: false,
            nowMs,
          });
          stopInstructions.push(
            buildNoBareStopInstruction({
              taskFile: task.file,
              replyFile: task.replyFile,
              badge: effectiveBadge,
              attempt: updated.count,
              maxAttempts: maxStopReminders,
              gmailFallback: cfg.gmailFallback === true,
            }),
          );
        } else {
          // Cap reached -> mark exhausted in `.state.json` for Sidecar stall-alert takeover and release safely
          recordStopReplyReminder(workspaceDir, {
            taskFile: task.file,
            sha256: task.sha256,
            maxReminders: maxStopReminders,
            exhaust: true,
            nowMs,
          });
        }
      }

      if (stopInstructions.length > 0) {
        return {
          decision: "continue",
          reason: stopInstructions.join("\n"),
        };
      }
      return { decision: "" };
    }

    // 2. Opt-in native Gmail one-shot gatekeeper (only when `.mailbox/config.json` sets `"gmailFallback": true`)
    if (payload?.continuationActive === true || cfg.gmailFallback !== true) {
      return { decision: "" };
    }

    const unemailed = findUnemailedReplies(workspaceDir, {
      badge: effectiveBadge,
      minAgeMs: 0,
      nowMs,
    });
    if (unemailed.length === 0) {
      return { decision: "" };
    }

    // One-shot anti-loop lock: persist SHA-256 BEFORE returning decision: "continue"
    const instructions = [];
    for (const item of unemailed) {
      claimGmailReminderOnce(workspaceDir, item.file, item.sha256);
      instructions.push(buildGmailReminderInstruction({ replyFile: item.file, subject: item.subject }));
    }

    return {
      decision: "continue",
      reason: instructions.join("\n"),
    };
  }

  return {};
}

function endsWithCloseBrace(buf) {
  for (let i = buf.length - 1; i >= 0; i -= 1) {
    const b = buf[i];
    if (b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d) continue;
    return b === 0x7d; // '}'
  }
  return false;
}

/**
 * Read JSON payload from stdin, resolving immediately when a complete JSON object
 * is received so hooks never stall if the host keeps stdin open without EOF.
 */
function readStdinJson(timeoutMs = 800) {
  return new Promise((resolve) => {
    if (process.stdin.isTTY) {
      resolve({});
      return;
    }

    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const tryParse = () => {
      const text = Buffer.concat(chunks).toString("utf8").trim();
      if (!text) return { ok: false, value: {} };
      try {
        const parsed = JSON.parse(text);
        return { ok: true, value: parsed && typeof parsed === "object" ? parsed : {} };
      } catch {
        return { ok: false, value: {} };
      }
    };

    const finish = (parsedValue) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      process.stdin.off("data", onData);
      process.stdin.off("end", onEnd);
      process.stdin.off("close", onEnd);
      process.stdin.off("error", onEnd);
      process.stdin.pause();
      if (typeof process.stdin.unref === "function") process.stdin.unref();
      if (parsedValue !== undefined) {
        resolve(parsedValue);
        return;
      }
      resolve(tryParse().value);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
      const remaining = MAX_STDIN_BYTES - totalBytes;
      if (remaining <= 0) {
        finish();
        return;
      }
      if (buf.length > remaining) {
        chunks.push(buf.subarray(0, remaining));
        totalBytes += remaining;
        finish();
        return;
      }
      chunks.push(buf);
      totalBytes += buf.length;
      if (endsWithCloseBrace(buf)) {
        const parsed = tryParse();
        if (parsed.ok) finish(parsed.value);
      }
    };

    const onEnd = () => finish();

    const timer = setTimeout(() => finish(), timeoutMs);
    timer.unref();

    process.stdin.on("data", onData);
    process.stdin.on("end", onEnd);
    process.stdin.on("close", onEnd);
    process.stdin.on("error", onEnd);
    process.stdin.resume();
  });
}

function parseHookArgs(argv) {
  let event = "";
  let badge = "";
  let dir = "";

  for (let i = 0; i < argv.length; i += 1) {
    const tok = argv[i];
    if (tok === "--") continue;
    if (tok === "--badge" && i + 1 < argv.length) {
      badge = argv[i + 1];
      i += 1;
      continue;
    }
    if (tok.startsWith("--badge=")) {
      badge = tok.slice("--badge=".length);
      continue;
    }
    if (tok === "--dir" && i + 1 < argv.length) {
      dir = argv[i + 1];
      i += 1;
      continue;
    }
    if (tok.startsWith("--dir=")) {
      dir = tok.slice("--dir=".length);
      continue;
    }
    if (!event && !tok.startsWith("-")) {
      event = tok;
    }
  }

  return { event, badge, dir };
}

function writeJsonAndExit(obj) {
  let exited = false;
  const done = () => {
    if (exited) return;
    exited = true;
    process.exit(0);
  };
  const failsafe = setTimeout(done, 150);
  failsafe.unref();
  process.stdout.on("error", done);
  try {
    process.stdout.write(`${JSON.stringify(obj)}\n`, done);
  } catch {
    done();
  }
}

export async function runHookCli(argv = process.argv.slice(2)) {
  const { event, badge, dir } = parseHookArgs(argv);
  const eventName = normalizeEventName(event);
  try {
    const payload = await readStdinJson();
    const response = processHookEvent(eventName || payload?.hookEventName, payload, { badge, dir });
    writeJsonAndExit(response);
  } catch {
    if (eventName === "Stop") {
      writeJsonAndExit({ decision: "" });
    } else if (eventName === "PreToolUse") {
      writeJsonAndExit({ decision: "allow" });
    } else {
      writeJsonAndExit({});
    }
  }
}

const isDirectEntry =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  void runHookCli(process.argv.slice(2));
}
