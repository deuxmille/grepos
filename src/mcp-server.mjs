/**
 * Zero-dependency MCP stdio server (`grepos mcp --root <dir>`) & MCP installer
 * (`grepos install-mcp --root <dir>`).
 *
 * - Supports both standard newline-delimited JSON-RPC (`{...}\n`) and
 *   `Content-Length: <bytes>\r\n\r\n` LSP-style framing automatically.
 * - Strictly confines every operation under `--root` (blocks path traversal)
 *   and NEVER reads `.mailbox/archive/`.
 */

import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  ensureMailboxDirs,
  getMailboxPaths,
  listMailboxItems,
  loadMailboxState,
  readMailboxConfig,
} from "./mailbox-core.mjs";
import {
  captureRepoSnapshot,
  evaluateProgressGate,
  normalizeCircuitState,
  recordArchiveProgress,
  recordProgressDispatch,
  resetCircuit,
} from "./progress-gate.mjs";
import { formatBackupTimestamp } from "./sidecar.mjs";
import { inspectWorkspaceStatus, scanStatus } from "./status.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_PROTOCOL_VERSION = "2024-11-05";
const TASK_FILENAME_RE = /^\d{3,}_[A-Za-z0-9._-]+\.task\.md$/;
const REPLY_FILENAME_RE = /^[A-Za-z0-9._-]+\.reply\.md$/;

function readPackageVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));
    return pkg.version || "0.3.0";
  } catch {
    return "0.3.0";
  }
}

/**
 * Strictly resolve a workspace name/path under `rootDir`, preventing traversal
 * outside `rootDir` (including `..`, absolute escapes, or symlink escapes).
 */
export function resolveScopedWorkspace(rootDir, workspaceArg) {
  const absRoot = path.resolve(rootDir);
  const raw = String(workspaceArg || "").trim();
  if (!raw) {
    throw new Error("Missing required parameter: workspace");
  }
  if (path.isAbsolute(raw)) {
    const candidate = path.resolve(raw);
    const rel = path.relative(absRoot, candidate);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      throw new Error(`Workspace path escapes configured root: ${workspaceArg}`);
    }
    return verifyRealpathWithinRoot(absRoot, candidate);
  }
  const candidate = path.resolve(absRoot, raw);
  const rel = path.relative(absRoot, candidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Workspace path escapes configured root: ${workspaceArg}`);
  }
  return verifyRealpathWithinRoot(absRoot, candidate);
}

function verifyRealpathWithinRoot(absRoot, candidate) {
  if (!fs.existsSync(candidate) || !fs.statSync(candidate).isDirectory()) {
    throw new Error(`Workspace directory not found: ${candidate}`);
  }
  const realRoot = fs.realpathSync(absRoot);
  const realCandidate = fs.realpathSync(candidate);
  const rel = path.relative(realRoot, realCandidate);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Workspace symlink escapes configured root: ${candidate}`);
  }
  return realCandidate;
}

function assertBareFilename(name, label) {
  const raw = String(name || "").trim();
  if (!raw || raw !== path.basename(raw) || raw.includes("/") || raw.includes("\\") || raw.includes("..")) {
    throw new Error(`Invalid ${label}: must be a bare filename without path separators`);
  }
  return raw;
}

export const MCP_TOOLS = [
  {
    name: "grepos_status",
    description:
      "Inspect pending .mailbox/*.task.md and *.reply.md items, conversationId, wakeupMode, and ProgressGate circuit state across the configured root or a single workspace. Never scans .mailbox/archive/.",
    inputSchema: {
      type: "object",
      properties: {
        workspace: {
          type: "string",
          description: "Optional workspace folder name relative to --root.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "grepos_read_replies",
    description:
      "Read full text of top-level .mailbox/*.reply.md receipts for a workspace along with current git short HEAD and clean status. Never reads .mailbox/archive/.",
    inputSchema: {
      type: "object",
      properties: {
        workspace: {
          type: "string",
          description: "Workspace folder name relative to --root.",
        },
      },
      required: ["workspace"],
      additionalProperties: false,
    },
  },
  {
    name: "grepos_archive_reply",
    description:
      "Move a verified top-level .mailbox/*.reply.md file into .mailbox/archive/ and record verified archive progress in .mailbox/.state.json.",
    inputSchema: {
      type: "object",
      properties: {
        workspace: {
          type: "string",
          description: "Workspace folder name relative to --root.",
        },
        replyFile: {
          type: "string",
          description: "Bare filename of the top-level reply to archive (e.g. 004_feature.reply.md).",
        },
      },
      required: ["workspace", "replyFile"],
      additionalProperties: false,
    },
  },
  {
    name: "grepos_dispatch_task",
    description:
      "Validate NNN_<slug>.task.md filename, enforce ProgressGate circuit breaker (unless resetCircuit=true), and atomically write a new task to .mailbox/.",
    inputSchema: {
      type: "object",
      properties: {
        workspace: {
          type: "string",
          description: "Workspace folder name relative to --root.",
        },
        taskFile: {
          type: "string",
          description: "Task filename matching NNN_<slug>.task.md (e.g. 005_fix_bug.task.md).",
        },
        content: {
          type: "string",
          description: "Markdown body of the task file.",
        },
        resetCircuit: {
          type: "boolean",
          description: "Optional human-approved reset of an OPEN circuit breaker before dispatching.",
        },
      },
      required: ["workspace", "taskFile", "content"],
      additionalProperties: false,
    },
  },
  {
    name: "grepos_reset_circuit",
    description:
      "Reset a workspace's ProgressGate circuit breaker to CLOSED and clear epochDispatches and task retry counters.",
    inputSchema: {
      type: "object",
      properties: {
        workspace: {
          type: "string",
          description: "Workspace folder name relative to --root.",
        },
      },
      required: ["workspace"],
      additionalProperties: false,
    },
  },
];

function enrichWorkspaceStatus(ws) {
  const state = loadMailboxState(ws.path);
  const config = readMailboxConfig(ws.path);
  const circuit = normalizeCircuitState(state.circuit);
  return {
    name: ws.name,
    mailboxExists: ws.mailboxExists,
    hooksInstalled: ws.hooksInstalled,
    state: ws.state,
    tasks: ws.tasks,
    replies: ws.replies,
    conversationId: config.conversationId || state.conversationId || "",
    wakeupMode: config.wakeupMode,
    circuit: {
      status: circuit.status,
      reason: circuit.reason,
      openedAt: circuit.openedAt,
      epochDispatches: circuit.epochDispatches,
      taskRetries: circuit.taskRetries,
    },
  };
}

/**
 * Execute one MCP tool call strictly scoped to `rootDir`.
 */
export function executeMcpTool(rootDir, toolName, args = {}, options = {}) {
  const absRoot = path.resolve(rootDir);

  if (toolName === "grepos_status") {
    if (args && args.workspace) {
      const wsDir = resolveScopedWorkspace(absRoot, args.workspace);
      const ws = inspectWorkspaceStatus(wsDir);
      return {
        ok: true,
        data: {
          root: absRoot,
          workspaces: [enrichWorkspaceStatus(ws)],
        },
      };
    }
    const report = scanStatus({ root: absRoot });
    return {
      ok: true,
      data: {
        root: absRoot,
        totals: report.totals,
        workspaces: report.workspaces.map(enrichWorkspaceStatus),
      },
    };
  }

  if (toolName === "grepos_read_replies") {
    const wsDir = resolveScopedWorkspace(absRoot, args?.workspace);
    const { mailboxDir } = getMailboxPaths(wsDir);
    const { exists, replies } = listMailboxItems(wsDir);
    const git = captureRepoSnapshot(wsDir);
    const items = [];
    if (exists) {
      for (const file of replies) {
        const full = path.join(mailboxDir, file);
        const content = fs.readFileSync(full, "utf8");
        items.push({
          file,
          lineCount: content ? content.split(/\r?\n/).length : 0,
          content,
        });
      }
    }
    return {
      ok: true,
      data: {
        workspace: path.basename(wsDir),
        git: {
          isGitRepo: git.isGitRepo,
          shortHead: git.shortHead,
          headCommit: git.headCommit,
          clean: git.clean,
        },
        replies: items,
      },
    };
  }

  if (toolName === "grepos_archive_reply") {
    const wsDir = resolveScopedWorkspace(absRoot, args?.workspace);
    const replyFile = assertBareFilename(args?.replyFile, "replyFile");
    if (!REPLY_FILENAME_RE.test(replyFile)) {
      throw new Error(`Invalid replyFile "${replyFile}": must end with .reply.md`);
    }
    const { mailboxDir, archiveDir } = getMailboxPaths(wsDir);
    const srcPath = path.join(mailboxDir, replyFile);
    if (!fs.existsSync(srcPath) || !fs.statSync(srcPath).isFile()) {
      throw new Error(`Top-level reply not found: ${replyFile}`);
    }
    fs.mkdirSync(archiveDir, { recursive: true });
    const dstPath = path.join(archiveDir, replyFile);
    try {
      fs.renameSync(srcPath, dstPath);
    } catch {
      fs.copyFileSync(srcPath, dstPath);
      fs.unlinkSync(srcPath);
    }
    const progress = recordArchiveProgress(wsDir, replyFile, { nowMs: options.nowMs });
    return {
      ok: true,
      data: {
        archived: true,
        workspace: path.basename(wsDir),
        replyFile,
        archivedAt: progress.archivedAt,
        headCommit: progress.headCommit,
      },
    };
  }

  if (toolName === "grepos_dispatch_task") {
    const wsDir = resolveScopedWorkspace(absRoot, args?.workspace);
    const taskFile = assertBareFilename(args?.taskFile, "taskFile");
    if (!TASK_FILENAME_RE.test(taskFile)) {
      throw new Error(`Invalid taskFile "${taskFile}": must match NNN_<slug>.task.md`);
    }
    const content = typeof args?.content === "string" ? args.content : "";
    if (!content.trim()) {
      throw new Error("Missing or empty task content");
    }

    ensureMailboxDirs(wsDir);
    if (args?.resetCircuit === true) {
      resetCircuit(wsDir, { nowMs: options.nowMs });
    }

    const gate = evaluateProgressGate(wsDir, taskFile, {
      notifyFn: options.notifyFn,
      disableNotifications: options.disableNotifications,
      nowMs: options.nowMs,
      minCooldownMs: options.minCooldownMs,
    });

    if (!gate.allowed) {
      return {
        ok: false,
        data: {
          dispatched: false,
          blocked: true,
          workspace: path.basename(wsDir),
          taskFile,
          code: gate.code,
          status: gate.status,
          reason: gate.reason,
        },
      };
    }

    const { mailboxDir } = getMailboxPaths(wsDir);
    const targetPath = path.join(mailboxDir, taskFile);
    const tmpPath = `${targetPath}.${process.pid}.${Date.now()}.tmp`;
    fs.writeFileSync(tmpPath, content, "utf8");
    fs.renameSync(tmpPath, targetPath);

    const sha256 = crypto.createHash("sha256").update(Buffer.from(content, "utf8")).digest("hex");
    const circuit = recordProgressDispatch(wsDir, {
      taskFile,
      snapshot: gate.snapshot,
      nowMs: options.nowMs ?? Date.now(),
      preApprovedSha256: sha256,
    });

    return {
      ok: true,
      data: {
        dispatched: true,
        workspace: path.basename(wsDir),
        taskFile,
        sha256,
        circuitStatus: circuit.status,
        epochDispatches: circuit.epochDispatches,
      },
    };
  }

  if (toolName === "grepos_reset_circuit") {
    const wsDir = resolveScopedWorkspace(absRoot, args?.workspace);
    ensureMailboxDirs(wsDir);
    const circuit = resetCircuit(wsDir, { nowMs: options.nowMs });
    return {
      ok: true,
      data: {
        workspace: path.basename(wsDir),
        circuit: {
          status: circuit.status,
          epochDispatches: circuit.epochDispatches,
          taskRetries: circuit.taskRetries,
        },
      },
    };
  }

  throw new Error(`Unknown tool: ${toolName}`);
}

/**
 * Handle a single JSON-RPC 2.0 MCP message. Returns `null` for notifications.
 */
export function handleMcpRequest(msg, rootDir, options = {}) {
  if (!msg || typeof msg !== "object") {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }

  const hasId = Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== undefined;
  const method = String(msg.method || "");

  if (method === "notifications/initialized" || method.startsWith("notifications/")) {
    return null;
  }

  if (method === "initialize") {
    const clientVer =
      typeof msg.params?.protocolVersion === "string" && msg.params.protocolVersion.trim()
        ? msg.params.protocolVersion.trim()
        : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id: msg.id ?? null,
      result: {
        protocolVersion: clientVer,
        capabilities: { tools: {} },
        serverInfo: {
          name: "grepos",
          version: readPackageVersion(),
        },
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id: msg.id ?? null, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id: msg.id ?? null,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const toolName = String(msg.params?.name || "");
    const toolArgs = msg.params?.arguments && typeof msg.params.arguments === "object" ? msg.params.arguments : {};
    try {
      const outcome = executeMcpTool(rootDir, toolName, toolArgs, options);
      return {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        result: {
          content: [{ type: "text", text: JSON.stringify(outcome.data, null, 2) }],
          isError: !outcome.ok,
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id: msg.id ?? null,
        result: {
          content: [{ type: "text", text: JSON.stringify({ error: err?.message || String(err) }) }],
          isError: true,
        },
      };
    }
  }

  if (!hasId) return null;
  return {
    jsonrpc: "2.0",
    id: msg.id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

/**
 * Framing-aware stdio parser supporting BOTH newline-delimited JSON-RPC (`ndjson`)
 * and `Content-Length: <bytes>\r\n\r\n` LSP-style framing.
 */
export function createMcpFrameParser(onMessage, onError = () => {}) {
  let buffer = Buffer.alloc(0);

  return function push(chunk) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
    buffer = Buffer.concat([buffer, buf]);

    while (buffer.length > 0) {
      let offset = 0;
      while (offset < buffer.length && (buffer[offset] === 0x0d || buffer[offset] === 0x0a)) {
        offset += 1;
      }
      if (offset > 0) buffer = buffer.subarray(offset);
      if (buffer.length === 0) break;

      const headPreview = buffer.subarray(0, Math.min(buffer.length, 32)).toString("latin1");
      if (/^Content-Length\s*:/i.test(headPreview)) {
        let headerEnd = buffer.indexOf("\r\n\r\n");
        let sepLen = 4;
        if (headerEnd === -1) {
          headerEnd = buffer.indexOf("\n\n");
          sepLen = 2;
        }
        if (headerEnd === -1) break;

        const headerText = buffer.subarray(0, headerEnd).toString("latin1");
        const lenMatch = /Content-Length\s*:\s*(\d+)/i.exec(headerText);
        if (!lenMatch) {
          onError(new Error("Malformed Content-Length header"));
          buffer = buffer.subarray(headerEnd + sepLen);
          continue;
        }
        const byteLen = Number.parseInt(lenMatch[1], 10);
        const bodyStart = headerEnd + sepLen;
        if (buffer.length < bodyStart + byteLen) break;

        const bodyText = buffer.subarray(bodyStart, bodyStart + byteLen).toString("utf8");
        buffer = buffer.subarray(bodyStart + byteLen);
        try {
          onMessage(JSON.parse(bodyText), "content-length");
        } catch (err) {
          onError(err);
        }
        continue;
      }

      const nlIdx = buffer.indexOf(0x0a);
      if (nlIdx === -1) break;
      const lineText = buffer.subarray(0, nlIdx).toString("utf8").trim();
      buffer = buffer.subarray(nlIdx + 1);
      if (!lineText) continue;
      try {
        onMessage(JSON.parse(lineText), "ndjson");
      } catch (err) {
        onError(err);
      }
    }
  };
}

export function formatMcpResponse(responseObj, framing = "ndjson") {
  const json = JSON.stringify(responseObj);
  if (framing === "content-length") {
    return `Content-Length: ${Buffer.byteLength(json, "utf8")}\r\n\r\n${json}`;
  }
  return `${json}\n`;
}

/**
 * Run the stdio MCP server loop on `process.stdin` / `process.stdout`.
 */
export function startMcpStdioServer(rootDir, options = {}) {
  const absRoot = path.resolve(rootDir || process.cwd());
  if (!fs.existsSync(absRoot) || !fs.statSync(absRoot).isDirectory()) {
    throw new Error(`MCP root directory does not exist: ${absRoot}`);
  }

  const input = options.input || process.stdin;
  const output = options.output || process.stdout;
  const errOut = options.errOut || process.stderr;

  const parse = createMcpFrameParser(
    (msg, framing) => {
      const response = handleMcpRequest(msg, absRoot, options);
      if (response) {
        output.write(formatMcpResponse(response, framing));
      }
    },
    (err) => {
      errOut.write(`[grepos mcp] parse error: ${err?.message || err}\n`);
    },
  );

  input.on("data", (chunk) => parse(chunk));
  input.on("error", (err) => {
    errOut.write(`[grepos mcp] stdin error: ${err?.message || err}\n`);
  });
  input.resume();
  return { rootDir: absRoot };
}

/**
 * Discover host MCP config files under `~/.gemini/` (Gemini CLI + Antigravity Global/App/IDE)
 * and safely back up + merge `mcpServers.grepos`.
 */
export function installMcpConfigs(options = {}) {
  const rootDir = path.resolve(options.root || process.cwd());
  if (!fs.existsSync(rootDir) || !fs.statSync(rootDir).isDirectory()) {
    throw new Error(`Target root directory does not exist: ${rootDir}`);
  }

  const geminiDir = path.resolve(
    options.geminiDir || process.env.GEMINI_HOME || path.join(os.homedir(), ".gemini"),
  );
  const greposBin = path.resolve(options.greposBinPath || path.resolve(__dirname, "../bin/grepos.mjs"));
  const nodeBin = options.nodePath || process.execPath;

  const serverEntry = {
    command: nodeBin,
    args: [greposBin, "mcp", "--root", rootDir],
  };

  let targetPaths;
  if (Array.isArray(options.targets) && options.targets.length > 0) {
    targetPaths = options.targets.map((p) => path.resolve(p));
  } else {
    targetPaths = [];
    const globalConfigDir = path.join(geminiDir, "config");
    if (fs.existsSync(globalConfigDir)) {
      targetPaths.push(path.join(globalConfigDir, "mcp_config.json"));
    }
    const geminiCliSettings = path.join(geminiDir, "settings.json");
    if (fs.existsSync(geminiCliSettings)) {
      targetPaths.push(geminiCliSettings);
    }
    const agyAppDir = path.join(geminiDir, "antigravity");
    if (fs.existsSync(agyAppDir)) {
      targetPaths.push(path.join(agyAppDir, "mcp_config.json"));
    }
    const agyIdeMcp = path.join(geminiDir, "antigravity-ide", "mcp_config.json");
    if (fs.existsSync(agyIdeMcp)) {
      targetPaths.push(agyIdeMcp);
    }
  }

  const stamp = formatBackupTimestamp(options.now || new Date());
  const updated = [];

  for (const cfgPath of targetPaths) {
    let existing = {};
    let backupPath = "";
    let action = "created";

    if (fs.existsSync(cfgPath)) {
      action = "updated";
      backupPath = `${cfgPath}.bak.${stamp}`;
      fs.copyFileSync(cfgPath, backupPath);

      const raw = fs.readFileSync(cfgPath, "utf8").trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new Error(`Existing MCP config is not a JSON object: ${cfgPath}`);
        }
        existing = parsed;
      }
    } else {
      fs.mkdirSync(path.dirname(cfgPath), { recursive: true });
    }

    const existingServers =
      existing.mcpServers && typeof existing.mcpServers === "object" && !Array.isArray(existing.mcpServers)
        ? existing.mcpServers
        : {};

    const merged = {
      ...existing,
      mcpServers: {
        ...existingServers,
        grepos: serverEntry,
      },
    };

    const tmpPath = `${cfgPath}.${process.pid}.${Date.now()}.tmp`;
    try {
      fs.writeFileSync(tmpPath, `${JSON.stringify(merged, null, 2)}\n`, "utf8");
      fs.renameSync(tmpPath, cfgPath);
    } catch {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore
      }
      fs.writeFileSync(cfgPath, `${JSON.stringify(merged, null, 2)}\n`, "utf8");
    }

    updated.push({ path: cfgPath, backupPath, action });
  }

  return {
    rootDir,
    geminiDir,
    serverEntry,
    updated,
  };
}
