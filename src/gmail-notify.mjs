/**
 * Proxy-aware zero-dependency Gmail `[GREPOS-REPLY]` fallback sender.
 *
 * - Supports SMTP over TLS (`smtp.gmail.com:465`) using `node:net` + `node:tls`
 *   with automatic HTTP `CONNECT` proxy tunneling (config.proxyUrl -> HTTPS_PROXY /
 *   HTTP_PROXY -> read-only Windows Internet Settings registry).
 * - Supports optional `sendCommand` external mailer hook.
 * - Reads credentials ONLY from user-profile `%USERPROFILE%\.gemini\config\grepos-gmail.json`
 *   (or optional `appPasswordFile` / `GREPOS_GMAIL_*` environment variables).
 */

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import tls from "node:tls";
import { spawn, spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const DEFAULT_SMTP_HOST = "smtp.gmail.com";
const DEFAULT_SMTP_PORT = 465;
const MAX_EMAIL_BODY_LINES = 30;
const DEFAULT_TIMEOUT_MS = 15000;

export function resolveGmailConfigPath(options = {}) {
  if (options.configPath && String(options.configPath).trim()) {
    return path.resolve(String(options.configPath).trim());
  }
  const geminiHome = options.geminiDir || process.env.GEMINI_HOME || path.join(os.homedir(), ".gemini");
  return path.join(path.resolve(geminiHome), "config", "grepos-gmail.json");
}

function parseBoolEnv(raw) {
  if (raw === undefined || raw === null || raw === "") return undefined;
  const low = String(raw).trim().toLowerCase();
  if (low === "1" || low === "true" || low === "yes") return true;
  if (low === "0" || low === "false" || low === "no") return false;
  return undefined;
}

/**
 * Load Gmail notification configuration from `%USERPROFILE%\.gemini\config\grepos-gmail.json`
 * merged with `GREPOS_GMAIL_*` environment variables.
 */
export function loadGmailConfig(options = {}) {
  const configPath = resolveGmailConfigPath(options);
  const env = options.env || process.env;
  let fileCfg = {};
  let exists = false;
  try {
    if (fs.existsSync(configPath)) {
      exists = true;
      const raw = fs.readFileSync(configPath, "utf8").trim();
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          fileCfg = parsed;
        }
      }
    }
  } catch {
    fileCfg = {};
  }

  let appPassword = String(env.GREPOS_GMAIL_APP_PASSWORD || fileCfg.appPassword || "").trim();
  if (!appPassword && typeof fileCfg.appPasswordFile === "string" && fileCfg.appPasswordFile.trim()) {
    try {
      const pwFile = path.resolve(fileCfg.appPasswordFile.trim());
      if (fs.existsSync(pwFile)) {
        appPassword = fs.readFileSync(pwFile, "utf8").trim();
      }
    } catch {
      // ignore unreadable external secret file
    }
  }

  const envEnabled = parseBoolEnv(env.GREPOS_GMAIL_ENABLED);
  const enabled = envEnabled !== undefined ? envEnabled : Boolean(fileCfg.enabled);
  const user = String(env.GREPOS_GMAIL_USER || fileCfg.user || "").trim();
  const to = String(env.GREPOS_GMAIL_TO || fileCfg.to || user || "").trim();
  const proxyUrl = String(env.GREPOS_GMAIL_PROXY_URL || fileCfg.proxyUrl || "").trim();
  const smtpHost = String(fileCfg.smtpHost || DEFAULT_SMTP_HOST).trim() || DEFAULT_SMTP_HOST;
  const smtpPort = Number.isFinite(Number(fileCfg.smtpPort))
    ? Math.trunc(Number(fileCfg.smtpPort))
    : DEFAULT_SMTP_PORT;
  const sendCommand = fileCfg.sendCommand || "";

  return {
    configPath,
    exists,
    enabled,
    user,
    appPassword,
    to,
    proxyUrl,
    smtpHost,
    smtpPort,
    sendCommand,
  };
}

/**
 * Fast check used by `handleReplies()` to avoid unnecessary work when disabled.
 */
export function isGmailAutoSendEnabled(options = {}) {
  const cfg = loadGmailConfig(options);
  if (!cfg.enabled) return false;
  if (cfg.sendCommand && (typeof cfg.sendCommand === "string" ? cfg.sendCommand.trim() : Array.isArray(cfg.sendCommand) && cfg.sendCommand.length > 0)) {
    return true;
  }
  return Boolean(cfg.user && cfg.appPassword);
}

/**
 * Create `%USERPROFILE%\.gemini\config\grepos-gmail.json` template (`enabled: false`)
 * if missing; preserves existing user file untouched.
 */
export function setupGmailConfig(options = {}) {
  const configPath = resolveGmailConfigPath(options);
  if (fs.existsSync(configPath) && !options.force) {
    return { configPath, action: "kept" };
  }
  fs.mkdirSync(path.dirname(configPath), { recursive: true });
  const template = {
    enabled: false,
    user: "",
    appPassword: "",
    appPasswordFile: "",
    to: "",
    proxyUrl: "",
    smtpHost: DEFAULT_SMTP_HOST,
    smtpPort: DEFAULT_SMTP_PORT,
    sendCommand: "",
    note: "Fill user + Gmail App Password (or appPasswordFile / GREPOS_GMAIL_APP_PASSWORD env), then set enabled: true.",
  };
  fs.writeFileSync(configPath, `${JSON.stringify(template, null, 2)}\n`, "utf8");
  return { configPath, action: "created" };
}

/**
 * Parse read-only `reg query "HKCU\...\Internet Settings"` output for ProxyEnable & ProxyServer.
 */
export function parseWindowsProxyRegistry(regOutput) {
  const text = String(regOutput || "");
  const enableMatch = /\bProxyEnable\s+REG_DWORD\s+(?:0x([0-9a-f]+)|(\d+))/i.exec(text);
  const enabledVal = enableMatch
    ? enableMatch[1]
      ? Number.parseInt(enableMatch[1], 16)
      : Number.parseInt(enableMatch[2], 10)
    : 0;
  if (enabledVal !== 1) return "";

  const serverMatch = /\bProxyServer\s+REG_SZ\s+([^\r\n]+)/i.exec(text);
  if (!serverMatch || !serverMatch[1]) return "";
  const rawServer = serverMatch[1].trim();
  if (!rawServer) return "";

  // Handle per-protocol format like `http=127.0.0.1:8080;https=127.0.0.1:8080`
  if (rawServer.includes("=")) {
    const entries = rawServer
      .split(";")
      .map((part) => part.trim())
      .filter(Boolean)
      .map((part) => {
        const idx = part.indexOf("=");
        return idx > 0
          ? { proto: part.slice(0, idx).trim().toLowerCase(), addr: part.slice(idx + 1).trim() }
          : { proto: "", addr: part };
      });
    const picked =
      entries.find((e) => e.proto === "https" && e.addr) ||
      entries.find((e) => e.proto === "http" && e.addr) ||
      entries.find((e) => e.addr);
    if (!picked?.addr) return "";
    return /^https?:\/\//i.test(picked.addr) ? picked.addr : `http://${picked.addr}`;
  }

  return /^https?:\/\//i.test(rawServer) ? rawServer : `http://${rawServer}`;
}

function readWindowsProxyFromRegistry() {
  if (process.platform !== "win32") return "";
  try {
    const res = spawnSync(
      "reg",
      ["query", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings"],
      { encoding: "utf8", timeout: 2500, windowsHide: true },
    );
    if (res.status !== 0) return "";
    return parseWindowsProxyRegistry(res.stdout || "");
  } catch {
    return "";
  }
}

/**
 * Resolve HTTP proxy URL in order:
 * 1. `config.proxyUrl`
 * 2. `process.env.HTTPS_PROXY || process.env.HTTP_PROXY`
 * 3. Read-only Windows `HKCU\...\Internet Settings`
 */
export function resolveProxyUrl(config = {}, options = {}) {
  const env = options.env || process.env;
  const fromConfig = String(config.proxyUrl || "").trim();
  if (fromConfig) return /^https?:\/\//i.test(fromConfig) ? fromConfig : `http://${fromConfig}`;

  const fromEnv = String(
    env.HTTPS_PROXY || env.https_proxy || env.HTTP_PROXY || env.http_proxy || "",
  ).trim();
  if (fromEnv) return /^https?:\/\//i.test(fromEnv) ? fromEnv : `http://${fromEnv}`;

  if (typeof options.readRegistryFn === "function") {
    return options.readRegistryFn() || "";
  }
  return readWindowsProxyFromRegistry();
}

export function parseProxyUrl(proxyUrl) {
  const raw = String(proxyUrl || "").trim();
  if (!raw) return null;
  try {
    const normalized = /^https?:\/\//i.test(raw) ? raw : `http://${raw}`;
    const u = new URL(normalized);
    if (!u.hostname) return null;
    const port = u.port ? Number.parseInt(u.port, 10) : u.protocol === "https:" ? 443 : 8080;
    if (!Number.isFinite(port) || port <= 0) return null;
    const auth =
      u.username || u.password
        ? Buffer.from(`${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`, "utf8").toString(
            "base64",
          )
        : "";
    return { host: u.hostname, port, auth, raw: normalized };
  } catch {
    return null;
  }
}

function sanitizeHeaderValue(val) {
  return String(val ?? "").replace(/[\r\n]+/g, " ").trim();
}

function encodeMimeHeader(value) {
  const clean = sanitizeHeaderValue(value);
  if (/^[\x20-\x7E]*$/.test(clean)) return clean;
  return `=?UTF-8?B?${Buffer.from(clean, "utf8").toString("base64")}?=`;
}

function dotStuffBody(text) {
  return String(text ?? "")
    .replace(/\r?\n/g, "\r\n")
    .split("\r\n")
    .map((line) => (line.startsWith(".") ? `.${line}` : line))
    .join("\r\n");
}

/**
 * Build sanitized `[GREPOS-REPLY]` email subject & <=30-line body from a reply file.
 */
export function buildReplyEmailPayload({ badge, replyFile, content }) {
  const cleanBadge = sanitizeHeaderValue(badge || "WORKSPACE");
  const cleanFile = path.basename(String(replyFile || "reply.md").trim());
  const rawLines = String(content || "").split(/\r?\n/);
  const statusMatch = /Status\s*:\s*([A-Za-z0-9_-]+)/i.exec(String(content || ""));
  const status = statusMatch ? statusMatch[1].toUpperCase() : "DONE";
  const cappedLines = rawLines.slice(0, MAX_EMAIL_BODY_LINES);
  const subject = `[GREPOS-REPLY] [${cleanBadge}] ${cleanFile} | Status=${status}`;
  const body = cappedLines.join("\n").trimEnd() + "\n";
  return { subject, body, status };
}

function connectViaHttpProxy(proxyInfo, targetHost, targetPort, timeoutMs) {
  return new Promise((resolve, reject) => {
    const socket = net.connect({ host: proxyInfo.host, port: proxyInfo.port });
    let buffer = "";
    let settled = false;

    const fail = (err) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      reject(err);
    };

    socket.setTimeout(timeoutMs, () => fail(new Error(`Proxy CONNECT timeout (${proxyInfo.host}:${proxyInfo.port})`)));
    socket.on("error", fail);

    socket.once("connect", () => {
      const headers = [
        `CONNECT ${targetHost}:${targetPort} HTTP/1.1`,
        `Host: ${targetHost}:${targetPort}`,
      ];
      if (proxyInfo.auth) {
        headers.push(`Proxy-Authorization: Basic ${proxyInfo.auth}`);
      }
      socket.write(`${headers.join("\r\n")}\r\n\r\n`);
    });

    const onData = (chunk) => {
      buffer += chunk.toString("latin1");
      const sepIdx = buffer.indexOf("\r\n\r\n");
      if (sepIdx === -1) return;
      socket.off("data", onData);
      const statusLine = buffer.slice(0, buffer.indexOf("\r\n")).trim();
      const match = /^HTTP\/\d\.\d\s+(\d{3})\b/i.exec(statusLine);
      const code = match ? Number.parseInt(match[1], 10) : 0;
      if (code !== 200) {
        fail(new Error(`Proxy CONNECT rejected: ${statusLine || "empty response"}`));
        return;
      }
      settled = true;
      socket.setTimeout(0);
      resolve(socket);
    };
    socket.on("data", onData);
  });
}

function createSmtpReader(socket) {
  let buf = "";
  let currentLines = [];
  const waiters = [];
  let closedErr = null;

  const flush = () => {
    while (waiters.length > 0) {
      let idx = buf.indexOf("\r\n");
      let sepLen = 2;
      if (idx === -1) {
        idx = buf.indexOf("\n");
        sepLen = 1;
      }
      if (idx === -1) {
        if (closedErr) {
          const w = waiters.shift();
          w.reject(closedErr);
          continue;
        }
        return;
      }
      const line = buf.slice(0, idx);
      buf = buf.slice(idx + sepLen);
      currentLines.push(line);
      if (/^\d{3}(?: |$)/.test(line)) {
        const code = Number.parseInt(line.slice(0, 3), 10);
        const text = currentLines.join("\n");
        currentLines = [];
        const w = waiters.shift();
        w.resolve({ code, text });
      }
    }
  };

  socket.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    flush();
  });
  socket.on("error", (err) => {
    closedErr = err;
    flush();
  });
  socket.on("close", () => {
    if (!closedErr) closedErr = new Error("SMTP connection closed unexpectedly");
    flush();
  });

  return {
    nextReply(timeoutMs) {
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          reject(new Error("SMTP response timed out"));
        }, timeoutMs);
        timer.unref?.();
        waiters.push({
          resolve: (val) => {
            clearTimeout(timer);
            resolve(val);
          },
          reject: (err) => {
            clearTimeout(timer);
            reject(err);
          },
        });
        flush();
      });
    },
  };
}

/**
 * Send a plain-text UTF-8 email over SMTPS (TLS port 465), optionally tunneling
 * through an HTTP CONNECT proxy.
 */
export async function sendSmtpTlsMail({
  host = DEFAULT_SMTP_HOST,
  port = DEFAULT_SMTP_PORT,
  user,
  appPassword,
  to,
  subject,
  body,
  proxyUrl = "",
  timeoutMs = DEFAULT_TIMEOUT_MS,
  rejectUnauthorized = true,
}) {
  const fromAddr = sanitizeHeaderValue(user);
  const toAddr = sanitizeHeaderValue(to || user);
  if (!fromAddr || !appPassword) {
    throw new Error("Missing Gmail user or appPassword.");
  }

  const proxyInfo = parseProxyUrl(proxyUrl);
  let tlsSocket;

  if (proxyInfo) {
    const tunnelSocket = await connectViaHttpProxy(proxyInfo, host, port, timeoutMs);
    tlsSocket = await new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          socket: tunnelSocket,
          servername: host,
          rejectUnauthorized,
        },
        () => resolve(sock),
      );
      sock.once("error", reject);
    });
  } else {
    tlsSocket = await new Promise((resolve, reject) => {
      const sock = tls.connect(
        {
          host,
          port,
          servername: host,
          rejectUnauthorized,
        },
        () => resolve(sock),
      );
      sock.once("error", reject);
    });
  }

  const reader = createSmtpReader(tlsSocket);
  const sendCmd = async (cmd, expectedCodes) => {
    if (cmd !== null) {
      tlsSocket.write(`${cmd}\r\n`);
    }
    const reply = await reader.nextReply(timeoutMs);
    if (!expectedCodes.includes(reply.code)) {
      throw new Error(`SMTP error (${reply.code}): ${reply.text}`);
    }
    return reply;
  };

  try {
    await sendCmd(null, [220]);
    await sendCmd("EHLO grepos.local", [250]);
    await sendCmd("AUTH LOGIN", [334]);
    await sendCmd(Buffer.from(fromAddr, "utf8").toString("base64"), [334]);
    await sendCmd(Buffer.from(String(appPassword), "utf8").toString("base64"), [235]);
    await sendCmd(`MAIL FROM:<${fromAddr}>`, [250]);
    await sendCmd(`RCPT TO:<${toAddr}>`, [250, 251]);
    await sendCmd("DATA", [354]);

    const mimeMessage = [
      `From: <${fromAddr}>`,
      `To: <${toAddr}>`,
      `Subject: ${encodeMimeHeader(subject)}`,
      `Date: ${new Date().toUTCString()}`,
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=UTF-8",
      "Content-Transfer-Encoding: 8bit",
      "",
      dotStuffBody(body),
      ".",
    ].join("\r\n");

    await sendCmd(mimeMessage, [250]);
    try {
      await sendCmd("QUIT", [221, 250]);
    } catch {
      // ignore post-DATA QUIT errors
    }

    return {
      ok: true,
      transport: proxyInfo ? "smtp-tls-proxy" : "smtp-tls-direct",
      proxy: proxyInfo ? `${proxyInfo.host}:${proxyInfo.port}` : "",
      to: toAddr,
      subject,
    };
  } finally {
    tlsSocket.destroy();
  }
}

function sendViaExternalCommand(sendCommand, { to, subject, body, badge, replyFile }) {
  const env = {
    ...process.env,
    GREPOS_EMAIL_TO: sanitizeHeaderValue(to),
    GREPOS_EMAIL_SUBJECT: sanitizeHeaderValue(subject),
    GREPOS_EMAIL_BADGE: sanitizeHeaderValue(badge),
    GREPOS_EMAIL_FILE: path.basename(String(replyFile || "")),
  };

  const isArr = Array.isArray(sendCommand);
  const res = isArr
    ? spawnSync(sendCommand[0], sendCommand.slice(1), {
        input: body,
        encoding: "utf8",
        timeout: DEFAULT_TIMEOUT_MS,
        windowsHide: true,
        env,
      })
    : spawnSync(String(sendCommand), {
        shell: true,
        input: body,
        encoding: "utf8",
        timeout: DEFAULT_TIMEOUT_MS,
        windowsHide: true,
        env,
      });

  if (res.status !== 0) {
    throw new Error(`sendCommand failed (exit ${res.status}): ${String(res.stderr || res.error?.message || "").trim()}`);
  }
  return { ok: true, transport: "send-command", to, subject };
}

/**
 * Send a reply email using configured `sendCommand` or proxy-aware SMTPS.
 */
export async function sendGmailReply({ badge, replyFile, content }, options = {}) {
  const cfg = options.config || loadGmailConfig(options);
  const { subject, body, status } = buildReplyEmailPayload({ badge, replyFile, content });

  if (
    cfg.sendCommand &&
    (typeof cfg.sendCommand === "string" ? cfg.sendCommand.trim() : Array.isArray(cfg.sendCommand) && cfg.sendCommand.length > 0)
  ) {
    return {
      ...sendViaExternalCommand(cfg.sendCommand, {
        to: cfg.to || cfg.user,
        subject,
        body,
        badge,
        replyFile,
      }),
      status,
    };
  }

  if (!cfg.user || !cfg.appPassword) {
    throw new Error(
      `Gmail credentials not configured. Edit ${cfg.configPath} (or set GREPOS_GMAIL_USER and GREPOS_GMAIL_APP_PASSWORD).`,
    );
  }

  const proxyUrl = resolveProxyUrl(cfg, options);
  const res = await sendSmtpTlsMail({
    host: cfg.smtpHost,
    port: cfg.smtpPort,
    user: cfg.user,
    appPassword: cfg.appPassword,
    to: cfg.to || cfg.user,
    subject,
    body,
    proxyUrl,
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    rejectUnauthorized: options.rejectUnauthorized ?? true,
  });
  return { ...res, status };
}

/**
 * Spawn a detached non-blocking Node worker to send a reply email so hooks never stall.
 */
export function dispatchGmailReplyDetached({ badge, replyPath }) {
  const selfPath = fileURLToPath(import.meta.url);
  try {
    const child = spawn(
      process.execPath,
      [selfPath, "--badge", String(badge || "WORKSPACE"), "--file", path.resolve(replyPath)],
      {
        detached: true,
        stdio: "ignore",
        windowsHide: true,
      },
    );
    child.unref();
    return { dispatched: true };
  } catch {
    return { dispatched: false };
  }
}

async function runDetachedWorkerCli(argv) {
  let badge = "WORKSPACE";
  let filePath = "";
  for (let i = 0; i < argv.length; i += 1) {
    if (argv[i] === "--badge" && i + 1 < argv.length) badge = argv[++i];
    else if (argv[i] === "--file" && i + 1 < argv.length) filePath = argv[++i];
  }
  if (!filePath || !fs.existsSync(filePath)) return;
  const cfg = loadGmailConfig();
  if (!cfg.enabled) return;
  const content = fs.readFileSync(filePath, "utf8");
  await sendGmailReply({ badge, replyFile: path.basename(filePath), content }, { config: cfg });
}

const isDirectEntry =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectEntry) {
  runDetachedWorkerCli(process.argv.slice(2)).catch(() => {
    // Background hook helper fails silently so it never pops errors
  });
}
