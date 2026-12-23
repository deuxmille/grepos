/**
 * Pure-function shell command safety guard for Antigravity PreToolUse hooks.
 * Blocks bulk process kills by name, system shutdown/logoff, and Windows global
 * proxy tampering while allowing targeted single-PID kills and read-only checks.
 */

const READ_ONLY_EXECUTABLES = new Set([
  "rg",
  "grep",
  "egrep",
  "fgrep",
  "findstr",
  "select-string",
  "echo",
  "write-host",
  "write-output",
  "printf",
]);

const SAFE_GIT_SUBCOMMANDS = new Set([
  "commit",
  "log",
  "grep",
  "status",
  "diff",
  "show",
  "tag",
  "branch",
  "shortlog",
  "describe",
]);

const SHELL_SINK_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "cmd",
  "powershell",
  "pwsh",
  "iex",
  "invoke-expression",
]);

const PROXY_REG_VALUE_RE = /\b(?:ProxyServer|ProxyEnable|AutoConfigURL)\b/i;
const PROTECTED_PROCESS_RE = /\bUserOOBEBroker\b/i;

function normalizeExe(token) {
  const base = String(token || "")
    .trim()
    .replace(/^['"]|['"]$/g, "")
    .replace(/\\/g, "/")
    .split("/")
    .pop()
    .toLowerCase();
  return base.replace(/\.(?:exe|cmd|bat|com|ps1)$/i, "");
}

/**
 * Split a command string on statement delimiters (;, &&, ||, newline)
 * outside quotes and parenthesized subexpressions.
 */
function splitStatements(cmd) {
  const statements = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < cmd.length; i += 1) {
    const ch = cmd[i];
    if (quote) {
      cur += ch;
      if (ch === "\\" && quote === '"' && i + 1 < cmd.length) {
        cur += cmd[i + 1];
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    const next = cmd[i + 1] || "";
    if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      if (cur.trim()) statements.push(cur.trim());
      cur = "";
      i += 1;
      continue;
    }
    if (ch === ";" || ch === "\n" || ch === "\r") {
      if (cur.trim()) statements.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) statements.push(cur.trim());
  return statements;
}

/**
 * Split a single statement on unquoted pipe `|` characters.
 */
function splitPipeline(stmt) {
  const stages = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < stmt.length; i += 1) {
    const ch = stmt[i];
    if (quote) {
      cur += ch;
      if (ch === "\\" && quote === '"' && i + 1 < stmt.length) {
        cur += cmdChar(stmt, i + 1);
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === "|") {
      if (cur.trim()) stages.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) stages.push(cur.trim());
  return stages;
}

function cmdChar(str, idx) {
  return idx < str.length ? str[idx] : "";
}

/**
 * Quote-aware tokenizer for a single pipeline stage.
 */
function tokenizeStage(stage) {
  const tokens = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < stage.length; i += 1) {
    const ch = stage[i];
    if (quote) {
      if (ch === quote) {
        if (quote === "'" && stage[i + 1] === "'") {
          cur += "'";
          i += 1;
        } else {
          quote = null;
        }
      } else if (ch === "\\" && quote === '"' && i + 1 < stage.length && stage[i + 1] === '"') {
        cur += '"';
        i += 1;
      } else {
        cur += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (cur) {
        tokens.push(cur);
        cur = "";
      }
      continue;
    }
    cur += ch;
  }
  if (cur) tokens.push(cur);
  return tokens;
}

function stripLeadingWrappers(tokens) {
  let idx = 0;
  while (idx < tokens.length) {
    const tok = tokens[idx];
    const low = normalizeExe(tok);
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok) || tok === "&" || tok === "." || low === "call") {
      idx += 1;
      continue;
    }
    if (low === "sudo" || low === "env" || low === "command" || low === "nohup") {
      idx += 1;
      while (idx < tokens.length && tokens[idx].startsWith("-")) {
        idx += 1;
      }
      continue;
    }
    break;
  }
  return tokens.slice(idx);
}

function decodeEncodedCommand(b64) {
  try {
    const buf = Buffer.from(String(b64 || "").trim(), "base64");
    if (buf.length === 0) return "";
    // PowerShell -EncodedCommand uses UTF-16LE
    const utf16 = buf.toString("utf16le").replace(/\0/g, "");
    if (/[\x20-\x7E]/.test(utf16)) return utf16;
    return buf.toString("utf8");
  } catch {
    return "";
  }
}

function extractNestedShellCommands(exe, tokens) {
  const nested = [];
  if (exe === "powershell" || exe === "pwsh") {
    for (let i = 1; i < tokens.length; i += 1) {
      const flag = tokens[i].toLowerCase();
      if (flag === "-c" || flag === "-command" || flag === "/c") {
        if (i + 1 < tokens.length) nested.push(tokens.slice(i + 1).join(" "));
        break;
      }
      if (flag === "-e" || flag === "-ec" || flag === "-enc" || flag === "-encodedcommand") {
        if (i + 1 < tokens.length) {
          const decoded = decodeEncodedCommand(tokens[i + 1]);
          if (decoded) nested.push(decoded);
        }
        break;
      }
    }
  } else if (exe === "cmd") {
    for (let i = 1; i < tokens.length; i += 1) {
      const flag = tokens[i].toLowerCase();
      if (flag === "/c" || flag === "/k") {
        if (i + 1 < tokens.length) nested.push(tokens.slice(i + 1).join(" "));
        break;
      }
    }
  } else if (exe === "sh" || exe === "bash" || exe === "zsh" || exe === "dash") {
    for (let i = 1; i < tokens.length; i += 1) {
      const flag = tokens[i];
      if (flag === "-c" || /^-[a-zA-Z]*c$/.test(flag)) {
        if (i + 1 < tokens.length) nested.push(tokens[i + 1]);
        break;
      }
    }
  }
  return nested;
}

function deny(rule, reason, matched) {
  return {
    allowed: false,
    decision: "deny",
    rule,
    reason,
    matched,
  };
}

function isPidOnlyValue(val) {
  return /^\d+(?:,\d+)*$/.test(String(val || "").trim());
}

function evaluateStopProcess(tokens, stageRaw) {
  let hasIdFlag = false;
  let expectingValueFor = "";
  const positional = [];

  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (expectingValueFor) {
      if (expectingValueFor === "name") {
        return deny(
          "BULK_PROCESS_KILL",
          "Blocked bulk process termination via Stop-Process -Name. Use a targeted single PID (Stop-Process -Id <PID>) instead.",
          stageRaw,
        );
      }
      expectingValueFor = "";
      continue;
    }

    if (tok.startsWith("-")) {
      const [flagRaw, inlineVal] = tok.split(/[:=]/, 2);
      const flag = flagRaw.toLowerCase();
      if (/^-(?:n|na|nam|name|processname)$/.test(flag)) {
        return deny(
          "BULK_PROCESS_KILL",
          "Blocked bulk process termination via Stop-Process -Name. Use a targeted single PID (Stop-Process -Id <PID>) instead.",
          stageRaw,
        );
      }
      if (/^-inputobject$/.test(flag)) {
        return deny(
          "BULK_PROCESS_KILL",
          "Blocked bulk process termination via Stop-Process -InputObject. Use Stop-Process -Id <PID> instead.",
          stageRaw,
        );
      }
      if (/^-(?:i|id)$/.test(flag)) {
        hasIdFlag = true;
        if (inlineVal === undefined) expectingValueFor = "id";
        continue;
      }
      continue;
    }

    positional.push(tok);
  }

  if (!hasIdFlag && positional.some((arg) => !isPidOnlyValue(arg))) {
    return deny(
      "BULK_PROCESS_KILL",
      "Blocked bulk process termination by process name via Stop-Process. Specify an explicit numeric -Id <PID> instead.",
      stageRaw,
    );
  }

  return null;
}

function evaluateTaskkill(tokens, stageRaw) {
  for (let i = 1; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (/^[/-]im(?:[:=].*)?$/i.test(tok)) {
      return deny(
        "BULK_PROCESS_KILL",
        "Blocked bulk process termination via taskkill /IM. Kill a specific process with taskkill /PID <PID> /F instead.",
        stageRaw,
      );
    }
  }
  return null;
}

function evaluateNetsh(tokens, stageRaw) {
  const lower = tokens.slice(1).map((t) => t.toLowerCase());
  const winhttpIdx = lower.indexOf("winhttp");
  if (winhttpIdx === -1) return null;
  const action = lower[winhttpIdx + 1] || "";
  const target = lower[winhttpIdx + 2] || "";
  if ((action === "set" || action === "reset" || action === "import") && target === "proxy") {
    return deny(
      "WINDOWS_PROXY_TAMPER",
      `Blocked Windows global proxy modification via "netsh winhttp ${action} proxy".`,
      stageRaw,
    );
  }
  return null;
}

function evaluateRegistryWrite(exe, tokens, stageRaw) {
  if (!PROXY_REG_VALUE_RE.test(stageRaw)) return null;

  if (exe === "reg") {
    const sub = String(tokens[1] || "").toLowerCase();
    if (sub === "add" || sub === "delete" || sub === "import") {
      return deny(
        "WINDOWS_PROXY_TAMPER",
        "Blocked Windows global proxy registry modification (ProxyServer / ProxyEnable / AutoConfigURL).",
        stageRaw,
      );
    }
    return null;
  }

  if (
    exe === "set-itemproperty" ||
    exe === "new-itemproperty" ||
    exe === "remove-itemproperty" ||
    exe === "sp" ||
    exe === "rp"
  ) {
    return deny(
      "WINDOWS_PROXY_TAMPER",
      "Blocked Windows global proxy registry write via PowerShell ItemProperty cmdlet.",
      stageRaw,
    );
  }

  if (/\bSetValue\s*\(/i.test(stageRaw) && /Registry/i.test(stageRaw)) {
    return deny(
      "WINDOWS_PROXY_TAMPER",
      "Blocked Windows global proxy registry write via .NET Registry.SetValue.",
      stageRaw,
    );
  }

  return null;
}

function isReadOnlyStage(exe, tokens, downstreamExes) {
  if (downstreamExes.some((d) => SHELL_SINK_EXECUTABLES.has(d))) {
    return false;
  }
  if (READ_ONLY_EXECUTABLES.has(exe)) return true;
  if (exe === "git") {
    // Skip leading git global flags like -C <dir>, -c k=v
    let i = 1;
    while (i < tokens.length) {
      const t = tokens[i];
      if (t === "-C" || t === "-c" || t === "--git-dir" || t === "--work-tree") {
        i += 2;
        continue;
      }
      if (t.startsWith("-")) {
        i += 1;
        continue;
      }
      return SAFE_GIT_SUBCOMMANDS.has(t.toLowerCase());
    }
  }
  return false;
}

function evaluateSingleCommand(command, depth = 0) {
  if (depth > 4) return { allowed: true, decision: "allow" };
  const text = String(command || "").trim();
  if (!text) return { allowed: true, decision: "allow" };

  const statements = splitStatements(text);
  for (const stmt of statements) {
    const stages = splitPipeline(stmt);
    const parsedStages = stages.map((raw) => {
      const tokens = stripLeadingWrappers(tokenizeStage(raw));
      const exe = normalizeExe(tokens[0] || "");
      return { raw, tokens, exe };
    });

    // 1. Pipeline-level rule: Get-Process | ... | Stop-Process (or aliases gps/ps | spps/kill)
    let sawGetProcess = false;
    for (const st of parsedStages) {
      if (st.exe === "get-process" || st.exe === "gps" || st.exe === "ps") {
        sawGetProcess = true;
        continue;
      }
      if (sawGetProcess && (st.exe === "stop-process" || st.exe === "spps" || st.exe === "kill")) {
        return deny(
          "BULK_PROCESS_KILL",
          "Blocked piped bulk process kill (Get-Process | Stop-Process). Terminate a single PID explicitly instead.",
          stmt,
        );
      }
    }

    // 2. Stage-level checks
    for (let idx = 0; idx < parsedStages.length; idx += 1) {
      const st = parsedStages[idx];
      if (st.tokens.length === 0) continue;

      const downstreamExes = parsedStages.slice(idx + 1).map((s) => s.exe);
      if (isReadOnlyStage(st.exe, st.tokens, downstreamExes)) {
        continue;
      }

      // Inspect echoed/printed payloads piped directly into a shell interpreter
      if (
        (st.exe === "echo" || st.exe === "write-output" || st.exe === "printf") &&
        downstreamExes.some((d) => SHELL_SINK_EXECUTABLES.has(d))
      ) {
        const pipedPayload = st.tokens.slice(1).join(" ");
        const pipedVerdict = evaluateSingleCommand(pipedPayload, depth + 1);
        if (!pipedVerdict.allowed) return pipedVerdict;
      }

      // Recurse into nested shell wrappers (powershell -Command, cmd /c, bash -c)
      const nestedCmds = extractNestedShellCommands(st.exe, st.tokens);
      for (const nested of nestedCmds) {
        const nestedVerdict = evaluateSingleCommand(nested, depth + 1);
        if (!nestedVerdict.allowed) return nestedVerdict;
      }

      // Protected Windows system broker process
      if (PROTECTED_PROCESS_RE.test(st.raw)) {
        return deny(
          "PROTECTED_PROCESS_TARGET",
          "Blocked command referencing protected Windows process UserOOBEBroker.",
          st.raw,
        );
      }

      // Bulk process kill rules
      if (st.exe === "taskkill") {
        const v = evaluateTaskkill(st.tokens, st.raw);
        if (v) return v;
      }

      if (st.exe === "stop-process" || st.exe === "spps") {
        const v = evaluateStopProcess(st.tokens, st.raw);
        if (v) return v;
      }

      if (st.exe === "pkill" || st.exe === "killall") {
        return deny(
          "BULK_PROCESS_KILL",
          `Blocked bulk process termination via "${st.exe}". Use a targeted single PID kill instead.`,
          st.raw,
        );
      }

      if (st.exe === "wmic" && /\bprocess\b/i.test(st.raw) && /\b(?:terminate|delete)\b/i.test(st.raw)) {
        return deny(
          "BULK_PROCESS_KILL",
          "Blocked bulk process termination via wmic process terminate/delete.",
          st.raw,
        );
      }

      // System shutdown / reboot / logoff rules
      if (
        st.exe === "restart-computer" ||
        st.exe === "stop-computer" ||
        st.exe === "shutdown" ||
        st.exe === "logoff"
      ) {
        return deny(
          "SYSTEM_POWER_OR_SESSION",
          `Blocked destructive system power/session command "${st.exe}".`,
          st.raw,
        );
      }

      // Windows global proxy tampering rules
      if (st.exe === "netsh") {
        const v = evaluateNetsh(st.tokens, st.raw);
        if (v) return v;
      }

      const regVerdict = evaluateRegistryWrite(st.exe, st.tokens, st.raw);
      if (regVerdict) return regVerdict;
    }
  }

  return { allowed: true, decision: "allow" };
}

/**
 * Pure function validating a terminal command string.
 * @param {string} command
 * @returns {{ allowed: boolean, decision: "allow" | "deny", rule?: string, reason?: string, matched?: string }}
 */
export function evaluateCommand(command) {
  return evaluateSingleCommand(command, 0);
}

/**
 * Extract all shell command strings from an Antigravity PreToolUse toolCall object.
 * Supports built-in run_command, agy-fast run_checks, apply_edits verify, and generic shell tools.
 * @param {string} toolName
 * @param {Record<string, any>} args
 * @returns {string[]}
 */
export function extractCommandsFromToolCall(toolName, args) {
  if (!args || typeof args !== "object") return [];
  const name = String(toolName || "").toLowerCase();
  const out = [];

  for (const key of ["CommandLine", "commandLine", "command", "cmd"]) {
    if (typeof args[key] === "string" && args[key].trim()) {
      out.push(args[key]);
    }
  }

  if (Array.isArray(args.commands)) {
    for (const entry of args.commands) {
      if (typeof entry === "string" && entry.trim()) {
        out.push(entry);
      } else if (entry && typeof entry.command === "string" && entry.command.trim()) {
        out.push(entry.command);
      }
    }
  }

  if (name.includes("apply_edits") && typeof args.verify === "string" && args.verify.trim()) {
    out.push(args.verify);
  }

  return out;
}

/**
 * Evaluate an Antigravity PreToolUse toolCall payload against safety-guard rules.
 * @param {string} toolName
 * @param {Record<string, any>} args
 */
export function evaluateToolCall(toolName, args) {
  const commands = extractCommandsFromToolCall(toolName, args);
  for (const cmd of commands) {
    const verdict = evaluateCommand(cmd);
    if (!verdict.allowed) return verdict;
  }
  return { allowed: true, decision: "allow" };
}
