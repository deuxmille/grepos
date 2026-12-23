/**
 * Antigravity official Sidecar installer (`grepos install-sidecar --root <dir>`).
 *
 * Writes `~/.gemini/config/sidecars/grepos-mailbox/sidecar.json` and safely backs up
 * before incrementally merging `sidecars["grepos-mailbox"].enabled = true` into
 * `~/.gemini/config/config.json`.
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_SIDECAR_ID = "grepos-mailbox";

export function formatBackupTimestamp(date = new Date()) {
  const pad = (n) => String(n).padStart(2, "0");
  return (
    `${date.getFullYear()}${pad(date.getMonth() + 1)}${pad(date.getDate())}` +
    `T${pad(date.getHours())}${pad(date.getMinutes())}${pad(date.getSeconds())}`
  );
}

export function resolveGeminiConfigDir(explicitConfigDir) {
  if (explicitConfigDir && String(explicitConfigDir).trim()) {
    return path.resolve(String(explicitConfigDir).trim());
  }
  const geminiHome = process.env.GEMINI_HOME || path.join(os.homedir(), ".gemini");
  return path.join(path.resolve(geminiHome), "config");
}

export function buildSidecarManifest({ rootDir, nodePath, greposBinPath }) {
  const resolvedRoot = path.resolve(rootDir);
  const resolvedNode = nodePath || process.execPath;
  const resolvedBin = path.resolve(greposBinPath || path.resolve(__dirname, "../bin/grepos.mjs"));
  return {
    display_name: "Grepos Mailbox Auto-Wakeup",
    description:
      "Watches .mailbox/*.task.md and wakes the matching Antigravity workspace conversation automatically.",
    command: resolvedNode,
    args: [resolvedBin, "watch", "--root", resolvedRoot],
    restart_policy: "always",
  };
}

function writeJsonAtomic(filePath, obj) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const content = `${JSON.stringify(obj, null, 2)}\n`;
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  try {
    fs.writeFileSync(tmpPath, content, "utf8");
    fs.renameSync(tmpPath, filePath);
  } catch {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    fs.writeFileSync(filePath, content, "utf8");
  }
}

/**
 * Install the `grepos-mailbox` Antigravity Sidecar and enable it in `config.json`.
 * Always creates a timestamped `.bak.<timestamp>` backup of `config.json` prior to edit.
 */
export function installSidecar(options = {}) {
  const rootDir = path.resolve(options.root || process.cwd());
  if (!fs.existsSync(rootDir)) {
    throw new Error(`Target root directory does not exist: ${rootDir}`);
  }

  const sidecarId = String(options.id || DEFAULT_SIDECAR_ID).trim() || DEFAULT_SIDECAR_ID;
  const configDir = resolveGeminiConfigDir(options.configDir);
  const sidecarDir = path.join(configDir, "sidecars", sidecarId);
  const sidecarJsonPath = path.join(sidecarDir, "sidecar.json");
  const configJsonPath = path.join(configDir, "config.json");

  const manifest = buildSidecarManifest({
    rootDir,
    nodePath: options.nodePath,
    greposBinPath: options.greposBinPath,
  });

  fs.mkdirSync(sidecarDir, { recursive: true });
  writeJsonAtomic(sidecarJsonPath, manifest);

  // Backup config.json BEFORE any modification
  let backupPath = "";
  let existingConfig = {};
  if (fs.existsSync(configJsonPath)) {
    const stamp = formatBackupTimestamp(options.now || new Date());
    backupPath = `${configJsonPath}.bak.${stamp}`;
    fs.copyFileSync(configJsonPath, backupPath);

    const raw = fs.readFileSync(configJsonPath, "utf8");
    const parsed = raw.trim() ? JSON.parse(raw) : {};
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error(`Existing config.json is not a JSON object: ${configJsonPath}`);
    }
    existingConfig = parsed;
  }

  const existingSidecars =
    existingConfig.sidecars && typeof existingConfig.sidecars === "object" && !Array.isArray(existingConfig.sidecars)
      ? existingConfig.sidecars
      : {};
  const existingEntry =
    existingSidecars[sidecarId] && typeof existingSidecars[sidecarId] === "object"
      ? existingSidecars[sidecarId]
      : {};

  const mergedConfig = {
    ...existingConfig,
    sidecars: {
      ...existingSidecars,
      [sidecarId]: {
        ...existingEntry,
        enabled: true,
      },
    },
  };

  writeJsonAtomic(configJsonPath, mergedConfig);

  return {
    sidecarId,
    rootDir,
    sidecarJsonPath,
    configJsonPath,
    backupPath,
    manifest,
  };
}
