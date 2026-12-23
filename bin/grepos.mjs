#!/usr/bin/env node
/**
 * grepos CLI — Zero-dependency asynchronous .mailbox/ workflow & Antigravity hooks toolkit.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { initWorkspace, installHooks } from "../src/templates.mjs";
import { formatStatusTable, scanStatus } from "../src/status.mjs";
import { runHookCli } from "../src/hooks-runner.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function readVersion() {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../package.json"), "utf8"));
    return pkg.version || "0.1.0";
  } catch {
    return "0.1.0";
  }
}

function printHelp() {
  const version = readVersion();
  process.stdout.write(`grepos v${version} — Zero-server .mailbox/ workflow & Antigravity hooks CLI

Usage:
  grepos init [--badge <BADGE>] [--dir <path>] [--mode vendored|global|linked]
  grepos install-hooks [--badge <BADGE>] [--dir <path>] [--mode vendored|global|linked]
  grepos status [--root <grepos_root>] [--dir <path>] [--json]
  grepos hook <session-start|pre-tool-use|post-tool-use|stop> [--badge <BADGE>] [--dir <path>]

Commands:
  init            Idempotently initialize .mailbox/archive/, .gitignore, <2KB AGENTS.md, and .agents/hooks.json.
  install-hooks   Install or update .agents/hooks.json without modifying AGENTS.md.
  status          Summarize pending .task.md and .reply.md files for one workspace or all repos under --root.
  hook            Execute an Antigravity lifecycle hook handler (reads JSON payload from stdin).

Options:
  --badge <NAME>  Workspace label used in notifications and clipboard commands (defaults to folder name).
  --dir <PATH>    Target workspace directory (defaults to current working directory).
  --root <PATH>   Parent directory containing multiple workspaces for \`grepos status\`.
  --mode <MODE>   Hook invocation mode: vendored (default), global, or linked.
  --json          Output machine-readable JSON for \`grepos status\`.
  -v, --version   Show CLI version.
  -h, --help      Show this help message.
`);
}

function parseOptions(argv) {
  const opts = {
    badge: "",
    dir: "",
    root: "",
    mode: "vendored",
    json: false,
    forceAgents: false,
    positionals: [],
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--badge" && i + 1 < argv.length) {
      opts.badge = argv[++i];
    } else if (arg.startsWith("--badge=")) {
      opts.badge = arg.slice("--badge=".length);
    } else if (arg === "--dir" && i + 1 < argv.length) {
      opts.dir = argv[++i];
    } else if (arg.startsWith("--dir=")) {
      opts.dir = arg.slice("--dir=".length);
    } else if (arg === "--root" && i + 1 < argv.length) {
      opts.root = argv[++i];
    } else if (arg.startsWith("--root=")) {
      opts.root = arg.slice("--root=".length);
    } else if (arg === "--mode" && i + 1 < argv.length) {
      opts.mode = argv[++i];
    } else if (arg.startsWith("--mode=")) {
      opts.mode = arg.slice("--mode=".length);
    } else if (arg === "--json") {
      opts.json = true;
    } else if (arg === "--force-agents") {
      opts.forceAgents = true;
    } else if (arg === "-h" || arg === "--help") {
      opts.help = true;
    } else if (arg === "-v" || arg === "--version") {
      opts.version = true;
    } else {
      opts.positionals.push(arg);
    }
  }

  return opts;
}

const VALID_MODES = new Set(["vendored", "global", "linked"]);

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    printHelp();
    return;
  }

  const command = argv[0];
  if (command === "-h" || command === "--help" || command === "help") {
    printHelp();
    return;
  }
  if (command === "-v" || command === "--version" || command === "version") {
    process.stdout.write(`${readVersion()}\n`);
    return;
  }

  if (command === "hook") {
    await runHookCli(argv.slice(1));
    return;
  }

  const opts = parseOptions(argv.slice(1));
  if (opts.help) {
    printHelp();
    return;
  }

  if (!VALID_MODES.has(opts.mode)) {
    throw new Error(`Invalid --mode "${opts.mode}". Expected one of: vendored, global, linked.`);
  }

  if (command === "init") {
    const targetDir = opts.dir || opts.positionals[0] || process.cwd();
    const res = initWorkspace(targetDir, {
      badge: opts.badge,
      mode: opts.mode,
      forceAgents: opts.forceAgents,
    });
    process.stdout.write(
      [
        `Initialized grepos workspace: ${res.workspaceDir}`,
        `  Badge:      ${res.badge}`,
        `  Mailbox:    ${path.relative(res.workspaceDir, res.archiveDir) || ".mailbox/archive"}`,
        `  .gitignore: ${res.gitignore.action}`,
        `  AGENTS.md:  ${res.agents.action}`,
        `  Hooks:      ${res.hooks.action} (${res.hooks.mode} mode)`,
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "install-hooks") {
    const targetDir = opts.dir || opts.positionals[0] || process.cwd();
    const res = installHooks(targetDir, {
      badge: opts.badge,
      mode: opts.mode,
    });
    process.stdout.write(
      [
        `Installed Antigravity hooks: ${res.hooksJsonPath}`,
        `  Workspace:  ${res.workspaceDir}`,
        `  Badge:      ${res.badge}`,
        `  Mode:       ${res.mode} (${res.action})`,
      ].join("\n") + "\n",
    );
    return;
  }

  if (command === "status") {
    const report = scanStatus({
      root: opts.root || "",
      dir: opts.dir || opts.positionals[0] || process.cwd(),
    });
    if (opts.json) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      process.stdout.write(formatStatusTable(report));
    }
    return;
  }

  throw new Error(`Unknown command "${command}". Run \`grepos --help\` for usage.`);
}

main().catch((err) => {
  process.stderr.write(`grepos error: ${err?.message || err}\n`);
  process.exit(1);
});
