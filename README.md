<div align="center">
  <h1>grepos</h1>
  <p><strong>Zero-server <code>.mailbox/</code> workflow CLI, native Antigravity hooks, Sidecar auto-wakeup, and <code>ProgressGate</code> circuit breaker for multi-repo Gemini Desktop + Antigravity orchestration.</strong></p>
  <p>
    <strong>English</strong> &nbsp;|&nbsp; <a href="README.zh-CN.md"><strong>简体中文</strong></a>
  </p>
  <p>
    <a href="https://github.com/deuxmille/grepos/actions/workflows/ci.yml"><img src="https://github.com/deuxmille/grepos/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-248a3d.svg" alt="MIT License" /></a>
    <img src="https://img.shields.io/badge/Node.js-20%2B-339933.svg" alt="Node.js 20+" />
    <img src="https://img.shields.io/badge/Dependencies-0-0071e3.svg" alt="Zero Dependencies" />
    <a href="https://afdian.com/a/deuxmille"><img src="https://img.shields.io/badge/Afdian_%E7%88%B1%E5%8F%91%E7%94%B5-deuxmille-946ce6.svg" alt="Afdian" /></a>
  </p>
</div>

---

- **Zero production dependencies** — pure Node.js 20+ ESM standard library (`node:fs`, `node:crypto`, `node:child_process`, `node:test`).
- **Native Antigravity `.agents/hooks.json`** — `SessionStart` auto-prune & task check, `PreToolUse` command safety guard, `PostToolUse` + `Stop` bounded anti-bare-stop guard & SHA-256 deduplicated notifications.
- **Zero-polling human-in-the-loop** — async Windows Toast + alert sound + clipboard auto-copy (`看信：[BADGE] 已完成回单 <file>，请审阅并归档。`).
- **100% official & ToS-compliant** — built exclusively on documented interfaces; no cookie scraping, no unofficial reverse proxies.

---

## Architecture

**1 Gemini Conversation = 1 Mounted Multi-Repo Root = 1 Top-Level `.mailbox/` per Workspace**

```mermaid
flowchart LR
    Brain["Gemini Desktop (Connected Folders)<br/>Cross-Repo Architect (.mailbox/ARCHITECT.md)"]
    Task[".mailbox/001_feature.task.md"]
    Sidecar["Antigravity Sidecar (grepos watch)<br/>agentapi send-message --as-user"]
    Exec["Antigravity IDE / agy CLI<br/>Single-Repo Executor (/rename pinned)"]
    HookPre["PreToolUse Hook<br/>safety-guard.mjs"]
    Reply[".mailbox/001_feature.reply.md<br/>(<= 30 lines)"]
    HookDone["PostToolUse / Stop Hook<br/>mailbox-core.mjs (SHA-256 dedup)"]
    Notify["Windows Toast + Alert Sound<br/>+ Clipboard: Review trigger"]
    Archive[".mailbox/archive/<br/>Auto-archived & pruned"]

    Brain -- "1. Dispatch scoped task" --> Task
    Task -- "2. fs.watch auto-wakeup" --> Sidecar
    Sidecar -- "3. Wake pinned IDE session" --> Exec
    Exec -- "4. Shell safety gate" --> HookPre
    Exec -- "5. Write concise receipt" --> Reply
    Reply -- "6. Auto-archive task + notify once" --> HookDone
    HookDone --> Notify
    Notify -- "7. Paste 1-line review trigger" --> Brain
    Brain -- "8. Archive reply" --> Archive
    Archive -. "9. Next SessionStart prunes leftovers" .-> Task
```

Workspace layout under a single connected root (e.g. `C:\grepos\`):

```text
C:\grepos\
├── acme-shop\
│   ├── AGENTS.md                  # < 2 KB routing instructions
│   ├── .agents\
│   │   ├── hooks.json             # Antigravity native lifecycle hooks
│   │   └── grepos\                # Self-contained zero-dep hook runtime
│   └── .mailbox\                  # Gitignored; top-level active queue only
│       ├── 001_checkout.task.md
│       ├── 001_checkout.reply.md
│       └── archive\               # Never scanned by agents
└── quant-engine\
    ├── AGENTS.md
    ├── .agents\hooks.json
    └── .mailbox\archive\
```

---

## Why `grepos`?

### 1. Why NOT Multi-Worktree Agent Swarms Burning Quota?

| Dimension | Multi-Worktree Agent Swarms | `grepos` `.mailbox/` Workflow |
| :--- | :--- | :--- |
| **Token & Quota Cost** | Multiplies full-repo context and polling loops across N parallel agents | **Minimal**: `< 2 KB` `AGENTS.md` + `<= 30`-line receipts + zero polling loops |
| **Merge Conflict Risk** | Parallel worktrees frequently collide on shared configs, lockfiles, and schemas | **Isolated by repo**: 1 pinned executor per workspace, clean sequential handoffs |
| **Operational Overhead** | Requires orchestrator daemons, message brokers, or worktree cleanup scripts | **Zero server**: plain Markdown files in `.mailbox/`, readable in any editor |
| **Auditability** | Ephemeral chat states scattered across transient workers | **Deterministic trail**: every task and `<= 30`-line reply is archived cleanly |

### 2. ToS Compliance vs. Cookie-Scraping / Reverse Proxies

| Approach | Official Subscription Value (e.g. \$20 Google AI Pro) | Account Risk | Maintenance Burden |
| :--- | :--- | :--- | :--- |
| **Unofficial Cookie / Reverse-Proxy Wrappers** | Exploits undocumented web endpoints | **High** (ToS violation, sudden account suspension or CAPTCHA blocks) | Constant breakage when web headers or session cookies rotate |
| **`grepos` (Gemini Desktop + Antigravity)** | **100% official** native apps + documented `.agents/hooks.json` | **Zero** (no credential extraction, no MITM proxy, no automated browser spoofing) | Pure Node.js standard library; zero third-party npm dependencies |

---

## 3-Minute Quick Start

### Prerequisites
- **Node.js 20+** (`node -v`)
- **Gemini Desktop** (with Connected Folders pointed at your multi-repo root, e.g. `C:\grepos`)
- **Antigravity IDE** or **`agy` CLI**

### Step 1: Clone & Initialize Your Workspaces

Clone `deuxmille/grepos` (zero `npm install` needed — pure Node.js 20+ standard library):

```powershell
# Clone grepos (or link globally with `npm link`)
git clone https://github.com/deuxmille/grepos.git C:\grepos\grepos

# Initialize a new workspace (creates .mailbox/archive/, updates .gitignore,
# writes <2KB AGENTS.md if absent, and installs .agents/hooks.json)
node C:\grepos\grepos\bin\grepos.mjs init --badge ACME --dir C:\grepos\acme-shop

# Add hooks to an existing repository without touching its AGENTS.md
node C:\grepos\grepos\bin\grepos.mjs install-hooks --badge QUANT --dir C:\grepos\quant-engine

# Inspect all workspaces under your connected root at once
node C:\grepos\grepos\bin\grepos.mjs status --root C:\grepos
```

### Step 2: Dual-End `[BADGE]` Session Naming

Use matching `[<BADGE>]` labels on both sides so `grepos` Sidecar matches the right conversation by title deterministically (priority: `config.sessionName` → `[<BADGE>]` title match → `pinned: true` → latest modified):

- **Gemini Desktop (Architect)** first message:
  ```text
  [ACME 总脑] 读 .mailbox/ARCHITECT.md 就位
  ```
- **Antigravity (Executor)** pinned session name:
  ```text
  /rename [ACME] Executor
  /rename [QUANT] Executor
  ```

### Step 3: Enable Auto-Wakeup Sidecar & Sourcetree Sync

```powershell
# Install and enable the official Antigravity Sidecar (`grepos-mailbox`)
# Automatically backs up ~/.gemini/config/config.json before merging
node C:\grepos\grepos\bin\grepos.mjs install-sidecar --root C:\grepos

# Optional: sync all Git repositories under your root (depth <= 3) into Sourcetree bookmarks.xml
node C:\grepos\grepos\bin\grepos.mjs sourcetree --root C:\grepos
```

### Step 4: Two Recommended Operating Modes

| Mode | Stack | Positioning |
| :--- | :--- | :--- |
| **At Your Desk** | **Gemini Desktop (Connected Folders)** + **Antigravity Sidecar (`grepos watch`)** + Windows Toast & Clipboard | Zero-friction multi-repo orchestration: Gemini dispatches `.mailbox/NNN_*.task.md`, Sidecar wakes the pinned executor, `PostToolUse`/`Stop` auto-archives tasks, pops Toast, and copies the 1-line review trigger to clipboard. |
| **Away From Your Desk** (Mobile / Remote) | Official **`agy remote`** *(primary)* + optional opt-in **`{"gmailFallback": true}`** *(one-way pager)* | Use official **`agy remote`** directly for full repository visibility, live terminal output, and interactive approvals (never blind cloud dispatching). Optionally enable `{"gmailFallback": true}` in `.mailbox/config.json` as a lightweight one-way `[GREPOS-REPLY]` completion/blocked email pager. |

### Step 5: Run the Full-Auto Loop (Zero-Bare-Stop & Optional Gmail Pager)

1. **Align Architect (Gemini Desktop)**: Open a Gemini Desktop conversation mounted on your workspace and send `[ACME 总脑] 读 .mailbox/ARCHITECT.md 就位`.
2. **Dispatch (Gemini Desktop)**: Ask Gemini to write `C:\grepos\acme-shop\.mailbox\001_cart_fix.task.md`.
3. **Auto-Wakeup (Antigravity Sidecar)**: `grepos watch` detects the new `.task.md` (SHA-256 deduplicated in `.mailbox/.state.json`), enforces `ProgressGate`, resolves the workspace's conversation (`config.sessionName` → `[<BADGE>]` title → `pinned`), and wakes it via `agentapi send-message --as-user` (with `agy` CLI fallback). In `.mailbox/config.json`, `wakeupMode` defaults to `"auto"`; set `"notify"`, `"confirm"`, or `"manual"` for Toast + clipboard confirmation (**Fail-Closed**: any unrecognized `wakeupMode` or malformed `.mailbox/config.json` falls back to `"notify"`).
4. **Zero-Bare-Stop Defense & Opt-In Gmail Pager**:
   - **No-Bare-Stop Defense (3-Layer, Always On)**:
     - *Upfront*: `formatWakeupCommand`, `SessionStart`, and `AGENTS.md` explicitly forbid stopping mid-task to report progress or ask the user to reply "continue" without writing `.reply.md`.
     - *`Stop` Hook Bounded Guard*: If a top-level `.task.md` still lacks its matching `.reply.md`, `Stop` injects a forced continuation reminder and persists `stopReplyReminders["<taskFile>:<sha256>"]` (default cap: `2` reminders). Once exhausted, it safely releases `{"decision": ""}` with `exhausted: true` for Sidecar escalation.
     - *Sidecar Stalled-Task Fallback*: For dispatched tasks whose conversation is no longer running (`CASCADE_RUN_STATUS_IDLE` past grace or `exhausted: true`), Sidecar safely nudges continuation when `ProgressGate` confirms forward progress, or fires a one-time `[<BADGE>] TASK_STALLED (no reply)` Toast alert on no-progress / circuit-open / exhausted reminders.
   - **Optional Native OAuth Gmail Pager (Opt-In, Default `false`)**:
     - Off by default (`gmailFallback: false`) so open-source workspaces work out of the box with zero Gmail setup or prompts.
     - Opt in per workspace by adding `{"gmailFallback": true}` to `.mailbox/config.json` (requires Antigravity's built-in OAuth Gmail plugin):
       - *Upfront Wakeup*: Appends self-email instruction (`[GREPOS-REPLY] [ACME] <replyFile> | Status=<DONE|BLOCKED>` + `Gmail: SENT`).
       - *`Stop` One-Shot Gatekeeper*: Completed receipts lacking `Gmail: SENT` get at most **1** reminder per SHA-256 (`state.gmailRemindedReplies[replyFile] = sha256`).
       - *Sidecar Backfill*: Pre-existing top-level `.reply.md` (`mtime >= 15s` old) lacking `Gmail: SENT` is backfilled once via `agentapi send-message --as-user`.
5. **Notify Automatically (`PostToolUse` / `Stop` hook)**: Archives matching `.task.md`, pops Windows Toast + alert sound, and copies `看信：[ACME] 已完成回单 001_cart_fix.reply.md，请审阅并归档。` to the clipboard.
6. **Review & Archive (Gemini Desktop)**: Paste `Ctrl+V` (or inspect via `agy remote` / optional `[GREPOS-REPLY]` email) and move `.reply.md` into `.mailbox/archive/`. Next `SessionStart` prunes any leftover duplicates automatically.

---

## `ProgressGate` Circuit Breaker

`grepos watch` enforces pure forward-progress & anti-oscillation semantics (**"if making forward progress, keep going; otherwise terminate"** — zero arbitrary turn or retry count caps) persisted in `.mailbox/.state.json` (`circuit`):

| Trigger | Rule | Action |
| :--- | :--- | :--- |
| Blocked Reply | Unreset top-level `.reply.md` has a line-anchored `Status: BLOCKED` or `Status: NEEDS_HUMAN` header (outside code fences; ignores inline backtick prose) | Flip `circuit.status = "OPEN"` + one-time Toast |
| No-Progress (`NO_PROGRESS`) | Re-dispatch on same `NNN_` prefix has identical `(HEAD, git status hash)` to immediately preceding attempt | Flip `OPEN` until human reset |
| State Oscillation (`OSCILLATION`) | Re-dispatch on same `NNN_` prefix reverts to any earlier snapshot in `history` (last `50` entries, catching `A → B → C → A` cycles) | Flip `OPEN` until human reset |
| Dispatch Cooldown | Interval `< minCooldownMs` (default `3000` ms in `.mailbox/config.json`) | Temporary throttle (`COOLDOWN`, keeps circuit `CLOSED`) |

Inspect or reset anytime with `grepos circuit --status --root C:\grepos` or `grepos circuit --reset --dir C:\grepos\acme-shop`.

---

## CLI Reference

| Command | Description |
| :--- | :--- |
| `grepos init [--badge <BADGE>] [--dir <path>] [--mode vendored\|global\|linked]` | Idempotently creates `.mailbox/archive/`, `.mailbox/ARCHITECT.md`, adds `.mailbox/` to `.gitignore`, creates a `< 2 KB` `AGENTS.md` (if absent), and installs `.agents/hooks.json`. |
| `grepos install-hooks [--badge <BADGE>] [--dir <path>] [--mode vendored\|global\|linked] [--architect]` | Installs or updates only the `"grepos"` entry in `.agents/hooks.json` (and creates missing `.mailbox/ARCHITECT.md`) while preserving unrelated hooks and existing `AGENTS.md`. |
| `grepos status [--root <dir>] [--dir <path>] [--json]` | Summarizes pending `.task.md` and `.reply.md` files for one workspace or all direct child workspaces under `--root`. Never scans `.mailbox/archive/`. |
| `grepos watch --root <dir> [--once] [--debounce <ms>] [--interval <ms>]` | Watches `<root>/*/.mailbox/*.task.md` under `ProgressGate` + SHA-256 dedup, wakes matching Antigravity conversations, runs stalled-task recovery, and performs opt-in Gmail backfill (`gmailFallback: true`, `mtime >= 15s`). |
| `grepos install-sidecar --root <dir> [--id <id>] [--config-dir <path>]` | Generates `~/.gemini/config/sidecars/grepos-mailbox/sidecar.json` and backs up + merges `enabled: true` into `~/.gemini/config/config.json`. |
| `grepos circuit [--status\|--reset] [--dir <path>\|--root <dir>] [--json]` | Inspects or resets `ProgressGate` circuit breaker state across one workspace or an entire root. |
| `grepos sourcetree --root <dir> [--bookmarks <path>] [--folder <name>] [--max-depth <n>] [--force]` | Discovers Git repos (depth `<= 3`) and idempotently merges a `grepos` `BookmarkFolderNode` into Sourcetree's `bookmarks.xml` after creating a timestamped `.bak`. Refuses to write while `SourceTree.exe` is running unless `--force` is passed. |
| `grepos hook <session-start\|pre-tool-use\|post-tool-use\|stop> [--badge <BADGE>]` | Executes a single Antigravity hook lifecycle event, records `conversationId`, enforces bounded anti-bare-stop + opt-in native Gmail `Stop` gatekeeper, and emits strict protojson on `stdout`. |

### Hook Modes (`--mode`)
- `vendored` *(default)*: Copies the zero-dependency ESM runtime modules into `.agents/grepos/` and writes a portable, zero-absolute-path `.agents/hooks.json` that works on Windows `cmd /c` and Unix `sh -c` without global installation.
- `global`: Invokes `grepos hook ...` from `PATH` (for globally installed `npm i -g grepos`).
- `linked`: Invokes `node "<path>/src/hooks-runner.mjs"` directly for local development.

---

## Antigravity Hooks & Safety Guard

| Lifecycle Event | Handler Action | Protojson Output |
| :--- | :--- | :--- |
| `SessionStart` | Runs `pruneArchived()` and injects a compact reminder only when pending `.task.md` / `.reply.md` items exist | `{}` or `{ "injectSteps": [{ "systemMessage": { "systemMessage": "..." } }] }` |
| `PreToolUse` | Validates shell commands (`run_command`, `*run_checks*`, `*apply_edits*` `verify`) via `safety-guard.mjs` | `{ "decision": "allow" }` or `{ "decision": "deny", "reason": "..." }` (exit `0`) |
| `PostToolUse` | Runs `handleReplies()` (SHA-256 dedup + task auto-archive + async Toast/clipboard) | `{}` |
| `Stop` | Sweeps replies via `handleReplies()`, enforces bounded anti-bare-stop guard (max 2 reminders per `<taskFile>:<sha256>`), and runs opt-in one-shot Gmail gatekeeper (`gmailFallback: true`) | `{ "decision": "" }` or `{ "decision": "continue", "reason": "..." }` |

### What `safety-guard.mjs` Blocks vs. Allows
- **Hard-blocked (`decision: "deny"`)**:
  - Bulk process kills by name: `taskkill /IM`, `Stop-Process -Name`, `Get-Process | Stop-Process`, `pkill`, `killall`, `wmic process ... terminate/delete`, and any command targeting `UserOOBEBroker`.
  - System power/session disruption: `Restart-Computer`, `Stop-Computer`, `shutdown`, `logoff`.
  - Windows global proxy tampering: `netsh winhttp set/reset/import proxy`, registry writes (`reg add/delete`, `Set-ItemProperty`, `New-ItemProperty`, `Remove-ItemProperty`, `.NET Registry.SetValue`) targeting `ProxyServer`, `ProxyEnable`, or `AutoConfigURL`.
  - Nested wrapper bypasses (`powershell -Command`, `powershell -EncodedCommand`, `cmd /c`, `bash -c`, `echo ... | bash`).
- **Allowed (`decision: "allow"`)**:
  - Single-PID kills (`taskkill /PID 12345 /F`, `Stop-Process -Id 12345`, `kill -9 12345`).
  - Read-only diagnostics (`netsh winhttp show proxy`, `reg query ... /v ProxyServer`, `Get-ItemProperty ... -Name ProxyEnable`).
  - Normal VCS & search commands (`git commit -m "..."`, `rg`, `grep`).

---

## Development & Tests

```powershell
# Run the full zero-dependency unit & integration test suite
node --test tests/grepos.test.mjs

# Or via npm
npm test
```

## License

[MIT](./LICENSE)

---

## More Open-Source Projects by `deuxmille`

- **[`fotoshelf-core`](https://github.com/deuxmille/fotoshelf-core)** *(Rust, MIT)* — Pure-Rust, zero-network, copy-only photo & video organizer engine with SHA-256 dedup, 29,078 offline cities, and NTFS/APFS hardlinks.
- **[`gdrive-research-hub`](https://github.com/deuxmille/gdrive-research-hub)** *(Python, MIT)* — Zero-API-cost personal research hub curating local PKM & multi-source intel into lossless Google Docs + media for Gemini App & NotebookLM.

<!-- AFDIAN_SUPPORT:START:en -->
---

## Support & Creator (爱发电)

[![Afdian 爱发电](https://img.shields.io/badge/Afdian_%E7%88%B1%E5%8F%91%E7%94%B5-deuxmille-946ce6?style=for-the-badge)](https://afdian.com/a/deuxmille)

If you find this project helpful, you can support ongoing development ("buy me some token") via **Afdian (爱发电 · WeChat Pay / Alipay)**:

- **Afdian Creator Page (爱发电创作者主页)**: [https://afdian.com/a/deuxmille](https://afdian.com/a/deuxmille)
<!-- AFDIAN_SUPPORT:END:en -->
