<div align="center">
  <h1>grepos</h1>
  <p><strong>零服务端 <code>.mailbox/</code> 异步文件信箱 CLI、Antigravity 原生钩子、Sidecar 自动唤醒与 <code>ProgressGate</code> 前向进度熔断器——专为 Gemini 桌面端 + Antigravity 多仓库并行研发打造。</strong></p>
  <p>
    <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <strong>简体中文</strong>
  </p>
  <p>
    <a href="https://github.com/deuxmille/grepos/actions/workflows/ci.yml"><img src="https://github.com/deuxmille/grepos/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-248a3d.svg" alt="MIT 许可证" /></a>
    <img src="https://img.shields.io/badge/Node.js-20%2B-339933.svg" alt="Node.js 20+" />
    <img src="https://img.shields.io/badge/%E7%94%9F%E4%BA%A7%E4%BE%9D%E8%B5%96-0-0071e3.svg" alt="零依赖" />
    <a href="https://afdian.com/a/deuxmille"><img src="https://img.shields.io/badge/%E7%88%B1%E5%8F%91%E7%94%B5_Afdian-deuxmille-946ce6.svg" alt="爱发电" /></a>
  </p>
</div>

---

- **零生产依赖** —— 纯 Node.js 20+ ESM 标准库（`node:fs`、`node:crypto`、`node:child_process`、`node:test`），无需 `npm install`。
- **原生 Antigravity `.agents/hooks.json`** —— `SessionStart` 自动清理与待办提醒、`PreToolUse` 危险命令拦截、`PostToolUse` + `Stop` 有界防裸停守卫与 SHA-256 去重通知。
- **零轮询人工闭环** —— 异步 Windows Toast 弹窗 + 提示音 + 自动复制看信口令到剪贴板（`看信：[BADGE] 已完成回单 <file>，请审阅并归档。`）。
- **100% 官方合规** —— 仅依赖公开文档接口，不抓 Cookie、不搭逆向代理、零封号风险。

---

## 核心架构

**1 个 Gemini 总脑对话 = 1 个多仓库挂载根目录 = 每个工作区顶层唯一 1 个 `.mailbox/`**

```mermaid
flowchart LR
    Brain["Gemini 桌面端 (Connected Folders)<br/>跨仓总架构师 (.mailbox/ARCHITECT.md)"]
    Task[".mailbox/001_feature.task.md"]
    Sidecar["Antigravity Sidecar (grepos watch)<br/>agentapi send-message --as-user"]
    Exec["Antigravity IDE / agy CLI<br/>单仓执行官 (/rename 钉选)"]
    HookPre["PreToolUse Hook<br/>safety-guard.mjs"]
    Reply[".mailbox/001_feature.reply.md<br/>(<= 30 行)"]
    HookDone["PostToolUse / Stop Hook<br/>mailbox-core.mjs (SHA-256 去重)"]
    Notify["Windows Toast + 提示音<br/>+ 剪贴板: 看信：[BADGE]..."]
    Archive[".mailbox/archive/<br/>自动归档与清理"]

    Brain -- "1. 下发单仓任务单" --> Task
    Task -- "2. fs.watch 自动监听" --> Sidecar
    Sidecar -- "3. 唤醒对应常驻会话" --> Exec
    Exec -- "4. Shell 安全门禁" --> HookPre
    Exec -- "5. 落盘精简回执" --> Reply
    Reply -- "6. 自动归档任务并通知一次" --> HookDone
    HookDone --> Notify
    Notify -- "7. 粘贴一行口令" --> Brain
    Brain -- "8. 验收并归档回执" --> Archive
    Archive -. "9. 下次 SessionStart 自动清理残留" .-> Task
```

挂载目录示例（例如 `C:\grepos\`）：

```text
C:\grepos\
├── acme-shop\
│   ├── AGENTS.md                  # < 2 KB 路由型规范
│   ├── .agents\
│   │   ├── hooks.json             # Antigravity 原生生命周期钩子
│   │   └── grepos\                # 零依赖自包含钩子运行时
│   └── .mailbox\                  # 已加入 .gitignore；仅存放顶层活跃队列
│       ├── 001_checkout.task.md
│       ├── 001_checkout.reply.md
│       └── archive\               # Agent 严禁扫描历史归档
└── quant-engine\
    ├── AGENTS.md
    ├── .agents\hooks.json
    └── .mailbox\archive\
```

---

## 为什么选择 `grepos`？

### 1. 为什么不用多 Worktree 蜂群烧额度？

| 维度 | 多 Worktree Agent 蜂群 | `grepos` `.mailbox/` 异步信箱 |
| :--- | :--- | :--- |
| **Token 与额度消耗** | N 个并发 Agent 重复加载全仓上下文与轮询 | **极低**：`< 2 KB` `AGENTS.md` + `<= 30` 行回执 + 零轮询 |
| **代码合并冲突** | 多 Worktree 并发极易在配置、锁文件、Schema 上撞车 | **按仓隔离**：每仓 1 位钉选执行官，顺序交接干净可控 |
| **运维复杂度** | 需要编排守护进程、消息队列或 Worktree 清理脚本 | **零服务端**：纯 Markdown 文件信箱，任意编辑器可读 |
| **可审计性** | 临时子会话状态分散难回溯 | **确定性留痕**：每份任务单与 `<= 30` 行回执自动归档 |

### 2. 官方合规 vs. 抓 Cookie / 逆向代理

| 方案 | 官方订阅利用率（如 \$20 Google AI Pro） | 封号与风控风险 | 维护成本 |
| :--- | :--- | :--- | :--- |
| **非官方抓 Cookie / 逆向代理** | 依赖未公开网页接口 | **极高**（违反 ToS、随时风控封号或弹窗 CAPTCHA） | 接口/请求头变动即全面失效 |
| **`grepos`（Gemini 桌面端 + Antigravity）** | **100% 官方原生应用** + 文档化 `.agents/hooks.json` | **零**（不提取凭证、无中间人代理、无模拟抓包） | 纯 Node.js 标准库，零第三方 npm 依赖 |

---

## 3 分钟快速上手

### 前置条件
- **Node.js 20+**（`node -v`）
- **Gemini 桌面端**（Connected Folders 挂载你的多仓库根目录，例如 `C:\grepos`）
- **Antigravity IDE** 或 **`agy` CLI**

### 第一步：克隆并初始化工作区

直接克隆即可运行（无需 `npm install`）：

```powershell
# 克隆仓库（也可用 `npm link` 注册全局 grepos 命令）
git clone https://github.com/deuxmille/grepos.git C:\grepos\grepos

# 初始化新工作区（创建 .mailbox/archive/、更新 .gitignore、生成 <2KB AGENTS.md 并安装 .agents/hooks.json）
node C:\grepos\grepos\bin\grepos.mjs init --badge ACME --dir C:\grepos\acme-shop

# 为已有仓库仅安装/升级钩子（保留现有 AGENTS.md 与其他钩子）
node C:\grepos\grepos\bin\grepos.mjs install-hooks --badge QUANT --dir C:\grepos\quant-engine

# 一键查看根目录下全部工作区待办状态
node C:\grepos\grepos\bin\grepos.mjs status --root C:\grepos
```

### 第二步：双端统一 `[BADGE]` 会话命名

双端使用相同的 `[<BADGE>]` 标识，让 Sidecar 确定性匹配目标常驻会话（优先级：`config.sessionName` → `[<BADGE>]` 标题匹配 → `pinned: true` → 最近修改）：

- **Gemini 桌面端（总架构师）** 首句发送：
  ```text
  [ACME 总脑] 读 .mailbox/ARCHITECT.md 就位
  ```
- **Antigravity（单仓执行官）** 钉选并重命名会话：
  ```text
  /rename [ACME] Executor
  /rename [QUANT] Executor
  ```

### 第三步：开启自动唤醒 Sidecar 与 Sourcetree 同步

```powershell
# 安装并启用官方 Antigravity Sidecar（grepos-mailbox），合并前自动备份 ~/.gemini/config/config.json
node C:\grepos\grepos\bin\grepos.mjs install-sidecar --root C:\grepos

# 可选：自动发现根目录下深度 <= 3 的全部 Git 仓库并合并进 Sourcetree bookmarks.xml
node C:\grepos\grepos\bin\grepos.mjs sourcetree --root C:\grepos
```

### 第四步：两种推荐协作模式

| 场景 | 工具链 | 定位与优势 |
| :--- | :--- | :--- |
| **桌面端并行主力（At Your Desk）** | **Gemini 桌面端（Connected Folders）** + **Antigravity Sidecar（`grepos watch`）** + Windows Toast & 剪贴板 | 零摩擦多仓编排：总脑落盘 `.mailbox/NNN_*.task.md`，Sidecar 自动唤醒对应执行官，`PostToolUse`/`Stop` 自动归档任务、弹窗并复制一行「看信」口令。 |
| **离开电脑 / 移动端（Away From Your Desk）** | 官方 **`agy remote`** *（主力）* + 可选开启 **`{"gmailFallback": true}`** *（单向完工/阻塞通知）* | 优先直接使用官方 **`agy remote`** 完整查看仓库与实时交互审批（不盲派云端指令）；如需单向邮件提醒，可在 `.mailbox/config.json` 中显式开启 `{"gmailFallback": true}` 接收 `[GREPOS-REPLY]` 回执邮件。 |

### 第五步：跑通全自动闭环（防零回执裸停 + 可选 Gmail 通知）

1. **总脑就位**：在 Gemini 桌面端发送 `[ACME 总脑] 读 .mailbox/ARCHITECT.md 就位`。
2. **下发任务单**：让总脑写入 `C:\grepos\acme-shop\.mailbox\001_cart_fix.task.md`。
3. **Sidecar 自动唤醒**：`grepos watch` 捕获新任务（`.mailbox/.state.json` SHA-256 去重），经过 `ProgressGate` 前向进度校验后通过 `agentapi send-message --as-user`（或 `agy` CLI 回退）唤醒执行官。`.mailbox/config.json` 中 `wakeupMode` 默认为 `"auto"`，也可设为 `"notify"` / `"confirm"` / `"manual"` 改为人工弹窗确认（**Fail-Closed**：未知值或损坏 JSON 均安全回落至 `"notify"`）。
4. **防零回执裸停三层守卫 & 可选 Gmail 通知**：
   - **防裸停三层机制（默认常开）**：
     - *事前注入*：`formatWakeupCommand`、`SessionStart` 与 `AGENTS.md` 均明令禁止仅汇报阶段进度、等待用户输入「继续」而零回执停机。
     - *`Stop` Hook 有界守卫*：若顶层仍存在未产回执的 `.task.md`，`Stop` 自动注入强制续跑提醒并在 `stopReplyReminders["<taskFile>:<sha256>"]` 中计数（默认上限 `2` 次）；达上限后标记 `exhausted: true` 并安全放行，杜绝死循环。
     - *Sidecar 停滞兜底*：若已派任务对应会话已空闲（`CASCADE_RUN_STATUS_IDLE` 超时或 `exhausted: true`），在 `ProgressGate` 确认有进展时自动补推续跑，无进展或熔断时发出单次 `[<BADGE>] TASK_STALLED (no reply)` Toast 告警。
   - **原生 OAuth Gmail 回执通知（Opt-In，默认关闭 `false`）**：
     - 默认关闭以保证开源用户零配置开箱即用；在工作区 `.mailbox/config.json` 写入 `{"gmailFallback": true}` 即可按需启用（基于 Antigravity 内置 OAuth Gmail 插件，无需密码，含 `Stop` 单次锁与 Sidecar `>= 15s` 回补）。
5. **自动通知与归档**：执行官写出 `.reply.md` 后，`PostToolUse` / `Stop` 自动归档对应 `.task.md`、弹 Toast 并复制看信口令；粘贴给总脑审阅并将 `.reply.md` 移入 `.mailbox/archive/` 即完成闭环。

---

## `ProgressGate` 前向进度熔断器

遵循**「只要有前向进展就持续推进，无进展或震荡才熔断」**原则（无武断轮次/重试上限），状态持久化于 `.mailbox/.state.json`（`circuit`）：

| 触发条件 | 判定规则 | 动作 |
| :--- | :--- | :--- |
| 阻塞回执 (`BLOCKED_REPLY`) | 顶层未重置 `.reply.md` 存在行首锚定的 `Status: BLOCKED` 或 `Status: NEEDS_HUMAN` 头部（忽略代码围栏与正文反引号说明） | 熔断 `circuit.status = "OPEN"` + 单次 Toast |
| 无进展 (`NO_PROGRESS`) | 同一 `NNN_` 任务前缀再次派发时 `(HEAD, git status hash)` 与上一次完全一致 | 熔断 `OPEN` 等待人工重置 |
| 状态震荡 (`OSCILLATION`) | 同一 `NNN_` 前缀回退到近 `50` 条 `history` 中的任一历史快照（捕获 `A → B → C → A` 循环） | 熔断 `OPEN` 等待人工重置 |
| 派单冷却 (`COOLDOWN`) | 间隔小于 `minCooldownMs`（默认 `3000` ms） | 临时节流，保持 `CLOSED` |

随时可通过 `grepos circuit --status --root C:\grepos` 查看状态，或 `grepos circuit --reset --dir C:\grepos\acme-shop` 复位。

---

## CLI 命令参考

| 命令 | 说明 |
| :--- | :--- |
| `grepos init [--badge <BADGE>] [--dir <path>] [--mode vendored\|global\|linked]` | 幂等创建 `.mailbox/archive/`、`.mailbox/ARCHITECT.md`、更新 `.gitignore`、生成 `< 2 KB` `AGENTS.md`（若不存在）并安装 `.agents/hooks.json`。 |
| `grepos install-hooks [--badge <BADGE>] [--dir <path>] [--mode vendored\|global\|linked] [--architect]` | 仅安装或更新 `.agents/hooks.json` 中的 `"grepos"` 条目，完整保留其他钩子与已有 `AGENTS.md`。 |
| `grepos status [--root <dir>] [--dir <path>] [--json]` | 汇总单个或根目录下所有工作区顶层待办任务与回执（绝不扫描 `.mailbox/archive/`）。 |
| `grepos watch --root <dir> [--once] [--debounce <ms>] [--interval <ms>]` | 监听 `<root>/*/.mailbox/*.task.md`，结合 `ProgressGate` + SHA-256 去重自动唤醒会话，执行停滞兜底与可选 Gmail 回补。 |
| `grepos install-sidecar --root <dir> [--id <id>] [--config-dir <path>]` | 生成 `~/.gemini/config/sidecars/grepos-mailbox/sidecar.json` 并先备份后合并至 `~/.gemini/config/config.json`。 |
| `grepos circuit [--status\|--reset] [--dir <path>\|--root <dir>] [--json]` | 查看或重置单仓或全根目录的 `ProgressGate` 熔断器状态。 |
| `grepos sourcetree --root <dir> [--bookmarks <path>] [--folder <name>] [--max-depth <n>] [--force]` | 发现深度 `<= 3` 的 Git 仓库，备份后幂等合并至 Sourcetree `bookmarks.xml`（检测到 `SourceTree.exe` 运行时默认拒绝写入，需 `--force`）。 |
| `grepos hook <session-start\|pre-tool-use\|post-tool-use\|stop> [--badge <BADGE>]` | 执行单个 Antigravity 钩子事件并在 `stdout` 输出严格 camelCase protojson。 |

---

## 安全拦截规则（`safety-guard.mjs`）

- **严格拦截（`decision: "deny"`）**：
  - 按进程名批量杀进程：`taskkill /IM`、`Stop-Process -Name`、`Get-Process | Stop-Process`、`pkill`、`killall`、`wmic process ... terminate/delete` 及任何涉及 `UserOOBEBroker` 的命令。
  - 系统重启/关机/注销：`Restart-Computer`、`Stop-Computer`、`shutdown`、`logoff`。
  - 篡改 Windows 全局代理：`netsh winhttp set/reset/import proxy` 及写入 `ProxyServer` / `ProxyEnable` / `AutoConfigURL` 的注册表命令。
  - 嵌套外壳绕过：`powershell -Command` / `-EncodedCommand`、`cmd /c`、`bash -c`、`echo ... | bash`。
- **正常放行（`decision: "allow"`）**：按单一 PID 结束进程（`taskkill /PID 12345 /F`、`Stop-Process -Id 12345`）、只读查询命令与常规开发/Git 命令。

---

## 开发与测试

```powershell
# 运行零依赖单元测试与集成测试套件
node --test tests/grepos.test.mjs

# 或通过 npm
npm test
```

## 开源协议

[MIT](./LICENSE)

---

## 作者更多开源项目（`deuxmille`）

- **[`fotoshelf-core`](https://github.com/deuxmille/fotoshelf-core)** *（Rust · MIT）* —— 驱动 FotoShelf 的纯 Rust、零联网、只复制照片与视频整理核心引擎（SHA-256 去重、29,078 城离线地理包、NTFS/APFS 硬链接视图）。
- **[`gdrive-research-hub`](https://github.com/deuxmille/gdrive-research-hub)** *（Python · MIT）* —— 零 API 费个人研究库：将本地 Obsidian/Markdown 笔记与多源情报无损编译为 Google Docs + 原图供 Gemini App 与 NotebookLM 协同研究。

<!-- AFDIAN_SUPPORT:START:zh -->
---

## 支持与创作者主页（爱发电）

[![爱发电 Afdian](https://img.shields.io/badge/%E7%88%B1%E5%8F%91%E7%94%B5_Afdian-deuxmille-946ce6?style=for-the-badge)](https://afdian.com/a/deuxmille)

如果这个开源项目对你有帮助，欢迎通过 **爱发电（微信 / 支付宝）** 支持持续开发：

- **爱发电创作者主页**：[https://afdian.com/a/deuxmille](https://afdian.com/a/deuxmille)
<!-- AFDIAN_SUPPORT:END:zh -->
