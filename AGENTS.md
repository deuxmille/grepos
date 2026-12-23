# AGENTS.md — grepos_kit (Open-Source `grepos` Workflow & Antigravity Hooks)

> 100% 公开开源仓库基线（对外 GitHub 仓库名：`grepos`，MIT License）。用 `grepos` 模式自己开发和迭代 `grepos`（Dogfooding）。

## 1. 产品定位与开源纯净红线
- **目标用户（v0.1）**：使用 **Gemini 桌面端 (Connected Folders) + Antigravity IDE / `agy` CLI**（如 \$20 Google AI Pro 订阅）管理多项目仓库的开发者。
- **核心价值**：`1 Gemini 对话 = 1 挂载目录 = 顶层唯一 1 个 .mailbox/` 零服务端文件信箱协议 + `< 2KB` 路由型 `AGENTS.md` + `<= 30` 行硬限回执 + Antigravity 原生 `.agents/hooks.json` 钩子套件（安全拦截 + 回单自动归档 + Toast 弹窗 + 自动复制「看信」口令到剪贴板）。
- **绝对脱敏红线**：本仓面向全网公开开源，代码、文档、示例与测试中**严禁**出现任何真实用户名（统一用 `<USER>` / `%USERPROFILE%`）、真实私有业务仓名（如量化交易仓名、私有域名、内部端口或实验 Flag ID）。

## 2. 验证门禁
- TypeScript / Node 或脚本改动必须通过语法检查与单元测试（如 `bun test` 或 `node --test`），并可在 Windows PowerShell 环境下零外部重依赖运行。
- 所有 Git 提交保持纯本地，未经明确指令严禁 `git push`。

## 3. 异步信箱协议 (`.mailbox/`)
- 仅读取指定的 `.mailbox/NNN_<slug>.task.md`，**严禁**扫描 `.mailbox/archive/` 历史文件。
- 完成后写入 `<= 30` 行 `.mailbox/NNN_<slug>.reply.md`（`Status: DONE|BLOCKED`、新增/改动文件、实测结果、待定问题），并将已消费的 `.task.md` 移入 `.mailbox/archive/`。
