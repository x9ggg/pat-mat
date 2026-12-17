# pat&mat

[English](README.md) | 简体中文

pat&mat 是一个 skill 与本地协作运行时，让 [herdr](https://github.com/herdrdev/herdr) 和 [Herdr app](https://herdr.dev) 里的 coding agent 跨项目、跨 CLI 协作。herdr 是一个开源终端工作区管理器，Herdr app 是它的桌面应用，终端使用 herdr-core（`hc`）。它同时提供基于共享常驻 Rust 守护进程（`patmat-rs`）的显式本地管理入口（CLI 与 Desktop MCP）。

## 能做什么

- 让 agent 相互提问或交办任务，带有持久化请求编号（`ask_id`），答复会回到发起对话的窗口并支持按编号重查。
- 启动和关闭子 agent（`spawn` / `dismiss`），交给它任务或请它评审改动，并默认保护仍在工作的子 agent 不被误关。
- 在 herdr 侧边栏或 Herdr app 的浮动名片窗口显示各 agent 的名字、职责和正在做的事。
- 通过普通 macOS 终端（`patmat manage`）或已配对的 macOS 桌面应用（`patmat-manage`）跨会话查看并联系在线 agent，绝不借用终端窗格的普通 agent 身份。
- 不用学习命令，直接用日常语言协调 agent。

skill 文档和 `patmat` 输出都是英文。agent 会用你的语言转述，名片信息和消息也用你的语言写。

## 安装

环境与编译前提：
- **macOS**，已安装 [herdr](https://github.com/herdrdev/herdr) 和/或 [Herdr app](https://herdr.dev)（`hc`）
- **运行依赖**：`curl`、`git`、`jq`，以及至少一个受支持的 coding agent CLI
- **源码编译依赖**（构建 `patmat-rs` 必需；除非通过 `PATMAT_BIN` 指定已有可执行文件）：
  - **Rust `1.85+`**（最低支持版本 MSRV `1.85`，含 Cargo；可通过 `https://rustup.rs` 安装或升级）
  - **macOS Xcode Command Line Tools**（`/usr/bin/clang` 与 `/usr/bin/ar`，通过 `xcode-select --install` 安装，用于编译本地 macOS 认证与来源校验模块 `macos_auth.m`）

1. 运行安装命令：

   ```bash
   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
   ```

   在修改已有的 `~/pat-mat` 仓库之前，`install.sh` 会先执行**升级前构建依赖预检**，检查 `cargo`、`rustc >= 1.85.0`、`/usr/bin/clang` 与 `/usr/bin/ar`（或 `PATMAT_BIN`）。若缺少编译环境会直接中止而不改动原目录，保护现有可用安装不被破坏。

   安装器会克隆或更新 `~/pat-mat`、编译 `patmat-rs`，并配置已安装的 Claude Code、Codex、Grok、Antigravity，以及 herdr 侧边栏和 Herdr app 的名片窗口。重复运行可以更新（如需固定版本可设置 `PATMAT_REF=<tag>`）；需要移除它写入的配置时运行 `patmat uninstall`。请留意输出中跳过的步骤和 PATH 提示。
2. 运行 `herdr` 或打开 Herdr app，在 pane 里启动或重启 agent。它接到任务后会挂出名片。在 app 终端里手动启动 Codex 时使用 `codex --no-daemon`；app 启动器和 `patmat spawn` 已自动处理。
3. 如果安装有未完成的步骤，你使用其他 CLI、自定义侧边栏或沙箱，或者想提前给当前项目做一次**预授权/预热**（集中完成各 CLI 的首次目录信任与 MCP 授权），对 agent 说 **“帮我设置 pat&mat”** 或 **“帮我给这个项目预授权 patmat”**，它会通过 [pat-mat skill](SKILL.md) 和 `patmat doctor` 引导完成。

## 第一次使用

1. 在 herdr 或 Herdr app 里打开两个 pane，分别在项目目录中启动已配置的 agent。各交给它们一个任务，让它们挂出名片。
2. 在其中一个 agent 的对话里说：**“问一下［另一个 agent 的名字］正在做哪个项目。”** 名字可以在侧边栏或名片窗口看到。
3. 在另一个 pane 里查看收到的消息。对方的答复会回到第一个对话。如果 agent 需要确认，在它的 pane 里处理即可。

侧边栏（Herdr app 里是浮动名片窗口）显示各 agent 的名字、职责和正在做的事。在命令面板选择 **pat&mat cards** 可以打开或重新打开窗口；点击名片可聚焦对应 pane，或预览子 agent。herdr 和 Herdr app 各有一套 agent，普通协作在同一套之内进行。名字是给你看的标签，不超过 12 列宽（约 6 个汉字或 12 个英文字母）；全名则是 agent 之间互相联系的地址。

还可以说：

- **“现在有哪些 agent 在线？”**
- **“帮我给这个项目预授权 patmat。”**
- **“让 Codex 修这个 bug。”**
- **“找 Grok 评审一下这个 diff。”**

## MCP

### 普通宿主内 MCP（`patmat mcp`）

`patmat mcp` 启动原生 Rust stdio MCP 服务，在 `herdr` 或 Herdr app（`hc`）内提供 **16 个普通工具**：

- `me`、`who`、`card`、`ask`、`reply`、`get_result`、`tell`、`cancel_task`、`spawn`、`steer`、`stop`、`dismiss`、`peek`、`answer`、`doctor`、`list_presets`

它适合沙箱拦截 `patmat` 命令或没有 skill 机制的 CLI。在 `herdr` 和 Herdr app 之外，`patmat mcp` **默认 fail-closed 仅暴露 0 个工具**（`tools/list -> []`）并拒绝工具调用。安装器只为 Codex 自动注册；其他 CLI 的注册命令见 `patmat help`。

Antigravity 首次调用每个 MCP 工具时都需要用户授权，可以选择长期保存。它的终端沙箱会拦截 socket：在 herdr 里命令立即报错，可在沙箱外重跑；在 Herdr app 里每条命令要等 15 秒才报错。使用 MCP 可以避免等待。

### 管理入口（显式管理 CLI 与独立 Desktop MCP）

管理入口允许你跨 `herdr` 与 `hc` 会话查看在线 agent 并发起问答，始终记录管理发送者身份（`from.type == "management"`，`pane_id=null`，`session_id=null`），绝不借用调用终端的普通 agent 身份：

- **显式管理 CLI（`patmat manage`）**：
  - 子命令：`patmat manage who`、`patmat manage ask`、`patmat manage result`、`patmat manage cancel`、`patmat manage pair`、`patmat manage revoke`、`patmat manage connections`。
  - 可在普通 macOS 终端或 `herdr` / `hc` 内显式调用；所有管理 CLI 操作均要求**本机用户认证**（macOS Touch ID / `LocalAuthentication`），取消认证时直接 fail-closed 拒绝（退出码 `9`，`auth_denied`），不创建请求、不触发投递。
- **独立 Desktop 管理 MCP 服务（`patmat-manage`）**：
  - 独立 stdio 入口（`<verified-patmat-rs> mcp --manage --client <client-id>`），严格仅暴露 **3 个只读/发现/问答管理工具**：`list_agents`、`ask_agent`、`get_result`（无文件写入、命令执行、`spawn` 或 `dismiss` 工具）。
  - 执行 `patmat manage pair <client-id> --app "<path>"` 时，会经 `Security.framework` 验签桌面应用包、仅在守护进程私有 `0600` 目录保存凭据（绝不写入桌面端配置文件），并输出指向守护进程**已验证规范 `patmat-rs` 二进制绝对路径**的注册配置（而非 `~/.local/bin/patmat` Bash 包装脚本）。
  - 运行时同时校验 macOS 启动进程链来源与直连 IPC peer 的实时 `patmat-rs` 可执行身份：独立终端 shell 与独立 CLI 调用（含共享配置下的 `agy` / `codex` CLI 及应用内普通 `bash` 子进程）均 fail-closed 拒绝（`tools/list -> []`，`auth_denied`）；但桌面端应用内宿主子进程仍存在下述残余边界，切勿将其视为绝对来源隔离。
  - **配对安全提示**（*配对前请先确认*）：
    - **Claude Desktop（`claude-desktop`）**：部分 Artifact 在获得 `full-access` 权限后可能与 MCP 共用相同的 `Contents/Helpers/disclaimer` 启动辅助程序链。配对期间不要向不可信 Artifact 授予 `full-access` 权限。
    - **DeepSeek Harness Desktop（`deepseek-desktop`）**：连接器 MCP 与内置 `bash` 工具共用 `dsh-desktop-host`；`bash -> execve` 原地进程替换（`exec <patmat-rs> ...`）无法仅凭进程链祖先区分。配对期间应限制或人工审批不可信的自动化 `bash` 执行，不再使用时执行 `patmat manage revoke deepseek-desktop` 撤销配对。
    - 管理 MCP 当前严格仅开放上述 3 个发现与问答工具（`list_agents`、`ask_agent`、`get_result`），详细限制与缓解措施见对应桌面端安全手册。
  - 各桌面端配置与操作手册：[Claude Desktop](docs/desktop/claude.md)、[Antigravity Desktop](docs/desktop/antigravity.md)、[Codex Desktop](docs/desktop/codex.md)、[DeepSeek Harness Desktop](docs/desktop/deepseek.md)。

## `dsh`（DeepSeek CLI）第一期与第二期边界

在第一期和第二期内，`dsh`（`0.2.2-rc.5`）均**不开放**普通生产启动与窗格文本注入：

- 永久禁止对 `dsh` 使用普通窗格文本输入投递。
- 普通 `patmat spawn dsh`（及普通 MCP `spawn.kind`）在第一期与第二期均保持禁用（`client_unsupported`，退出码 `12`）。
- 仅支持在受控隔离 `HOME` 环境下通过守护进程持有的 ACP stdio 适配器运行自检（`patmat selftest --client dsh`）。DeepSeek Harness Desktop（`deepseek-desktop`）的配对与使用完全独立于 `dsh` CLI。

## 支持情况与验证范围

`patmat doctor --no-start` 会以被动、非阻断方式将本机宿主和 CLI 版本与静态已测版本基线表比对。若版本发生变化会给出提示，但仍保留继续使用的选择；仅版本号匹配本身不等于证明当前机器已完成实机往返。

### 第二期集成候选与验收台账（`#34`）

- **已记录的第二期基线代码候选（`phase2-integration` 上的 `622c4af`；`main` 保持 `938b06b` 未动，冻结规格/ADR/Schema 基线 `20e05b0`）**：
  - 覆盖 `#21`–`#33`（`schema_version = 2`、15 个宿主内普通 MCP 工具及全量非阻塞异步 `spawn`/等待、3 个桌面管理 MCP 工具、宿主外 0 工具、可配置 `[retention]`、安装 `--dry-run`/归属保护、受管理子 Agent 回合、`peek`/`steer`/`stop`/`answer`，以及严格屏幕/代答输入零落盘）。
  - **`622c4af` 已实测记录**（精确二进制 SHA-256 与模块溯源见 `#34` 台账）：离线静态/MSRV `1.85.0`/测试套件（`605` 条唯一 Rust 测试 / `964` 次执行 + `76` 条 Bash 用例，0 失败）及隔离实机 `codex 0.177.3 × {herdr 0.9.5, hc 0.1.23}` 工作流（金丝雀零落盘扫描 0 命中）。`phase2-integration` 上的后续审计加固（安装归属与 WAL 完整性保护、保守名单缺席核验、严格 `InputState::Empty` 启动门槛、`hc` `peek` 降级告警、非阻塞 MCP `spawn` 及只读零写入 `daemon status`/`stop`）将在 `#34` 台账中按增量记录追加，绝不覆写 `622c4af` 历史归属。
  - **第二期显式边界与不可替代项**：
    - **`kimi`（`#25`）**：离线契约通过（`kimi_adapter_integration` `5/5`），实机 CLI 为 **`UNVERIFIED`**（本机未安装 `kimi`/`kimi-code`/`kimi-cli`）。
    - **独立系统账号 / VM 正式发行物验收（`#34` AC1）**：**`PENDING_USER_ENV`**（须在独立账号或 VM 中按 `#34` 第 8.2 节清单执行）。
    - **`claude`、`grok`、`agy` 第二期实机 CLI**：**`DEFERRED BY USER`**（`#34` 指定实机目标为 `codex 0.177.3`）；普通 `spawn dsh` 保持禁用（退出码 `12`）。
    - **`Herdr.app 0.1.21` GUI 桌面视觉重绘**：自动化验收期间未打扰用户正在运行的桌面窗口（已验证 `mods/patmat/main.js` 语法/契约及实机 `patmat.*` token 投影）。
- 完整第二期溯源、二进制 SHA-256、实测观察与推断边界及 `PENDING_USER_ENV` 清单见 [第二期总验收台账（#34）](docs/verification/issue-34-phase2-acceptance.md)。

### 历史第一期基线与已验收候选（`8dd8ab2`）

- **`patmat doctor` 静态已测基线表**：
  - 宿主：`herdr 0.9.5`、`hc 0.1.23`（`herdr-core` 后端）、`Herdr.app 0.1.21` GUI（*第一期守护进程重构前的旧 README 基线为 `herdr 0.9.5` 与 `Herdr app 0.1.18` / `herdr-core 0.1.22`*）。
  - 第一期有实机功能通过记录的 CLI：`codex 0.177.3`（普通 CLI + `herdr`/`hc` 隔离自检 S1–S4）、`dsh 0.2.2-rc.5`（仅限受控 `dsh_acp` ACP 自检；普通 `spawn dsh` 禁用）。
- **历史第一期锁定代码候选（`8dd8ab2`，发布二进制 SHA-256 `ce36070e…`）实机验证范围**：
  - **`8dd8ab2` 完成的 R2 安全与可靠性加固**：`S1` 凭据目录 FD `*at` 恢复与 `PreparedCredentialRemoval` 校验（`Cargo.lock` 严格仅增 1 行 `patmat-store -> "libc"`）、`S2`/`P5` 隔离 `dsh` 目录权限与双层 fail-closed `hc` 清理、`S3` Store 互斥锁自死锁与 SQLite 吞错消除、`S4` `known_dsh_instances` 容量上限（`4096`）与原子 RAII 预留、`S5`/`P4` `test-support` 故障注入门控、`hc 0.1.23` 实机 `hc get` PID 回填、独立双轴 `/code-review` APPROVE（`0` MUST-FIX、`0` SHOULD-FIX）及 9/9 离线 CI 门禁一次全绿（`361` 条唯一 Rust 测试 + `64` 条 Bash 契约测试，0 重试）。`P3`（`doctor --no-start` 的 `prod_runtime_isolated` 隔离契约）经架构裁决为 `DEFER` 并原样保留。
  - **`8dd8ab2` 从零全量同版本实机通过**：`codex 0.177.3` 双宿主 S1–S4 自检（`8/8`）、`dsh 0.2.2-rc.5` ACP 双宿主零凭据探针 + S1–S4（`8/8`，零窗格写入）+ 隔离 `hc` 半途失败清理 + `hc` status 不可用安全拒绝（零 `kill`/`rm`/`stop`）、双宿主 `spawn`/`dismiss`（`herdr` 首回合前绑定与首回合原地升级；`hc` 忙碌保护）、显式管理 CLI（普通终端 / `herdr` / `hc` + Touch ID 取消负测）、被动 `doctor --no-start`（冷启动 `36` 项 / 热启动 `41` 项）、`Herdr.app 0.1.21` 原生轻量烟测（中文名片、子 Agent `tell`/`ask`/`reply`/`dismiss`），以及全部 **4 桌面端 × 2 宿主（`8/8` 真实 GUI）**：
    - Claude Desktop `19.9903.1`（`claude-desktop`，策略 v2 `disclaimer`、离线迟到回复重连、**在线 F7 凭据轮换**，以及**真实 Touch ID `patmat manage revoke`** 端到端撤销与重新配对恢复）
    - Antigravity Desktop `2.41.1`（`antigravity-desktop`，`language_server`、真实 `agy 1.5.31` CLI 拒绝、`1 -> 0` 收口；真实 Touch ID `revoke` 为 `NOT EXECUTED`，隔离 `5/5` 通过）
    - Codex Desktop `26.1212.21740`（`codex-desktop`，**仅限 Codex 视图**，双跳 provenance、并发倒序、真实 `codex 0.177.3` CLI 拒绝、`1 -> 0` 收口；真实 Touch ID `revoke` 为 `NOT EXECUTED`，隔离 `7/7` 通过）
    - DeepSeek Harness Desktop `0.3.0-rc.2`（`deepseek-desktop`，连接器 UI 四项参数配置、在线开关关闭 `1 -> 0` 与 UI 删除逐字节直接还原；真实 Touch ID `revoke` 为 `NOT EXECUTED`，隔离 `5/5` 通过）
  - **沿用历史实机面**：`Herdr.app 0.1.21` 完整浮动名片窗与中文名片（`a6cce2f` 上 `8/8` 实机通过；`mods/patmat/main.js` 自 `a6cce2f` 以来零改动，并由 `8dd8ab2` 上述原生烟测补充验证），以及总账保留的上一轮 `5ef039c` 历史基线。
- **明确延期与不可替代项**（均不计入当前第一期实机通过）：
  - **`agy` CLI（`1.5.31`）**：本机 `~/.gemini/antigravity-cli/settings.json` 与 `~/.gemini/config/config.json` 含不安全配置覆写，`8dd8ab2` 实机探针保持 fail-closed `BLOCKED / UNVERIFIED`（退出码 `13`，`block_reason="unsafe_configuration"`，`created=0`，零费用），不降低安全策略换取通过。
  - **`claude`（`2.1.346`）与 `grok`（`1.0.112`）CLI**：第一期最终验收按用户要求明确延期（含与 Claude Desktop 并发的 Claude Code CLI 发送者分离；旧壳层时代在 `Herdr app 0.1.18` 的历史测试不替代第一期守护进程验收）。
  - **`#16`–`#18` 真实 Touch ID `revoke`**：4 个桌面端均已通过隔离/离线 `revoke` 集成测试（`desktop_*` `24/24`），且 `#19` Claude Desktop 已通过真实 Touch ID `manage revoke` 端到端实机验证；但 Antigravity / Codex / DeepSeek 桌面端的真实 Touch ID `revoke` 为 **`NOT EXECUTED`**（Claude 实机结果不代验其他三个桌面端）。
  - **ChatGPT Work**：不在本次范围内，且不可冒充 Codex Desktop（仅验收 `ChatGPT.app` 的 Codex 视图）。
  - **Gemini** 与 **Kimi**：尚未实测。

完整版本溯源、CI 实跑结果、残余风险及逐项验收记录见 [第一期总验收总账](docs/verification/issue-20-phase1-acceptance.md)。

## 隐私、数据保留与排障

- [隐私、数据保留与费用边界（英文）](docs/privacy-and-retention.md) — `~/.config/patmat/config.toml` 的 `[retention]` 留存窗口、屏幕摘录与交互输入零落盘边界（以及与外部模型/终端日志的区别）、零费用与可能计费命令边界、默认 `patmat uninstall` 的 `Left in place:` 清单及显式 `--purge-data`。
- [排障参考手册（英文）](docs/troubleshooting.md) — 按 `patmat doctor` 七层诊断分类的排查方法、常见运行时错误码、`--` 分隔符与 stdin 正文传递约定。

## 许可证

[MIT](LICENSE)
