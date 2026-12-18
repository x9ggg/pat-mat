# pat&mat

[English](README.md) | 简体中文

pat&mat 是一个 skill 与本地协作运行时，让 [herdr](https://github.com/herdrdev/herdr) 和 [Herdr app](https://herdr.dev) 里的 coding agent 跨项目、跨 CLI 协作。herdr 是一个开源终端工作区管理器，Herdr app 是它的桌面应用，终端使用 herdr-core（`hc`）。它同时提供基于共享每用户常驻 Rust 守护进程（`patmat-rs`）的跨会话显式本地管理入口（CLI 与 Desktop MCP）。

## 能做什么

- 让 agent 跨窗格、跨会话相互提问、派发或交办任务，带有持久化请求/任务编号（`ask_id` 等）、按目标串行的持久化 FIFO 队列、输入保护、覆盖 5 种执行端（`agy`、`codex`、`dsh`、`claude`、`grok`）的统一回合自动结果采集，以及显式 `reply` 优先权。
- 启动独立主 Agent（`start_agent` / `patmat manage start`）或父管理子 Agent（`spawn` / `dismiss`），包括正式的纯 ACP `dsh` 执行，并默认保护正在进行的工作不被误打断或误关闭。
- 在 herdr 侧边栏或 Herdr app 的浮动名片窗口显示各 agent 的名字、职责和正在做的事。
- 通过显式管理 CLI（`patmat manage`）或已配对的桌面应用（`patmat-manage`）跨 `herdr` 与 `hc` 会话查看、协调和恢复在线 agent，绝不借用任何终端窗格的普通 agent 身份。
- 不用学习命令，直接用日常语言协调 agent。

skill 文档和 `patmat` 输出都是英文。agent 会用你的语言转述，名片信息和消息也用你的语言写。

## 安装与分发（三系统 / 四目标）

pat&mat 面向 **3 个操作系统、4 个发行目标**，每个目标都提供对应系统原生的每用户登录自启机制与单实例守护进程生命周期管理：

| 发行目标 | Target Triple | 安装脚本 | 启动器与主程序 | 每用户登录服务 |
| :--- | :--- | :--- | :--- | :--- |
| **`macos-arm64`** | `aarch64-apple-darwin` | `install.sh` | `scripts/patmat` + `bin/patmat-rs` | `launchd`（`~/Library/LaunchAgents/com.patmat.daemon.plist`） |
| **`linux-x64`** | `x86_64-unknown-linux-gnu` | `install.sh` | `scripts/patmat` + `bin/patmat-rs` | `systemd --user`（`~/.config/systemd/user/patmatd.service`） |
| **`linux-arm64`** | `aarch64-unknown-linux-gnu` | `install.sh` | `scripts/patmat` + `bin/patmat-rs` | `systemd --user`（`~/.config/systemd/user/patmatd.service`） |
| **`windows-x64`** | `x86_64-pc-windows-msvc` | `install.ps1` | `bin\patmat.cmd` + `bin\patmat-rs.exe` | 用户启动目录 `patmat-daemon.cmd`（带归属标记；无管理员安装不默认依赖符号链接权限） |

> **平台验收边界提示**：详见下文 [支持情况与验证范围](#支持情况与验证范围) — `linux-x64`、`linux-arm64` 与 `windows-x64` 的原生平台编译与运行态行为仍为 **`UNVERIFIED`**，需在对应原生环境 / CI Runner 上补验。

### 环境前提

- **终端宿主**：安装 [herdr](https://github.com/herdrdev/herdr) 和/或 [Herdr app](https://herdr.dev)（`hc`）以进行实时 agent 协作。Windows 上允许在尚未安装宿主时完成基础程序与服务安装（同时发出 `host_missing` 警告，且在宿主就绪前不宣称协作已验证）。
- **运行依赖**：`curl`（Windows 上使用 PowerShell）、`jq`（Unix 脚本辅助与 JSON 检查）以及至少一个受支持的 coding agent CLI（`codex`、`claude`、`grok`、`agy`、`dsh` 等）。
- **源码编译依赖**（*仅在使用 `--from-source` / `-FromSource` 或 `PATMAT_REF` 从源码构建时需要；若通过 `PATMAT_BIN` 指定已有可执行文件则无需编译*）：
  - `git` 与 **Rust `1.85+`**（最低支持版本 MSRV `1.85`，含 Cargo；可通过 `https://rustup.rs` 安装或升级）
  - macOS 额外需要 **Xcode Command Line Tools**（`/usr/bin/clang` 与 `/usr/bin/ar`，通过 `xcode-select --install` 安装，用于编译 `macos_auth.m`）

### 安装、升级与守护进程生命周期

1. **macOS（`macos-arm64`）/ Linux（`linux-x64`、`linux-arm64`）**：

   ```bash
   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
   ```

   **Windows（`windows-x64`，PowerShell）**：

   ```powershell
   irm https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.ps1 | iex
   ```

   安装器默认下载对应平台的**预编译发行包**，并在替换任何现有安装之前完成**六项预检**（`version`、`architecture`、`launcher`、`manifest`、`permissions` 与 `SHA256SUMS` 完整性校验）。常用参数：
   - `--dry-run` / `-DryRun`（可搭配 `--json` / `-Json`）：零写入、零下载预览。
   - `--from-source` / `-FromSource`（可配合 `PATMAT_REF=<tag|branch|commit>`）：从源码编译 `patmat-rs`，并在拉取/替换前执行编译依赖预检，避免破坏已有可用安装。
   - `--no-login-autostart` / `-NoLoginAutostart`：仅按需启动，不启用登录自启。
   - `--desktop <client-id>` / `-Desktop <client-id>`：按需选择要规划/配置的受支持桌面管理端。
   - `--pause-old-queue` / `-PauseOldQueue`：主动武装重装前旧队列暂停闸门。

   重复运行安装器会升级二进制与安装器归属的集成钩子，同时保留 `~/.config/patmat/config.toml`（Windows 为 `%APPDATA%\patmat\config.toml`）、长期名片 `long_term_cards`、SQLite 历史记录、有效配对凭据以及 `install-manifest.json` 中检测到已被用户手工修改的文件。

2. **被动只读诊断与按需唤醒**：
   - `patmat daemon status` 与 `patmat doctor --no-start` 严格**被动零唤醒**（目录缺失时零写入，绝不拉起守护进程）。
   - `patmat daemon stop` 仅暂停调度并抑制同一系统登录会话内的服务管理器自动重启（绝不杀死独立运行的 agent）；之后通过主动命令、`patmat daemon start` 或下一次重新登录即可恢复。

3. 运行 `herdr` 或打开 Herdr app，在 pane 里启动或重启 agent。它接到任务后会挂出名片。在 app 终端里手动启动 Codex 时使用 `codex --no-daemon`；app 启动器和 `patmat spawn` 已自动处理。
4. 如果安装有未完成的步骤，你使用其他 CLI、自定义侧边栏或沙箱，或者想提前给当前项目做一次**预授权/预热**（集中完成各 CLI 的首次目录信任与 MCP 授权），对 agent 说 **“帮我设置 pat&mat”** 或 **“帮我给这个项目预授权 patmat”**，它会通过 [pat-mat skill](SKILL.md) 和 `patmat doctor` 引导完成。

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

## MCP 与管理入口

### 普通宿主内 MCP（`patmat mcp`）

`patmat mcp` 启动原生 Rust stdio MCP 服务，在 `herdr` 或 Herdr app（`hc`）内提供 **16 个普通工具**：

- `me`、`who`、`card`、`ask`、`reply`、`get_result`、`tell`、`cancel_task`、`spawn`、`steer`、`stop`、`dismiss`、`peek`、`answer`、`doctor`、`list_presets`

它适合沙箱拦截 `patmat` 命令或没有 skill 机制的 CLI。在 `herdr` 和 Herdr app 之外，`patmat mcp` **默认 fail-closed 仅暴露 0 个工具**（`tools/list -> []`）并拒绝工具调用。安装器只为 Codex 自动注册；其他 CLI 的注册命令见 `patmat help`。

Antigravity 首次调用每个 MCP 工具时都需要用户授权，可以选择长期保存。它的终端沙箱会拦截 socket：在 herdr 里命令立即报错，可在沙箱外重跑；在 Herdr app 里每条命令要等 15 秒才报错。使用 MCP 可以避免等待。

当受限宿主沙箱拦截直连 IPC、且宿主明确允许私有文件 relay（`config.toml` 中 `[relay]`，默认关闭）时，普通同级与父子协作可经签名私有 relay 回退；管理操作**严禁**走 relay，一律 fail-closed 拒绝（`not_authorized`）。

### 管理入口（显式管理 CLI 与独立 Desktop MCP）

管理入口允许你跨 `herdr` 与 `hc` 会话查看、启动、协调和恢复在线 agent，始终记录管理发送者身份（`from.type == "management"`，`pane_id=null`，`session_id=null`），绝不借用调用终端的普通 agent 身份：

- **显式管理 CLI（`patmat manage`）**：
  - 提供全部 **13 项完整管理操作**：`who`、`peek`、`ask`、`send`、`start`、`interrupt`、`answer`、`rename`、`close`、`tasks`、`result`、`cancel`、`resolve-delivery`，以及配对与会话子命令 `pair`、`upgrade`、`connections`、`revoke`、`session`、`desktop-plan`。
  - 可在普通终端或 `herdr` / `hc` 内显式调用；要求**系统原生本机用户认证**（macOS Touch ID / `LocalAuthentication`；Linux Polkit / PAM；Windows CredUI / Windows Hello — Linux 与 Windows 原生认证运行态尚属 `UNVERIFIED`），支持逐次认证或绑定调用者实例的 15 分钟空闲连续会话（`patmat manage session`）。敏感配对操作（`pair`、`upgrade`、`revoke`）始终要求独立本机认证；取消认证直接 fail-closed 拒绝（退出码 `9`，`auth_denied`），零副作用。
- **独立 Desktop 管理 MCP 服务（`patmat-manage`）**：
  - 独立 stdio 入口（`<verified-patmat-rs> mcp --manage --client <client-id>`）：旧版/基础配对（`legacy_basic`）严格保留原有的 **3 个只读/发现/问答工具**：`list_agents`、`ask_agent`、`get_result`（未经逐应用显式升级前，绝不开放写入、执行、`start_agent`、`close_agent` 或控制类工具）。
  - **逐应用完整权限升级**：仅在用户对单个已配对桌面端显式执行 `patmat manage upgrade <client-id>`（或配对时显式指定 `--scope full`）后，才单独为该客户端开放全部 **13 个完整管理工具**：`list_agents`、`peek_agent`、`ask_agent`、`send_message`、`start_agent`、`interrupt_agent`、`answer_dialog`、`rename_agent`、`close_agent`、`list_tasks`、`get_result`、`cancel_task`、`resolve_delivery`。已有 legacy 配对绝不会静默提权，升级某一个应用也不会解锁其他应用。
  - 执行 `patmat manage pair <client-id> --app "<path>"` 时，会校验桌面应用身份/来源链、仅在守护进程私有 `0600` 状态文件保存凭据（绝不写入桌面端配置文件），并将桌面 MCP 注册配置直接指向守护进程**已验证的规范 `patmat-rs` 二进制绝对路径**。
  - **配置隔离策略**：Claude Desktop 使用独立配置文件备份并合并；Antigravity Desktop 与 Codex Desktop 因与终端 CLI 共用配置文件，必须在自动合并前证明共享 CLI 隔离（当前仅 macOS 支持，Linux 与 Windows 默认 fail-closed 返回 `BlockedNeedsIsolationProof` 并保持原配置文件字节不变）；DeepSeek Harness Desktop 仅提供应用内 Connectors 配置指引。
  - **配对安全提示**（*配对或升级前请先确认*）：
    - **Claude Desktop（`claude-desktop`）**：部分 Artifact 在获得 `full-access` 权限后可能与 MCP 共用相同的 `Contents/Helpers/disclaimer` 启动辅助程序链。配对期间不要向不可信 Artifact 授予 `full-access` 权限。
    - **DeepSeek Harness Desktop（`deepseek-desktop`）**：连接器 MCP 与内置 `bash` 工具共用 `dsh-desktop-host`；`bash -> execve` 原地进程替换（`exec <patmat-rs> ...`）无法仅凭进程链祖先区分。第三期对来源存在歧义的客户端在敏感管理操作上强制要求独立本机人工确认；配对期间仍应限制不可信的自动化 `bash` 执行，不再使用时执行 `patmat manage revoke deepseek-desktop` 撤销配对。
  - 各桌面端配置与操作手册：[Claude Desktop](docs/desktop/claude.md)、[Antigravity Desktop](docs/desktop/antigravity.md)、[Codex Desktop](docs/desktop/codex.md)、[DeepSeek Harness Desktop](docs/desktop/deepseek.md)。

## `dsh`（DeepSeek CLI）正式 ACP 执行与跨 Daemon 恢复

在第三期中，`dsh`（`--profile acp`）已从第一/二期仅限自检的边界升级为覆盖 `herdr` 与 `hc` 双宿主的**正式纯 ACP 执行**：

- **双角色纯 ACP 执行**：同时支持独立主 Agent（`patmat manage start --kind dsh` / `start_agent`）与父管理子 Agent（`patmat spawn dsh`），覆盖身份发现、`send_message` / `ask_agent` / `ask` / 显式 `reply`、`rename_agent`、`steer`（`awaiting_reply` 阶段）、经 ACP JSON-RPC 的 `peek` + 授权 `answer`（零自动审批）、经 ACP `session/cancel` 的 `interrupt_agent` / `stop`、自动结果采集（`dsh_acp_events`）及经核验的 `close_agent` / `dismiss` 清理。
- **硬性隔离不变量**：对 `dsh` 使用普通窗格文本或按键注入仍然**永久禁止**（`pane_writes == 0`）；未纳管的原始 `dsh` 窗格继续排除在普通名单外并 fail-closed（`client_unsupported`，退出码 `12`）。每个正式 `dsh` 实例都使用独立的 `0700` 隔离目录 `dsh-homes/dh-*`（不触碰 `$HOME/.dsh`）。DeepSeek Harness Desktop（`deepseek-desktop`）的配对与验证完全独立于 `dsh` CLI。
- **跨 Daemon 身份核验与恢复条件**：独立的 `patmat-rs dsh-bridge` 子进程在手动 `patmat daemon stop`、守护进程重启、崩溃或升级期间持续持有 `dsh` stdio，仅在 `exec-handles/*.json` 中持久化严格脱敏的 `0600` 句柄元数据（零提示词、零正文、零凭据）。Daemon 重启后，**仅当以下全部连续性条件均核验通过**时才允许重连（reattach）：
  1. 操作系统真实进程身份（`exec_pid` + 启动时间，以及 `wrapper_pid` + 启动时间）与持久化句柄一致。
  2. 私有 `0600`、非符号链接、同属主 bridge socket 通过安全校验与实时 `probe`。
  3. 满足单调递增的 daemon 代次栅栏（`new_daemon_generation > last_daemon_generation`）。
  4. SQLite `instances` 绑定关系、`herdr`/`hc` 宿主终端连续性、`acp_session_id` 以及当前活跃回合/请求 ID 全部一致。
- 核验通过后会立即回收断连期间完成的结果（`CompletedWhileDetached`）并暴露等待审批的状态（`BlockedWhileDetached`，绝不自动批准）。任一条件不匹配或原进程已退出时，明确上报 `ContinuityGap`（`allow_silent_redispatch = false`）——**绝不**新建会话冒充原会话、绝不静默重派，也绝不误杀无关的替代 PID。
- *验证状态*：确定性沙箱与夹具验证已通过（`dsh_acp_integration`、`grok_dsh_acp_integration`）；**付费真实 `dsh 0.2.2-rc.5` API 回合与真实 `herdr`/`hc` 宿主跨重启续跑仍为 `UNVERIFIED`**（详见 [Issue #45 验证报告](docs/verification/issue-45-grok-dsh-acp.md)）。

## 投递队列、暂停闸门与 `delivery_unknown` 恢复

- **按目标串行 FIFO 队列与输入保护**：发往忙碌目标的消息按目标持久化排队（`delivery_queue`），等待目标空闲且输入框干净后再投递，保护未发送草稿、交互弹窗与正在工作的回合（包括 schema v6 `notification_jobs` 中的代次化延期通知）。
- **卸载/重装暂停闸门与显式确认恢复（`resume-queue`）**：
  - 默认 `patmat uninstall` 会检查仍在运行的、排队中的或处于 `delivery_unknown` 的工作并默认暂停（可选 `--wait` 或 `--continue-with-active-work`），同时保留全部个人数据，并写入 `queue-resume-gate.json`，记录相互独立的 `max_paused_queue_seq` 与 `max_paused_notification_seq` 截止序号（确认为空时记录 `Some(0)`，重装后的全新任务无需人工确认即可正常投递；非空 `Some(N)` 仅暂停 `seq <= N` 的旧项而允许未阻塞目标上的 `seq > N` 新项；旧版无截止值或 WAL 不完整时的 `None`，以及损坏/不可读闸门文件一律 fail-closed 暂停全部待发项）。
  - 重装后（或执行 `install --pause-old-queue` 后），即使开启登录自启，旧待发项也绝不会自动投递。需先用 `patmat daemon resume-queue --dry-run` 预览，再用 `patmat daemon resume-queue --confirm` 显式确认恢复符合条件的已确认未发项（已退出目标与已撤权管理端自动排除）。
- **`delivery_unknown` 隔离与人工裁决**：
  - 若发送途中丢失宿主回执（例如投递中途进程崩溃或断连），该条目进入 `delivery_unknown` 并**仅暂停该目标**，防止后续消息插队或重复执行。执行 `patmat daemon resume-queue --confirm` **绝不会**解除 `delivery_unknown` 目标的暂停。
  - 守护进程会优先在存在可靠证据时尝试只读自动核对；无法自动确认的条目必须由人工通过 `patmat manage resolve-delivery`（或 MCP `resolve_delivery`）在三种模式中显式裁决：
    - `confirm_received`：确认对方已收到提示词并解除该目标后续队列暂停。
    - `abandon`：放弃该不确定条目且不重发，解除目标暂停。
    - `redispatch`：必须显式确认目标未收到，在不伪造宿主回执的前提下分配新的关联任务 ID，并排在同目标后续排队项之前投递。

## 支持情况与验证范围

`patmat doctor --no-start` 会以被动、非阻断方式将本机宿主和 CLI 版本与静态已测版本基线表比对。若版本发生变化会给出提示，但仍保留继续使用的选择；仅版本号匹配本身不等于证明当前机器已完成实机往返。

### 当前第三期验证边界（本机已验证 vs. `UNVERIFIED`）

按照第三期验收原则，单一平台的离线/确定性沙箱测试，或第一/二期历史实测，**绝不替代**目标原生平台运行、干净系统账号安装、真实桌面 GUI 或付费真实 CLI 回合：

- **已在 `macos-arm64` 本机验证（离线 / 确定性 / 沙箱）**：
  - Rust 工作区检查（含 `macos-arm64` 上的 MSRV `1.85.0` 与 Clippy）、跨平台纯逻辑单测与集成套件（`macos_arm64_release_integration`、`linux_platform_integration`、`windows_platform_integration`）、6 个管理入口 × 13 项操作矩阵（`phase3_multi_entry_acceptance`）、5 种执行端真实 Schema 自动结果解析与 `dsh-bridge` ACP 重连夹具、队列闸门与 `delivery_unknown` 恢复套件，以及零落盘金丝雀扫描。
  - 分项验证报告见：[#45 Grok 与 `dsh` ACP](docs/verification/issue-45-grok-dsh-acp.md)、[#49 macOS arm64](docs/verification/issue-49-macos-arm64.md)、[#50 Linux x64/arm64](docs/verification/issue-50-linux-x64-arm64.md)、[#51 Windows x64](docs/verification/issue-51-windows-x64.md)、[#52 多入口与五执行端](docs/verification/issue-52-multi-entry-five-cli.md)，以及 [第三期总验收与四目标发行证据报告（#53）](docs/verification/issue-53-phase3-acceptance.md)（*注：`#53` 当前保留修复前历史候选 `9c6c2c3` 的记录；本轮修复完成并冻结最终候选后，将在 `#53` 追加同候选全量测试与发行产物证据*）。
- **明确标记为 `UNVERIFIED`（待原生平台、干净系统账号、真实 GUI 与授权实机 CLI 补验）**：
  - **`linux-x64`（`ubuntu-24.04`）与 `linux-arm64`（`ubuntu-24.04-arm`）**：原生编译、原生 Rust/Bash 测试、真实 `systemd --user` 开机/重登/手动停止生命周期、真实 `SO_PEERCRED`/`/proc` 与 Polkit/PAM 认证，以及独立非特权系统账号下的发行包安装/升级/卸载（`linux-x64` 与 `linux-arm64` 互不替代）。
  - **`windows-x64`（`windows-latest` 与原生 Windows 宿主）**：原生 `x86_64-pc-windows-msvc` 编译、Windows `cargo clippy -- -D warnings`、PowerShell `install.ps1` / `package-windows-bundle.ps1`、NTFS 句柄身份与 fail-closed DACL、HKCU `Run`、Win32 Named Pipe / TCP 断连、CredUI / Windows Hello 弹窗、Session 0 拒绝、Windows Terminal/PowerShell/`cmd.exe` 调用者绑定，以及**普通非管理员且未开启 Developer Mode** 用户的无符号链接权限安装。
  - **干净 `macos-arm64` 系统账号 / VM**：通过 GitHub Releases 安装正式 release 成品、真实 `launchd` 注销/重新登录加载，以及最终第三期候选上的真实 Touch ID `LocalAuthentication` 验证。
  - **真实交互式桌面 GUI（全部 4 端）**：在真实 `Claude Desktop`、`Antigravity Desktop`、`Codex Desktop`（**仅限 Codex 视图**，ChatGPT Work 不在范围内且不可替代）与 `DeepSeek Harness Desktop` 中实测全部 13 项第三期工具、逐应用 `manage upgrade` 与 `manage revoke`。
  - **付费真实模型回合（全部 5 种执行端 + `kimi`）**：`agy`、`codex`、`dsh`（含真实 `dsh 0.2.2-rc.5` 与真实 `herdr`/`hc` 跨重启续跑）、`claude`、`grok`（含 `#14` 环境/账单/配额缺口）以及真实 `kimi` CLI。

---

### 历史验证基线（第一期与第二期 — 仅作归档参考）

> 下方第一期与第二期章节仅作为历史版本与验收台账归档保留。它们描述的是当时阶段的边界（例如第一/二期禁用普通 `spawn dsh`、桌面管理 MCP 仅含 3 个工具），**不代表**当前第三期能力，也**不替代**第三期同候选验收。

#### 历史第二期集成候选与验收台账（`#34`）

- **已记录的第二期基线代码候选（`phase2-integration` 上的 `622c4af`；`main` 保持 `938b06b` 未动，冻结规格/ADR/Schema 基线 `20e05b0`）**：
  - 覆盖 `#21`–`#33`（`schema_version = 2`、15 个宿主内普通 MCP 工具及全量非阻塞异步 `spawn`/等待、3 个桌面管理 MCP 工具、宿主外 0 工具、可配置 `[retention]`、安装 `--dry-run`/归属保护、受管理子 Agent 回合、`peek`/`steer`/`stop`/`answer`，以及严格屏幕/代答输入零落盘）。
  - **`622c4af` 已实测记录**（精确二进制 SHA-256 与模块溯源见 `#34` 台账）：离线静态/MSRV `1.85.0`/测试套件（`605` 条唯一 Rust 测试 / `964` 次执行 + `76` 条 Bash 用例，0 失败）及隔离实机 `codex 0.177.3 × {herdr 0.9.5, hc 0.1.23}` 工作流（金丝雀零落盘扫描 0 命中）。`phase2-integration` 上的后续审计加固已在 `#34` 台账中按增量记录追加，不覆写 `622c4af` 历史归属。
  - **第二期显式边界与不可替代项**：
    - **`kimi`（`#25`）**：离线契约通过（`kimi_adapter_integration` `5/5`），实机 CLI 为 **`UNVERIFIED`**（本机未安装 `kimi`/`kimi-code`/`kimi-cli`）。
    - **独立系统账号 / VM 正式发行物验收（`#34` AC1）**：**`PENDING_USER_ENV`**（须在独立账号或 VM 中按 `#34` 第 8.2 节清单执行）。
    - **`claude`、`grok`、`agy` 第二期实机 CLI**：**`DEFERRED BY USER`**（`#34` 指定实机目标为 `codex 0.177.3`）；第二期内普通 `spawn dsh` 保持禁用（退出码 `12`）。
    - **`Herdr.app 0.1.21` GUI 桌面视觉重绘**：自动化验收期间未打扰用户正在运行的桌面窗口（已验证 `mods/patmat/main.js` 语法/契约及实机 `patmat.*` token 投影）。
- 完整第二期溯源、二进制 SHA-256、实测观察与推断边界及 `PENDING_USER_ENV` 清单见 [第二期总验收台账（#34）](docs/verification/issue-34-phase2-acceptance.md)。

#### 历史第一期基线与已验收候选（`8dd8ab2`）

- **`patmat doctor` 静态已测基线表**：
  - 宿主：`herdr 0.9.5`、`hc 0.1.23`（`herdr-core` 后端）、`Herdr.app 0.1.21` GUI（*第一期守护进程重构前的旧 README 基线为 `herdr 0.9.5` 与 `Herdr app 0.1.18` / `herdr-core 0.1.22`*）。
  - 第一期有实机功能通过记录的 CLI：`codex 0.177.3`（普通 CLI + `herdr`/`hc` 隔离自检 S1–S4）、`dsh 0.2.2-rc.5`（第一期仅限受控 `dsh_acp` ACP 自检）。
- **历史第一期锁定代码候选（`8dd8ab2`，发布二进制 SHA-256 `ce36070e…`）实机验证范围**：
  - **`8dd8ab2` 完成的 R2 安全与可靠性加固**：`S1` 凭据目录 FD `*at` 恢复与 `PreparedCredentialRemoval` 校验（`Cargo.lock` 严格仅增 1 行 `patmat-store -> "libc"`）、`S2`/`P5` 隔离 `dsh` 目录权限与双层 fail-closed `hc` 清理、`S3` Store 互斥锁自死锁与 SQLite 吞错消除、`S4` `known_dsh_instances` 容量上限（`4096`）与原子 RAII 预留、`S5`/`P4` `test-support` 故障注入门控、`hc 0.1.23` 实机 `hc get` PID 回填、独立双轴 `/code-review` APPROVE（`0` MUST-FIX、`0` SHOULD-FIX）及 9/9 离线 CI 门禁一次全绿（`361` 条唯一 Rust 测试 + `64` 条 Bash 契约测试，0 重试）。`P3`（`doctor --no-start` 的 `prod_runtime_isolated` 隔离契约）经架构裁决为 `DEFER` 并原样保留。
  - **`8dd8ab2` 从零全量同版本实机通过**：`codex 0.177.3` 双宿主 S1–S4 自检（`8/8`）、`dsh 0.2.2-rc.5` ACP 双宿主零凭据探针 + S1–S4（`8/8`，零窗格写入）+ 隔离 `hc` 半途失败清理 + `hc` status 不可用安全拒绝（零 `kill`/`rm`/`stop`）、双宿主 `spawn`/`dismiss`、显式管理 CLI（第一期子集 + Touch ID 取消负测）、被动 `doctor --no-start`（冷启动 `36` 项 / 热启动 `41` 项）、`Herdr.app 0.1.21` 原生轻量烟测，以及全部 **4 桌面端 × 2 宿主（`8/8` 真实 GUI，第一期 3 工具范围）**：
    - Claude Desktop `19.9903.1`（`claude-desktop`，策略 v2 `disclaimer`、离线迟到回复重连、在线 F7 凭据轮换，以及真实 Touch ID `patmat manage revoke` 端到端撤销与重新配对恢复）
    - Antigravity Desktop `2.41.1`（`antigravity-desktop`，`language_server`、真实 `agy 1.5.31` CLI 拒绝、`1 -> 0` 收口；真实 Touch ID `revoke` 为 `NOT EXECUTED`，隔离 `5/5` 通过）
    - Codex Desktop `26.1212.21740`（`codex-desktop`，仅限 Codex 视图，双跳 provenance、并发倒序、真实 `codex 0.177.3` CLI 拒绝、`1 -> 0` 收口；真实 Touch ID `revoke` 为 `NOT EXECUTED`，隔离 `7/7` 通过）
    - DeepSeek Harness Desktop `0.3.0-rc.2`（`deepseek-desktop`，连接器 UI 四项参数配置、在线开关关闭 `1 -> 0` 与 UI 删除逐字节直接还原；真实 Touch ID `revoke` 为 `NOT EXECUTED`，隔离 `5/5` 通过）
  - **沿用历史实机面**：`Herdr.app 0.1.21` 完整浮动名片窗与中文名片（`a6cce2f` 上 `8/8` 实机通过；由 `8dd8ab2` 上述原生烟测补充验证），以及总账保留的上一轮 `5ef039c` 历史基线。
- **第一期明确延期与不可替代项**：
  - **`agy` CLI（`1.5.31`）**：本机 `~/.gemini` 含不安全配置覆写，`8dd8ab2` 实机探针保持 fail-closed `BLOCKED / UNVERIFIED`（退出码 `13`，`block_reason="unsafe_configuration"`，`created=0`，零费用）。
  - **`claude`（`2.1.346`）与 `grok`（`1.0.112`）CLI**：第一期最终验收按用户要求明确延期。
  - **`#16`–`#18` 真实 Touch ID `revoke`**：4 个桌面端均已通过隔离/离线 `revoke` 集成测试（`desktop_*` `24/24`），且 `#19` Claude Desktop 已通过真实 Touch ID `manage revoke` 端到端实机验证；但 Antigravity / Codex / DeepSeek 桌面端的真实 Touch ID `revoke` 为 **`NOT EXECUTED`**。
  - **ChatGPT Work**：不在本次范围内，且不可冒充 Codex Desktop（仅验收 `ChatGPT.app` 的 Codex 视图）。
  - **Gemini** 与 **Kimi**：第一期尚未实测。

完整第一期版本溯源、CI 实跑结果、残余风险及逐项验收记录见 [第一期总验收总账](docs/verification/issue-20-phase1-acceptance.md)。

## 隐私、数据保留与排障

- [隐私、数据保留与费用边界（英文）](docs/privacy-and-retention.md) — `~/.config/patmat/config.toml` 的 `[retention]` 留存窗口、schema v6 `notification_jobs` 字段与保留/清理策略、`queue-resume-gate.json` 独立队列与通知截止序号、屏幕摘录与交互输入零落盘边界（以及与外部模型/终端日志的区别）、零费用与可能计费命令边界、默认 `patmat uninstall` 的 `Left in place:` 清单及显式 `--purge-data`。
- [排障参考手册（英文）](docs/troubleshooting.md) — 按 `patmat doctor` 七层诊断分类的排查方法、常见运行时错误码、`--` 分隔符与 stdin 正文传递约定。

## 许可证

[MIT](LICENSE)
