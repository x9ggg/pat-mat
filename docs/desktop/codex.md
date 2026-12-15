# Codex Desktop (`codex-desktop`) 管理接入指南

> **验收与作用域边界（裁决 #83 / Issue #17）：**
> 本文档及 `codex-desktop` 管理入口**仅**适用于 `/Applications/ChatGPT.app` 内的 **Codex 视图**。
> **ChatGPT Work** 与终端 **Codex CLI（`codex`）** 均不能代替 Codex Desktop 完成接入或验收。

## 1. 产品身份与签名策略

`CodexDesktopProfile`（`crates/patmat/src/desktop/codex.rs`）在配对（P0-A）与运行时来源核验（P0-B）中强制核对以下固定身份：

| 字段 | 预期值 |
|---|---|
| `client_id` | `codex-desktop` |
| 主应用路径 | `/Applications/ChatGPT.app` |
| `CFBundleIdentifier` | `com.openai.codex` |
| `kSecCodeInfoIdentifier` | `com.openai.codex` |
| `CFBundleExecutable` | `Contents/MacOS/ChatGPT` |
| Apple Team ID (`subject.OU`) | `2DC432GLL2`（`Developer ID Application: OpenAI OpCo, LLC`） |
| 签名策略 | `AppleGenericDeveloperId`（拒绝 ad-hoc、未签名、其他 Bundle ID 或其他 Team ID） |
| 管理身份 | `mgr:codex-desktop`（`pane_id = null`、`session_id = null`） |
| 管理 MCP 工具集 | 仅 `list_agents`、`ask_agent`、`get_result` |

### 允许与拒绝的启动链（`policy_version = 2`，严格有序双跳）

- **唯一允许（按 leaf → root 精确顺序，`allow_direct_launch = false`）**：
  `patmat-rs` ← `Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex`（`CFBundleIdentifier = com.openai.codex.cli`，`kSecCodeInfoIdentifier = codex`，Team `2DC432GLL2`，经 `KERN_PROCARGS2` 验证真正顶层子命令为 `app-server`）← `Contents/Frameworks/Codex Framework.framework/Versions/<numeric-ver>/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)`（`CFBundleIdentifier = com.openai.codex.helper`，`kSecCodeInfoIdentifier = com.openai.codex.helper`，Team `2DC432GLL2`，单段纯数字版本号目录，经 `KERN_PROCARGS2` 验证同时具备 `--type=utility` 与 `--utility-sub-type=node.mojom.NodeService`）← `/Applications/ChatGPT.app/Contents/MacOS/ChatGPT`（`com.openai.codex`，Team `2DC432GLL2`）。
  - 所有三个 Apple Developer ID 签名节点均执行动态 + 静态 `.app` bundle 一致性校验（`signing_id`、`team_id`、`cdhash` 与封印 `CFBundleIdentifier` 必须与运行进程一致）。
  - 仅在该严格有序双跳链整体匹配且 `argv` 角色校验通过时，于 `hops[0]` 精确豁免 `codex` basename；`codex` 仍保留在全局 `FORBIDDEN_ORIGIN_BASENAMES` 中。
- **强制拒绝（Fail-Closed）**：
  - `ChatGPT.app` 直接启动（0 跳）、单跳（仅 `Aperitif` 或仅 `CodexCLI.app`）及逆序链（`[Aperitif, CodexCLI]`）；
  - 任何交互式 shell、终端宿主（`herdr` / `hc` / `tmux` / `zsh` 等）；
  - 外部 `codex` CLI（例如 Homebrew 安装的 `/opt/homebrew/.../bin/codex`，包括默认与 `--no-daemon`，即使拥有相同 OpenAI Team ID `2DC432GLL2`）；
  - 应用包内未签名的 `Contents/Resources/codex-cli/bin/codex`（`#!/bin/sh` 包装脚本，`code object is not signed at all`）；
  - `CodexCLI.app` 的非 `app-server` 模式（例如 `exec-server`、`exec`、`app-server proxy/daemon`、伪造 `-c x=app-server exec`）或 `Aperitif` 的非 `NodeService` 角色（如 `gpu-process`、`NetworkService`、`StorageService`）；
  - 非纯数字版本目录或路径遍历（如 `Current`、`..`、`159.0-beta`）；
  - 任何错误 Bundle ID、错误 Team ID、ad-hoc 或未签名进程。

> **为什么 `safe_to_suggest_shared_write` 仍必须保持 `false`（裁决 #234）：**
> Phase C、`5ef039c`（`26.1209.41427` build `40556`）与 `8dd8ab2`（`26.1212.21740`）已在 `/Applications/ChatGPT.app` 实机验证了严格双跳链、Codex 视图并发倒序问答与独立 `codex` CLI 拒绝；但实机观察到 `ChatGPT.app` 启动即拉起全局 `CodexCLI.app/.../codex app-server`，而 **ChatGPT Work 或其他共享 broker 无法冒用该通道的负例尚未实机验证（`UNVERIFIED`）**。因此代码继续保持 `safe_to_suggest_shared_write = false`，后续获授权补齐 Work/broker 隔离及默认 CLI / `--no-daemon` 负测前不得放开共享写入建议；若证实无法区分来源，运行时也必须拒绝该共享 broker。

## 2. 共享配置安全与注册片段（`~/.codex/config.toml`）

Codex Desktop 与终端 `codex` CLI 共享 `~/.codex/config.toml`（`ConfigIsolation::SharedWithCli`，`safe_to_suggest_shared_write = false`）。

- **严禁**把管理凭据、token 或密钥写入 `~/.codex/config.toml`（凭据只保存在 `~/.local/state/patmat/credentials/codex-desktop.token`，权限 `0600`）。
- **必须保留**已有普通 `[mcp_servers.patmat]`（含 `args = ["mcp"]` 与 `env_vars`），不要给普通服务器添加 `--manage`。
- **不得破坏**软链接、注释及其他 `[mcp_servers.*]` 配置。
- 独立管理服务器片段（直接使用 `patmat manage pair codex-desktop` 输出的经 Daemon 校验的 `patmat-rs` 绝对二进制路径，切勿使用 `~/.local/bin/patmat` Bash 包装脚本）：

```toml
[mcp_servers.patmat-manage]
command = "/Users/example/pat-mat/target/release/patmat-rs"
args = ["mcp", "--manage", "--client", "codex-desktop"]
```

普通 `codex` CLI 读取同一配置启动 `patmat mcp --manage --client codex-desktop` 时，因缺乏经签名核验的 `ChatGPT.app` 启动链，`tools/list` 返回 `[]`，所有管理调用返回 `auth_denied` 且零宿主投递。

## 3. 并发对话归属与元数据规则（P0-C）

- 仅解析每次 `tools/call` 中经验证的 `_meta["x-codex-turn-metadata"].thread_id`（逐次解析，不跨调用缓存），由 Daemon 结合凭据哈希单向派生局部作用域 ID `v_<32hex>`，原始 `thread_id` 永不外泄到对外响应或调试日志。
- 忽略通用未验证字段 `_meta.conversation_id`、`_meta.session_id`、`_meta.thread_id` 以及继承的环境变量 `CODEX_THREAD_ID`。
- 缺少或畸形的 `x-codex-turn-metadata` 回退到连接局部 `v_<32hex>` ID，并通过 JSON-RPC `id` 与持久化 `ask_id` 精确关联。

## 4. 人工配对、并发验收与停用步骤

> 以下步骤涉及 Touch ID / LocalAuthentication、用户配置修改与真实 Desktop 界面操作，必须由人类本人在明确授权后执行。

### 4.1 前置检查与配对

```bash
# 1. 复核本机 ChatGPT.app 版本与签名
plutil -p /Applications/ChatGPT.app/Contents/Info.plist | grep -E 'CFBundle(Identifier|Executable|ShortVersionString|Version)'
codesign --verify --deep --strict --verbose=2 /Applications/ChatGPT.app

# 2. 预览并备份 ~/.codex/config.toml（保留软链接与 [mcp_servers.patmat]）
ls -la ~/.codex/config.toml
cp -P ~/.codex/config.toml ~/.codex/config.toml.bak.$(date +%Y%m%d%H%M%S)

# 3. 交互式配对（触发本人 Touch ID / 系统密码认证）
patmat manage pair codex-desktop --app "/Applications/ChatGPT.app"
```

### 4.2 真实 Codex 视图问答与并发 A/B 验收

1. 确认已注册 `[mcp_servers.patmat-manage]` 后重启 `/Applications/ChatGPT.app`，切换到 **Codex 视图**（切勿使用 ChatGPT Work）。
2. 在 Codex 视图中调用 `list_agents`，分别确认可见的 `herdr` 与 `hc / Herdr app` 目标，记录实际目标地址与版本。
3. **并发 A/B 倒序测试**：
   - 在 Codex 视图同时打开对话 A 与对话 B；
   - 对话 A 发送带唯一标记 `M-A` 的 `ask_agent`（记录 `ask_a`）；
   - 对话 B 发送带唯一标记 `M-B` 的 `ask_agent`（记录 `ask_b`）；
   - 先由 B 的真实收件人执行 `patmat reply <ask_b>`，再由 A 的真实收件人执行 `patmat reply <ask_a>`；
   - 核对对话 A 仅收到 A 的答复、对话 B 仅收到 B 的答复，且在原对话分别用 `get_result(ask_a)` 与 `get_result(ask_b)` 独立复查一致。
4. **断开重连复查**：发送一个等待中的问题后关闭/重启 Codex 视图，在收件人回复后重新打开 Codex 视图，用原 `ask_id` 调用 `get_result` 确认仍可取回且原发起身份不变。

### 4.3 停用与撤销

```bash
# 1. 撤销管理凭据（立即断开活动连接并删除 0600 凭据文件，历史记录保留）
patmat manage revoke codex-desktop

# 2. 确认连接已归零
patmat manage connections --json
```

随后从 `~/.codex/config.toml` 移除 `[mcp_servers.patmat-manage]`（保留 `[mcp_servers.patmat]` 及其他配置）并重启 `/Applications/ChatGPT.app`。确认已撤销后 `tools/list` 返回 `[]`，`ask_agent`/`get_result` 返回拒绝。
