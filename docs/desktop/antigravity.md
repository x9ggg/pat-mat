# Antigravity Desktop（`antigravity-desktop`）管理接入指南

本手册用于人工完成 **Antigravity Desktop**（`/Applications/Antigravity.app`）与 `patmat` 常驻 Rust Daemon 的安全配对、注册、真实验证、停用与撤销。

> **安全边界提示**：
> - 所有桌面管理能力统一复用 `patmat mcp --manage --client antigravity-desktop`（独立服务器名 `patmat-manage`），第一期仅开放 `list_agents`、`ask_agent`、`get_result` 三个只读/问答工具。
> - 严禁在 `mcp_config.json` 中写入任何凭据、token 或密钥；桌面凭据仅由 `patmat manage pair` 写入 `0600` 私有凭据文件。
> - 不能用 `agy` CLI（Antigravity CLI）的协作结果替代 Antigravity Desktop 验收。

---

## 1. 已验证的应用身份与启动链

通过只读检查与实机验证本机 `/Applications/Antigravity.app`（`2.40.0` / `2.41.1`）得到的产品身份与 MCP 启动链如下：

| 项目 | 实测值 |
|---|---|
| 客户端 ID | `antigravity-desktop` |
| 主应用路径 | `/Applications/Antigravity.app` |
| 主应用版本 | `2.40.0`（Phase C / `5ef039c`）、`2.41.1`（`8dd8ab2`） |
| Bundle ID / Signing ID | `com.google.antigravity` |
| Apple Developer Team ID | `EQHXZ8M8AV`（`Developer ID Application: Google LLC (EQHXZ8M8AV)`） |
| 主应用可执行文件 | `Contents/MacOS/Antigravity` |
| MCP 启动中间进程（唯一允许） | `Contents/Resources/bin/language_server`（`kSecCodeInfoIdentifier="language_server"`，Team `EQHXZ8M8AV`，hardened runtime） |
| 会话归属策略（P0-C） | `ConnectionLocal`（忽略通用 `_meta.{conversation_id,session_id,thread_id}`，按连接局部 `v_<32hex>` + JSON-RPC id + 持久化 ask ID 关联） |

### 为什么共享 `mcp_config.json` 不会让 `agy` CLI 提权？

本机配置结构为：

```text
~/.gemini/antigravity/mcp_config.json -> ~/.gemini/config/mcp_config.json
```

`agy` CLI 与 Antigravity Desktop 读取同一份 `~/.gemini/config/mcp_config.json`，但 Daemon 在每一次 `tools/list` 与工具调用时都会执行内核 peer PID 完整启动链校验：

1. **通用黑名单（P0-B）**：`agy` 及所有交互式 shell/终端/CLI broker 在任意层级（含 `.app` 内部）均被直接拒绝。
2. **主应用锚点校验**：必须追溯到已配对 `.app` 包内的 `Contents/MacOS/Antigravity`（`com.google.antigravity` + `EQHXZ8M8AV` + designated requirement）。`agy` 位于 `~/.local/bin/agy`，Signing ID 为 `cli`，即使同属 Google Team ID `EQHXZ8M8AV` 也无法通过校验。
3. **单跳 helper 策略**：仅允许 `patmat-rs -> Contents/Resources/bin/language_server -> Contents/MacOS/Antigravity` 单跳链路（`policy_version = 1`，无需重新配对）。直接启动、`Antigravity Helper*.app`、`agy-desktop-helper`、未签名/ad-hoc helper、多跳链及路径前缀伪造均默认拒绝（`tools/list` 返回 `[]`，强制调用返回 `auth_denied`，零宿主投递）。
4. **共享配置写入建议（`safe_to_suggest_shared_write = true`，裁决 #234）**：基于 Phase C 实机双宿主验证（`Antigravity.app 2.40.0` + `agy 1.5.30` 同配置拒绝 `0` 工具 / `auth_denied` + 停用 `1 → 0` 与配置 SHA-256 / 软链接恢复），`ConfigIsolation::SharedWithCli` 已批准输出共享配置注册建议。该标志**仅允许建议人工合并**，绝不授权自动修改 `~/.gemini/config/mcp_config.json`；仍必须遵守备份、解析软链接真实目标、保留软链接与无关服务器、严禁写入凭据等要求，如未来版本出现不同共享拓扑或可复用 broker 需重新评估。

---

## 2. 配对前准备与配置备份

在开始真实人工操作前，先在普通终端核对环境并备份配置：

```bash
# 1. 核对 patmat、Daemon 与宿主状态
patmat version
patmat doctor --no-start
herdr --version
hc --version

# 2. 核对 Antigravity.app 签名与版本（正常用户环境）
plutil -p /Applications/Antigravity.app/Contents/Info.plist | egrep 'CFBundle(Identifier|ShortVersionString|Executable)'
codesign -dvv -r- /Applications/Antigravity.app
codesign --verify --deep --strict /Applications/Antigravity.app

# 3. 核对软链接与现有 MCP 服务器（不打印任何敏感值）
ls -la ~/.gemini/antigravity/mcp_config.json ~/.gemini/config/mcp_config.json
jq '{top_keys: keys, mcpServers: (.mcpServers // {} | keys)}' ~/.gemini/config/mcp_config.json

# 4. 备份原配置（只备份目标文件，保留软链接不动）
cp -p ~/.gemini/config/mcp_config.json ~/.gemini/config/mcp_config.json.bak.$(date +%Y%m%d-%H%M%S)
```

---

## 3. 人工配对（Touch ID / LocalAuthentication）

在具备真实 TTY 的终端中运行：

```bash
patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"
```

- 按提示完成本人 **Touch ID / 密码认证**（不支持也不允许 `--yes` 绕过）。
- 配对流程会先用 macOS `Security.framework` 校验 `com.google.antigravity` + `EQHXZ8M8AV` + Apple Generic Developer ID 策略，校验通过后才签发 `0600` 私有凭据并输出不含凭据的 `patmat-manage` 注册片段。

确认连接记录已建立：

```bash
patmat manage connections
```

---

## 4. 注册 `patmat-manage` 并重载 Antigravity Desktop

将以下**不含凭据**的条目合并进 `~/.gemini/config/mcp_config.json`（即 `~/.gemini/antigravity/mcp_config.json` 软链接指向的实际文件），保留所有其他顶级字段与既有 `mcpServers`：

```json
{
  "mcpServers": {
    "patmat-manage": {
      "command": "/Users/example/pat-mat/target/release/patmat-rs",
      "args": ["mcp", "--manage", "--client", "antigravity-desktop"]
    }
  }
}
```

> 请直接使用 `patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"` 输出的 `command`（即 Daemon 自身校验后的绝对 `patmat-rs` Rust 二进制路径，切勿填写 `~/.local/bin/patmat` Bash 包装脚本）。

**保留软链接的安全合并方式**（修改目标文件而非覆盖软链接）：

1. 始终编辑目标文件 `~/.gemini/config/mcp_config.json`（或先 `realpath` 解析软链接后再写入目标文件）。
2. 写完后核对软链接未被替换：
   ```bash
   ls -la ~/.gemini/antigravity/mcp_config.json
   # 应仍显示 -> /Users/<you>/.gemini/config/mcp_config.json
   ```
3. 重启 **Antigravity Desktop**，让 `Contents/Resources/bin/language_server` 启动 `patmat-manage`。
4. 核对 `patmat manage connections` 中 `antigravity-desktop` 的 `active_connections >= 1`。

---

## 5. 人工验收操作清单（双宿主 `herdr` + `hc / Herdr app`）

### 5.1 验证 `agy` CLI 无法提权（共享配置负例）

1. 在终端启动普通 `agy`（或运行 `agy mcp list` / 尝试调用 `patmat-manage`）。
2. 确认在 `agy` 中 `patmat-manage` 的工具列表为空（`[]`），若强制调用 `ask_agent` 返回 `auth_denied`、零宿主写入且不弹出 Touch ID。

### 5.2 `herdr` 宿主真实往返与复查

1. 在 Antigravity Desktop 对话中调用 `list_agents`，确认能看到目标 `herdr` 会话中的真实 Agent 实例。
2. 选定唯一目标地址（例如 `herdr/<session>/<name>@<pane>`），使用本次唯一标记（如 `AGY-LIVE-HERDR-<timestamp>`）调用 `ask_agent`，记录返回的 `ask_id` 及 `from.id = mgr:antigravity-desktop`、`pane_id = null`。
3. 观察目标真实终端窗口收到带该唯一标记的问题。
4. 由原收件人显式执行 `patmat reply <ask_id>` 回复。
5. 在 Antigravity Desktop 发起对话中确认收到首次答复。
6. 在同一对话按原 `ask_id` 独立调用 `get_result`，确认内容、原始发件人、原始连接/对话 ID 一致。

### 5.3 `hc / Herdr app` 宿主真实往返与复查

对 `hc/app/<name>@<terminal>` 重复 5.2 的全部步骤，使用新的唯一标记（如 `AGY-LIVE-HC-<timestamp>`），分别记录目标、ask ID、首次答复位置、独立复查位置和耗时。

### 5.4 断开、迟到回复与重连恢复

1. 从 Antigravity Desktop 发起一个新 `ask_agent` 并记录 `ask_id`。
2. 关闭或重启 Antigravity Desktop（确认 `patmat manage connections` 中 `active_connections` 归零）。
3. 由原收件人在桌面端离线期间提交 `patmat reply <ask_id>`。
4. 重新打开 Antigravity Desktop，在对话中按原 `ask_id` 调用 `get_result`，确认取回迟到答复且原始发起身份未改写。

---

## 6. 停用、撤销与清理

```bash
# 1. 从 ~/.gemini/config/mcp_config.json 移除 patmat-manage（保留软链接与其他服务器）
#    或恢复第 2 节创建的备份文件

# 2. 重启 Antigravity Desktop

# 3. 撤销桌面授权（会删除 0600 私有凭据文件，并立即断开/拒绝任何残留连接）
patmat manage revoke antigravity-desktop

# 4. 确认撤销后仍可经管理 CLI 读取历史已答复记录
patmat manage result <ask_id>
```

---

## 7. 常见故障排查

| 错误码 / 现象 | 原因 | 处理方式 |
|---|---|---|
| `tools/list` 返回 `[]` 或 `auth_denied` | 未配对、凭据已被撤销、或不是由 `/Applications/Antigravity.app/Contents/Resources/bin/language_server` 启动（例如从 `agy` CLI 或其他 helper 启动） | 确认已运行 `patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"`，且在 Antigravity Desktop 内而非 `agy` 中调用 |
| `auth_denied`（提示 `re-pairing is required`） | 持久化的配对记录为旧版 v1 或应用签名策略变更 | 重新运行 `patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"` |
| `credential_revoked` | 当前连接已断开或已被 `patmat manage revoke` 撤销 | 如需恢复，重新配对并重启 Antigravity Desktop |
| `ambiguous_target` | 多个工作区会话存在同名 Agent（例如 `herdr/alpha/db` 与 `herdr/beta/db`） | 先调用 `list_agents` 获取完整限定地址（`herdr/<session>/<name>@<pane>` 或 `hc/app/<name>@<addr>`）再发问 |
