# Issue #16 验证报告 · Antigravity Desktop（`antigravity-desktop`）

- **Issue**：`#16 [13] Antigravity Desktop 接入`
- **客户端 ID**：`antigravity-desktop`（独立管理服务器名 `patmat-manage`，身份 `mgr:antigravity-desktop`，`pane_id=null`、`session_id=null`）
- **应用包**：`/Applications/Antigravity.app`（`2.40.0` 于 Phase C / `5ef039c`；**`2.41.1`** 于 R2 `8dd8ab2`，`com.google.antigravity`，Team `EQHXZ8M8AV`）
- **开发与演进修订**：初版实现 `fbe30f3` → 评审修复 `8ad7071` → Phase C 历史实机 `4395b4b` / 裁决 #234 `f10507f`（`safe_to_suggest_shared_write: true`）→ 预合入评审加固 `a936f1f` / `90cdbbc` / `5ef039c` → R2 安全加固（`S1` 凭据目录 FD `*at` 恢复与撤销校验 `dc9c5ec8`/`ad767430`、`S3` Store 自死锁/吞错消除 `5f5c78de`、`S5/P4` 故障注入门控 `b305f019`）→ **最新同版本锁定候选实机验收 `8dd8ab221d32f4eacfe95fe54a9ed1f111942ee8`**（锁定发布二进制 SHA-256 `ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`，常驻 Daemon `d_23a714f607a4aeb998a2c44b4d15f321` PID `68880`）。
- **验证日期**：`2026-12-15`（UTC / R2 Stage B Batch 4C `8dd8ab2` 同版本复验；历史 `5ef039c` 基线 `2026-12-15` CST 与 Phase C 基线 `2026-12-13` UTC 均保留）
- **总体结论**：**PASS（`8dd8ab2` 同版本 `Antigravity.app 2.41.1` 真实 GUI 双宿主问答、原样 `F5` 配置合并、`F4` 单跳 `language_server` + peer 身份、真实 `agy 1.5.31` 共享配置 `auth_denied` 零活跃连接、`F9` `herdr` `delivery_unknown` 恢复、配置逐字节还原软链接完好及停用 `1 -> 0` 全部通过）**；注：离线迟到回复重连与隔离 `revoke` 已在隔离 Daemon 套件（`desktop_antigravity` `5/5`）中通过，**真实 Touch ID `patmat manage revoke antigravity-desktop` 为 `NOT EXECUTED`**（Claude Desktop 的实机撤销结果不替代本客户端）。

---

## 0. R2 Stage B Batch 4C 锁定候选（`8dd8ab2`，`H' = ce36070e…`）同版本实机复验摘要（`Antigravity.app 2.41.1`）

- **配对与 `F5` 原样合并**：`manage pair antigravity-desktop --app /Applications/Antigravity.app --json`（`op_4948549ce36fe390acbe6d74c44bf6bb`，`paired_at=1797339254478`，`policy_version=1`，`cdhash` 由 `7279ed14…` 刷新至 `d9ee1a09b2acbf2184607841951e948d52d73920`，token 轮换 `92ca7c56… -> dcaf14c9…`，`0600`，`0` 残留 `.tmp`/`.prev`），原样合并至 `~/.gemini/config/mcp_config.json`（SHA-256 `474bd4ca…`，`0600`，保活软链接 `~/.gemini/antigravity/mcp_config.json -> ~/.gemini/config/mcp_config.json` 及 `cmux-cua`，未触碰 `~/.gemini/config/config.json`）。
- **自动负测（3/3 PASS，零费用）**：
  1. 直接 shell（`antigravity-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  2. 错误客户端 shell（`codex-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  3. 真实独立 **`agy 1.5.31` CLI** 读取同一共享 `~/.gemini/config/mcp_config.json`（零付费 ACP 探针）：`daemon.log` 精确记录 `manage_authorize` `auth_denied`（`1797339257799`，`duration_ms=454`），`0 active connection(s)`，`~/.gemini/config/config.json` SHA-256 `0fa8f3d3…` 未动。
- **实机单跳 `language_server` 启动链**：`pid=10101 (<locked patmat-rs> mcp --manage --client antigravity-desktop) <- pid=52247 (/Applications/Antigravity.app/Contents/Resources/bin/language_server --override_ide_version 2.41.1 ...) <- pid=52083 (/Applications/Antigravity.app/Contents/MacOS/Antigravity) <- launchd`；活跃连接严格为 **`1 active connection(s)`**（`c_25946ab208a569660101ddc5ad5f43cf` / `v_2de28ba192ed302b0693b4c8c99b6e8d`，`connected_at=1797339289764`；并发运行中的独立 `agy` 子进程 `pid=9780` 被 Daemon 拒绝，未计入活跃连接）。
- **双宿主实机问答（`from_type="management"`, `from_id="mgr:antigravity-desktop"`, `from_connection_id="c_25946ab2…"`, `from_pane_id=null`, `from_session_id=null`）**：
  1. `herdr`（`herdr/pm-b4c-herdr/desk-herdr@w1:p1`）：`mgr-ac5c17866e50c5da6d61e57f68268b84`（`op_9b942c98…`），`created_at=1797339362213`，`execution="unknown"`（`agent_prompt_stalled` + F9 恢复），`saved_at=1797339370654`，回复 `AGY-HERDR-8DD8AB2-OK`。
  2. `hc`（`hc/app/desk-hc@t2j`）：`mgr-bcb9c578ee90d94f1875c3ef843838bd`（`op_28fa3efe…`），`created_at=1797339383428`，`execution="started"`，`saved_at=1797339387415`，回复 `AGY-HC-8DD8AB2-OK`。
- **配置恢复与停用（`1 -> 0`）**：`~/.gemini/config/mcp_config.json` 逐字节恢复至 `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca`（`0600`，软链接完好，11/11 monitored dotfiles 一致）；刷新/退出后 `c_25946ab2…` 断开（`disconnected_at=1797339594090`），`doctor` 与 SQLite 均降至 **`0 active connection(s)`**。

---

## 0B. 历史上一轮候选（`5ef039c`）同版本实机复验摘要（`Antigravity.app 2.40.0`，已被第 0 节 `8dd8ab2` 更新）

- **配对与 `F5` 原样合并**：`manage pair antigravity-desktop --app /Applications/Antigravity.app --json`（`op_a79a3d5ef53ee2033fe36aff8e34e532`，`paired_at=1797269975757`，零 secret 输出），生成片段 `command == <locked patmat-rs>`（`5ef039c`）、`args == ["mcp", "--manage", "--client", "antigravity-desktop"]`、零 `env`；原样合并至 `~/.gemini/config/mcp_config.json`（保活软链接 `~/.gemini/antigravity/mcp_config.json -> ~/.gemini/config/mcp_config.json` 及 `cmux-cua`，未触碰 `~/.gemini/config/config.json`）。
- **自动负测（3/3 PASS）**：
  1. 直接 shell（`antigravity-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  2. 错误客户端 shell（`codex-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  3. 真实独立 **`agy 1.5.30` CLI** 读取同一共享 `~/.gemini/config/mcp_config.json`：输出 **`NONE`**（`42.76s`），`0 active connection(s)`，`daemon.log` 记录 `manage_authorize` `auth_denied`（`1797269977684`，`duration_ms=452`），`config.json` 未被改动。
- **实机单跳 `language_server` 启动链**：`pid=16616 (<locked patmat-rs> mcp --manage --client antigravity-desktop) <- pid=16589 (/Applications/Antigravity.app/Contents/Resources/bin/language_server ...) <- pid=16574 (/Applications/Antigravity.app/Contents/MacOS/Antigravity) <- launchd`；活跃连接 `c_00c09914c81e485471c487554ec00973`（`v_a6f02b8e1bf4f471d4af22f814ebcef3`，`connected_at=1797270149960`，`doctor` 报告 `1 active connection(s)`）。
- **双宿主实机问答（`from_type="management"`, `from_id="mgr:antigravity-desktop"`, `from_pane_id=null`, `from_session_id=null`）**：
  1. `herdr`（`herdr/patmat-b4-desk/desk-herdr@w1:p1`）：`mgr-29ada612aa107e8ddac2b35654262091`（`op_e1f71f12…`），`created_at=1797270208327`，`delivery_state="unknown"`（`agent_prompt_stalled`；经 **F9 MCP `err_with_data`** 携带持久化 `ask_id` 并通过 `get_result` 精确恢复），`saved_at=1797270211996`，回复 `AGY-5EF039C-HERDR-A`（SHA-256 `4555da57…861db79`）。
  2. `hc`（`hc/app/desk-hc@t25`）：`mgr-c3288e78e064b9b5b251b8c7e4d69f3b`（`op_a90ceb28…`），`created_at=1797270238304`，`delivery_state="delivered"`，`execution="started"`，`saved_at=1797270241694`，回复 `AGY-5EF039C-HC-B`（SHA-256 `93038548…3f6897`）。
- **配置恢复与停用（`1 -> 0`）**：`~/.gemini/config/mcp_config.json` 逐字节恢复至 `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca`（`0600`，软链接完好）；重启 `Antigravity.app` 后 `c_00c09914…` 断开（`disconnected_at=1797270613751`），`doctor` 与 SQLite 均降至 **`0 active connection(s)`**。

---

## 1. 统一证据矩阵（按裁决 #83 / #234 模板）

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
|---|---|---|
| Code implementation | **PASS**（`crates/patmat/src/desktop/antigravity.rs`，`policy_version=1` 单跳 `language_server` + 软链接保活辅助；`f10507f` 按裁决 #234 更新 `safe_to_suggest_shared_write: true`） | **PASS**（同左） |
| Offline contract tests | **PASS**（`desktop::antigravity::tests` + 临时 HOME 软链接配置测试） | **PASS**（同左） |
| Isolated daemon + MCP | **ISOLATED MCP PASS**（`desktop_antigravity` `5/5`，含 `F4` peer 校验、断开/迟到回复/重连与在线撤销 `credential_revoked`） | **ISOLATED MCP PASS**（同左） |
| Native application signature | **PASS**（`/Applications/Antigravity.app` `2.40.0` / `2.41.1` 及 `Contents/Resources/bin/language_server` `Security.framework` / `codesign --verify --deep --strict` 通过） | **PASS**（同左） |
| Real launcher provenance | **PASS**（`8dd8ab2` 实机 `2.41.1`：`pid=10101 patmat-rs <- pid=52247 Contents/Resources/bin/language_server <- pid=52083 Contents/MacOS/Antigravity`，`1 active connection(s)`；同共享配置下真实 `agy 1.5.31` CLI 记 `daemon.log` `auth_denied` / `0 active`，直接 shell 与错误客户端均记 `[]`/`auth_denied`） | **PASS**（同左） |
| Real Desktop roundtrip & `get_result` | **PASS**（`8dd8ab2` 实机：`herdr/pm-b4c-herdr/desk-herdr@w1:p1`，`mgr-ac5c17866e50c5da6d61e57f68268b84`，回复 `AGY-HERDR-8DD8AB2-OK`；`herdr` 如实返回 `delivery_unknown` + `F9` 无重发，独立 `get_result` 取回精确 token） | **PASS**（`8dd8ab2` 实机：`hc/app/desk-hc@t2j`，`mgr-bcb9c578ee90d94f1875c3ef843838bd`，回复 `AGY-HC-8DD8AB2-OK`；`execution=started`，首次答复与独立 `get_result` 精确匹配） |
| Real disable / reconnect / revoke | **LIVE DISABLE PASS**（`8dd8ab2`：恢复配置并刷新/退出 `Antigravity.app` 后连接 `1 -> 0`，`disconnected_at=1797339594090`）；离线迟到回复重连与隔离 `revoke` 通过 `desktop_antigravity` `5/5`；**真实 Touch ID `manage revoke`：`NOT EXECUTED`**（Claude 实机撤销不代验本客户端） | **LIVE DISABLE PASS**（同左） |
| Ticket acceptance | **PASS**（`8dd8ab2` 同版本 `2.41.1` 真实 GUI 验收通过；`safe_to_suggest_shared_write: true` 已于 `f10507f` 落地） | **PASS**（同左） |

---

## 2. 本机 `/Applications/Antigravity.app` 只读检查证据

### 2.1 应用与签名元数据

| 检查项 | 观测结果 |
|---|---|
| 主应用路径 | `/Applications/Antigravity.app` |
| `CFBundleShortVersionString` / `CFBundleVersion` | `2.40.0` / `2.40.0` |
| `CFBundleIdentifier` / `kSecCodeInfoIdentifier` | `com.google.antigravity` |
| `CFBundleExecutable` | `Antigravity`（`Contents/MacOS/Antigravity`） |
| `TeamIdentifier` | `EQHXZ8M8AV`（`Developer ID Application: Google LLC (EQHXZ8M8AV)`） |
| `Notarization Ticket` / `CodeDirectory` | `stapled` / `flags=0x10000(runtime)`（Hardened Runtime） |
| `codesign --verify --deep --strict /Applications/Antigravity.app` | **PASS**（exit `0`） |

### 2.2 包内辅助二进制与 `agy` CLI 策略

| 路径 | `Identifier` | `TeamIdentifier` | `AntigravityDesktopProfile` 策略 |
|---|---|---|---|
| `Contents/MacOS/Antigravity` | `com.google.antigravity` | `EQHXZ8M8AV` | 唯一允许的 Anchor（禁止无 helper 直连） |
| `Contents/Resources/bin/language_server` | `language_server` | `EQHXZ8M8AV` | **唯一允许的单跳中间 helper**（`role="language_server"`） |
| `Contents/Resources/bin/agy-desktop-{helper,rtc,script}`, `cable_ble_scanner`, `Antigravity Helper*.app` | 各自 ID | `EQHXZ8M8AV` | **拒绝** |
| `~/.local/bin/agy`（`agy 1.5.30` CLI） | `cli` | `EQHXZ8M8AV` | **三重拒绝**（`FORBIDDEN_ORIGIN_BASENAMES` + 无包内 Anchor + 非 `language_server`） |

---

## 3. 历史 Phase C 真实 GUI 实测证据（`4395b4b`，已被第 0 节 `8dd8ab2` 与第 0B 节 `5ef039c` 复验更新）

所有配对均由用户在真实 macOS 会话中完成本人 Touch ID 授权；配置修改前已做 `0700`/`0600` 备份并在测试后逐字节恢复。

### 3.1 共享配置注册与真实 `agy 1.5.30` 拒绝证明（非提权负测）

- **注册方式**：临时向 `~/.gemini/config/mcp_config.json` 合并无凭据条目 `patmat-manage`（`command: "$BIN"`, `args: ["mcp", "--manage", "--client", "antigravity-desktop"]`），保留软链接 `~/.gemini/antigravity/mcp_config.json -> ~/.gemini/config/mcp_config.json` 及既有 `cmux-cua`。
- **直接 shell 负测**：`tools/list` → `{"tools": []}`；`tools/call list_agents` → `auth_denied`（`desktop launch chain for antigravity-desktop was truncated or unreadable`）。
- **真实独立 `agy 1.5.30` CLI 负测**：执行 `agy -p ...`（`conversation_id: aa6da04b-8eec-4706-a460-b0cd1eb19b32`）读取完全相同的共享 `~/.gemini/config/mcp_config.json` → 确认 `patmat-manage` 返回 **`NONE`（0 个工具）**，零 Touch ID 弹窗，零宿主投递；运行中父 `agy`（PID `90609`）拉起 `pid 8292`（`patmat-rs mcp --manage --client antigravity-desktop`）被 Daemon 拒绝（`daemon.log`: `manage_authorize` `auth_denied`，`0 active connection(s)`）。

### 3.2 真实单跳 `language_server` 启动链观测

合作重启 `Antigravity.app`（PID `6790`）后，`patmat doctor --json --no-start` 报告：`management client antigravity-desktop (Antigravity Desktop) paired; 1 active connection(s).`

实机 `ps` 进程链（leaf → root）：
```text
pid=6881 ppid=6834: <BIN> mcp --manage --client antigravity-desktop
pid=6834 ppid=6790: /Applications/Antigravity.app/Contents/Resources/bin/language_server --standalone --override_ide_name antigravity ...
pid=6790 ppid=1:    /Applications/Antigravity.app/Contents/MacOS/Antigravity
```

### 3.3 真实双宿主 GUI 问答与独立 `get_result` 记录

在 Antigravity Desktop GUI 新对话 `"Patmat-Manage MCP Test Steps"` 中，确认严格仅暴露 3 个工具（`list_agents`、`ask_agent`、`get_result`），`list_agents` 同时发现 `herdr/patmat-desk-verify/desk-herdr@w1:p1`（`instance:i_8598255784d61dc7dbfd4a7daeee86f8`）与 `hc/app/desk-hc@t23`（`instance:i_bd6fdac1430d08976ffcd019b91bf8d5`）。

| 字段 | `herdr 0.9.5` 实测值 | `Herdr.app 0.1.21` / `hc 0.1.23` 实测值 |
|---|---|---|
| `build_revision` | `4395b4b7ff500b088b6d81e99ebe196c76e1690e`（后续 `f10507f` 更新 `safe_to_suggest_shared_write: true`） | 同左 |
| Antigravity Desktop 版本 | `2.40.0`（`com.google.antigravity`，Team `EQHXZ8M8AV`） | 同左 |
| `daemon_id` / PID | `d_e2adecf3299b74207a442d658c933e02` / PID `75361` | 同左 |
| 发送者归属（SQLite & 目标窗格） | `from_type="management"`, `from_id="mgr:antigravity-desktop"`, `from_connection_id="c_d89c8e62b41159f93507cdd44d39bbd2"`, `from_conversation_id="v_bea3acec9ea7f6d23ebef001f6c13592"`, `pane_id=null`, `session_id=null` | 同左 |
| 本次唯一 marker / nonce | `AGY-DESK-HERDR-20261214-0122A` | `AGY-DESK-HC-20261214-0122B` |
| `ask_id` / `operation_id` | `mgr-9d2854eb0da551141aa41fbaf7aade83` / `op_7d6b1604042c637952de13c7e61c4756` | `mgr-df014a870e3e9f324f9a7c67d9255817` / `op_8610f53b5762591626aee3bf4e64f1c4` |
| 目标实例地址 | `herdr/patmat-desk-verify/desk-herdr@w1:p1`（`codex 0.177.3`） | `hc/app/desk-hc@t23`（`codex 0.177.3`） |
| 投递与首次答复 | `herdr 0.9.5` 如实返回 `delivery_unknown`（`agent_prompt_stalled`，无自动重发）；目标于 `saved_at=1797182654659`（`+6.7s`）回复 `AGY-DESK-HERDR-20261214-0122A` | `delivery="delivered"`, `execution="started"`（`receipt=true`）；目标于 `saved_at=1797182669834` 回复 `AGY-DESK-HC-20261214-0122B` |
| 独立 `get_result` 复查 | Antigravity Desktop GUI 内独立调用 `get_result` 精确匹配 `AGY-DESK-HERDR-20261214-0122A` | Antigravity Desktop GUI 内独立调用 `get_result` 精确匹配 `AGY-DESK-HC-20261214-0122B` |
| 停用与配置恢复 | 恢复 `~/.gemini/config/mcp_config.json`（SHA-256 `614f30590ce9fcad639eb173cc7dedefa55ffe556a714d85a7124a7fe16e6cca` 逐字节一致，软链接完好）并重启 `Antigravity.app`（PID `12886`）→ `doctor` 连接 **`1 -> 0`** | 同左 |

---

## 4. `safe_to_suggest_shared_write: true` 裁决与边界（`f10507f`）

依据 Codex 裁决 #234（`ruling_claude_disclaimer.md` §Question 2），鉴于 Phase C 已实机证实双宿主成功、精确单跳 `language_server` 签名、同一共享配置下真实 `agy 1.5.30` 无工具且 `auth_denied`、shell 拒绝及停用 `1 -> 0`：
- `c977a1b` / `f10507f` 已将 `crates/patmat/src/desktop/antigravity.rs` 的 `safe_to_suggest_shared_write` 从 `false` 更新为 **`true`**（同步更新 `tests/desktop_antigravity.rs` 及 `docs/desktop/antigravity.md`），保持 `ConfigIsolation::SharedWithCli` 与 `policy_version = 1`（无需重新配对）。
- 此字段**仅允许输出共享配置注册建议**，绝不授权自动修改用户配置文件；保留备份、解析软链接目标、保留无关服务器及零凭据字段要求。

---

## 5. 自动化与隔离套件覆盖

- `crates/patmat/tests/desktop_antigravity.rs`（`5/5` `ISOLATED MCP PASS`）：覆盖双宿主跨会话往返与复查、`F4` 直连 IPC peer 身份校验、未认证拒绝与断开/迟到回复/重连/在线撤销（`credential_revoked` + 凭据删除 + 历史可读）、非授权链路拒绝及临时 HOME 软链接保活注册/移除。
- 全量离线验证见 [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md)。
