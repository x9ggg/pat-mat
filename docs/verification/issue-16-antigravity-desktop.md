# Issue #16 验证报告 · Antigravity Desktop（`antigravity-desktop`）

- **Issue**：`#16 [13] Antigravity Desktop 接入`
- **客户端 ID**：`antigravity-desktop`（独立管理服务器名 `patmat-manage`，身份 `mgr:antigravity-desktop`，`pane_id=null`、`session_id=null`）
- **开发分支 / 基线**：`ticket-16`（基于 `phase1-integration` `1e4ddef03cf5e0d709074560a16731c7bef7a310`）
- **验证日期**：`2026-12-13`
- **自主安全边界声明（裁决 #83 第二部分）**：本轮自主执行严格遵守零真实 GUI 操作边界——未调用 `cmux-cua`、AppleScript/Accessibility、未切换焦点、未启动/重启 `Antigravity.app`、未触发 Touch ID / LocalAuthentication、未修改用户真实 `~/.gemini/config/mcp_config.json` 或 `~/.gemini/antigravity/mcp_config.json`、未发起任何付费模型调用。所有自动化测试均在隔离临时 `HOME`、隔离 Daemon 和 mock 宿主中完成；真实桌面 GUI 与 Touch ID 验收行严格保持 `UNVERIFIED — awaiting human Touch ID & GUI run`。

---

## 1. 统一证据矩阵（按裁决 #83 模板）

| 证据层 | `herdr` | `hc` / Herdr app |
|---|---|---|
| Code implementation | `PASS`（`crates/patmat/src/desktop/antigravity.rs`，替换 deny-all stub 为 `policy_version=1` 单跳 `language_server` 策略 + 软链接保活注册辅助） | `PASS`（同左） |
| Offline contract tests | `PASS`（`desktop::antigravity::tests` `3/3`；`patmat` lib `11/11`；workspace `--all-features` `117/117`；`tests/run.sh` Bash `62/62`） | `PASS`（同左） |
| Isolated daemon + MCP | `ISOLATED MCP PASS`（`desktop_antigravity` `4/4`，使用真实编译 `patmat-rs mcp --manage --client antigravity-desktop` + 隔离 Daemon + `chains` 完整 provenance 路径；**不等同于 `REAL DESKTOP PASS`**） | `ISOLATED MCP PASS`（同左，覆盖 `hc/app/ops@t1` 发现、发问、回复与按原编号复查） |
| Native application signature | `PASS`（本机只读 `plutil` + `codesign -dvv -r-` + `codesign --verify --deep --strict` 对 `/Applications/Antigravity.app` `2.40.0`、全部内部 helper 及 `/bin/ls` 对照均返回 exit 0；注：裁决 #83 此前沙盒内曾观测 `CSSMERR_TP_NOT_TRUSTED`，人工验收前仍须在真实用户环境复核） | `PASS`（同左） |
| Real launcher provenance | `UNVERIFIED — awaiting human Touch ID & GUI run`（只读 `ps` 已观察到运行中 `Antigravity.app 2.40.0` 通过 `Contents/Resources/bin/language_server` 启动现有 MCP `cmux-cua` / `mcp-entry.mjs`，但尚未运行真实 `patmat-manage` 配对、启动链校验与真实 `agy` CLI 拒绝验证；因此在真实人工验证完成前，`AntigravityDesktopProfile::registration` 严格保持 `safe_to_suggest_shared_write: false` 且 `reload_instructions` 仅在确认桌面专属 provenance 与 `agy` 失败关闭后才允许写入共享配置） | `UNVERIFIED — awaiting human Touch ID & GUI run` |
| Real Desktop roundtrip | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` |
| Real disable / reconnect | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` |
| Ticket acceptance | `PENDING` | `PENDING` |

> **说明**：`ISOLATED MCP PASS` 仅证明真实编译的 `patmat-rs` 二进制与隔离 Daemon、`AntigravityDesktopProfile`、P0-A/B/C 校验和临时 HOME 配置逻辑正确，**绝不能替代真实 Antigravity Desktop GUI 与 Touch ID 验收**，也不能用 `agy` CLI 代验。

---

## 2. 本机 `/Applications/Antigravity.app` 只读检查证据

以下全部通过只读命令（`plutil`、`codesign`、`ls`、`jq` 仅列键名、`ps`）观测，零写入、零弹窗：

### 2.1 应用与签名元数据

| 检查项 | 观测结果 |
|---|---|
| 主应用路径 | `/Applications/Antigravity.app` |
| `CFBundleShortVersionString` / `CFBundleVersion` | `2.40.0` / `2.40.0` |
| `CFBundleIdentifier` | `com.google.antigravity` |
| `CFBundleExecutable` | `Antigravity`（`Contents/MacOS/Antigravity`） |
| `kSecCodeInfoIdentifier`（主应用） | `com.google.antigravity` |
| `TeamIdentifier` | `EQHXZ8M8AV` |
| `Authority` 链 | `Developer ID Application: Google LLC (EQHXZ8M8AV)` → `Developer ID Certification Authority` → `Apple Root CA` |
| `Notarization Ticket` | `stapled` |
| `CodeDirectory` | `flags=0x10000(runtime)`（Hardened Runtime） |
| `designated requirement` | `identifier "com.google.antigravity" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = EQHXZ8M8AV` |
| `codesign --verify --deep --strict /Applications/Antigravity.app` | **PASS**（exit `0`） |
| `codesign --verify /bin/ls`（系统对照） | **PASS**（exit `0`） |

### 2.2 包内辅助二进制与 `agy` CLI 对照

| 路径 | `Identifier` | `TeamIdentifier` | `codesign --verify --strict` | `AntigravityDesktopProfile` 策略 |
|---|---|---|---|---|
| `Contents/MacOS/Antigravity` | `com.google.antigravity` | `EQHXZ8M8AV` | `OK` | 唯一允许的 Anchor（禁止直接无 helper 启动） |
| `Contents/Resources/bin/language_server` | `language_server` | `EQHXZ8M8AV` | `OK` | **唯一允许的单跳中间 helper**（`role="language_server"`） |
| `Contents/Resources/bin/agy-desktop-helper` | `agy-desktop-helper` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Resources/bin/agy-desktop-rtc` | `agy-desktop-rtc` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Resources/bin/agy-desktop-script` | `agy-desktop-script` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Resources/bin/cable_ble_scanner` | `cable_ble_scanner` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Frameworks/Antigravity Helper.app` | `com.google.antigravity.helper` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Frameworks/Antigravity Helper (Plugin).app` | `com.google.antigravity.helper.Plugin` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Frameworks/Antigravity Helper (Renderer).app` | `com.google.antigravity.helper.Renderer` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `Contents/Frameworks/Antigravity Helper (GPU).app` | `com.google.antigravity.helper.GPU` | `EQHXZ8M8AV` | `OK` | **拒绝** |
| `~/.local/bin/agy`（Antigravity CLI） | `cli` | `EQHXZ8M8AV` | `OK`（包外） | **三重拒绝**（`FORBIDDEN_ORIGIN_BASENAMES` + 无包内 Anchor + 非 `language_server`） |

### 2.3 运行中进程树与共享配置文件只读观测

- 运行中的 `Antigravity.app`（`2.40.0`）只读 `ps` 树：
  - `PID 94920`（`PPID 1`）：`/Applications/Antigravity.app/Contents/MacOS/Antigravity`
  - `PID 94940`（`PPID 94920`）：`/Applications/Antigravity.app/Contents/Resources/bin/language_server --standalone --override_ide_name antigravity ...`
  - `PID 95453`（`PPID 94940`）：`cmux-cua mcp ...`（来自 `~/.gemini/antigravity/mcp_config.json`）
  - `PID 95454`（`PPID 94940`）：`node .../mcp-entry.mjs`
- 共享配置软链接：
  - `~/.gemini/antigravity/mcp_config.json -> /Users/nineofour/.gemini/config/mcp_config.json`（只读 `jq` 键名显示 `top_keys=["mcpServers"]`、`mcpServers_keys=["cmux-cua"]`，未修改任何字节）。
- 结论：Antigravity Desktop 通过 `Contents/Resources/bin/language_server` 托管所有 MCP 服务器；`scripts/patmat` 的 `cmd_mcp` 使用 `exec "$bin" mcp "$@"` 原地替换进程，因此在真实运行时 `patmat-rs` 的直接父进程为 `language_server`，祖父进程为 `Contents/MacOS/Antigravity`。

---

## 3. 自动化实现与测试覆盖

### 3.1 交付文件（仅触碰 #16 独占文件）

- `crates/patmat/src/desktop/antigravity.rs`：实现 `AntigravityDesktopProfile`（`ExpectedIdentity`、`AllowedLaunchChain` `policy_version=1`、单跳 `language_server` `evaluate_origin`、无凭据 `RegistrationPlan`、`ConversationKey::ConnectionLocal`）及软链接保活配置辅助（`resolve_antigravity_config_target`、`preview_antigravity_registration`、`apply_antigravity_registration`、`remove_antigravity_registration`）与 3 组单元测试。
- `crates/patmat/tests/desktop_antigravity.rs`：4 组 `#![cfg(feature = "test-support")]` 隔离 MCP 集成测试：
  1. `antigravity_paired_cross_session_roundtrip_herdr_and_hc_and_requery`：配对验证（`0600` 凭据、v2 `OriginRequirementRecord`、`allowed_launch_chain`、零凭据泄露）、精确 3 工具面与 Phase-3 工具 `-32602` 拒绝、双宿主跨会话发现（`herdr/alpha`、`herdr/beta`、`hc/app`）、歧义目标拒绝、`herdr/beta/db@w1:p2` 与 `hc/app/ops@t1` 唯一标记往返与按原 ask ID 独立复查、P0-C `_meta` 忽略、`PATMAT_MCP_LOG` 零正文/零凭据泄露。
  2. `antigravity_unauthenticated_disconnect_revoke_and_reconnect_recovery`：未认证返回 `[]` + `auth_denied`、错误产品/Team ID/ad-hoc/无效签名配对拒绝、断开连接释放 waiter/connection 计数、离线迟到回复重连按原 ID 恢复且不改写原始归属、在线撤销立即返回 `credential_revoked` + 删除凭据文件 + 旧连接与新重连全拒绝 + 历史记录可经 `patmat manage result` 读取。
  3. `antigravity_shared_config_agy_cli_non_escalation_and_wrong_helpers_rejected`：基于共享软链接配置读取同一 `patmat-manage` 条目，在真实 `0600` 凭据存在且禁止 CLI 授权的条件下，逐一验证 8 种非授权链路（普通 `agy` CLI 同 Team ID、`Antigravity.app` 下 `agy`、无 `language_server` 直接启动、`Antigravity Helper.app`、`agy-desktop-helper`、未签名 `language_server`、多跳 helper、前缀伪造 `.appEvil`）全部返回 `[]` + `auth_denied` + 零投递；另验证已打开连接在 provenance 切换为 `agy` 时无副作用 `tools/list` 立即回落为 `[]`。
  4. `antigravity_temp_home_symlink_preserving_registration_preview_merge_remove`：临时 HOME 下验证零写入预览、软链接保活合并（保留软链接、`0600` 权限、其他顶级字段、既有 `cmux-cua`/`usage-monitor`、零凭据字段）、幂等重跑、仅移除 `patmat-manage`、损坏 JSON / 非对象 `mcpServers` 失败关闭且不改原件。
- `docs/desktop/antigravity.md`：人工配对、注册、双宿主验证、停用撤销与排障手册。
- `docs/verification/issue-16-antigravity-desktop.md`（并同步复制至 `scratch/research/issue-16-antigravity-desktop.md`）。

### 3.2 实测命令与结果（在 `1e4ddef` 基线上运行）

| 命令 | 结果 | 计数 / 细节 |
|---|---|---|
| `cargo fmt --all -- --check` | `PASS` | 零格式差异 |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | `PASS` | 零 warning |
| `cargo build --locked --release --package patmat --bin patmat-rs` | `PASS` | release 构建成功 |
| `cargo test --workspace --locked --features test-support --test desktop_antigravity` | `ISOLATED MCP PASS` | `4 passed, 0 failed` |
| `cargo test --workspace --all-features --locked` | `PASS` | `117 passed, 0 failed`（`patmat` lib `11`、`patmat-rs` bin `13`、`ask_reply` `5`、`card_tell` `2`、`daemon` `4`、`desktop_antigravity` `4`、`doctor` `2`、`management` `8`、`selftest` `5`、`spawn_dismiss` `3`、`wait_result` `5`、`patmat-core` `32`、`patmat-host` `5`、`patmat-proto` `8`、`patmat-store` `10`） |
| `/bin/bash tests/run.sh` | `PASS` | `ALL TESTS PASSED.`（Rust 默认 + `--all-features` `117/117` + Bash 9 组 `62/62`；注：本机无 `shellcheck`，详见 `environment.md`） |
| `pgrep -fl patmat-rs`（本工作区） | `CLEAN` | 本工作区 `swarm-impl-16-f34ea19d` 残留进程数 = `0` |

---

## 4. 人工交接与现场验收清单（Human-Gated）

操作细则见 [docs/desktop/antigravity.md](../desktop/antigravity.md)。人工配对命令（本轮未执行）：

```bash
patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"
```

### 4.1 人工核对清单

- [ ] 确认候选 `build_revision`、`Antigravity.app` 版本（`2.40.0`）、`herdr` / `hc` 版本与 Daemon 版本。
- [ ] 在正常用户环境复核 `codesign --verify --deep --strict /Applications/Antigravity.app`。
- [ ] 确认付费模型调用及 `~/.gemini/config/mcp_config.json` 变更授权。
- [ ] 预览变更并备份 `~/.gemini/config/mcp_config.json`，确认保留 `~/.gemini/antigravity/mcp_config.json` 软链接与其他 `mcpServers`。
- [ ] 运行 `patmat manage pair antigravity-desktop --app "/Applications/Antigravity.app"` 并由本人完成 Touch ID / 密码认证。
- [ ] 注册独立 `patmat-manage`（不含凭据）并重启 Antigravity Desktop。
- [ ] 确认真实 `language_server` 启动链通过（`patmat manage connections` 见 `active_connections >= 1`），且普通 `agy` CLI 经同一共享配置看到的 `patmat-manage` 工具为空 / `auth_denied`、零宿主写入、无认证弹窗。
- [ ] 从真实 Antigravity Desktop 对话调用 `list_agents`，同时看到 `herdr` 与 `hc` 目标。
- [ ] 选择 `herdr` 中真实 Agent 实例，发送本次唯一标记，记录 `ask_id`。
- [ ] 观察目标 `herdr` 真实会话收到问题。
- [ ] 原收件人按 `ask_id` 显式执行 `patmat reply <ask_id>`。
- [ ] 在发起 Antigravity Desktop 对话观察首次答复。
- [ ] 在原对话按原 `ask_id` 独立调用 `get_result` 复查。
- [ ] 对 `hc / Herdr app` 中真实 Agent 实例重复发问、收信、显式回复、首次答复与独立复查。
- [ ] 断开 Antigravity Desktop、由目标提交迟到答复、重连后按原 `ask_id` 复查恢复。
- [ ] 停用 `patmat-manage` 并重启，验证无法继续调用。
- [ ] 运行 `patmat manage revoke antigravity-desktop`，验证凭据移除且历史已答复记录仍可经 `patmat manage result <ask_id>` 读取。
- [ ] 恢复或保留用户明确选择的 `mcp_config.json`，确认软链接与其他服务器完好并记录清理情况。

### 4.2 真实人工运行记录表（待人工填写）

| 字段 | `herdr` 实测值 | `hc / Herdr app` 实测值 |
|---|---|---|
| `build_revision` | `UNVERIFIED — awaiting human Touch ID & GUI run` | `UNVERIFIED — awaiting human Touch ID & GUI run` |
| Antigravity Desktop 版本 | `2.40.0`（待现场复核） | `2.40.0`（待现场复核） |
| 宿主版本 | `UNVERIFIED` | `UNVERIFIED` |
| `daemon_id` / Daemon 版本 | `UNVERIFIED` | `UNVERIFIED` |
| 本次唯一 marker | `UNVERIFIED` | `UNVERIFIED` |
| `ask_id` | `UNVERIFIED` | `UNVERIFIED` |
| 目标实例地址 | `UNVERIFIED` | `UNVERIFIED` |
| 首次答复观察位置 | `UNVERIFIED` | `UNVERIFIED` |
| 独立复查位置 | `UNVERIFIED` | `UNVERIFIED` |
| 脱敏答复摘要 / SHA-256 | `UNVERIFIED` | `UNVERIFIED` |
| 耗时 | `UNVERIFIED` | `UNVERIFIED` |
| 证据来源 | `UNVERIFIED` | `UNVERIFIED` |
| 清理与配置恢复结果 | `UNVERIFIED` | `UNVERIFIED` |
