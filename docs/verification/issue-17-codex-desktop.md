# Issue #17 验证报告 · Codex Desktop (`codex-desktop`) 接入

- **Issue**：`#17 [14] Codex Desktop 接入`
- **客户端 ID**：`codex-desktop`
- **唯一有效验收对象**：`/Applications/ChatGPT.app` 内的 **Codex 视图**（**ChatGPT Work 与终端 `codex` CLI 均不可代验**）
- **基线提交**：`phase1-integration` (`1e4ddef03cf5e0d709074560a16731c7bef7a310`)
- **自主执行边界**：严格遵守裁决 #83 第二部分 —— 零 GUI 自动化、零 Touch ID / LocalAuthentication 触发、零真实 `~/.codex/config.toml` 修改、零应用启停、零付费模型调用。

---

## 1. 统一证据分级表（裁决 #83 第六节）

> `ISOLATED MCP PASS` 仅证明真实编译的 `patmat-rs mcp --manage --client codex-desktop` 与隔离 Daemon、模拟身份及模拟双宿主之间协议与安全策略通过，**不等价于 `REAL DESKTOP PASS`**。

| 证据层 | herdr | hc / Herdr app |
|---|---|---|
| Code implementation | PASS (`crates/patmat/src/desktop/codex.rs`) | PASS (`crates/patmat/src/desktop/codex.rs`) |
| Offline contract tests | PASS (5/5 `desktop::codex` 单元测试；13/13 `desktop::` 单元测试) | PASS (5/5 `desktop::codex` 单元测试；13/13 `desktop::` 单元测试) |
| Isolated daemon + MCP | ISOLATED MCP PASS (5/5 `desktop_codex` 集成测试) | ISOLATED MCP PASS (5/5 `desktop_codex` 集成测试) |
| Native application signature | PASS（主应用 `/Applications/ChatGPT.app` `26.1209.41427` 与 `Codex (Aperitif).app` 验签通过）；FAIL（`codex-cli/bin/codex` 未签名，`code object is not signed at all`，已 fail-closed 拒绝） | PASS（同左）；FAIL（`codex-cli/bin/codex` 未签名，已 fail-closed 拒绝） |
| Real launcher provenance | BLOCKED / UNVERIFIED — awaiting human Touch ID & GUI run（见第 2.3 节实机进程树发现） | BLOCKED / UNVERIFIED — awaiting human Touch ID & GUI run（见第 2.3 节实机进程树发现） |
| Real Desktop roundtrip | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Real disable / reconnect | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Ticket acceptance | PENDING | PENDING |

---

## 2. `/Applications/ChatGPT.app` 只读检查记录

### 2.1 主应用元数据与签名

执行只读命令：

```bash
plutil -p /Applications/ChatGPT.app/Contents/Info.plist | grep -E 'CFBundle(Identifier|Name|DisplayName|Executable|ShortVersionString|Version)'
codesign -dv --verbose=4 -r- /Applications/ChatGPT.app
codesign --verify --deep --strict --verbose=2 /Applications/ChatGPT.app
```

观察结果（2026-12-13 本地用户态只读检查，未启动或重启应用）：

| 检查项 | 实际观察 | 结果 |
|---|---|---|
| 应用路径 | `/Applications/ChatGPT.app` | PASS |
| 实际版本 / Build | `26.1209.41427` / build `40556`（注：早期 `environment.md` / `ruling_seq80.md` 探针观察到更新前版本 `26.1209.22210` / build `38863`，Bundle ID 与 Team ID 保持不变） | PASS |
| `CFBundleIdentifier` | `com.openai.codex` | PASS |
| `CFBundleExecutable` | `ChatGPT`（`Contents/MacOS/ChatGPT`） | PASS |
| `TeamIdentifier` | `2DC432GLL2`（`Developer ID Application: OpenAI OpCo, LLC`） | PASS |
| `CDHash` | `188b01c171d52d96a17b52921a8c208b680f1fb6` | PASS |
| `Notarization Ticket` | `stapled` | PASS |
| `designated requirement` | `identifier "com.openai.codex" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = "2DC432GLL2"` | PASS |
| `codesign --verify --deep --strict` | `valid on disk`、`satisfies its Designated Requirement`（`exit=0`；注：此前在无 trustd 的只读沙箱中曾出现 `CSSMERR_TP_NOT_TRUSTED`，本次用户态复核已正常通过） | PASS |

### 2.2 应用包内 Helper 与 CLI 签名检查

| 路径 | 标识 / Team ID | 验签观察 | 策略处理 |
|---|---|---|---|
| `Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app` | `com.openai.codex.helper` / `2DC432GLL2` | Developer ID 有效、`Notarization Ticket=stapled`、`CDHash=51b1bc51b79ac8a0d65ab3b5bfd55a9d6722ae85` | 列入精确路径单跳 helper 白名单（`codex_aperitif_helper`） |
| `Contents/Resources/codex-cli/bin/codex` | 无签名（328 B `#!/bin/sh` 脚本，`exec` 至 `CodexCLI.app`） | **FAIL**：`code object is not signed at all` (`exit=1`) | **永久拒绝**（`FORBIDDEN_ORIGIN_BASENAMES` + 未签名 + `codex-cli/` 路径拒绝） |
| `Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex` | `CFBundleIdentifier=com.openai.codex.cli`、`Identifier=codex` / `2DC432GLL2` | Developer ID 有效、`valid on disk`（`exit=0`） | **拒绝**（不能凭包内路径前缀或相同 Team ID 放行；且命中公共 P0-B `FORBIDDEN_ORIGIN_BASENAMES`） |
| `/opt/homebrew/lib/node_modules/@openai/codex/.../bin/codex`（外部终端 CLI） | `Identifier=codex` / `2DC432GLL2` | Developer ID 有效，但在 `.app` 外且父进程为终端 shell | **永久拒绝**（证明相同 `Identifier` + Team ID 绝不足以授权） |

### 2.3 实机运行进程树发现（重要阻塞记录）

对已运行中的 `/Applications/ChatGPT.app` 做只读 `ps -ww -o pid,ppid,args` 检查，观察到现有普通 `[mcp_servers.patmat]` 的真实启动链为：

```text
PID 15177 (ppid 1)     /Applications/ChatGPT.app/Contents/MacOS/ChatGPT
  └─ PID 15848 (15177) .../Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)
                       --type=utility --utility-sub-type=node.mojom.NodeService --user-data-dir=.../Library/Application Support/Codex
       └─ PID 15924 (15848) /Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex ... app-server ...
            └─ PID 16963 (15924) bash /Users/nineofour/.local/bin/patmat mcp
```

关键结论：
1. 当前 `ChatGPT.app` 的 Codex 视图通过 `Codex (Aperitif).app` → `CodexCLI.app/Contents/MacOS/codex app-server` 启动 `~/.codex/config.toml` 中的 MCP 服务。
2. 因 `CodexCLI.app/Contents/MacOS/codex` 的可执行文件名为 `codex`，公共层 `provenance.rs` 的 `FORBIDDEN_ORIGIN_BASENAMES` 会拒绝该中间进程；同时 `Codex (Aperitif).app` 位于带版本号的 framework 路径 `Versions/159.0.8154.59/...` 下。
3. 依照裁决 #83，本轮**不弱化 P0-B 认证不变量**，保持 `safe_to_suggest_shared_write = false` 并如实标为 `BLOCKED / UNVERIFIED`，待人工验收时确认 Codex 视图与 ChatGPT Work 的进程隔离与是否需要由公共层统一支持经核验的 `ChatGPT.app -> Codex (Aperitif) -> CodexCLI.app` 受控链。

---

## 3. 自动化与隔离 MCP 验证结果

| 检查命令 | 结果 | 实际通过数 |
|---|---|---|
| `cargo fmt --all -- --check` | PASS | — |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | PASS | 0 warnings |
| `cargo build --locked --release --package patmat --bin patmat-rs` | PASS | — |
| `cargo test --locked -p patmat --lib desktop::` | PASS | 13 passed, 0 failed（含 5/5 `desktop::codex::tests::*`） |
| `cargo test --workspace --locked --features test-support --test desktop_codex` | ISOLATED MCP PASS | 5 passed, 0 failed |
| `cargo test --workspace --all-features --locked` | PASS | 120 passed, 0 failed（patmat lib 13, patmat-rs bin 13, ask_reply 5, card_tell 2, daemon 4, desktop_codex 5, doctor 2, management_integration 8, selftest_integration 5, spawn_dismiss 3, wait_result 5, patmat-core 32, patmat-host 5, patmat-proto 8, patmat-store 10） |
| `/bin/bash tests/run.sh` | PASS | 默认+all-features Rust 120/0 + 9/9 Bash 套件 62/0（ALL TESTS PASSED） |
| `pgrep -fl patmat-rs \| grep swarm-impl-17` | PASS | 0 个残留进程 |

### `desktop_codex` 隔离 MCP 用例覆盖明细（5/5）

1. `codex_desktop_two_host_roundtrip_unique_nonce_and_requery`：覆盖 `Codex (Aperitif).app` helper 链与 `ChatGPT.app` 直连链、跨 `herdr`（`alpha`/`beta`，含同名 `db` 消歧 `ambiguous_target`）与 `hc/app/ops@t1` 发现、唯一 nonce 提问、原收件人回信、首次答复与原 `ask_id` 复查、`0600` 凭据权限及 `PATMAT_MCP_LOG` 脱敏（零 token / 正文 / 原始 `thread_id` 泄露）。
2. `codex_desktop_concurrent_conversations_ab_out_of_order_and_metadata_isolation`：覆盖单 MCP 进程内对话 A/B（不同 `_meta["x-codex-turn-metadata"].thread_id`）并发提问 + 倒序回复（先 B 后 A）、A→B→A 交替零缓存、忽略通用未验证 `_meta.{conversation_id,session_id,thread_id}` 与继承 `CODEX_THREAD_ID`（回退连接局部 `v_...`）、无关终端 Agent 窥探拒绝（`not_authorized`）、以及双连接并发取消其一等待者不影响另一方且迟到回复仍可按原 ID 查回。
3. `codex_desktop_rejects_shared_cli_unsigned_bundled_codex_and_spoofed_products`：覆盖配对拒绝（错误 Bundle ID `com.openai.chatgpt-work`、错误 Team ID、ad-hoc 签名）、外部 `codex` CLI / 未签名 `codex-cli/bin/codex` / 包内 `CodexCLI.app/Contents/MacOS/codex` / 未授权 `Codex (Renderer).app` 全部返回 `tools/list -> []`、`ask_agent`/`list_agents` -> `auth_denied` 且零宿主投递，以及普通 `patmat mcp` 在宿主外即使设置 `PATMAT_MANAGE=1` 也零提权。
4. `codex_desktop_disconnect_reconnect_and_live_revocation_fail_closed`：覆盖等待中断开连接（活跃连接数归零）→ 迟到回复 → 重连按原 `ask_id` 查回 → 在途等待中执行 `patmat manage revoke codex-desktop` 立即中断返回 `credential_revoked` 并删除 `0600` 凭据文件 → 旧连接与新连接均 `tools/list -> []` 且 `get_result` fail-closed → 重新配对后历史记录不丢失。
5. `codex_desktop_temp_home_toml_registration_symlink_and_conflict_handling`：覆盖临时 `HOME` 下软链接 `~/.codex/config.toml` 合并/幂等重入/移除 `[mcp_servers.patmat-manage]`，保留软链接、`[mcp_servers.patmat]`（含 `env_vars`）及无关配置，且管理段零凭据、零 `env_vars`。

---

## 4. 人工验收交接清单（Human Touch ID & GUI Run）

配对命令（交接材料，本轮未执行）：

```bash
patmat manage pair codex-desktop --app "/Applications/ChatGPT.app"
```

- [ ] 确认候选版本（`build_revision`）、`ChatGPT.app` 版本、宿主版本（`herdr` / `hc`）与 Daemon 版本。
- [ ] 在正常用户环境复核 `/Applications/ChatGPT.app` 签名（`codesign --verify --deep --strict --verbose=2 /Applications/ChatGPT.app`）。
- [ ] 确认付费模型调用及 `~/.codex/config.toml` 配置变更授权。
- [ ] 预览变更，备份 `~/.codex/config.toml`，保留原有软链接、`[mcp_servers.patmat]` 及其他服务器。
- [ ] 运行 `patmat manage pair codex-desktop --app "/Applications/ChatGPT.app"` 并由本人完成 Touch ID / 系统密码认证。
- [ ] 注册独立 `[mcp_servers.patmat-manage]`（零凭据），重启 `/Applications/ChatGPT.app` 并切换到 **Codex 视图**（禁止以 ChatGPT Work 或 Codex CLI 代验）。
- [ ] 确认真实 MCP 启动链与普通 `codex` CLI 隔离情况（核对第 2.3 节 `CodexCLI.app` provenance 结论）。
- [ ] 从真实 Codex 视图对话调用 `list_agents`。
- [ ] 分别选择 `herdr` 与 `hc / Herdr app` 中的真实 Agent 实例。
- [ ] 发送本次唯一标记，记录 `ask_id`。
- [ ] 观察目标真实会话收到问题。
- [ ] 原收件人按编号显式执行 `patmat reply <ask_id>`。
- [ ] 在发起 Codex 视图对话观察首次答复。
- [ ] 在原对话按原编号调用 `get_result` 独立复查。
- [ ] 完成 Codex 视图并发 A/B 倒序问答，核对对话 A 与对话 B 无串线。
- [ ] 断开、重连、按原编号再次复查。
- [ ] 停用 `[mcp_servers.patmat-manage]` 连接，验证无法继续调用。
- [ ] 运行 `patmat manage revoke codex-desktop` 验证撤销效果，确认历史记录未丢失。
- [ ] 恢复或保留用户明确选择的配置，记录清理情况。

### 人工验收证据记录模板

| 字段 | herdr | hc / Herdr app |
|---|---|---|
| `build_revision` | PENDING | PENDING |
| `codex_desktop_version` | PENDING | PENDING |
| `host_version` | PENDING | PENDING |
| `daemon_version` / `daemon_id` | PENDING | PENDING |
| `marker` (Conv A / Conv B) | PENDING | PENDING |
| `ask_id` (Conv A / Conv B) | PENDING | PENDING |
| `target_instance` | PENDING | PENDING |
| `first_reply_location` | PENDING | PENDING |
| `requery_location` | PENDING | PENDING |
| `redacted_reply_digest` | PENDING | PENDING |
| `elapsed_ms` | PENDING | PENDING |
| `evidence_source` | PENDING | PENDING |
| `cleanup_result` | PENDING | PENDING |
