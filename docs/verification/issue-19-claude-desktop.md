# Issue #19 · Claude Desktop（`claude-desktop`）接入验证报告

> 范围：Issue #19 `[16] Claude Desktop 接入`（`crates/patmat/src/desktop/claude.rs`、`crates/patmat/tests/desktop_claude.rs`、`docs/desktop/claude.md`）。
> 边界声明：本轮为自主 swarm 实现与离线/隔离验证，**严格遵守裁决 #83 第二部分**——零 GUI 自动化、零焦点切换、零启动/重启 `Claude.app`、零 Touch ID / LocalAuthentication 触发、零真实用户配置（`claude_desktop_config.json` / `~/.claude.json`）写入、零付费模型调用。
> **重要区分**：`ISOLATED MCP PASS` 不等于 `REAL DESKTOP PASS`；Claude Code CLI（`claude`）结果绝不替代 Claude Desktop 验收。当前状态为实现完成并进入**人工验收队列**，Issue #19 AC 尚未关闭。

## 1. 统一证据表（裁决 #83 第六部分）

| 证据层 | herdr (`0.9.5`) | hc / Herdr app (`hc 0.1.23`) |
| --- | --- | --- |
| Code implementation | PASS (`crates/patmat/src/desktop/claude.rs`, `policy_version = 1`) | PASS (`crates/patmat/src/desktop/claude.rs`, `policy_version = 1`) |
| Offline contract tests | PASS (`5/5` `desktop::claude` unit tests + temp-HOME config/symlink tests) | PASS (`5/5` `desktop::claude` unit tests + temp-HOME config/symlink tests) |
| Isolated daemon + MCP | ISOLATED MCP PASS (`5/5` `desktop_claude` tests; real compiled `patmat-rs mcp --manage --client claude-desktop` + isolated daemon + mock `herdr`) | ISOLATED MCP PASS (`5/5` `desktop_claude` tests; real compiled `patmat-rs mcp --manage --client claude-desktop` + isolated daemon + mock `hc`) |
| Native application signature | PASS (`plutil` + `codesign -dv -r-` + `codesign --verify --deep --strict` valid on disk in user session; note earlier Codex sandbox probe saw `CSSMERR_TP_NOT_TRUSTED` trust-env error) | PASS (same `/Applications/Claude.app` bundle) |
| Real launcher provenance | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Real Desktop roundtrip | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Real disable / reconnect | UNVERIFIED — awaiting human Touch ID & GUI run | UNVERIFIED — awaiting human Touch ID & GUI run |
| Ticket acceptance | PENDING | PENDING |

## 2. 本机 `/Applications/Claude.app` 只读检查证据

执行命令均为只读检查（未启动应用、未修改配置、未打印任何凭据内容）：

| 检查项 | 观察结果 | 状态 |
| --- | --- | --- |
| `Info.plist` 元数据 | `CFBundleName="Claude"`, `CFBundleExecutable="Claude"`, `CFBundleIdentifier="com.anthropic.claudefordesktop"`, `CFBundleShortVersionString="18.19841.1"`, `CFBundleVersion="18.19841.1"`, `LSMinimumSystemVersion="13.0"` | PASS |
| `codesign -d -r- -vv /Applications/Claude.app` | `Identifier=com.anthropic.claudefordesktop`, `TeamIdentifier=Q6L2SF6YDW`, `Authority=Developer ID Application: Anthropic PBC (Q6L2SF6YDW)`, `Notarization Ticket=stapled`, `designated => identifier "com.anthropic.claudefordesktop" and anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */ and certificate leaf[subject.OU] = Q6L2SF6YDW` | PASS |
| `codesign --verify --deep --strict --verbose=2 /Applications/Claude.app` | `/Applications/Claude.app: valid on disk` & `/Applications/Claude.app: satisfies its Designated Requirement`（注：早期受限沙盒探针曾出现 `CSSMERR_TP_NOT_TRUSTED`；本次真实用户环境复验通过，且生产鉴权要求未做任何放宽） | PASS |
| 候选 helper（静态观察，**未加入白名单**） | `Contents/Frameworks/Claude Helper.app` (`com.anthropic.claudefordesktop.helper`, `Q6L2SF6YDW`, valid on disk)、`Claude Helper (GPU/Plugin/Renderer).app`、`Contents/Helpers/{alt-tool-runner,app-cu-helper,artifact-app-installer,artifact-app-notifier,chrome-native-host,claude-ssh-askpass,disclaimer,permission-fixer,post-update-check,Claude iOS Sim.app}`。依据裁决 #83，在真实 GUI 实测确认前一律默认拒绝。 | PASS（仅记录，未放行） |
| 同 Team ID 非桌面程序（明确拒绝） | `~/.local/share/claude/versions/2.1.339` (`claude 2.1.339`, `Identifier=com.anthropic.claude-code`, `TeamIdentifier=Q6L2SF6YDW`) 与 `~/Applications/Claude Code URL Handler.app` (`CFBundleIdentifier=com.anthropic.claude-code-url-handler`, `Identifier=com.anthropic.claude-code`, `TeamIdentifier=Q6L2SF6YDW`) | PASS（已在配对与来源校验双层拒绝） |
| 配置文件隔离状态（只读 `ls -la`） | `~/Library/Application Support/Claude/claude_desktop_config.json` (`0600`) 与 `~/.claude.json` (`0600`) 为完全独立的两个文件 | PASS（零修改） |

## 3. 已实现内容与隔离验证结果

### 3.1 生产实现（`crates/patmat/src/desktop/claude.rs`）

- 替换原有 deny-by-default stub（`policy_version = 0`）为 `ClaudeDesktopProfile`（`policy_version = 1`）：
  - `expected_identity`: `bundle_id = "com.anthropic.claudefordesktop"`, `signing_id = "com.anthropic.claudefordesktop"`, `team_id = "Q6L2SF6YDW"`, `SigningPolicy::AppleGenericDeveloperId`。
  - `allowed_launch_chain`: `AllowedLaunchChain::direct_only(1)`，仅允许已配对主应用二进制 `Contents/MacOS/Claude` 直连拉起 `patmat-rs`，拒绝所有未经实测验证的中间 helper、unsigned/ad-hoc 二进制、shell/终端宿主、`claude` CLI 与 `Claude Code URL Handler.app`。
  - `evaluate_origin`: 强制核验非截断链、匹配配对 bundle/Team ID、有效 `AppleGenericDeveloperId` 签名、精确主程序路径 `Contents/MacOS/Claude`，并显式拒绝 `com.anthropic.claude-code` 及所有黑名单/非白名单中间进程。
  - `registration`: 生成不含任何凭据的 `patmat-manage` JSON 片段，目标为独立配置 `~/Library/Application Support/Claude/claude_desktop_config.json`（保留无关条目与软链接，不触碰 `~/.claude.json`）。
  - `conversation_key`: 始终返回 `ConversationKey::ConnectionLocal`（遵循 P0-C，忽略未验证的通用 `_meta.{conversation_id,session_id,thread_id}` 及 Codex 专属元数据）。

### 3.2 自动化测试与构建命令结果

基于 `phase1-integration`（`1e4ddef03cf5e0d709074560a16731c7bef7a310`）之上的 `ticket-19` 分支实际执行结果：

| 命令 | 结果 | 用例数 |
| --- | --- | --- |
| `cargo fmt --all -- --check` | PASS | — |
| `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings` | PASS | — |
| `cargo build --locked --release --package patmat --bin patmat-rs` | PASS | — |
| `cargo test --locked -p patmat --lib desktop::claude` | PASS | 5 passed, 0 failed |
| `cargo test --workspace --locked --features test-support --test desktop_claude` | ISOLATED MCP PASS | 5 passed, 0 failed |
| `cargo test --workspace --all-features --locked` | PASS | 120 passed, 0 failed (`patmat` lib 13, `patmat-rs` bin 13, `ask_reply` 5, `card_tell` 2, `daemon` 4, `desktop_claude` 5, `doctor` 2, `management` 8, `selftest` 5, `spawn_dismiss` 3, `wait_result` 5, `patmat-core` 32, `patmat-host` 5, `patmat-proto` 8, `patmat-store` 10) |
| `/bin/bash tests/run.sh` | PASS (`ALL TESTS PASSED.`) | default+all-features Rust (120/0) + 9/9 Bash suites (62/0) |
| `pgrep -fl patmat-rs`（本工作树 `swarm-impl-19-7a1fa51b`） | PASS | 0 stray processes |

### 3.3 `tests/desktop_claude.rs` 覆盖矩阵（`ISOLATED MCP PASS`）

1. **未配对拒绝 + 跨会话双宿主问答 + 断开重连恢复**（`claude_desktop_cross_session_ask_disconnect_late_reply_and_reconnect_recovery`）：
   - 配对前 `tools/list -> []`、`ask_agent -> auth_denied`，零投递。
   - 配对后 `tools/list` 精确返回 3 个管理工具（`list_agents`, `ask_agent`, `get_result`），`list_agents` 发现 `herdr/alpha`、`herdr/beta`（含同名 `db@w1:p2` 消歧）与 `hc/app/ops@t1`。
   - 分别向 `herdr/beta/qa@w1:p3` 和 `hc/app/ops@t1` 发送唯一 nonce，`get_result{wait_seconds:30}` 等待中强杀 Claude Desktop MCP（确认 `active_waiters -> 0`、`active_connections -> 0`）。
   - 断开期间双宿主目标提交迟到答复；新 Claude Desktop MCP 重连后按原 ask ID 取回两份答复，原 `from.id = "mgr:claude-desktop"`、`pane_id = null`、原 `connection_id` 与原 `conversation_id` 保持不变。
   - 验证 `PATMAT_MCP_LOG` 脱敏：无凭据 token、无正文泄露。
2. **并发 Claude Code 身份不混淆 + 同 Team ID 不提权**（`concurrent_claude_code_never_confuses_sender_identity_or_escalates_with_desktop_creds`）：
   - 同一 Daemon 同时运行管理端 Claude Desktop 与宿主内普通 Claude Code（`herdr/alpha/web@w1:p1`），并发向同一收件人 `herdr/alpha/db@w1:p2` 提问并反序回复：Desktop 保持 `from.type=management`, `from.id=mgr:claude-desktop`, `pane_id=null`，Claude Code 保持 `pane_id=w1:p1`，零串线。
   - 即使 `0600` Desktop 凭据留在磁盘，来自 `claude` CLI（版本路径与 `claude` basename）、`Claude Code URL Handler.app`（同 Team `Q6L2SF6YDW`）、未验证 `Claude Helper.app`、未签名 helper 的管理调用均返回 `tools/list -> []` 和 `auth_denied`，零投递。
   - 使用 `Claude Code URL Handler.app`、错误 Team ID、ad-hoc 签名尝试配对均返回 exit 9 / `auth_denied` 且保留原有效凭据。
3. **停用连接 vs 撤销授权 + 历史保留**（`claude_desktop_disable_vs_revoke_disables_immediately_and_preserves_history`）：
   - 仅断开/停用连接时 `active_connections -> 0`，凭据保留，重连可用。
   - 执行 `patmat manage revoke claude-desktop` 后，凭据文件立即删除，在途等待立即以 `credential_revoked` 终止，已打开与新打开的 MCP 均立刻 `tools/list -> []`、`ask_agent`/`get_result -> auth_denied/credential_revoked`；既有历史答复仍可通过显式管理 CLI `patmat manage result <ask_id>` 读回。
4. **临时 HOME 注册/移除与 `~/.claude.json` 隔离**（`claude_desktop_temp_home_config_registration_preserves_entries_and_claude_code_config`）：
   - 合并与移除 `patmat-manage` 完整保留无关顶层键与其他 MCP server，配置文件零凭据，软链接保留，损坏 JSON 安全报错，且 `~/.claude.json` 逐字节未改动。
5. **P0-C 对话元数据防伪造**（`claude_desktop_ignores_spoofed_conversation_metadata_under_real_verified_chain`）：
   - 在真实 `VerifiedChain` 下验证通用 `_meta.{conversation_id,session_id,thread_id}` 与 Codex `_meta["x-codex-turn-metadata"]` 均被忽略，统一落回连接局部 `v_...`。

## 4. 人工交接与真实验收清单（HUMAN-GATED）

详细操作手册见 [`docs/desktop/claude.md`](../desktop/claude.md)。

人工配对命令（本轮未执行）：

```bash
patmat manage pair claude-desktop --app "/Applications/Claude.app"
```

### 人工检查项

- [ ] 确认候选版本（`build_revision`）、Claude Desktop 版本（`18.19841.1`）、宿主版本（`herdr 0.9.5`、`hc 0.1.23`）和 Daemon 版本。
- [ ] 在正常用户环境复核 `/Applications/Claude.app` 签名（`codesign --verify --deep --strict --verbose=2 /Applications/Claude.app`）。
- [ ] 确认付费调用及修改 `~/Library/Application Support/Claude/claude_desktop_config.json` 的明确授权。
- [ ] 预览变更并备份 `claude_desktop_config.json`，确认原有软链接、其他服务器及 `~/.claude.json` 不受影响。
- [ ] 运行 `patmat manage pair claude-desktop --app "/Applications/Claude.app"` 并由本人完成 Touch ID / 密码认证。
- [ ] 注册独立、无凭据的 `patmat-manage` 到 `claude_desktop_config.json`，完全退出并重启 Claude Desktop。
- [ ] 核实真实 MCP 启动链（`ps -o pid,ppid,command` 检查 `patmat-rs` 父进程是否为 `Contents/MacOS/Claude`）及与普通 Claude Code 的隔离情况。
- [ ] 从真实 Claude Desktop 对话调用 `list_agents`。
- [ ] 选择 `herdr` 和 `hc` 中各自的真实 Agent 实例。
- [ ] 发送本次唯一标记（marker），记录 `ask_id`。
- [ ] 观察目标真实会话收到问题且显示 `from=mgr:claude-desktop#... (management)`。
- [ ] 原收件人按编号显式回复（`patmat reply <ask_id>`）。
- [ ] 在发起 Claude Desktop 对话观察首次答复。
- [ ] 在原对话按原编号独立复查（`get_result`）。
- [ ] 完成并发 Claude Code 发送者区分测试（同时运行 Claude Code，确认不借用 CLI pane、不串线）。
- [ ] 断开（退出 Claude Desktop）→ 目标迟到答复 → 重连后按原编号再次复查，确认原发起者/连接/对话记录保持不变。
- [ ] 停用连接（从 `claude_desktop_config.json` 移除并重启），验证无法继续调用。
- [ ] 验证撤销效果（`patmat manage revoke claude-desktop`），确认凭据删除且历史记录可通过 `patmat manage result <ask_id>` 读回。
- [ ] 恢复或保留用户明确选择的配置，记录清理情况与各真实组合的 `build_revision`、版本、`daemon_id`、marker、`ask_id`、目标实例、首次答复位置、复查位置、脱敏答复摘要/哈希、耗时及清理结果。
