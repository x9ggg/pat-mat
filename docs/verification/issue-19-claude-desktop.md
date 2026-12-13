# Issue #19 · Claude Desktop（`claude-desktop`）接入验证报告

- **Issue**：`#19 [16] Claude Desktop 接入`（`crates/patmat/src/desktop/claude.rs`、`crates/patmat/tests/desktop_claude.rs`、`docs/desktop/claude.md`）
- **客户端 ID**：`claude-desktop`（独立管理服务器名 `patmat-manage`，身份 `mgr:claude-desktop`，`pane_id=null`、`session_id=null`）
- **应用包**：`/Applications/Claude.app`（`18.19841.1`、`com.anthropic.claudefordesktop`、Team `Q6L2SF6YDW`）
- **开发与演进修订**：初版策略 v1 `c40f5aa`（`direct_only`，在 Phase C `4395b4b` 如实 fail-closed 拦截真实 `Contents/Helpers/disclaimer` 单跳启动链）→ 裁决 #234 策略 v2 实现 **`f10507fe87457ad9d491d49402c82da427a1ba44`**（`c977a1b`，生产发布二进制 SHA-256 `c25a2176c04fa67a076d1a8a12d34582bb45a458ccd265733950dd5a8e54840b`，常驻 Daemon `d_aa8bf37114020950026953adad1b84ad` PID `92770`，用户本人 Touch ID 重新配对 `paired_at=1797187858623`, `policy_version=2`）。
- **验证日期**：`2026-12-13`（UTC；本地 CST `2026-12-14 02:52–03:11`）
- **总体结论**：**PASS（策略 v2 真实 GUI 双宿主问答、实机单跳 `Contents/Helpers/disclaimer --pgroup` 8 参数 + peer 绑定 provenance、完整 `0 -> 1 -> 0 -> 1 -> 0` 连接生命周期、离线 `+7.5s` 迟到回复与重连新对话 `get_result` 恢复、双负测边界拒绝与配置清理全部通过）**。
- **诚实范围边界与残余风险**：
  1. **并发 `Claude Code`（`claude` CLI）发送者分离**：**`DEFERRED BY USER`**（未启动 `claude` CLI；隔离套件 `desktop_claude` 已验证）。
  2. **在线 `patmat manage revoke claude-desktop` Touch ID 撤销**：已在隔离 Daemon 套件 `desktop_claude` 验证，未在 Phase C 实机单独执行 Touch ID 撤销点击。
  3. **Artifact `full-access` 共用 `disclaimer` 残余风险（裁决 #234）**：详见第 4 节。

---

## 1. 统一证据表（裁决 #83 / #234）

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
| --- | --- | --- |
| Code implementation | **PASS**（`crates/patmat/src/desktop/claude.rs` `policy_version = 2`、`allow_direct_launch = false`、唯一允许单跳 `Contents/Helpers/disclaimer` + 精确 8 参数 `KERN_PROCARGS2` 与 IPC peer 绑定） | **PASS**（同左） |
| Offline contract tests | **PASS**（`desktop::claude`、`provenance`、`manage` 裸 Mach-O 验签与 8 参数 argv 单元测试） | **PASS**（同左） |
| Isolated daemon + MCP | **ISOLATED MCP PASS**（`desktop_claude` 集成套件，含单跳 v2、旧 v1 配对拒绝、断开/迟到回复/重连、Claude Code 并发分离与在线撤销） | **ISOLATED MCP PASS**（同左） |
| Native application signature | **PASS**（`/Applications/Claude.app` `18.19841.1` 与裸 Mach-O `Contents/Helpers/disclaimer` `codesign --verify --strict` valid on disk，Team `Q6L2SF6YDW`） | **PASS**（同左） |
| Real launcher provenance | **PASS**（`f10507f` 实机：`pid=402 patmat-rs <- pid=388 Contents/Helpers/disclaimer --pgroup -- <patmat-rs> mcp --manage --client claude-desktop <- pid=273 Contents/MacOS/Claude`；双负测 `direct shell` 与 `shell via disclaimer` 均返回 `[]` / `auth_denied` exit `9`） | **PASS**（同左） |
| Real Desktop roundtrip & `get_result` | **PASS**（`herdr/patmat-claude-verify/herdr-c19@w1:p1`，`mgr-e675c01e5f3b99da1abe2a60096425a4`，nonce `CLAUDE-V2-HERDR-20261214-0255A`，`herdr` `delivery_unknown` 后 `get_result` 精确取回） | **PASS**（`hc/app/hc-c19@t24`，`mgr-cdc70d4fdce2e801dd1f75357b835ea7`，nonce `CLAUDE-V2-HC-20261214-0255B`，`delivered` + `execution=started`） |
| Real disconnect / late reply / reconnect / disable | **PASS**（精确连接生命周期 **`0 -> 1 -> 0 -> 1 -> 0`**；退出后 `+7.5s` 离线迟到回复 `mgr-3cca6e985ff2328c7ca5217a168ae7b2` 在重连新对话 Chat 2 经 `get_result` 精确恢复且保留原 `from: mgr:claude-desktop#c_850cae6ffa0817014482f70badee9f78`；恢复配置退出后归零；实机 `manage revoke` 由隔离套件覆盖） | **PASS**（同左） |
| Concurrent `Claude Code` CLI separation | **`DEFERRED BY USER`**（未启动 `claude` CLI；隔离套件已验证） | **`DEFERRED BY USER`**（同左） |
| Ticket acceptance | **PASS（附裁决 #234 Artifact `full-access` 残余风险与 `Claude Code` 延期说明）** | **PASS（同左）** |

---

## 2. 策略演进记录（v1 实机 Fail-Closed → 裁决 #234 → v2 实机 PASS）

1. **Phase C 策略 v1 实机拦截（`4395b4b`）**：
   - 依据裁决 #83，初版 `claude.rs`（`policy_version = 1`）严格执行 `direct_only`，在实机证实前拒绝一切 `Contents/Helpers/*`。
   - 实机启动 `Claude Desktop 18.19841.1` 时，观测到其通过签名辅助程序 `Contents/Helpers/disclaimer --pgroup -- <BIN> mcp --manage --client claude-desktop` 启动 MCP；策略 v1 如实 fail-closed 拒绝（`daemon.log` 记 `auth_denied`，`0 active connection(s)`，`tools/list -> []`），未做任何绕过。
2. **Codex 裁决 #234（`ruling_claude_disclaimer.md`）与 `f10507f`（`c977a1b`）实现**：
   - 将 `claude.rs` 的 `LAUNCH_CHAIN_POLICY_VERSION` 升至 **`2`**（使所有 v1 旧配对自动 fail-closed 失效，强制用户重新 Touch ID 配对），保持 **`allow_direct_launch: false`**。
   - 仅允许唯一有序单跳链：`[Contents/Helpers/disclaimer (id=disclaimer, bundle_id=None, Team=Q6L2SF6YDW, AppleGenericDeveloperId, 裸 Mach-O 验签 + 运行态与磁盘 CDHash 一致性校验, ProcessArgvRole::ClaudeDisclaimerMcp)] -> Contents/MacOS/Claude (com.anthropic.claudefordesktop, Team=Q6L2SF6YDW)`。
   - `ProcessArgvRole::ClaudeDisclaimerMcp` 强制 `KERN_PROCARGS2` 精确 8 参数匹配：`[verified_disclaimer_abs_path, "--pgroup", "--", canonical_verified_patmat_rs_peer_path, "mcp", "--manage", "--client", "claude-desktop"]`，拒绝 `--exec`/`--ports-only`/`--responsible`、多/少/乱序参数、shell 包装及错误客户端。

---

## 3. 策略 v2 真实 GUI 端到端实测证据（`f10507f`）

### 3.1 实机单跳进程链与 `0 -> 1 -> 0 -> 1 -> 0` 连接生命周期

- **无凭据配置合并**：仅将 `mcpServers["patmat-manage"] = {"command": "$BIN", "args": ["mcp", "--manage", "--client", "claude-desktop"]}` 写入 `~/Library/Application Support/Claude/claude_desktop_config.json`（`0600`，零 `env`、零凭据）。
- **实机 `ps -axo pid,ppid,comm,args`（leaf → root）**：
  ```text
  pid=402 ppid=388: <BIN> mcp --manage --client claude-desktop
  pid=388 ppid=273: /Applications/Claude.app/Contents/Helpers/disclaimer --pgroup -- <BIN> mcp --manage --client claude-desktop
  pid=273 ppid=1:   /Applications/Claude.app/Contents/MacOS/Claude
  ```
- **连接计数与 SQLite 状态演进（`doctor --json --no-start` + 只读 SQLite 核验）**：
  1. 启动前：`0 active connection(s)`，`paired_at=1797187858623`，`last_used_at=null`。
  2. **Session 1（PID `273` / `patmat-rs` PID `402`）**：**`1 active connection(s)`**，`connection_id="c_850cae6ffa0817014482f70badee9f78"`，`conversation_id="v_6c9ec20e509c1d5231ec11daa588b5f2"`，`connected_at=1797188076520`。
  3. **退出离线（PID `273` 退出）**：**`0 active connection(s)`**，`disconnected_at=1797188626798`。
  4. **Session 2 重连（PID `8734`）**：**`1 active connection(s)`**，新连接 `c_7656b5091119600c506b1d2714f47dd3`，新对话 `v_d0d10593f3005eb1eb206957b086eb96`，`connected_at=1797188673404`。
  5. **停用恢复并退出（PID `8734` 退出）**：**`0 active connection(s)`**，`disconnected_at=1797189022401`。

### 3.2 跨宿主问答、离线 `+7.5s` 迟到回复与重连新对话 `get_result` 恢复

在 Chat 1（`"Patmat-manage MCP agent test"`，连接 `c_850cae6ffa0817014482f70badee9f78`）中确认严格仅暴露 3 个工具（`mcp__claude-device__lcl-patmat-manage-{list_agents,ask_agent,get_result}`），`list_agents` 同时发现 `herdr/patmat-claude-verify/herdr-c19@w1:p1`（`i_7ee6e1ec1e7782f9bffc4d5a8d04004e`）与 `hc/app/hc-c19@t24`（`i_f98af056a86224db6fcb6d9f46304160`）。

| # | 宿主 / 目标 | `ask_id` | Nonce | `created_at` → `saved_at` | 发送者归属 | 实测结果 |
|---|---|---|---|---|---|---|
| 1 | `herdr 0.9.5` · `herdr/patmat-claude-verify/herdr-c19@w1:p1` | `mgr-e675c01e5f3b99da1abe2a60096425a4` | `CLAUDE-V2-HERDR-20261214-0255A` | `1797188345340` → `1797188353083` (`+7.7s`) | `mgr:claude-desktop#c_850cae6ffa0817014482f70badee9f78` (`v_6c9ec20e...`, `pane_id=null`, `session_id=null`) | `herdr` 返回 `delivery_unknown`（`agent_prompt_stalled`），目标回复后 Chat 1 `get_result` 精确取回 |
| 2 | `Herdr.app 0.1.21` / `hc 0.1.23` · `hc/app/hc-c19@t24` | `mgr-cdc70d4fdce2e801dd1f75357b835ea7` | `CLAUDE-V2-HC-20261214-0255B` | `1797188465687` → `1797188470292` (`+4.6s`) | 同上 | `delivery="delivered"`, `execution="started"`，Chat 1 GUI 精确展示 |
| 3 | `Herdr.app 0.1.21` / `hc 0.1.23` · `hc/app/hc-c19@t24` *(离线 HOLD)* | `mgr-3cca6e985ff2328c7ca5217a168ae7b2` | `CLAUDE-V2-LATE-20261214-0255C` | `1797188525852` → `1797188634309` (**退出后 `+7.5s` 离线落盘**) | 同上 | 投递并保持静默；Claude Desktop 于 `1797188626798` 退出（`0 active`）；目标于 `1797188634309` 离线提交迟到回复 |

- **Chat 2 重连新对话恢复（`"Patmat-manage ask ID retrieval"`，新连接 `c_7656b5091119600c506b1d2714f47dd3`）**：
  重启 `Claude.app`（PID `8734`）后新建对话，分别对全部 3 个原 `ask_id` 独立调用 `get_result`，GUI 逐字返回全部 3 个 token（含离线迟到回复 `CLAUDE-V2-LATE-20261214-0255C`），且**原始发起连接 ID `mgr:claude-desktop#c_850cae6ffa0817014482f70badee9f78` 完整保留，未被新连接 `c_7656b509...` 改写**。

### 3.3 双负测边界验证（全部拒绝，exit `9`）

1. **直接 shell 启动（`$BIN mcp --manage --client claude-desktop`）**：`tools/list` → `{"tools": []}`；`tools/call list_agents` → `auth_denied`（exit `9`）。
2. **Shell 经 `disclaimer` 包装启动（`/Applications/Claude.app/Contents/Helpers/disclaimer --pgroup -- $BIN mcp --manage --client claude-desktop`）**：`tools/list` → `{"tools": []}`；`tools/call list_agents` → `auth_denied`（exit `9`）。证明策略 v2 严格绑定父进程 `/Applications/Claude.app/Contents/MacOS/Claude`，无法从 `Claude.app` 外部滥用 `disclaimer`。
- `~/.local/state/patmat/logs/daemon.log` 仅记录上述双负测产生的 4 条 `auth_denied`（`1797188053522–1797188054294`），随后 Claude Desktop 两次正常连接全程零错误。

---

## 4. Artifact `full-access` `disclaimer` 残余风险（裁决 #234）

> [!WARNING]
> **显式残余风险记录（来源：Codex 裁决 #234 / `ruling_claude_disclaimer.md` §1.1）**：
> 对 `Claude.app/Contents/Resources/app.asar` 的静态检查发现，**MCP launcher**（`index.chunk-7rAXeZx9.js`）与 **Artifact App 的 `childProcess.spawn`**（`index.chunk-CGx0ApBy.js` → `exports.bon=ff`，受 Artifact `full-access` 权限约束）均调用 `disclaimer --pgroup`（`processGroup: true`），且应用内存在共享 `LocalMcpServerManager`。
> 因此，即便策略 v2 已严格校验 `Claude.app -> Contents/Helpers/disclaimer` 单跳签名、裸 Mach-O CDHash 与精确 8 参数 `KERN_PROCARGS2` + peer 路径绑定，**若用户主动授予某个不可信 Artifact App `full-access` 权限，该通用 subprocess 路径在进程链与 argv 形态上仍可能与 MCP launcher 同形**。
> - **当前缓解**：默认不授予不可信 Artifact `full-access` 权限；严格禁用 `direct_launch`、`--exec`、`--ports-only`、`--responsible` 及包外调用；所有工具面仅限只读发现与显式问答（无文件写入/命令执行/派生/关闭工具）。
> - **后续加固方向**：等待上游 Claude Desktop 提供可验证的 MCP 专属入口或连接级认证原语后进一步收紧来源隔离。

---

## 5. 配置恢复与清理证明（`f10507f`）

| 文件路径 | 测试前 SHA-256 | 清理后 SHA-256 | 状态 |
|---|---|---|---|
| `~/Library/Application Support/Claude/claude_desktop_config.json` | `a17877b12cd8dc2070a78a7e8e7234f028237c516f5423de7bf78bd337af94c2` | `a17877b12cd8dc2070a78a7e8e7234f028237c516f5423de7bf78bd337af94c2` | **OK**（`0600` 逐字节恢复） |
| `~/.local/bin/patmat` | `bb2a088c6557de7ba02c77784fe58755cbed00938a2f78155c3900286fa7903b` | `bb2a088c6557de7ba02c77784fe58755cbed00938a2f78155c3900286fa7903b` | **OK**（未触碰） |
| `~/.claude.json` | `edc5055a2cd9051902205e8014000e346346d73071c290a4b785c4d5b13be3df` | `5663514b39a6ba63db83c1bfc5c4cee5fd59aa73d8bfe6018c05b22de80b911c` | **从未被测试编辑**（Claude Desktop 启动及用户后台会话自行更新 `mtime`；已核验 `0` 处 `patmat-manage`，`mcpServers: ["grok-go"]` 完好） |

- `Claude.app` 安全退出，零残留进程；`herdr` 仅剩 `default (running)`，`patmat-claude-verify` 已删除；`Herdr.app`（PID `82087`）与默认 `herdr-core`（PID `23039`）未受影响，`pm-claude-verify` 与 `t24` 已清理；常驻 Daemon `d_aa8bf37114020950026953adad1b84ad`（PID `92770`）健康且 `claude-desktop` 为 **`0 active connection(s)`**。
