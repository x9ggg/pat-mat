# Issue #19 · Claude Desktop（`claude-desktop`）接入验证报告

- **Issue**：`#19 [16] Claude Desktop 接入`（`crates/patmat/src/desktop/claude.rs`、`crates/patmat/tests/desktop_claude.rs`、`docs/desktop/claude.md`）
- **客户端 ID**：`claude-desktop`（独立管理服务器名 `patmat-manage`，身份 `mgr:claude-desktop`，`pane_id=null`、`session_id=null`）
- **应用包**：`/Applications/Claude.app`（Phase C `18.19841.1`；`5ef039c` 与 R2 **`8dd8ab2`** 实机均为 **`19.9903.1`**，`com.anthropic.claudefordesktop`，Team `Q6L2SF6YDW`）
- **开发与演进修订**：初版策略 v1 `c40f5aa` → 裁决 #234 策略 v2 历史实机 `f10507f` → 预合入评审加固 `a936f1f` / `90cdbbc` / `5ef039c` → R2 安全加固（`S1` 凭据目录 FD `*at` 恢复与 `PreparedCredentialRemoval` 四阶段目录核验 `dc9c5ec8`/`ad767430`、`S3` Store 自死锁/吞错消除 `5f5c78de`、`S5/P4` 故障注入门控 `b305f019`）→ **最新同版本锁定候选实机验收 `8dd8ab221d32f4eacfe95fe54a9ed1f111942ee8`**（锁定发布二进制 SHA-256 `ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`，常驻 Daemon `d_23a714f607a4aeb998a2c44b4d15f321` PID `68880`）。
- **验证日期**：`2026-12-15`（UTC / R2 Stage B Batch 4C `8dd8ab2` 同版本复验；历史 `5ef039c` 基线 `2026-12-15` CST 与 Phase C v2 基线 `2026-12-13` UTC 均保留）
- **总体结论**：**PASS（`8dd8ab2` 同版本原样 `F5` 配对配置、3/3 负测拒绝、`F4` 单跳 `disclaimer` 链、Chat 1 双宿主问答与退出后 `+27,471 ms` 离线迟到回复、Session 2 重连全量 `get_result` 恢复、**`F7` 在线凭据轮换与旧连接即时 `auth_denied`**、**真实 Touch ID `patmat manage revoke claude-desktop` 端到端实机撤销**（`1 -> 0`、凭据删除无残留、旧连接即时 `credential_revoked`、撤销态 `manage result` 可读历史、其余 3 个桌面客户端不受影响、重新配对恢复）及逐字节配置恢复全部通过）**。
- **诚实范围边界与残余风险**：
  1. **并发 `Claude Code`（`claude` CLI）发送者分离**：**`DEFERRED BY USER`**（未启动 `claude` CLI；隔离套件 `desktop_claude` `7/7` 已验证）。
  2. **在线 `patmat manage revoke claude-desktop` 真实 Touch ID 撤销**：**`8dd8ab2` 实机端到端 PASS**（且隔离套件 `desktop_claude` `7/7` 通过；注：本结果**仅**证明 `#19` Claude Desktop，绝不替代 `#16`–`#18` 未执行的实机 Touch ID `revoke`；同时历史 `5ef039c` 基线上实机 `revoke` 仍如实标记为 `NOT EXECUTED`）。
  3. **Artifact `full-access` 共用 `disclaimer` 残余风险（裁决 #234）**：详见第 4 节及 `README.md` / `README.zh-CN.md` 配对安全提示。

---

## 0. R2 Stage B Batch 4C 锁定候选（`8dd8ab2`，`H' = ce36070e…`）同版本实机复验摘要（`Claude.app 19.9903.1`）

- **`F5` 原样配对与 3/3 自动负测**：
  - `manage pair claude-desktop --app /Applications/Claude.app --json`（`op_75203a0e3608daa8f9a5782c24577e33`，`paired_at=1797336745248`，`policy_version=2`，`allow_direct_launch=false`，`cdhash=b2d43481b844d2f405d4909f2d7088696a4d6974`，token 轮换 `43e15fb2… -> 0d3f0ddf…`，`0600`，`0` 残留 `.tmp`/`.prev`），**原样未改动**合并至 `~/Library/Application Support/Claude/claude_desktop_config.json`（SHA-256 `85816981…`，`0600`）。
  - **3/3 负测 PASS**：直接 shell、shell 经 `/Applications/Claude.app/Contents/Helpers/disclaimer --pgroup -- ...`、及经 `disclaimer` 传入错误客户端 `antigravity-desktop` 全部返回 `tools: []` 与 `auth_denied`。
- **实机单跳 `disclaimer` 启动链**：`pid=64028 (<locked patmat-rs> mcp --manage --client claude-desktop) <- pid=64025 (/Applications/Claude.app/Contents/Helpers/disclaimer --pgroup -- <locked patmat-rs> mcp --manage --client claude-desktop) <- pid=63961 (/Applications/Claude.app/Contents/MacOS/Claude) <- launchd`。
- **Session 1 双宿主问答与退出后 `+27.5s`（`+27,471 ms`）离线迟到回复**：
  - Session 1：`c_d61e86580e7771f545944a1d68a72564`（`v_054adee28316c854ca9ddd9deb87c8b6`），`connected_at=1797337319806`，退出 `disconnected_at=1797338592763`（`0` 进程、`0 active connection(s)`）。
  - 全部 3 条问答记录 `from_type="management"`, `from_id="mgr:claude-desktop"`, `from_connection_id="c_d61e8658…"`, `from_pane_id=null`, `from_session_id=null`：
    1. `mgr-ef1afcc36606e4b8f8166d1fccb1cd10`（`op_f9c20290…`，`herdr/pm-b4c-herdr/desk-herdr@w1:p1`）：`created=1797337342924`，`saved=1797337347196`，`execution="unknown"`（`agent_prompt_stalled` + F9 恢复），回复 `CLAUDE-HERDR-8DD8AB2-OK`。
    2. `mgr-4eefe77e5083fd830ade2638006b8b4e`（`op_86ea64ea…`，`hc/app/desk-hc@t2j`）：`created=1797337349985`，`saved=1797337354003`，`execution="started"`，回复 `CLAUDE-HC-8DD8AB2-OK`。
    3. `mgr-745437f618967ce52ea36c4db4379186`（`op_59b2ff4b…`，`hc/app/desk-hc@t2j` 25s 延迟 HOLD）：`created=1797338585654`，`saved=1797338620234`，回复 `CLAUDE-LATE-8DD8AB2-OK` — **`saved_at - disconnected_at = +27,471 ms`**（严格离线落盘）。
- **Session 2 重连跨会话恢复 + `F7` 在线凭据轮换**：
  - 重新打开 `Claude.app`（PID `86971`）建立 `c_1c4b1451e063584f1b033fc7fbfb2f31`（`v_1783ee8e…`，`connected_at=1797338721574`），经 `get_result` 完整取回全部 3 条答复并保留原始 `from_connection_id="c_d61e8658…"`。
  - 应用保持打开期间执行重新配对轮换：`op_df4cc969b42718c96cce88b4357df0dc`，`paired_at 1797336745248 -> 1797338798075`，token SHA-256 `0d3f0ddf… -> 576aeee5…`（`0600`，`0` 残留 `.tmp`/`.prev`），旧连接 `c_1c4b1451…` 原子置为 `disconnected_at=1797338798075`（`1 -> 0` while open）；未重启的旧连接发起 `list_agents` 被立即拒绝：`daemon.log` 记录 `1797338900736` `method="list_agents"` `error_code="auth_denied"` `duration_ms=0`。
- **Session 3 真实 Touch ID `patmat manage revoke claude-desktop` 端到端实机撤销（S1 核心验证）**：
  - 重新打开 `Claude.app`（PID `91718`）建立 `c_3788bf92cde6dddd01488d54d5448a84`（`v_595c9e60…`，`connected_at=1797338933154`，`doctor` `1 active connection(s)`）。
  - 在应用保持打开期间执行真实 Touch ID `manage revoke claude-desktop --json`：exit **`0`**，`op_e37681e8e4215086ab7b29b3534301a3`，`revoked_at=1797339017457`，`disconnected_connections=1`，`credential_removed=true`；`claude-desktop.token` 被原子删除且 `credentials/` 零 `.tmp`/`.prev` 残留；`c_3788bf92…` 原子置为 `disconnected_at=1797339017457`（`1 -> 0` while open），`doctor` 立即切换为 `warn / credential_revoked`。
  - 未重启的旧连接发起 `list_agents` 立即被拒：`daemon.log` 记录 `1797339065824` `method="list_agents"` `error_code="credential_revoked"` `duration_ms=0`。
  - **撤销态历史可读与跨客户端隔离**：撤销状态下执行 Touch ID `manage result mgr-745437f618967ce52ea36c4db4379186` 成功（exit `0`，返回 `CLAUDE-LATE-8DD8AB2-OK`）；其余 3 个已配对桌面端（`antigravity-desktop`、`codex-desktop`、`deepseek-desktop`）的 `0600` 凭据文件 SHA-256 与数据库 `revoked_at=null` 100% 未受影响。
  - **重新配对恢复与配置逐字节还原**：Touch ID 重新配对 `op_e460f29ac33df48b51506fcc76ad90fa`（`paired_at=1797339138645`，`revoked_at=null`，新 `0600` token `82d9f662…`，`0` 残留，`doctor` 恢复 `pass`）；退出 `Claude.app` 后原子恢复 `~/Library/Application Support/Claude/claude_desktop_config.json` 至原 SHA-256 `a17877b12cd8dc2070a78a7e8e7234f028237c516f5423de7bf78bd337af94c2`（`0600`，11/11 monitored dotfiles 一致）。

---

## 0B. 历史上一轮候选（`5ef039c`）同版本实机复验摘要（`Claude.app 19.9903.1`，已被第 0 节 `8dd8ab2` 更新）

- **`F5` 原样配对与 3/3 自动负测**：
  - `manage pair claude-desktop --app /Applications/Claude.app --json`（`op_ae7830bd7bd17111acd0bb47b6330e2c`，`paired_at=1797268201577`，零 secret 输出），生成片段 `command == <locked patmat-rs>`（`5ef039c`）、`args == ["mcp", "--manage", "--client", "claude-desktop"]`、零 `env`；**原样未改动**合并至 `~/Library/Application Support/Claude/claude_desktop_config.json`（SHA-256 `42323eee…601add`，`0600`）。
  - **3/3 负测 PASS**：直接 shell、shell 经 `/Applications/Claude.app/Contents/Helpers/disclaimer --pgroup -- ...`、及经 `disclaimer` 传入错误客户端 `antigravity-desktop` 全部返回 `tools: []` 与 `auth_denied`。
- **实机单跳 `disclaimer` 启动链**：`patmat-rs <- /Applications/Claude.app/Contents/Helpers/disclaimer --pgroup -- <locked patmat-rs> mcp --manage --client claude-desktop <- /Applications/Claude.app/Contents/MacOS/Claude <- launchd`。
- **Chat 1 双宿主问答与退出后 `+6.8s`（`+6,814 ms`）离线迟到回复**：
  - Session 1：`c_d18bef6a4d540bf3f88a233d741eb809`（`v_48ec4cea88ded8d8215239b8aad4dada`），`connected_at=1797269307962`，退出 `disconnected_at=1797269380799`（`0` 进程、`0 active connection(s)`）。
  - 全部 3 条问答记录 `from_type="management"`, `from_id="mgr:claude-desktop"`, `from_connection_id="c_d18bef6a…"`, `from_pane_id=null`, `from_session_id=null`：
    1. `mgr-eb3720992b5bb97ab91eb34a2b2111b7`（`herdr`）：`CLAUDE-5EF039C-HERDR-A`，`saved_at=1797269336709`（SHA-256 `18e93a81…866fbc0`）。
    2. `mgr-121cd2403dfb6f685be045ffd1115269`（`hc`）：`CLAUDE-5EF039C-HC-B`，`saved_at=1797269356117`（SHA-256 `950c7d4b…4babbd95c4`）。
    3. `mgr-d4fca389e74c7dbd255d91c592257758`（`hc` 20s 延迟 HOLD）：`CLAUDE-5EF039C-LATE-C`，`saved_at=1797269387613` — **`saved_at - disconnected_at = +6,814 ms`**（离线落盘）。
- **Session 2 重连跨会话恢复**：重新打开 `Claude.app`（PID `7063`）建立新连接 `c_a41c332e94c21e3cf8209ba589720ad1`（`v_08ee27b91b75da1b0bf1d9461f39ad52`，`connected_at=1797269634539`），Chat 2 经 `get_result` 完整取回全部 3 条答复（含离线迟到回复 `CLAUDE-5EF039C-LATE-C`）。
- **`F7` 在线凭据轮换与仍打开旧连接即时拒绝（实机证明）**：
  - 在 `Claude.app`（PID `7063`）及 `c_a41c332e…` 保持在线期间执行重新配对：`op_574e751033cc64b4a2426a2d0f439022`，`paired_at` 由 `1797268201577` 更新至 `1797269717772`，`~/.local/state/patmat/credentials/claude-desktop.token` SHA-256 由 `f558abb9…` 原子轮换至 `43e15fb2…`（`0600`，`0` 残留 `.tmp`/`.prev`），旧连接 `c_a41c332e…` 立即被原子置为 `disconnected_at=1797269717772`（`doctor` 在应用仍打开时由 `1 -> 0 active connection(s)`）。
  - 在未重启的 Chat 2 中调用一次 `list_agents`：客户端立即收到 `patmat: auth_denied: invalid credential for desktop client claude-desktop [stage=auth]`，`daemon.log` 记录 `1797269832303` `method="list_agents"` `error_code="auth_denied"` `duration_ms=0`。
- **配置逐字节恢复**：退出 `Claude.app` 后，原子恢复 `~/Library/Application Support/Claude/claude_desktop_config.json` 至原 SHA-256 `a17877b12cd8dc2070a78a7e8e7234f028237c516f5423de7bf78bd337af94c2`（`0600`）。

---

## 1. 统一证据表（裁决 #83 / #234）

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
| --- | --- | --- |
| Code implementation | **PASS**（`crates/patmat/src/desktop/claude.rs` `policy_version = 2`、`allow_direct_launch = false`、唯一允许单跳 `Contents/Helpers/disclaimer` + 精确 8 参数 `KERN_PROCARGS2` 与 IPC peer 绑定） | **PASS**（同左） |
| Offline contract tests | **PASS**（`desktop::claude`、`provenance`、`manage` 裸 Mach-O 验签与 8 参数 argv 单元测试） | **PASS**（同左） |
| Isolated daemon + MCP | **ISOLATED MCP PASS**（`desktop_claude` `7/7`，含 `F4` peer 校验、单跳 v2、旧 v1 配对拒绝、断开/迟到回复/重连、Claude Code 并发分离与在线撤销） | **ISOLATED MCP PASS**（同左） |
| Native application signature | **PASS**（`/Applications/Claude.app` `18.19841.1` / `19.9903.1` 与裸 Mach-O `Contents/Helpers/disclaimer` `codesign --verify --strict` valid on disk，Team `Q6L2SF6YDW`） | **PASS**（同左） |
| Real launcher provenance | **PASS**（`8dd8ab2` 实机：`pid=64028 patmat-rs <- pid=64025 Contents/Helpers/disclaimer --pgroup -- <locked patmat-rs> mcp --manage --client claude-desktop <- pid=63961 Contents/MacOS/Claude`；3/3 负测 `direct shell`、`shell via disclaimer`、错误客户端均返回 `[]` / `auth_denied`） | **PASS**（同左） |
| Real Desktop roundtrip & `get_result` | **PASS**（`8dd8ab2` 实机：`herdr/pm-b4c-herdr/desk-herdr@w1:p1`，`mgr-ef1afcc36606e4b8f8166d1fccb1cd10`，回复 `CLAUDE-HERDR-8DD8AB2-OK`，Session 2 `get_result` 精确复查） | **PASS**（`8dd8ab2` 实机：`hc/app/desk-hc@t2j`，`mgr-4eefe77e5083fd830ade2638006b8b4e`，回复 `CLAUDE-HC-8DD8AB2-OK`，Session 2 `get_result` 精确复查） |
| Real disconnect / late reply / reconnect / F7 live rotation / **live Touch ID `revoke`** | **PASS**（`8dd8ab2`：退出后 **`+27,471 ms`** 离线迟到回复 `mgr-745437f618967ce52ea36c4db4379186` 在 Session 2 `c_1c4b1451…` 经 `get_result` 完整恢复；**`F7` 在线轮换** `op_df4cc969…` 使旧连接 `1 -> 0` 且即时 `auth_denied`；**真实 Touch ID `manage revoke`** `op_e37681e8…` 使 Session 3 `c_3788bf92…` `1 -> 0`、删除 `.token` 无残留、旧连接即时 `credential_revoked`、撤销态 `manage result` 可读历史、其余 3 客户端未受影响，并完成重新配对恢复 `op_e460f29a…` 与配置逐字节恢复 `a17877b1…`） | **PASS**（同左） |
| Concurrent `Claude Code` CLI separation | **`DEFERRED BY USER`**（未启动 `claude` CLI；隔离套件 `desktop_claude` `7/7` 已验证） | **`DEFERRED BY USER`**（同左） |
| Ticket acceptance | **PASS（`8dd8ab2` 同版本验收通过，含真实 Touch ID `revoke`；附裁决 #234 Artifact `full-access` 残余风险与 `Claude Code` 延期说明）** | **PASS（同左）** |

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

## 3. 历史策略 v2 真实 GUI 实测证据（`f10507f`，`Claude.app 18.19841.1`，已被第 0 节 `8dd8ab2` 与第 0B 节 `5ef039c` 复验更新）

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
