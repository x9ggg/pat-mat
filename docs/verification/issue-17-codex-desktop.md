# Issue #17 验证报告 · Codex Desktop（`codex-desktop`）接入

- **Issue**：`#17 [14] Codex Desktop 接入`
- **客户端 ID**：`codex-desktop`（身份 `mgr:codex-desktop`，`pane_id=null`、`session_id=null`）
- **唯一有效验收对象**：`/Applications/ChatGPT.app`（`26.1209.41427` build `40556` 于 Phase C / `5ef039c`；**`26.1212.21740`** 于 R2 `8dd8ab2`，`com.openai.codex`，Team `2DC432GLL2`）内的 **Codex 视图**（**ChatGPT Work 与终端 `codex` CLI 均不可代验**）
- **开发与演进修订**：初版实现 `386d32e` → 双跳 provenance + `KERN_PROCARGS2` argv 校验 `918feee`（`2a8b52b`）→ Phase C 历史实机 `4395b4b` / 裁决 #234 `f10507f`（保持 `safe_to_suggest_shared_write: false`）→ 预合入评审加固 `a936f1f` / `90cdbbc` / `5ef039c` → R2 安全加固（`S1`/`S3`/`S5`）→ **最新同版本锁定候选实机验收 `8dd8ab221d32f4eacfe95fe54a9ed1f111942ee8`**（锁定发布二进制 SHA-256 `ce36070e4193933ea73e6e188117babebe82a81864ede5e8f46982f648d78a63`，常驻 Daemon `d_23a714f607a4aeb998a2c44b4d15f321` PID `68880`）。
- **验证日期**：`2026-12-15`（UTC / R2 Stage B Batch 4C `8dd8ab2` 同版本复验；历史 `5ef039c` 基线 `2026-12-15` CST 与 Phase C 基线 `2026-12-13` UTC 均保留）
- **总体结论**：**PASS（`8dd8ab2` 同版本 `ChatGPT.app 26.1212.21740` 真实 Codex 视图原样 `F5` 配置、双跳有序 provenance `1 -> 0`、并发 A/B 严格倒序双宿主问答、真实独立 `codex 0.177.3` CLI `auth_denied` 零活跃连接与配置逐字节恢复全部通过）**；**`safe_to_suggest_shared_write: false` 严格保留**（因 `app-server` 随应用全局拉起且 ChatGPT Work 未探测）；注：离线迟到回复重连与隔离 `revoke` 已在 `desktop_codex`（`7/7`）中通过，**真实 Touch ID `patmat manage revoke codex-desktop` 为 `NOT EXECUTED`**（Claude Desktop 的实机撤销结果不替代本客户端）。

---

## 0. R2 Stage B Batch 4C 锁定候选（`8dd8ab2`，`H' = ce36070e…`）同版本实机复验摘要（`ChatGPT.app 26.1212.21740`）

- **配对与 `F5` 原样 TOML 合并**：`manage pair codex-desktop --app /Applications/ChatGPT.app --json`（`op_3477576ae9878061f6ac5206548d05e1`，`paired_at=1797339673726`，`policy_version=2`，`cdhash` 由 `188b01c1…` 刷新至 `78591d3955d9d131ca26909fa5d01d141abe3fc4`，`safe_to_suggest_shared_write: false` 保留，token 轮换 `f9497007… -> 4d0a4488…`，`0600`，`0` 残留 `.tmp`/`.prev`），原样 `[mcp_servers.patmat-manage]`（`command == <locked patmat-rs>`，`args = ["mcp", "--manage", "--client", "codex-desktop"]`，零 `env`）追加至 `~/.codex/config.toml`（SHA-256 `c65680de… -> e52d8ce3…`，`0600`）。
- **自动负测（3/3 PASS，严格零付费，未触碰 ChatGPT Work）**：
  1. 直接 shell（`codex-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  2. 错误客户端 shell（`claude-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  3. 真实独立 **`codex-cli 0.177.3`**（`codex mcp list` 确认读到共享 `~/.codex/config.toml`；零付费 `codex app-server` `initialize` + `mcpServerStatus/list`）：`patmat-manage` 工具为 `null`，`daemon.log` 记录 `manage_authorize` `auth_denied`（`1797339706436`，`duration_ms=904`），`0 active connection(s)`。
- **实机 2-Hop 启动链（`1` 条活跃连接）**：`pid=24575 (<locked patmat-rs> mcp --manage --client codex-desktop) <- pid=22282 (Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex ... app-server) <- pid=22223 (Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app ... NodeService) <- pid=21428 (/Applications/ChatGPT.app/Contents/MacOS/ChatGPT) <- launchd`，`doctor` 报告 `1 active connection(s)`（`c_fc08b3a354fd55b854bb3e60146a564e`，`connected_at=1797339915687`）。
- **Codex 视图并发 A/B 严格倒序双宿主问答（零串线，`from_pane_id=null`, `from_session_id=null`）**：
  1. **A（`herdr/pm-b4c-herdr/desk-herdr@w1:p1`，延迟 15s）**：`mgr-ad03582de3701e54954122445ad2f44d`（`op_b9540b08…`），`c_fc08b3a354fd55b854bb3e60146a564e` / `v_155d93fdf031b856c3ba75752e3a86dc`，`created_at=1797339922503`，`saved_at=1797339947093`，`execution="unknown"`（`agent_prompt_stalled` + F9 恢复），回复 `CODEX-HERDR-A-8DD8AB2-OK`。
  2. **B（`hc/app/desk-hc@t2j`，立即回复）**：`mgr-4eb13e0842b717250b16b8e414da9ebd`（`op_81354e5c…`），`c_fc08b3a354fd55b854bb3e60146a564e` / `v_155d93fdf031b856c3ba75752e3a86dc`，`created_at=1797339930015`，`saved_at=1797339934394`，`execution="started"`，回复 `CODEX-HC-B-8DD8AB2-OK`。
  - **严格嵌套倒序不等式**：**`1797339922503 < 1797339930015 < 1797339934394 < 1797339947093`**（零串线；本次 `26.1212.21740` 两条并发问答经同一 Codex 视图连接/对话发出，跨线程独立 `conn`/`conv` 隔离同时由历史 `5ef039c` / `4395b4b` 及隔离套件 `desktop_codex` `7/7` 覆盖）。
- **配置恢复与停用（`1 -> 0`）**：`~/.codex/config.toml` 逐字节恢复至 `c65680de40f9b904685d197e618316af3af0e95f0c01db86509cf0e77ff526e1`（`0600`，11/11 monitored dotfiles 一致）；退出 `ChatGPT.app` 后 `c_fc08b3a3…` 断开（`disconnected_at=1797340081261`），降至 **`0 active connection(s)`**。

---

## 0B. 历史上一轮候选（`5ef039c`）同版本实机复验摘要（`ChatGPT.app 26.1209.41427`，已被第 0 节 `8dd8ab2` 更新）

- **配对与 `F5` 原样 TOML 合并**：`manage pair codex-desktop --app /Applications/ChatGPT.app --json`（`op_af563ffe6f808f033582f83a4431a1de`，`paired_at=1797270385718`，零 secret 输出），原样 `[mcp_servers.patmat-manage]`（`command == <locked patmat-rs>`，`args = ["mcp", "--manage", "--client", "codex-desktop"]`）追加至 `~/.codex/config.toml`。
- **自动负测（3/3 PASS）**：
  1. 直接 shell（`codex-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  2. 错误客户端 shell（`claude-desktop`）：`tools: []`，`list_agents -> auth_denied`。
  3. 真实独立 **`codex 0.177.3` CLI**（`codex exec`，读取同一 `~/.codex/config.toml`）：输出 **`NONE_CODEX_CLI`**，`0 active connection(s)`，`daemon.log` 记录 `manage_authorize` `auth_denied`（`1797270390486`，`duration_ms=998`）。
- **实机 2-Hop 启动链与并发连接（`5` 条活跃连接）**：`patmat-rs (24323/25040/25585/26469/26850) <- CodexCLI.app/Contents/MacOS/codex app-server (23884) <- Codex (Aperitif).app NodeService (23862) <- ChatGPT (23832) <- launchd`，`doctor` 报告 `5 active connection(s)`。
- **Codex 视图并发 A/B 严格倒序（零串线，`from_pane_id=null`, `from_session_id=null`）**：
  1. **Thread A（`hc/app/desk-hc@t25`）**：`mgr-5dbf111febd72211f5b1e1bb19204124`（`op_12849855…`），`c_271fb76c1781020943673e6174bef2c0` / `v_62a852fba7e5467b2c1233fb1fbef72f`，`created_at=1797270700793`，`saved_at=1797270730559`，回复 `CDX-5EF039C-A-HC`（SHA-256 `5320d1ac…3321d7`）。
  2. **Thread B（`herdr/patmat-b4-desk/desk-herdr@w1:p1`）**：`mgr-5df60d27f74896ebf60fb8882828bc2b`（`op_b9c07505…`），`c_b9bbf8a51b897126f0c18a0c311f6480` / `v_5d5735c088c82f35913b2e4284912d55`，`created_at=1797270706512`，`saved_at=1797270710212`，回复 `CDX-5EF039C-B-HERDR`（SHA-256 `e66083f6…47b819`）。
  - **严格倒序与独立连接校验**：独立 `from_connection_id` 与 `from_conversation_id`，严格满足 **`1797270700793 < 1797270706512 < 1797270710212 < 1797270730559`**。
- **配置恢复与停用（`5 -> 0`）**：`~/.codex/config.toml` 逐字节恢复至 `6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a`（`0600`）；重启 `ChatGPT.app` 后连接降至 **`0 active connection(s)`**（最新 `disconnected_at=1797270971465`）。

---

## 1. 统一证据分级表（裁决 #83 / #234）

| 证据层 | `herdr 0.9.5` | `Herdr.app 0.1.21` / `hc 0.1.23` |
|---|---|---|
| Code implementation | **PASS**（`crates/patmat/src/desktop/codex.rs` + `2a8b52b` 有序双跳 `[CodexCLI.app app-server -> Codex (Aperitif).app NodeService] -> ChatGPT.app` 与 `KERN_PROCARGS2` argv 校验；`safe_to_suggest_shared_write: false` 保留） | **PASS**（同左） |
| Offline contract tests | **PASS**（`desktop::codex` 单元测试 + `provenance` 双跳与 argv 校验单测） | **PASS**（同左） |
| Isolated daemon + MCP | **ISOLATED MCP PASS**（`desktop_codex` `7/7`，含 `F4` peer 校验、并发 A/B 倒序、断开/重连/撤销与无签名 `codex` 拒绝） | **ISOLATED MCP PASS**（同左） |
| Native application signature | **PASS**（主应用 `/Applications/ChatGPT.app` `26.1209.41427` / `26.1212.21740`、`Codex (Aperitif).app` 与 `CodexCLI.app/Contents/MacOS/codex` 验签通过）；未签名脚本 `codex-cli/bin/codex` 保持 fail-closed 拒绝 | **PASS**（同左） |
| Real launcher provenance | **PASS**（`8dd8ab2` 实机 `26.1212.21740` 双跳 `[CodexCLI.app/Contents/MacOS/codex app-server -> Codex (Aperitif).app NodeService] -> ChatGPT.app`，连接 **`1 -> 0`**；真实独立 `codex 0.177.3` CLI `app-server` 返回 `null` 工具 + `daemon.log` `auth_denied`，直接 shell 与错误客户端均返回 `[]`/`auth_denied`） | **PASS**（同左） |
| Real Desktop roundtrip & concurrent A/B | **PASS**（`8dd8ab2` 实机：Codex 视图 A `mgr-ad03582d…` 向 `herdr/pm-b4c-herdr/desk-herdr@w1:p1` 延迟 15s 提问，严格满足 `1797339922503 < 1797339930015 < 1797339934394 < 1797339947093`，回复 `CODEX-HERDR-A-8DD8AB2-OK`） | **PASS**（`8dd8ab2` 实机：Codex 视图 B `mgr-4eb13e08…` 向 `hc/app/desk-hc@t2j` 并发提问并在 A 未答前率先落盘 `CODEX-HC-B-8DD8AB2-OK`，零串线） |
| Real disable / reconnect / revoke | **LIVE DISABLE PASS**（`8dd8ab2`：恢复 `~/.codex/config.toml` 并退出 `ChatGPT.app` 后连接 `1 -> 0`，`disconnected_at=1797340081261`）；离线迟到回复重连与隔离 `revoke` 通过 `desktop_codex` `7/7`；**真实 Touch ID `manage revoke`：`NOT EXECUTED`**（Claude 实机撤销不代验本客户端） | **LIVE DISABLE PASS**（同左） |
| Ticket acceptance | **PASS**（`8dd8ab2` 同版本 `26.1212.21740` Codex 视图限定；`safe_to_suggest_shared_write` 维持 `false`） | **PASS**（同左） |

---

## 2. `/Applications/ChatGPT.app` 签名与双跳 Provenance 策略

- **主应用身份**：`/Applications/ChatGPT.app`，`CFBundleIdentifier = com.openai.codex`，`CFBundleShortVersionString = 26.1209.41427`（build `40556`），Team `2DC432GLL2`（`Developer ID Application: OpenAI OpCo, LLC`），`Notarization Ticket = stapled`，`codesign --verify --deep --strict` 返回 exit `0`。
- **有序双跳策略（`2a8b52b` / `918feee` 落地，取代初版阻塞记录）**：
  - 唯一允许链（leaf → root）：
    1. `Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex`（`com.openai.codex.cli` / `codex`，Team `2DC432GLL2`，经 `KERN_PROCARGS2` 校验 `app-server` 角色参数）
    2. `Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif)`（`com.openai.codex.helper`，Team `2DC432GLL2`，`NodeService` 角色）
    3. `Contents/MacOS/ChatGPT`（`com.openai.codex`，Team `2DC432GLL2`）
  - 外部独立 `codex` CLI（`/opt/homebrew/.../codex`）、未签名脚本 `Contents/Resources/codex-cli/bin/codex` 及非授权 helper 继续**永久拒绝**。

---

## 3. 历史 Phase C 真实 GUI 实测证据（`4395b4b`，Codex 视图限定，已被第 0 节 `8dd8ab2` 与第 0B 节 `5ef039c` 复验更新）

### 3.1 独立 `codex 0.177.3` CLI 与直接 Shell 负测

- 临时向 `~/.codex/config.toml` 追加无凭据 `[mcp_servers.patmat-manage]`（保留既有 `[mcp_servers.patmat]` 及所有其他配置）。
- **直接 shell 负测**：`tools/list` → `[]`；`tools/call list_agents` → `auth_denied`（`desktop launch chain for codex-desktop was truncated or unreadable`）。
- **真实独立 `codex 0.177.3` CLI 负测**：`codex exec`（session `01a27072-26cc-7c22-badc-5bac9eafc4e3`）读取同一 `~/.codex/config.toml` → 返回 **`NONE_CODEX_CLI`（0 个工具）**，`daemon.log` 记录 `{"timestamp":1797182863698,"method":"manage_authorize","error_code":"auth_denied","duration_ms":887}`，`0 active connection(s)`。

### 3.2 实机双跳进程链与连接生命周期（`1 -> 3 -> 0`）

合作重启 `ChatGPT.app`（PID `16151`）并严格切换至 **Codex 视图**（`切换模式，当前模式：Codex`，未进入 ChatGPT Work），`patmat doctor --json --no-start` 报告 `management client codex-desktop (Codex Desktop) paired; 1 active connection(s)`，并发双线程期间增长至 **`3 active connection(s)`**。

实机 `ps` 进程链（leaf → root）：
```text
pid=17088 ppid=16253: <BIN> mcp --manage --client codex-desktop
pid=16253 ppid=16225: /Applications/ChatGPT.app/Contents/Resources/codex-cli/CodexCLI.app/Contents/MacOS/codex -c features.code_mode_host=true app-server --analytics-default-enabled ...
pid=16225 ppid=16151: /Applications/ChatGPT.app/Contents/Frameworks/Codex Framework.framework/Versions/159.0.8154.59/Helpers/Codex (Aperitif).app/Contents/MacOS/Codex (Aperitif) --type=utility --utility-sub-type=node.mojom.NodeService ...
pid=16151 ppid=1:     /Applications/ChatGPT.app/Contents/MacOS/ChatGPT
```

### 3.3 并发 Thread A / Thread B 严格倒序问答记录（零串线）

在 Codex 视图下确认严格仅暴露 3 个工具（`mcp__patmat_manage__{list_agents,ask_agent,get_result}`），两线程均发现 `herdr/patmat-desk-verify/desk-herdr@w1:p1` 与 `hc/app/desk-hc@t23`。

| 字段 | Thread A（`Herdr.app 0.1.21` / `hc 0.1.23`） | Thread B（`herdr 0.9.5`） |
|---|---|---|
| 对话标题 | `"Run CDX-THREAD-A agent workflow"` | `"Request desk-herdr token reply"` |
| `ask_id` | `mgr-08346183514d1cb67d0b2263670fa9a8` | `mgr-b27bf6b56ae38d893ded4d9c43faca7d` |
| 发送者身份（各自独立连接 & 独立派生对话 ID） | `mgr:codex-desktop` · `c_7c7312c834ac7068c71f6787204c7df9` · `v_b581595c7f9b54bceff03b95028dffc4` (`pane_id=null`, `session_id=null`) | `mgr:codex-desktop` · `c_925ce39d3df57a7cf60feac0fe6fbf68` · `v_f45331f7d293257b9e754f7cb93b749b` (`pane_id=null`, `session_id=null`) |
| 目标实例 | `hc/app/desk-hc@t23`（`execution="started"`） | `herdr/patmat-desk-verify/desk-herdr@w1:p1`（`herdr` 如实返回 `delivery_unknown`） |
| 唯一 marker / nonce | `CDX-DESK-A-HC-20261214-0131A` | `CDX-DESK-B-HERDR-20261214-0131B` |
| 时间戳（只读 SQLite） | `A.created_at = 1797183161028`<br>`A.reply.saved_at = 1797183289891` | `B.created_at = 1797183248878`<br>`B.reply.saved_at = 1797183255119` |
| 严格倒序与零串线验证 | 初始 90s 等待在释放前如实超时为 `pending`（零 Thread B 泄露）；B 落盘后释放 A，Thread A 独立 `get_result` 精确取回 `CDX-DESK-A-HC-20261214-0131A` | 在 A 保持未答期间完成回复（实测 `B_REPLIED=1, A_REPLIED=0`）；Thread B 仅展示 `CDX-DESK-B-HERDR-20261214-0131B`（`1797183161028 < 1797183248878 < 1797183255119 < 1797183289891`） |

### 3.4 停用恢复与 `safe_to_suggest_shared_write: false` 保留原因

- **停用恢复**：将 `~/.codex/config.toml` 恢复至原始 SHA-256（`6285b33ff296b3e090bd918f98abd9ebd5369b291b8bb525b12879c5da52c65a`）并合作重启 `ChatGPT.app`（PID `26148`），确认 `codex-desktop` 连接由 **`3 -> 0`** 并保持为 `0`。
- **`safe_to_suggest_shared_write: false` 保留（裁决 #234）**：观测到 `ChatGPT.app` 启动即全局拉起 `CodexCLI.app/.../codex app-server`；因本次严格限定仅测 Codex 视图而未探测 ChatGPT Work，尚无正向证据证明 ChatGPT Work 无法复用同一 `app-server` MCP broker。依据裁决 #234，`crates/patmat/src/desktop/codex.rs` 必须维持 `safe_to_suggest_shared_write: false`，后续获得授权后再补齐 Work/broker 隔离验证。

---

## 4. 自动化与隔离套件覆盖

- `crates/patmat/tests/desktop_codex.rs`（`7/7` `ISOLATED MCP PASS`）：覆盖双宿主往返与复查、`F4` peer 身份校验、并发 A/B 倒序与元数据隔离、共享 CLI / 未签名 `codex` / 仿冒产品拒绝、断开/迟到回复/重连与在线撤销（`credential_revoked`），以及临时 HOME 软链接 TOML 注册与清理。
- 全量离线验证见 [issue-20-phase1-acceptance.md](./issue-20-phase1-acceptance.md)。
