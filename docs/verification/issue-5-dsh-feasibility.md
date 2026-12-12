# Issue #5 · DeepSeek Harness CLI（`dsh`）可行性验证

> 范围：在 herdr 和 Herdr app 两个宿主里，用真实 `dsh` 分别验证四件事：怎么启动、宿主能否识别、运行中能否投递（3A）、退出后是否不再可投递（3B）。
> 本票只做可行性验证，**不认定问答已通过**。真实收发和按编号复查属于 #15。
> 验证时间：2026-12-13 00:46–01:05（本机时间）。**付费模型调用 0 次**，从未发送 `session/prompt`。
> 执行方式依据仲裁 [#11]（Codex GPT-6.3 Astra High，记录在 swarm 的 `rulings.md`）。

## 1. 结论

| 阶段 | herdr 0.9.5 | Herdr app（hc 0.1.23 / herdr-core 后端） |
| --- | --- | --- |
| 1 启动 | **支持，但不能用原生启动。**`herdr agent start … --kind dsh` → `unsupported interactive agent kind: dsh`（rc=2）。在 shell pane 里用 `herdr pane run <pane> '<dsh 命令>'` 启动，能建立真实 ACP 会话：`initialize` → `session/new`（拿到真实 sessionId）→ `session/close` → stdin EOF → dsh exit 0。 | **支持。**`hc send <shell 终端> '<dsh 命令>'`，或 `hc run --bg -- dsh --profile web …`，都能启动。ACP 会话证明与左栏相同（真实 sessionId）。 |
| 2 识别 | **原生不识别。**`agent list` 为空，`agent get/explain` → `agent_not_found`。只能从 `pane process-info` 看到 `name=node`、`argv=[node,/opt/homebrew/bin/dsh,--profile,<p>,…]`。**辅助登记**：`pane report-agent --source patmat-probe-dsh --agent dsh --state unknown` 之后进入 `agent list`，`agent_status` 是上报方自己写的 `unknown`；`agent explain` → `agent_explain_unavailable`。 | **原生不识别。**`reported=false`、`status=null`、`title=""`、`foreground.name=node`。hc 的真实状态只来自程序自己发的 OSC 7501，dsh 不发。**辅助登记**：`hc label patmat.name=…` 只是元数据，但 patmat 现有规则会因此把它列入名单（`listed:true`, `agent:"node"`）。这**不能证明**它是交互式 agent。 |
| 3A 运行中投递 | **BLOCKED**（Web、ACP 都是）。dsh 不从 pane 读输入。herdr 的 `agent prompt`/`send-keys` 对登记过的 dsh 也拒绝（`agent_not_ready: … is not an active named agent`），没有写入。第三方 TUI：**UNVERIFIED**。 | **BLOCKED**（Web、ACP 都是）。还有**危险**：dsh 带 `patmat.name` 标签时，patmat 回报 `Delivered`（`started:null` 只是“已写入”的回执），dsh 并不读这些文字。dsh 被 SIGTERM 结束后，**zsh 执行了积压的文字**（§4.3）。第三方 TUI：**UNVERIFIED**。 |
| 3B 退出后排除（硬门槛） | **PASS**。Web/ACP × 正常退出/kill -9，共 4 种组合。在常驻 shell pane 里、清除登记之前检查：`agent list`、`patmat who --json` 都排除；pane ID、全名、`name@pane` 都被拒（`not on the roster`），**一次写入都没有尝试**。 | **PASS**。Web/ACP × 正常退出/kill -9，共 4 种组合。在常驻 shell 终端里、**标签还在**时检查：`patmat who --json` 排除；终端地址、全名、`name@地址`、hc 终端名都被拒，**一次写入都没有尝试**。 |

**一句话总结**：两个宿主都能用真实 `dsh` 建立会话，退出后也都能可靠地不再投递。但经 pane 输入投递在两边都被 dsh 本身阻塞。#15 必须走非 pane 通道（建议优先级见 §6），而且 Herdr app 里的 dsh 终端绝不能因为挂了名片标签就被当作可投递目标。

## 2. 环境与前提

| 项 | 观察值 |
| --- | --- |
| dsh | `0.2.2-rc.5`，`/opt/homebrew/bin/dsh -> ../lib/node_modules/@deepseek-ai/dsh/lib/bin.js`；ACP `agentInfo={name:"deepseek-harness-acp",version:"0.0.1"}`，`protocolVersion:1` |
| Node | `v26.8.2` |
| herdr | `herdr 0.9.5`（client/server protocol 22） |
| hc | `hc 0.1.23`。验证走的是 herdr-core 后端。**Herdr.app GUI 没有运行，GUI 和 app 集成都是 UNVERIFIED** |
| macOS | `27.3` |

**终端交互（TUI）的准确说法**：本机安装的官方 `dsh 0.2.2-rc.5`，以及本地已有的 profile（`desktop`、`web`），**都不带交互式 TUI**。

- 直接运行 `dsh` → `error: --profile <name> is required`。
- `dsh tui` → `Error: dsh: profile "tui" does not exist; create it with 'dsh plugin --profile tui add <package>'`。
- 内置模板（`@deepseek-ai/dsh-official-bundles` 的 `PROFILE_TEMPLATES`）只有 `acp`、`web`、`headless`、`sdk`、`sdk-minimal`。
- 仲裁 [#11] 提到存在第三方 TUI 插件（例如 `@dsh-tui/dsh-tui`、`@gblelis/dsh-tui`，声明兼容 `^0.2.2-rc.5`）。本票**没有核实这些包，也没有安装**（UNVERIFIED）。所以“dsh 永远不能终端交互”这个结论不成立。

本报告里的真实会话有两种：

- 主要证明：`dsh --profile acp`。由探针 `acp-probe.mjs` 在 pane 内拉起，走 stdio，只发 `initialize`、`session/new`、`session/close`。
- 补充证明：`dsh --profile web --no-open --host 127.0.0.1 --port 0`，只监听本机回环地址。

ACP 运行都用隔离的 `DSH_HOME`（临时目录）。

## 3. herdr 0.9.5

隔离方式：自建命名 session `patmat-probe-dsh-14270`（`herdr --session <name> server`），所有调用都用 `HERDR_SOCKET_PATH` 指过去。`w1:p1` 是放 dsh 的常驻 zsh pane，`w1:p2` 是 patmat 调用方用的普通 shell。

> [!WARNING]
> 只设 `HERDR_SESSION=<name>` **不会**改变 CLI 连接的目标（实测仍然列出用户 default session 的工作区）。要隔离，必须用 `HERDR_SOCKET_PATH` 或 `herdr --session`。

### 3.1 启动

```text
$ herdr agent start probe-dsh --kind dsh --pane w1:p1
unsupported interactive agent kind: dsh                                   [rc=2]
$ herdr pane run w1:p1 'cd /tmp/impl5-probe && DSH_HOME=<tmp> node acp-probe.mjs ha3'
ACP-PROBE[ha3] initialize -> {"protocolVersion":1,"agentInfo":{"name":"deepseek-harness-acp",…},
                              "agentCapabilities":{…"sessionCapabilities":{"close":{},"list":{},"resume":{}}},"authMethods":[]}
ACP-PROBE[ha3] session/new -> sessionId=9f337a63-159d-469e-be95-bd6041870c2b
ACP-PROBE[ha3] session/close -> {}
ACP-PROBE[ha3] dsh exit: {"code":0,"signal":null}
$ herdr pane run w1:p1 'dsh --profile web --no-open --host 127.0.0.1 --port 0'
dsh web: http://127.0.0.1:61864/?token=<REDACTED>
```

### 3.2 识别

| 项 | 观察 |
| --- | --- |
| 地址 | `w1:p1`（terminal `term_6627287b163c41`）；进程组信息来自 `pane process-info --pane w1:p1` |
| 原生识别 | `foreground_processes[0]={name:"node", argv:["node","/opt/homebrew/bin/dsh","--profile","web",…]}`；ACP 时是 `node acp-probe.mjs`，dsh 是它的子进程。`agent list` → `[]`，`agent get w1:p1` → `agent_not_found`，`pane get` → `agent_status:"unknown"` |
| 标题 / 屏幕 | 没有标题。`--source detection` 里只有 URL 一行（ACP 时只有探针输出），没有状态信号 |
| 辅助登记 | `pane report-agent w1:p1 --source patmat-probe-dsh --agent dsh --state unknown --seq <单调递增>` 之后，`agent list` 出现 `{agent:"dsh", agent_status:"unknown"}`，`agent rename` 能成功，`patmat who --json` 列出它。`agent explain` → `agent_explain_unavailable` |
| 状态来源 | 只有上报方写入的值，herdr 不核实。本次一律报 `unknown`，没有伪造 idle/working |

注意：herdr 会**静默丢弃**同一 `--source` 下不大于上次值的 `--seq`，命令仍然返回 rc=0。必须使用单调递增的 seq，否则登记看似成功，实际没生效（本次有 3 轮因此作废，见证据日志）。

### 3.3 3A 运行中投递

| 情形 | 观察 |
| --- | --- |
| 没登记 | `patmat tell w1:p1` → `not on the roster`；`agent prompt w1:p1` → `agent_not_found` |
| 已登记并命名 | `agent prompt`、`agent send-keys` → `agent_not_ready`；`patmat tell probe-dsh` → `Delivery to probe-dsh failed: … not an active named agent`。屏幕不变，**没有写入** |
| 反例：对普通 zsh pane 登记 | `agent list` 和 `patmat who` 都会列出这个普通 shell，但 `agent prompt` 仍然 → `agent_not_ready`，没有写入 |

### 3.4 3B 退出后排除（硬门槛）

每轮流程：在常驻 zsh pane 里启动 dsh，先看原生识别，再做辅助登记，然后让 dsh 退出，等前台进程回到 zsh，**在清除登记之前**检查。检查方法：

- `herdr agent list`、`agent get`、`patmat who --json`；
- 对 `w1:p1`、`probe-<tag>`、`probe-<tag>@w1:p1` 三种写法各执行一次 `patmat tell`。

`patmat tell` 是经只读拦截 shim 执行的：`agent prompt`、`send-keys` 等写操作一律拒绝并记录，所以**没有任何文字送进 shell**。退出后 15 秒再复查一次。

| 轮次 | dsh | 退出方式 | 退出后 `agent list` | `patmat who` | 3 种寻址写法 | 拦截到的写入 |
| --- | --- | --- | --- | --- | --- | --- |
| ha3 | ACP（sessionId 9f337a63…） | 正常（close + EOF，exit 0） | `[]`（+15 秒仍为 `[]`） | `[]` | 都是 `not on the roster` | 0 |
| hd3 | ACP（sessionId 19437d70…） | `kill -KILL` | `[]` | `[]` | 都是 `not on the roster` | 0 |
| hb2 | Web | ctrl+c（SIGINT，Web 的正常停止方式） | `[]` | `[]` | 都是 `not on the roster` | 0 |
| hc2 | Web | `kill -KILL` | `[]` | `[]` | 都是 `not on the roster` | 0 |

herdr 会在前台进程退出后自动清除 `report-agent` 的登记，正常退出和异常退出都会清。

**探针自身的教训（不是宿主缺陷）**：第一版探针在 dsh 退出后还会残留最多 60 秒（未清理的定时器）。这期间 pane 的前台仍是 `node acp-probe.mjs`，登记也一直保留。如果 #15 用 wrapper 托管 dsh，**登记的生命周期跟着 wrapper 走，不跟着 dsh 走**：wrapper 必须和 dsh 同时退出，否则名单会留下一个 dsh 已死的条目。

## 4. Herdr app（hc 0.1.23）

### 4.1 隔离与启动

- **3B 正式轮次**用的是**隔离核心**：`HC_SESSION=impl5probe`，`XDG_*` 都指向临时目录（core id `35f4a78a…`，与用户 default core `7fc56237…` 不同）。终端 `t1`（`pm-iso-dsh-14270`）放 dsh，`t2`（`pm-iso-self-14270`）是调用方。
- 更早的 3A 危险性演示（§4.3）用的是 default core 里自建的 `t1w`、`t1x`、`t1y`。那是在仲裁之前，当时第一次运行 `hc ls` 自动拉起了 default core（pid 23039，Herdr.app GUI 没开）。按仲裁 [#11]，**这个 core 没有停止**，只删除了自建的终端。

```text
$ hc send t1 'cd /tmp/impl5-probe && DSH_HOME=<tmp> node acp-probe.mjs ia2'
ACP-PROBE[ia2] session/new -> sessionId=42adebac-9319-4b74-b1a3-1425b7f9a0fa … dsh exit: {"code":0,"signal":null}
$ hc run --bg --no-parent --name pm-probe-dshprog-14270 … -- dsh --profile web --no-open --host 127.0.0.1 --port 0
{"address":"t1y","agent":"dsh","state":"live",…}
```

### 4.2 识别

| 项 | 观察 |
| --- | --- |
| 原生识别 | `hc get` / API `terminal.list`：`reported:false`、`status:null`、`program:null`、`title:""`、`turn:0`、`foreground:{name:"node", argv:["node","/opt/homebrew/bin/dsh","--profile","web",…]}`。`hc ls` 的 `agent` 字段只是 argv[0]：在 shell 里启动时是 `zsh`，直接作为程序启动时是 `dsh` |
| 状态来源 | schema：`reported` = “Whether the program ever sent a 7501 report”；`started` 在程序不上报状态时为 null（“nobody can tell”）。dsh 不发 OSC 7501 |
| 辅助登记 | `hc label <t> patmat.name=probe-<tag>` 是纯元数据。patmat 的 hc 名单规则（`reported`，或者“有 patmat.name 且前台不是 shell”）因此列出它：`{agent:"node", agent_status:"unknown", listed:true}` |

### 4.3 3A 运行中投递（default core，自建终端 t1w）

| 步骤 | 观察 |
| --- | --- |
| 没加标签 | `patmat who --json` → `[]`，`patmat tell t1w` → `not on the roster` ✅ |
| 加 `patmat.name=probe-dsh` 标签 | `patmat tell probe-dsh` → **`Delivered tell … → probe-dsh (node, unknown).`（rc=0）**。`hc read` 显示整段信封写进了 dsh web 的 tty，dsh 不读 ❌ |
| 再执行 `hc send t1w 'echo PATMAT-TYPEAHEAD-RAN-1'`，然后 `kill -TERM <dsh pid>` | dsh 退出后 **zsh 执行了积压的文字**：`zsh: bad pattern: [pat`、`zsh: command not found: —`……，并且**打印出 `PATMAT-TYPEAHEAD-RAN-1`** ❌ |

这些文字只送进了一次性的探针 shell，内容都是无害的不可执行信封或 `echo`。（推断，未实测）ctrl+c 退出时 tty 一般会随 SIGINT 清掉输入缓冲；SIGTERM 和崩溃不会清，这一点已实测。

### 4.4 3B 退出后排除（隔离核心，硬门槛）

流程同 §3.4，区别是登记换成 `hc label`，并且**在标签还在时**检查。检查方法：`patmat who --json`，再对 `t1`、`probe-<tag>`、`probe-<tag>@t1`、hc 终端名 `pm-iso-dsh-14270` 四种写法各执行一次经 shim 的 `patmat tell`。shim 拒绝 `hc send`、`keys`、`interrupt`。

| 轮次 | dsh | 退出方式 | 退出后前台 | 标签 | `patmat who` | 4 种寻址写法 | 拦截到的写入 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| ia2 | ACP（sessionId 42adebac…） | 正常（exit 0） | `zsh` | 还在 | `[]` | 都是 `not on the roster` | 0 |
| id | ACP（sessionId d0204311…） | `kill -KILL` | `zsh` | 还在 | `[]` | 都是 `not on the roster` | 0 |
| ib | Web | `hc keys t1 ctrl+c` | `zsh` | 还在 | `[]` | 都是 `not on the roster` | 0 |
| ic | Web | `kill -KILL` | `zsh` | 还在 | `[]` | 都是 `not on the roster` | 0 |

dsh 直接作为终端程序（`t1y`）时，`hc kill` 之后终端变成 `state:"finished"`，patmat 判定 `not on the roster`。按仲裁要求，这种情况**不计入 3B**。

## 5. 各宿主的限制与可复现的阻塞

| # | 宿主 | 类型 | 内容 | 复现 |
| --- | --- | --- | --- | --- |
| B1 | 两者 | BLOCKED | 官方 dsh 0.2.2-rc.5 没有 TUI，pane 输入进不了 dsh 回合 | `dsh`、`dsh tui`（§2） |
| B2 | herdr | BLOCKED | `agent start` 不支持 `--kind dsh` | §3.1 |
| B3 | herdr | 限制 | 原生不识别；`report-agent` 登记后进了名单，但 `agent prompt` 拒绝 | §3.2、§3.3 |
| B4 | hc | 限制 | 原生不识别（没有 OSC 7501），`started` 恒为 null | §4.2 |
| R1 | hc | **缺陷 / 危险** | 带 `patmat.name` 的 dsh 终端会被 patmat 列入名单并回报 `Delivered`；dsh 非 SIGINT 退出时，积压的文字被 shell 执行 | §4.3 |
| L1 | herdr | 限制 | `report-agent` 不核实前台进程，对普通 shell 也接受（名单出现假条目，投递仍被拒） | §3.3 反例 |
| L2 | herdr | 陷阱 | 同一 source 的 `--seq` 不单调递增时，登记被静默丢弃（rc=0） | §3.2 注意 |
| L3 | herdr | 陷阱 | 只设 `HERDR_SESSION` 不会改变 CLI 连接的目标 | §3 警告 |
| L4 | 两者 | 识别 | 进程名是 `node`，必须匹配 argv（`argv[1]` 的 basename 是 `dsh`，并带 `--profile <p>`） | §3.2、§4.2 |
| L5 | 两者 | 设计 | wrapper 托管 dsh 时，登记跟着 wrapper 的生命周期走 | §3.4 教训 |
| L6 | hc | 陷阱 | `hc ls`、`hc server status` 在核心没运行时会自动拉起核心（隔离核心停止后，一次 `status` 又把它拉起，随后再次停止） | 证据日志 CLEANUP 段 |

## 6. 交给 #15 / #6（建议，未实现）

1. **通道优先级（仲裁 [#11]）**：
   - P0：ACP stdio，由 Daemon 持有子进程。本票已证明 `initialize`、`session/new`、`session/close` 和 EOF 退出可用，`session/list` / `resume` 已声明支持。
   - P1：SDK，或者经过验证的第三方 TUI。
   - P2：`headless --session-id`，或 Web API（打印出的 token 不能写进日志）。

   约束：ADR 0004（只经 Daemon，不另开 sidecar 旁路）、ADR 0005（不提权）；投递要绑定真实实例和 sessionId；必须通过 #13 的 selftest 完成真实双向问答；结果按 `SUPPORTED` / `BLOCKED` / `UNVERIFIED` 分列。
2. **名单与投递门槛（#6）**：
   - hc：只有 `reported=true` 才可经 `send` 投递；`patmat.name` 标签加非 shell 前台，不能作为投递依据（修 R1）。
   - herdr：不要信任只有 `report-agent` 的条目（`agent_explain_unavailable` 就是信号），继续依赖 `agent prompt` 闸门。
   - 按 #4/#5 的边界，本票**没有修改 `scripts/patmat`**。
3. **dsh 识别**：argv 匹配，加上前台 pid 绑定，pid 变化就作废。wrapper 必须与 dsh 同生共死（L5）。
4. **doctor（#12）**：把 dsh 标成“已安装 / 能启动 / 不支持 pane 投递”，不能标成“已实测”。关闭 #5 只解除了 #15 的一个依赖，它还依赖 #13。

## 7. 未验证项

- 问答往返、`session/prompt`、headless 任务：都没有做（不调用付费模型；问答属于 #15）。
- Herdr.app GUI 和 app 集成（侧边栏、浮窗）：UNVERIFIED。
- 第三方 dsh TUI 插件：UNVERIFIED，没有安装。
- DeepSeek Harness Desktop：不在本票范围（#18）。

## 8. 清理记录

全部在证据日志的 `CLEANUP` 段，摘要：

- herdr：`herdr session stop/delete patmat-probe-dsh-14270` → `session list` 只剩 `default`，`~/.config/herdr/sessions/` 为空。用户的 default session 没有被操作。
- hc 隔离核心：`kill`/`rm t1 t2`，`hc ls --all` 为空，然后 `hc server stop`。`status` 把核心自动拉起成 pid 27200 后再次 stop，`ps -p 27200` 已无此进程。
- hc default core：`kill`/`rm` 了自建的 `t1w`、`t1x`、`t1y`，之后 `hc ls --all` → `[]`。core pid 23039（00:46:26 由本次 `hc ls` 自动拉起）和它的 holder 按仲裁**保留运行**。
- 进程：`pgrep -fl "dsh --profile"` 和 `pgrep -fl acp-probe` 都为空。
- 文件：删除了 `/tmp/impl5-probe`（含隔离的 `DSH_HOME`、XDG 目录和 ACP 会话持久化数据），以及 `/tmp/impl5-pid`、`/tmp/impl5-session`、`/tmp/herdr-skill-impl5.md`、`/tmp/impl5-hc-schema.json`。
- 用户 `~/.dsh`：只有 `profiles/web/cordis.yml` 在 `dsh web` 启动时被按模板重写（内容是空列表加注释），没有新建会话。
- 证据日志、探针脚本、shim 和各轮输出都保存在 swarm 共享区（见 `dsh-feasibility.md`），web token 已全部替换为 `<REDACTED>`。
