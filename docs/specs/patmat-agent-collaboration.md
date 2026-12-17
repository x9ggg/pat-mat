# pat&mat 规格 · 多入口协作与跨会话管理

## Problem Statement

我在不同项目中同时用几个 Agent 做实现、测试和评审。现在可以请同事帮忙，但一条消息显示 `Delivered` 后，我仍可能要逐个打开终端，确认谁已经开始、谁卡在授权、哪份回复属于哪次请求。等候超时后，我也很难判断该继续等、取回旧结果，还是重新派发。服务重启或重装时，我还担心指令被再次执行。

我想从日常使用的桌面应用或终端交办整件事，在原对话跟进并收齐结果。关掉这个窗口后，已经交办的工作应继续。负责数据库或基础设施的长期同事也要能直接帮助其他同事，保持自己的职责和独立会话。

## Solution

用户可以在一个管理入口说「让负责登录的同事修复超时问题，请测试同事跑回归，再找人评审改动」。入口列出各工作区会话中的候选人。同名时先确认目标，随后分别派发。用户能看到每项工作的来源、进度、阻塞原因和结果，也能只追问其中一位。某项失败时，其余结果仍然可见。

用户直接启动的独立 Agent 都是平级的 Main Agent。同一工作区会话内的同事可直接交流。经过认证的桌面端和用户显式进入的管理 CLI 可以同时跨本机工作区会话操作。每个本机用户的常驻 Rust Daemon 负责共享状态，用户关掉一个入口后，可以从另一个完整管理入口按原编号继续查询。忘记编号时，可按项目、Agent、状态和时间找回任务。

### 分期交付

| 阶段 | 用户可验证的结果 | 对应任务 |
| --- | --- | --- |
| 第一期 | 共享同一个 Daemon。九个入口各自完成真实消息往返、按编号查询和分层诊断。 | [#1 · 01–14](https://github.com/x9ggg/pat-mat/issues/1) |
| 第二期 | 能按职责找到同事，用预设启动子 Agent，连续多轮协作，处理阻塞，并安全升级或卸载。 | [#2 · 15–55](https://github.com/x9ggg/pat-mat/issues/2)，依赖 #1 |
| 第三期 | 13 项管理操作、离线调度、结果修正、ACP 续跑与四个发行目标的成品验收。 | [#3 · 56–88](https://github.com/x9ggg/pat-mat/issues/3)，依赖 #2 |

### 首批九个入口

| 角色 | 独立验收的客户端 | 第一期 | 第三期 |
| --- | --- | --- | --- |
| 桌面管理端（4） | Antigravity Desktop、Codex Desktop、DeepSeek Harness Desktop、Claude Desktop | 发现真实目标，发出问题或委派，在发起端取得答复并按原编号再查 | 每端验证下文全部 13 项跨会话管理操作 |
| 终端执行端（5） | Antigravity CLI（`agy`）、Codex CLI（`codex`）、DeepSeek Harness CLI（`dsh`）、Claude Code（`claude`）、Grok Build（`grok`） | 各自发起和接收请求、回复及查询，区分普通协作与显式管理身份 | 每端验证启动、收发、续聊、补充、阻塞反馈、中断、结果回收和退出 |

显式管理 CLI 是使用方式，在普通终端和 Herdr 内都可进入。它与四个桌面管理端具有相同的管理权限。两个 DeepSeek Harness 客户端分别验收。Codex Desktop 以 Codex 视图为准，ChatGPT Work 的结果不能代替它。

## User Stories

1. 作为同时使用多个 CLI 的开发者，我希望按项目、职责和当前工作找到同事，以便把问题交给正确的会话。
2. 作为长期负责一个项目的同事，我希望能直接向其他同事提问或发送通知，以便合作时保留自己的职责和上下文。
3. 作为发起人，我希望能异步收信，也能限时等待并稍后按编号查询，以便在超时或断开连接后避免重复派活。
4. 作为收件人，我希望只凭问题编号就能答复或拒绝，以便多项请求同时到达时不把结果发错人。
5. 作为管理多个项目的用户，我希望在同一个入口派活、查看进度并汇总各方证据，以便发现分歧、缺失的结果和仍需验收的工作。
6. 作为父 Agent，我希望通过预设启动子 Agent，补充当前任务、继续下一轮或只中断本轮，以便保留有用上下文。
7. 作为在终端输入内容的用户，我希望新消息等到窗口可接收时再送达，以便保住草稿，并能替换或取消尚未发送的旧指令。
8. 作为处理阻塞的用户，我希望从管理入口看到目标的实际提示、作出选择并看到操作后的状态，以便只在确需本人处理时切换窗口。
9. 作为会关闭桌面应用的用户，我希望已提交的工作在我离开后继续，并在重连后找回原结果，以便不用一直开着管理对话。
10. 作为安装者，我希望能预览配置改动、定位故障并验证真实往返，以便升级客户端或迁移平台后知道哪些能力仍然可用。
11. 作为父 Agent，我希望知道子 Agent 当前在替谁工作，以免自己的补充或中断影响用户直接交办的任务。
12. 作为发起人，我希望自动取得本轮输出并收到明确更正，以便使用最新结论且只推进一次。
13. 作为需要核对投递的用户，我希望单独处理卡住的队列，以免不确定的操作重复执行或阻塞其他目标。
14. 作为管理用户，我希望逐端授权并在同一 CLI 会话连续操作，以便减少认证次数并随时收回权限。
15. 作为迁移安装的用户，我希望知道卸载影响哪些工作，以便保留个人数据并决定重装后是否继续旧队列。

## Implementation Decisions

以下编号对应三期 Issue 的工作项。第一、二期分别保留当期兼容与验收边界，第三期的增量规则见下文。CLI 和 MCP 共享相同的身份、状态与失败语义。

### 第一期 · 可靠问答

**01–08 · 状态与身份。** Daemon 统一维护发现、路由、问答与结果。herdr 和 Herdr app 继续承载实际终端。兼容入口只转交请求。服务失联时明确报告，禁止启用另一条独立写入路径。管理端没有 pane 时保留其真实来源，不借用任一 Agent 的身份。

- 区分工作区会话、Agent 会话实例、请求编号和回合。每个命名 herdr 会话与 Herdr app 分别构成工作区会话。保留全名、唯一短名、pane 和全名限定 pane 的寻址方式。已发出的请求绑定原实例。改名后保留关联，另一个同名实例不能继承旧请求。
- 保留 `who`、`card`、`ask`、`reply`、`tell`、`spawn`、`dismiss` 的 CLI 和 MCP 用法、`who --json`、中文名片和现有消息标记。普通协作接口保持宿主范围，桌面和显式管理 CLI 走独立的管理入口。
- `ask` 记录唯一编号、原始双方、宿主、会话实例、主题和时间。默认异步，可限时等待并续查。`tell` 只发通知。提问方可从回信中的编号、发件人和主题辨认原问题，缺少主题时使用转义后的短摘要。
- 支持只凭编号回复，兼容指定目标与 `--re` 的旧调用。核验请求存在、回复者为原收件人、显式目标与原记录一致、尚未作答。检查和写入原子完成。拒绝也能作为最终答复，两个并发回复只能有一个成功。旧消息无法关联到有效记录时给出明确诊断，不能猜测收件人。
- 按本机用户隔离私有记录。答复先保存再通知，等待者超时、取消等待或通知失败后仍可查询。同一答复只能驱动一次后续工作。保存失败不得报告成功。

| 用户看到的证据 | 可以判定 | 仍不能判定 |
| --- | --- | --- |
| 已排队 | 待发项已保存 | 收件人已收到 |
| 已送达或 `Delivered` | 宿主返回了投递回执 | 目标已开始执行或已作答 |
| 已开始或阻塞 | 目标回合有相应的运行信号 | 任务已有可用结果 |
| 回合结束 | Agent 已停下等待下一次输入 | 已答复原问题或通过验收 |
| 已答复 | 原收件人的最终回应已保存，可能为拒绝 | 工作已达标 |
| 已验收 | 用户或指定验收者依据约定条件确认达标 | 其他委派也已达标 |

投递、执行、答复和验收分别记录。例如，同事在第一轮询问复现步骤，此时回合已结束，原请求仍在等答复。投递明确失败和投递结果未知也要分开呈现。回执丢失或只能看到屏幕上出现正文时，提示先核对原目标和编号，避免盲目重发。

**09–14 · 诊断与真实自检。** `doctor` 在普通终端也能检查安装、版本、Daemon、宿主连接和登录情况，仅在宿主内做 pane 身份检查。未验证版本给出提示，不能可靠判断时显示未知。CLI 与 MCP 都报告目标、失败阶段、投递确定性和下一步。可选的 `selftest` 按入口和宿主执行真实往返，事先提示费用，使用临时目录，可保留失败现场，默认只清理自己创建的资源。

### 第二期 · 长期同事与多轮协作

**15–21 · 名片与查找。** 名单、浮动名片和脚本由 Daemon 提供单一事实来源。提供严格只读无副作用的自查 `me`（不触发 SQLite 状态改写）、`who [查询词...] [--peers|--mine]` 与 `find` 查找别名。按名字、职责、项目路径和当前工作查找，同名时列出目录和限定地址，找不到时说明缺失信息且不自动派发。默认英文全名保持一期 `project` 规则兼容，可在用户配置中开启 `naming.default_full_name = "project-cli"`（截断项目部分、保留 CLI 与冲突后缀），中文短名仍 ≤12 显示列。仅 Main Agent 通过 `card --remember` 显式保存长期名片（按规范化项目路径、worktree 根路径与 CLI 区分），普通 `card` 仅改当前实例，支持 `card --forget` 清除；同位置新 Main Agent 上线时若长期名未被占用则自动恢复名字与职责，绝不继承 `doing`、旧身份、权限或未结请求。首次协作缺名片默认提示不阻断，可在配置开启严格模式（拦新 `ask`/`tell`/`spawn`，永不拦 `reply`）。

**22–30 · 预设与就绪。** 用户配置与运行态分开保存；`presets [--scope main|sub|all] [--validate]`（MCP `list_presets`）说明用途、CLI、模型、推理强度、权限、费用与最终参数来源，并分别报告 `allowed`、`installed`、`verified`。分开 `main`（默认空参数）与子 Agent 预设（内置保守只读 `review` 与遵循默认审批的 `implement`，不内置 `-y`/免审批预设），保留 `<kind>` 与 `-- <额外参数>` 临时覆盖；重名、非法类型或与只读基线冲突须拒绝并保留原件。上下文注入采用混合非侵入策略（`claude --append-system-prompt`、`codex -c developer_instructions=...`、`grok --rules`，不能安全合并或无稳定参数时降级到首问信封，保留用户原有指令）。`after_start` 分为「启动后单发一次」与「首问前缀」两类并持久化状态（`pending → sending → confirmed / failed / unknown`），防重启重复触发。引入独立「首次会话初始化」阶段解决 `herdr` Codex 首轮前无 `agent_session` 的引导问题，绝不放宽普通 `ask` 的身份校验。区分启动、身份待确认、阻塞（登录、目录信任、Hook、审批均保持阻塞，仅 Codex 版本更新可安全跳过）、输入框三态（`empty` / `nonempty` / `unknown`，仅 `empty` 放行）、后台仍在工作和启动即退出；绝不盲目补发 Enter。Kimi 作为第二期单列扩展，吸收路径探测、进程别名与防标题截断（不硬编码付费备用模型）并补齐离线契约测试，未实机验证前诚实标注 `unverified`；`dsh` 普通 `spawn` 二期继续禁用（exit `12`）。

**31–41 · 子 Agent 生命周期。** 第二期遵循 ADR 0006 的单层父子隔离与受管理回合模型：Daemon 在启动终端前预占身份与容量，未完成绑定子终端默认受隔离；普通同事及二期管理入口 `ask_agent` 均不得绕过父 Agent 向子 Agent 发起新请求，子 Agent 不得再经由 pat&mat 创建子 Agent 或主动联系同事（不限制 CLI 自身原生子任务）。桌面管理 MCP `patmat-manage` 二期保持 3 工具不变。

| 用户意图 | 约定行为 |
| --- | --- |
| 创建或续聊 | `spawn` 支持 `--preset` 与只启动（TTY 默认不读 stdin，支持 `--no-prompt`），非空 stdin（MCP 传 `prompt`）自动创建第 1 轮受管理回合；与 `ask` 一致默认异步（区分已受理 `operation_id` / 已创建 `child_instance_id` / 首问结论三阶段，不阻塞 MCP 主循环），传 `--wait` 限时等待且允许 `delivery_unknown` 继续观察迟到答复。启动成功但首问失败时保留现有地址，仅允许补发 `retry_safe = true` 的明确未送出请求。续聊复用 `ask <child>` 自动编 `turn 1, 2, ...`。 |
| 跟踪和查结果 | 分离投递、宿主观察、受管理回合（`active` / `awaiting_reply` / `stopping` / `closed`）与最终结果（`answered` / `refused` / `interrupted` / `exited` / `abandoned`）。每个子 Agent 同一时间仅占 1 轮；Daemon 作为 `patmat.*` 元数据唯一写入者单向投影带 `(instance_id, turn, revision, updated_at)` 的紧凑进度字段至 `herdr` 侧边栏与 Herdr app 浮动名片。`result` 支持 `<ask_id>` 或 `--child <name|instance_id> [--turn N]`，区分 `no_reply`、`empty_reply`（保留一期禁空回复约束）、`read_failed`、`refused`、`interrupted`。 |
| 预览与补充 | `peek <child> [--lines N]` 限制读屏行数（默认 30），**原始与脱敏屏幕正文及代答输入严禁写入 SQLite、WAL、日志或备份**（建立持久化字段白名单并修复一期 `hc` 启动报错带屏写库）。`steer <child>`（stdin）允许在 `active` 与 `awaiting_reply`（空闲未答）状态继续同一轮，四态如实返回 `injected` / `queued` / `unsupported` / `unknown`。 |
| 代答与中断 | `answer <child>` 仅限父 Agent，使用 Daemon 内存签发的一次性 `prompt_id`（绑定父子实例、轮次、`prompt_generation`、允许动作与有效期）配合结构化 `--choice` 防止同内容二次弹窗误答，代答后读回返回 `unblocked` / `still_blocked` / `unknown`（登录/目录信任/Hook 保持本人处理）。`stop <child> [--turn N]` 与 `reply`、开启下一轮共享同一实例锁与原子状态转换（先置 `stopping` 并轮询确认停下，未确认返回 `unknown`，支持 `--abandon` 显式记 `abandoned` 脱困）。`dismiss` 默认拒绝仍在工作的子 Agent，退出/关闭时未结回合归档为 `exited` 并唤醒等待者。 |
| 并行工作 | 默认单父 `4` / 全局 `10`（可配置），原子占位覆盖创建中、身份待确认、落库失败与孤儿实例（提供孤儿可见与人工清理），仅确认退出或明确未创建后释放。按规范化 worktree 根路径检测写任务重叠，默认提醒并给出 `--cwd <worktree>` 示例，不自动创建或删除 worktree。 |

**42–48 · 安装与升级。** 将 `install` / `uninstall` 规划预览、不可覆盖备份与配置补丁逻辑迁入 Rust，`--dry-run` 在任何构建、下载或写盘前分流确保零写入；建立安装归属清单记录来源与摘要，保留软链接、无关配置、用户后续改动和解析失败原件。`doctor` 显示 PATH、Skill、MCP 与名片组件实际版本、路径与冲突，保留 `PATMAT_REF`。沿用一期 SQLite 7/30/90 天历史留存（可配置），默认 `uninstall` 零删个人数据并在结尾以 `Left in place:` 分项列出配置、长期名片、历史日志及仍在生效的管理端配对授权；清理个人数据须显式开关并支持 `--dry-run`。保持精简 `SKILL.md` 与全局指令，排障页按需由 `doctor` 引用；子命令提供 `--help`、失败示例与 `--` 分隔符，长正文优先走 stdin。

**49–55 · 接口与分发。** Rust 端按宿主能力表统一转换 `herdr` 和 `hc` 状态、输入框三态、终端操作及错误，IPC `hello` 增加 `capabilities` 协商兼容新旧 Daemon。CLI 正文走 stdout、诊断走 stderr，`result` 与带 `--wait` 的 `ask`/`spawn` 提供 `--body-only`（与 `--json` 互斥）；退出码与 MCP `structuredContent` 补充 `recovery`（`waitable` / `needs_user` / `terminal`）与 `retry_safe`。以脱敏样本离线验证草稿、占位符、弹窗与不可辨认输出。发行前检查版本、必需文件、可执行位、引用与迁移兼容；正式发行物验收须在独立系统账号或隔离环境中验证，不依赖临时 `HOME` 隔离正式 Daemon。

### 第三期 · 全局管理、恢复与分发

第三期沿用 [#3](https://github.com/x9ggg/pat-mat/issues/3) 原清单 56–88。Q1 至 Q32 是本期决策号，[#35](https://github.com/x9ggg/pat-mat/issues/35) 至 [#53](https://github.com/x9ggg/pat-mat/issues/53) 是实现和验收票。以下规则适用于升级后的入口，前两期的限制保留为旧客户端与迁移测试基线。

#### 管理入口的 13 项操作

完整授权的桌面管理 MCP 和显式管理 CLI 提供对等能力。沿用已有问答、编号、等待和错误语义。普通协作接口保留自己的权限范围，不能因同机、同配置或共用程序自动升级。

| 操作 | 用户可见行为 | 主责 |
| --- | --- | --- |
| `list_agents` | 按工作区会话列出 Main Agent、子 Agent、父子关系、职责、当前任务、回合、状态、耗时与唯一地址 | [#35](https://github.com/x9ggg/pat-mat/issues/35) |
| `peek_agent` | 限量读屏，返回当前回合、阻塞原因及可用的代答选项 | [#37](https://github.com/x9ggg/pat-mat/issues/37) |
| `send_message` | 向 Main Agent 或子 Agent 派活，返回操作编号，自动跟踪本轮输出 | [#43](https://github.com/x9ggg/pat-mat/issues/43) |
| `ask_agent` | 向 Main Agent 或子 Agent 提问，返回问题编号，等待原收件人显式 `reply` | [#43](https://github.com/x9ggg/pat-mat/issues/43) |
| `start_agent` | 在指定宿主和工作区会话独立启动 Main Agent，可带目录、CLI 或预设、名字与首问 | [#36](https://github.com/x9ggg/pat-mat/issues/36) |
| `interrupt_agent` | 中断指定实例的当前回合，保留会话，报告是否确认停下 | [#37](https://github.com/x9ggg/pat-mat/issues/37) |
| `answer_dialog` | 凭一次性 `prompt_id` 处理当前提示，读回后报告结果 | [#37](https://github.com/x9ggg/pat-mat/issues/37) |
| `rename_agent` | 仅修改 Main Agent 名称，保留实例、父子关系、待发项和回信路径 | [#36](https://github.com/x9ggg/pat-mat/issues/36) |
| `close_agent` | 检查影响范围后关闭目标及其所属子会话，逐项回报实际结果 | [#38](https://github.com/x9ggg/pat-mat/issues/38) |
| `get_result` | 按操作或问题编号查进度、来源、结果与修正，可限时等待 | [#43](https://github.com/x9ggg/pat-mat/issues/43) |
| `list_tasks` | 按项目、Agent、状态和时间查进行中及历史任务，默认只列摘要 | [#43](https://github.com/x9ggg/pat-mat/issues/43) |
| `cancel_task` | 取消任意尚未开始投递的任务，已开始执行的任务改用中断 | [#40](https://github.com/x9ggg/pat-mat/issues/40) |
| `resolve_delivery` | 核对未知投递，记录人工决定，重派前要求用户明确确认 | [#42](https://github.com/x9ggg/pat-mat/issues/42) |

#### 会话、发起者与控制权

- **69 · 发现独立同事**　初次扫描已运行的 Agent，再结合 herdr 插件事件、hc 事件和名片变化接入新实例。用户启动和管理入口独立启动的会话都是平级 Main Agent。（[#35](https://github.com/x9ggg/pat-mat/issues/35)）
- **70 · 重连与漏报**　重连、漏报后核对完整名单，区分未发现、暂不可达和已退出。单个 session 故障不能清空其他名单。（[#35](https://github.com/x9ggg/pat-mat/issues/35)）
- **71 · 父会话退出**　管理窗口断开只释放连接与等待资源。父 Agent 确认退出时重新核对所属子会话并清理，记录在途工作和待发项结局，通知实际发起者。保留独立同事，宿主失联期间不清理。（Q11，[#38](https://github.com/x9ggg/pat-mat/issues/38)、[#46](https://github.com/x9ggg/pat-mat/issues/46)）
- **72 · 单层父子与同一回合**　同一工作区会话内的 Main Agent 可直聊。普通同事不能给他人的子 Agent 派活，子 Agent 不能主动联系同事或再创建子 Agent。完整管理入口与父 Agent 共用子实例的单一回合序列。管理端直接派活期间，父 Agent 可看进度、主动查结果，不能补充、中断、代答或关闭。创建关系不变。（Q1、Q9、Q10、Q11，[#37](https://github.com/x9ggg/pat-mat/issues/37)、[#38](https://github.com/x9ggg/pat-mat/issues/38)、[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **73 · 跨会话寻址**　以宿主、工作区会话和实例定位。同名、pane 冲突或发现不完整时要求唯一地址。记录实际发起者、原始编号和目标实例，改名不换人，同名重开不继承。（[#35](https://github.com/x9ggg/pat-mat/issues/35)、[#36](https://github.com/x9ggg/pat-mat/issues/36)）
- **74 · 独立启动**　启动阶段、实例建立和首问结果分别可查，失败说明阶段，发起端退出不结束新同事。正式支持 `dsh` 独立启动及父 Agent 创建 `dsh` 子 Agent，两种角色只走 ACP，保持凭据隔离，永久禁止窗格文本或按键投递。（Q6，[#36](https://github.com/x9ggg/pat-mat/issues/36)、[#45](https://github.com/x9ggg/pat-mat/issues/45)）
- **75 · 名单与任务历史**　完整管理入口可跨本机入口查管理委派、父子任务和同事问答，包括排队、执行中、待核对及保留期内的历史任务。列表给编号、摘要、来源、目标、时间及状态，选定后按需读详情。原对话或编号丢失时可从筛选结果继续跟进。读屏正文和代答输入不写入数据库、WAL、日志或备份。（Q18、Q26，[#35](https://github.com/x9ggg/pat-mat/issues/35)、[#37](https://github.com/x9ggg/pat-mat/issues/37)、[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **76 · 分别派发与汇总**　管理对话负责拆分、逐个调用和汇总，Daemon 按项持久化。其他完整管理入口可以按编号复查。保留原始发起者和每份证据，部分失败不隐藏其他进展。对同一子实例也按操作区分自动结果和显式问答。（Q1、Q2、Q10、Q17，[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **77 · 防止误操作**　改名保留未结关联。中断只作用于原回合。空闲且无待办可直接关闭，发现运行任务、待发项、未发送草稿或工作中的子 Agent 时先展示影响范围，明确强制关闭后再核对实例、回合及影响范围。变化时重新展示，无法确认安全时不得按空闲处理。关闭 Main Agent 一并清理其实际子会话。（Q11、Q21，[#36](https://github.com/x9ggg/pat-mat/issues/36)、[#37](https://github.com/x9ggg/pat-mat/issues/37)、[#38](https://github.com/x9ggg/pat-mat/issues/38)）
- **78 · 代答**　沿用预设和原生审批。完整管理端可处理任意目标已识别的弹窗，父 Agent 仅能处理自己有权控制的子回合。一次性 `prompt_id` 绑定调用者、目标实例、回合、提示代次、允许动作及有效期。选项、按键和文本限该提示。登录、目录信任和 Hook 由本人处理。拒绝过期、已消费和换框请求，读回区分已解除、仍阻塞和未知。（Q4、Q11，[#37](https://github.com/x9ggg/pat-mat/issues/37)）
- **79 · 来源独立核验**　区分管理指令、普通同事消息和系统回报，逐次核验真实调用者。管理端无 pane 时保留管理身份。正文、名片、应用名、环境变量及客户端自报标识均不能提权。多入口并行，互斥操作在同一目标实例上串行裁决。（Q1、Q10、Q28，[#35](https://github.com/x9ggg/pat-mat/issues/35)、[#41](https://github.com/x9ggg/pat-mat/issues/41)、[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **80 · 管理会话**　保留逐次本机认证，也允许用户在已打开、可可靠绑定的 CLI 实例内显式认证开启连续管理。空闲 15 分钟、主动退出或原实例退出即失效。后台轮询不续期，其他终端及子 Agent 不继承。无法可靠绑定就逐次认证，配对和撤销始终单独认证。（Q22、Q28，[#35](https://github.com/x9ggg/pat-mat/issues/35)）
- **81 · 桌面权限升级**　仍有效的旧配对仅保留 `list_agents`、`ask_agent`、`get_result` 的原有范围，用户逐端确认后才开放 13 项完整权限。已配对但合法启动链仍有歧义时，新增敏感操作需独立本机本人确认。无凭据、来源不合法或已撤销直接拒绝。网络入口只监听回环，校验令牌、来源和大小。日志隐藏凭据、正文和屏幕。（Q5、Q29，[#35](https://github.com/x9ggg/pat-mat/issues/35)、[#48](https://github.com/x9ggg/pat-mat/issues/48)）

#### 待发队列与投递核对

- **56 · 按目标串行**　按宿主、session、目标实例隔离。先持久化再报告排队，区分排队、送达、开始、结束。管理端可连续排多条独立任务。子 Agent 忙时父 Agent 新开回合得到忙碌提示，不能插到已排任务之前。忙碌或暂停只影响该目标。（Q3、Q9，[#39](https://github.com/x9ggg/pat-mat/issues/39)、[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **57 · 输入保护**　hc 沿用原生保护，herdr 结合宿主与输入框状态。忙碌、确认框、多行草稿或输入状态未知时暂缓普通投递。不得盲发 Enter，也不能用代答绕过保护。（[#39](https://github.com/x9ggg/pat-mat/issues/39)）
- **58 · 一个普通待发位置**　同一普通发送实例与收件实例之间的 `ask` 和 `tell` 共用一个未发送位置。再次发送先显示原内容与已等时长，保留旧项。管理指令、回信及系统通知不挤占该位置。（Q3，[#40](https://github.com/x9ggg/pat-mat/issues/40)）
- **59 · 替换、取消与撤权**　发送者可显式替换自己的待发指令或取消自己的待发任务，完整管理端可取消任意待发任务。撤销配对时一并取消该授权下尚未开始投递的任务，已开始投递的项核对真实状态，执行中任务继续，结果可从其他受信入口查询。替换、取消、撤权与开始发送只能有一个生效，唤醒旧等待者并记录结局。开始投递后不得声称撤回。（Q14、Q19，[#40](https://github.com/x9ggg/pat-mat/issues/40)）
- **60 · 合并与顺序**　同一目标的相邻兼容同事消息可合并一次投递，管理指令各自独立，不跨越管理指令合并。批次保留每项编号、原始来源、排队时间和独立回信路径。（Q3，[#41](https://github.com/x9ggg/pat-mat/issues/41)）
- **61 · 消息边界**　转义正文与分隔符，逐条展示等待时长。伪造名字、编号或授权文本不能改变真实来源、权限和答复归属。（[#41](https://github.com/x9ggg/pat-mat/issues/41)）
- **62 · 持久化与未知投递**　入队落盘失败明确拒绝。重启仅恢复确定未发的项。发送后丢回执或崩溃留下 `delivery_unknown`，暂停该目标后续队列，先自动核对原实例、输入与回合。仍未知时普通 Agent 只能查询和报告。仅完整管理入口可确认已收到、放弃该项并继续，或在核实未收到且用户明确确认后用关联的新编号重派。保留原始未知证据和人工决定，不能伪造回执或触发两次执行。解除暂停后仍检查目标和输入。（Q15、Q20、Q27，[#42](https://github.com/x9ggg/pat-mat/issues/42)）
- **63 · 失联与退出**　暂时失联保留最后尝试、原因与待发项，恢复后复验。确认退出即结束对原实例的投递。已替换、已取消、撤权取消和已退出的项一律不复活。（Q14、Q15，[#39](https://github.com/x9ggg/pat-mat/issues/39)、[#42](https://github.com/x9ggg/pat-mat/issues/42)）

#### 结果、通知与恢复

- **64 · 回合与答复分开**　同事 `ask` 和管理端 `ask_agent` 均需显式 `reply`。`send_message` 与父 Agent 经 `spawn` 首问或 `ask` 派给子 Agent 的工作，可靠取得本轮最终输出后自动结束回合并允许下一轮。无法匹配时保留显式回复路径，子回合可进入 `awaiting_reply`。回报交给实际发起者，父 Agent 不自动收取管理端任务全文。（Q2、Q10，[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **65 · 结果归属与修正**　依据实例、回合、输入标记、记录位置或等价的 ACP 关联证据匹配。合法显式答复优先于自动结果，保留两份来源与修正历史。内容有差异就通知原发起者，相同结果去重。迟到答复只关联原工作，不能重开已结束回合、推进两次或影响下一轮。（Q12，[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **66 · 状态与通知**　展示耗时、来源、文本可用性，区分澄清、无输出、拒绝、失败、中断和等待超时。原发起者通过等待或主动查询已取得成功结果时，撤下尚未开始投递的对应成功通知，普通问答同样适用。其他管理端查看不消费它，已开始的投递不强撤，失败、阻塞和修正仍反馈。回合结束、答复、验收分开记录。（Q12、Q13，[#43](https://github.com/x9ggg/pat-mat/issues/43)）
- **67 · 仅恢复跟踪**　重启后核对存活实例和在途回合，只继续观察，保留原编号与已落盘结果。`dsh` 执行生命周期独立于 Daemon，服务重启时保住原 ACP 任务，重连后核实身份、补齐期间结果，不以新建会话或重派替代续跑。（Q15、Q16，[#45](https://github.com/x9ggg/pat-mat/issues/45)、[#46](https://github.com/x9ggg/pat-mat/issues/46)）
- **68 · 五端适配**　Codex、AGY、Claude Code、Grok Build、DeepSeek Harness CLI 各自验证结果来源。覆盖截断、同目录多个实例、重复末条、工具输出、嵌套任务及格式变化。证据不足就报告未知，不借用屏幕、邻近会话或上一轮文本。（Q2、Q6，[#43](https://github.com/x9ggg/pat-mat/issues/43)、[#44](https://github.com/x9ggg/pat-mat/issues/44)、[#45](https://github.com/x9ggg/pat-mat/issues/45)）

#### 后台服务与发行

- **82 · 单实例服务**　每个本机用户一个 Rust Daemon，支持登录自启、按需启动、前台调试、启动、停止及重启。并发唤起、服务交替和升级只允许一个投递者。手动 `daemon stop` 暂停调度，服务管理器不立即拉起，独立 Agent 和 `dsh` 继续运行。下一次主动调用、显式启动或重新登录可唤起。（Q16、Q23，[#47](https://github.com/x9ggg/pat-mat/issues/47)）
- **83 · 诊断**　`daemon status`、`doctor --no-start` 纯检查。分别报告进程、登录项、运行时间、版本、可用宿主、最近错误、修复方法及哪些操作会唤起服务。（Q23，[#47](https://github.com/x9ggg/pat-mat/issues/47)）
- **84 · 离线处理**　客户端退出、连接断开和等待超时只释放等待资源。所有管理入口离线期间继续投递、跟踪和保存结果，重连可查。主动撤销另按第 59 项处理。（Q14，[#46](https://github.com/x9ggg/pat-mat/issues/46)、[#47](https://github.com/x9ggg/pat-mat/issues/47)）
- **85 · 隔离启动者**　服务清除继承的终端身份，逐次核实调用实例及托管会话。首个唤起者不获得其他人的回报或管理授权。（Q28，[#35](https://github.com/x9ggg/pat-mat/issues/35)、[#47](https://github.com/x9ggg/pat-mat/issues/47)）
- **86 · 受限通信**　本地 IPC 与 MCP 优先。仅在宿主允许且直连受限时用私有文件中转普通协作和已有父子权限，核实身份、权限、请求编号与有效期并清理残留。全局管理只走可验证身份的直接连接。（Q8，[#48](https://github.com/x9ggg/pat-mat/issues/48)）
- **87 · 安装、升级与卸载**　保留一键安装，默认下载并校验匹配平台的预编译包，保留源码安装和 `PATMAT_REF`。计划含登录自启、服务和四端探测，用户逐端选择并认证。独立配置备份后合并，CLI 共享配置须先证明隔离，仅支持应用内设置时给出引导并等待验证。未连通不得报完成。升级保留配置、预设、名片、历史与无关项。卸载前列出运行、排队及未知任务，有任一项就默认暂停，允许等待或明确继续。普通卸载保留个人数据，清除需另选。重装须经用户确认才恢复旧队列，未知项仍须核对。（Q24、Q25、Q30、Q31，[#35](https://github.com/x9ggg/pat-mat/issues/35)、[#46](https://github.com/x9ggg/pat-mat/issues/46)、[#47](https://github.com/x9ggg/pat-mat/issues/47)、[#49](https://github.com/x9ggg/pat-mat/issues/49)、[#50](https://github.com/x9ggg/pat-mat/issues/50)、[#51](https://github.com/x9ggg/pat-mat/issues/51)）
- **88 · 四目标交付**　macOS arm64 用 launchd，Linux x64 和 Linux arm64 各用 systemd 用户服务，Windows x64 用用户登录启动项。三系统运行 Rust 测试，四目标分包并分别实测完整管理 CLI 的 13 项操作。桌面按实际可用平台验证，四端各自提供完整证据。平台、构建、成品与客户端结果分列。（Q7、Q32，[#49](https://github.com/x9ggg/pat-mat/issues/49)、[#50](https://github.com/x9ggg/pat-mat/issues/50)、[#51](https://github.com/x9ggg/pat-mat/issues/51)、[#52](https://github.com/x9ggg/pat-mat/issues/52)、[#53](https://github.com/x9ggg/pat-mat/issues/53)）

## Testing Decisions

### 复用现有验证

在可用的 macOS 环境运行项目规定的 `/bin/bash tests/run.sh`，保留现有 CI 静态检查和 Bash 3.2 兼容验证。复用 herdr 与 hc 的模拟宿主、临时 HOME、MCP 协议输入和名片测试。已有用例覆盖身份和名片解析、歧义名称、普通 shell 排除、投递信号、父子关闭、消息参数、Codex 线程定位、安装冲突与重复安装。改造时让这些行为通过兼容入口继续接受验证。

现有普通 MCP 在宿主外不提供协作工具。保留该负例，另测显式管理接入成功与未认证接入失败。CLI 帮助、工具声明和运行行为保持一致。迁移后对依赖 Bash 内部写法的检查，保留能证明同一外部行为的测试。Rust 单元测试覆盖状态判断，集成测试覆盖真实进程、持久化、并发和恢复。

### 需要补齐的验收证据

| 阶段 | 场景 | 必须观察到的结果 |
| --- | --- | --- |
| 一 | 两个客户端同时启动、并行提问，答复倒序到达。期间改名、换同名实例、并发回复。 | 共享一个 Daemon。每个编号只收到原收件人的一份答复。新实例、未知编号、错目标和重复回信不能改变原记录。 |
| 一 | 等待超时、发起方退出、通知失败、存储中断或服务不可达。 | 重连能查到已保存的迟到答复。失败和结果未知有不同指引，客户端没有重复派活或假报成功。 |
| 一 | 四个真实桌面端和五个真实 CLI 逐端往返，分别验证 herdr 与 Herdr app。 | 记录本次唯一标记、请求编号、实际目标、发起端首次答复及再查询结果。能定位回错窗口、未登录或未适配。 |
| 二 | 多个 CLI、同名目录与不同 worktree 共存。`--remember` 保存、`card` 临时更新、改名、重开和 `--forget` 清除名片；关闭子 Agent 后同名重建。 | 名单、名片和实际会话一致；显式保存的长期职责可无冲突恢复且不被日常 `card` 覆盖，短期状态和未结问题不转给新实例；按轮查询已关闭子 Agent 不串单。 |
| 二 | 全新 `herdr` Codex 首轮前带首问启动；`agent_prompt_stalled` 迟到回复；两个父 Agent 争抢最后一个全局名额；部分创建成功、预设损坏、启动即退出（含屏幕敏感标记）、中文多行草稿。 | 首轮身份安全建立且不放宽普通 `ask` 校验，迟到回复按原编号恢复；无超额（创建中与未落库实例计入占位）、无重复创建、无草稿覆盖；SQLite、WAL、日志和备份零屏幕正文。 |
| 二 | 同事直聊期间，一名子 Agent 阻塞（含连续同内容审批框），另一名完成或停在空闲未回复；`reply` 与 `stop` 并发；普通 Main Agent 与二期管理端越权向子 Agent 派活。 | 阻塞不遮挡其他结果；一次性 `prompt_id` 挡住过期和二次同内容误答；`awaiting_reply` 可 `steer` 或 `stop --abandon`；`reply` 与 `stop` 仅产生单一终态且不伤及下一轮；越权控制与派活被拒绝，同事直聊正常。 |
| 二 | 无编译产物下预览安装、临时 HOME 下配置安装/重复安装/升级/卸载（含用户改动过配置），以及独立系统账号/隔离环境验收正式发行物。 | 预览在构建前分流零写入；配置冲突可恢复，软链接、用户改动、个人数据与未撤销配对按归属清单保留并列出；正式发行物不接触原用户 Daemon 与状态；Kimi 真机状态如实单列。 |
| 三 | 两个 herdr session 与 Herdr app 同名冲突、重连漏事件、两个管理入口并发 | 逐一验证 13 项操作。强制关闭前换目标、迟到中断、重复同内容弹窗及代答后仍阻塞均核对实际状态。宿主失联不触发清理，父实例真退出只清理所属子会话。 |
| 三 | 旧配对升级、来源歧义、连续管理和私有中转 | 验证旧三工具边界、独立本机确认的通过与取消、15 分钟空闲失效、轮询不续期、复制环境和子进程无权、撤权与投递并发。受限中转拒绝管理与过期请求，断开后无残留。 |
| 三 | 管理端和父 Agent 交替派给同一子 Agent，同时问答、阻塞和查询 | 只占一轮，忙时不插队。父方可见管理进度但不能干预，只有实际发起者收到完整回报。换入口按条件找回三类任务，再按编号取详情。 |
| 三 | 草稿、替换、合并、取消与发送竞争，队列写失败或正文伪造 | 保护输入，失败不假报受理。管理指令独立，不同同事合并后分别回信。发送前竞争只有一种结果，已投递不假报撤回，重启不复活失效项。 |
| 三 | 发送后丢回执并重启，人工处理与迟到证据同时出现 | 仅目标队列暂停。分别验证自动核对及三个人工分支，保留原证据，未授权和重复操作均不生效，只有明确确认的重派产生关联新编号。 |
| 三 | 五端同目录多实例、嵌套任务、截断及重复末条，结果倒序、澄清、拒绝和部分失败 | 脱敏样本与真实回合分别证明来源。显式问答不被自动结果代替。更正通知一次，旧结果仍可核对。原发起者领取仅抑制未发送成功通知，旁观者查询不消费。 |
| 三 | 关闭所有管理入口，等目标空闲，再模拟服务切换、手动停机和崩溃 | 重连前有实际投递与落盘证据。等待资源释放，已执行只观察。`dsh` 独立及子会话在原 ACP 任务上续跑，核对断开期间产生的结果、无窗格注入和执行次数。 |
| 三 | 四目标从成品安装、升级、停启、卸载再安装 | 核对架构、版本、启动器、权限、登录自启、单实例和纯检查。对比配置、软链接与备份，验证逐端注册、卸载暂停、重装确认及个人数据清理。交叉编译不能替代实测。 |

**第三期验收分工（Q32）**　[#52](https://github.com/x9ggg/pat-mat/issues/52) 对 Antigravity Desktop、Codex Desktop 的 Codex 视图、DeepSeek Harness Desktop、Claude Desktop，以及普通终端和 Herdr 内的 `agy` 显式管理场景，各自逐项验证 13 项操作。五个执行端 `agy`、`codex`、`dsh`、`claude`、`grok` 分别实测启动、收发、续聊、补充、阻塞反馈、中断、结果回收、退出及多人委派。[#49](https://github.com/x9ggg/pat-mat/issues/49)、[#50](https://github.com/x9ggg/pat-mat/issues/50)、[#51](https://github.com/x9ggg/pat-mat/issues/51) 分别验证四个目标成品上的完整管理 CLI。[#53](https://github.com/x9ggg/pat-mat/issues/53) 按同一候选版本汇总，按平台、客户端、宿主逐项写明通过、失败、跳过或未验证及原因。桌面与 CLI 不能相互代验，ChatGPT Work 不能替代 Codex 视图。

复用双宿主模拟、管理认证与四端来源、父子回合与代答、等待与回信、ACP、自检、安装预览和保留策略的现有测试。新增测试集中在跨入口竞争、断电窗口、通知去重与平台成品。macOS 运行 `/bin/bash tests/run.sh`，三系统记录 Rust 测试。正式成品用隔离系统账号或虚拟机。记录版本、脱敏编号、实际回合、投递次数、落盘时点、结果及清理证据。复用同版本有效证据，常规 CI 不默认调用付费模型。

每期报告分列离线检查、真实客户端与平台成品验证。未安装、跳过、无法观测或平台缺失的组合标明原因，不能计入通过。

## Out of Scope

- 由 Daemon 拆分多人委派、编排任务依赖或自动重派投递结果未知的任务。
- 协作组、指定组长、唯一主控、接管与切换后的只读权限。
- patmat 自建的单次委派预授权、组内白名单，或通过普通同事消息获得管理权限。
- 跨机器管理、云端中继，以及自动创建或删除用户的 worktree。
- 根据投递回执、终端空闲或模型的完成声明自动验收工作。
- 把其他桌面产品或其他 CLI 的验证算入首批九个入口。

## Further Notes

本期按 2026-12-17 确认的 Q1–Q32 更新。第一、二期已合入，第三期描述目标行为。二期基线 `a16f949` 的桌面管理仍为三工具，普通 `spawn dsh` 尚未开放。ACP 跨重启续跑、非 macOS 本机认证及四目标成品均需独立证明。[#14](https://github.com/x9ggg/pat-mat/issues/14) 的 CLI 实机缺口须单列追踪，不能用前两期合入状态抵作验收。

对照 [Huddle 2.3.1 的管理接口](https://github.com/DevriesL/huddle/blob/e432724e31a00bfeafc11b33f8aa5ebba90a3e6f/src/mcp.rs#L25-L36)、[待发队列与通知](https://github.com/DevriesL/huddle/blob/e432724e31a00bfeafc11b33f8aa5ebba90a3e6f/src/hub.rs#L1281-L1414)、[回合恢复](https://github.com/DevriesL/huddle/blob/e432724e31a00bfeafc11b33f8aa5ebba90a3e6f/src/subagents.rs#L1990-L2078)和[平台打包](https://github.com/DevriesL/huddle/blob/e432724e31a00bfeafc11b33f8aa5ebba90a3e6f/README.md)。任务列表、取消待发、核对未知投递是 pat&mat 增加的三项管理能力。

**二期兼容说明**　既有用户配置 `~/.config/patmat/config.toml`、运行状态目录 `~/.local/state/patmat/` 和 Herdr app 名片组件 `mods/patmat/main.js` 的归属与迁移需保留。参考[隐私与保留策略](../privacy-and-retention.md)、[二期验收台账](../verification/issue-34-phase2-acceptance.md)及 [DeepSeek CLI 验证](../verification/issue-15-dsh-cli.md)。

**决策依据**　[术语表](../../GLOSSARY.md) · [ADR 0001 同事直连](../adr/0001-coordination-and-peer-work.md) · [ADR 0004 常驻服务](../adr/0004-resident-rust-daemon.md) · [ADR 0005 管理权限](../adr/0005-peer-and-management-authority.md) · [ADR 0006 二期回合](../adr/0006-subagent-managed-turns-and-isolation.md) · [ADR 0007 跨入口回合与结果](../adr/0007-shared-turns-and-results.md) · [ADR 0008 投递与恢复](../adr/0008-delivery-and-recovery.md) · [ADR 0009 安装与服务生命周期](../adr/0009-installation-and-service-lifecycle.md)。ADR 0002、0003 已被取代。
