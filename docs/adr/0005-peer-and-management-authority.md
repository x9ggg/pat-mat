# 平级 Main Agent 与跨会话管理入口

用户希望从任一管理入口指挥多个会话，长期同事也能直接交流。所有由用户独立启动的 Agent 都是平级 Main Agent，按 session 组织，父子关系只由创建行为产生。桌面管理端和用户显式进入的管理 CLI 同时拥有全局管理能力，普通 Main Agent 仅能直接控制自己创建的子 Agent。

## 权限与审批

- 同一 session 的 Main Agent 可直接问答、通知和委派。向同事发请求不会获得其终端控制权，普通同事消息也不代表用户授权。
- 管理入口可跨本机 session 查看名单和屏幕、派活、提问、获取结果、启动独立 Main Agent、中断、代答、重命名 Main Agent 和关闭目标。关闭 Main Agent 时一并处理其子 Agent。多个入口可以同时连接，同一目标的冲突操作要核对实例、当前回合与真实结果。
- 启动预设和各 CLI 的原生机制负责审批。父 Agent 可处理自己子 Agent 的提示，管理入口可处理任意目标的提示。代答后核对目标状态，仍需本人操作的提示保持阻塞。patmat 不再签发单次委派预授权。

## 取代的决策

沿用 [ADR 0001](0001-coordination-and-peer-work.md) 的同事直连原则，修订 Main Agent 的定义，取代 [ADR 0003](0003-group-control-and-scope.md) 的协作组、组长、独占主控、接管和按委派授权。按 session 查找同事可避免再维护一套成员与权限关系，同时允许多个管理端并发工作。

统一状态和操作协调由 [ADR 0004](0004-resident-rust-daemon.md) 中的 Daemon 承担。完整能力与验证范围见 [第三期任务](https://github.com/x9ggg/pat-mat/issues/3)。
