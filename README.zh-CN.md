# pat&mat

[English](README.md) | 简体中文

pat&mat 是一个 skill，让 [herdr](https://github.com/herdrdev/herdr) 和 [Herdr app](https://herdr.dev) 里的 coding agent 跨项目、跨 CLI 协作。herdr 是一个开源终端工作区管理器，Herdr app 是它的桌面应用，终端使用 herdr-core（`hc`）。

## 能做什么

- 让 agent 相互提问或交办任务，答复会回到发起对话的窗口。
- 启动另一个 CLI agent，交给它任务或请它评审改动。
- 在 herdr 侧边栏或 Herdr app 的名片窗口显示各 agent 的名字、职责和正在做的事。
- 不用学习命令，直接用日常语言协调 agent。

skill 文档和 `patmat` 输出都是英文。agent 会用你的语言转述，名片信息和消息也用你的语言写。

## 安装

需要 macOS、[herdr](https://github.com/herdrdev/herdr) 或 [Herdr app](https://herdr.dev)、`curl`、`git`、`jq` 和至少一个受支持的 coding agent CLI。

1. 运行安装命令：

   ```bash
   curl -fsSL https://raw.githubusercontent.com/x9ggg/pat-mat/main/install.sh | bash
   ```

   安装器会克隆或更新 `~/pat-mat`，配置已安装的 Claude Code、Codex、Grok、Antigravity，以及 herdr 侧边栏和 Herdr app 的名片窗口。重复运行可以更新（如需固定版本可设置 `PATMAT_REF=<tag>`）；需要移除它写入的配置时运行 `patmat uninstall`。请留意输出中跳过的步骤和 PATH 提示。
2. 运行 `herdr` 或打开 Herdr app，在 pane 里启动或重启 agent。它接到任务后会挂出名片。在 app 终端里手动启动 Codex 时使用 `codex --no-daemon`；app 启动器和 `patmat spawn` 已自动处理。
3. 如果安装有未完成的步骤，你使用其他 CLI、自定义侧边栏或沙箱，或者想提前给当前项目做一次**预授权/预热**（集中完成各 CLI 的首次目录信任与 MCP 授权），对 agent 说 **“帮我设置 pat&mat”** 或 **“帮我给这个项目预授权 patmat”**，它会通过 [pat-mat skill](SKILL.md) 和 `patmat doctor` 引导完成。

## 第一次使用

1. 在 herdr 或 Herdr app 里打开两个 pane，分别在项目目录中启动已配置的 agent。各交给它们一个任务，让它们挂出名片。
2. 在其中一个 agent 的对话里说：**“问一下［另一个 agent 的名字］正在做哪个项目。”** 名字可以在侧边栏或名片窗口看到。
3. 在另一个 pane 里查看收到的消息。对方的答复会回到第一个对话。如果 agent 需要确认，在它的 pane 里处理即可。

侧边栏（Herdr app 里是浮动名片窗口）显示各 agent 的名字、职责和正在做的事。在命令面板选择 **pat&mat cards** 可以打开或重新打开窗口；点击名片可聚焦对应 pane，或预览子 agent。herdr 和 Herdr app 各有一套 agent，协作在同一套之内进行。名字是给你看的标签，不超过 12 列宽（约 6 个汉字或 12 个英文字母）；全名则是 agent 之间互相联系的地址。

还可以说：

- **“现在有哪些 agent 在线？”**
- **“帮我给这个项目预授权 patmat。”**
- **“让 Codex 修这个 bug。”**
- **“找 Grok 评审一下这个 diff。”**

## MCP

`patmat mcp` 通过 stdio 提供 `who`、`card`、`ask`、`reply`、`tell`、`spawn`、`dismiss` MCP 工具，适合沙箱拦截 `patmat` 命令或没有 skill 机制的 CLI。在 herdr 和 Herdr app 之外不会提供工具。安装器只为 Codex 自动注册；其他 CLI 的注册命令见 `patmat help`。

Antigravity 首次调用每个 MCP 工具时都需要用户授权，可以选择长期保存。它的终端沙箱会拦截 socket：在 herdr 里命令立即报错，可在沙箱外重跑；在 Herdr app 里每条命令要等 15 秒才报错。使用 MCP 可以避免等待。

## 支持情况

在 macOS 上的 herdr 0.9.5 和 Herdr app 0.1.18（herdr-core 0.1.22）里，Claude Code、Codex、Grok、Antigravity 均已实测 `card`、`who`、`ask`、`reply`、`spawn`、`dismiss`。Gemini 和 Kimi 尚未实测。

MCP 工具调用已在两种环境中实测 Codex 和 Antigravity，并在 herdr 中实测 Claude Code 和 Grok。

## 许可证

[MIT](LICENSE)
