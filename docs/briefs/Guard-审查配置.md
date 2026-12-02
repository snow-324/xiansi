# Guard 简报：审查模型配置走审批管道，状态补熔断列表

> 发布：总负责 · 2026-12-02 · 对应总方案第 12.8 节，第 21 节第 48、49 条
> 执行：Gemini（`gemini-4-neon-high`），经 `agy` 无头运行，全权限。
> 工作树：`.claude/worktrees/guard-reviewer-config`，分支 `agy/guard-reviewer-config`，从 master 的 `16aee73` 切出。M1 修复、M2、M3、RT-16、M4 前端、审查出锁都已合入。
> 并行情况：M4「Shell 桥接」正在另一个工作树里改 Shell、Core、Supervisor、Common，**本任务只改 Guard**。

## 背景
- **审查器的配置从哪来**：M3 的语义审查器 `LlmSemanticReviewer` 从 Guard 配置目录下的 `reviewer.json` 读配置。这个文件没有时，就视为「没配置」。现在没有任何正规途径能写这个文件。
- **第 49 条定下的规则**：审查模型的配置只能由用户在控制台里设置，并且只能经**审批管道**走，由 Guard 自己保存，Key 用 DPAPI 加密。配置**不经过 Core**，这样大脑就左右不了审查它的那个模型。
- **控制台还缺熔断详情**：总览页要显示熔断的名字、时间和原因，见 `ui/src/bridge/README.md` 第 4 节。现在 Guard `status` 里只有一个 `breaker` 字段。

## 范围
1. **审批管道新增两个方法**，按 Guard 现有的方式登记，不登记就默认拒绝：
   - **`reviewer.get`**：返回当前审查模型的配置，字段包括：
     - 协议、Base URL、模型名、单价、超时、是否走系统代理；
     - `key_status`，取值为 `none`、`stored`、`env` 之一；
     - 写了环境变量名的，返回变量名。

     **永远不返回 Key。** 没配置时返回 `configured: false`。
   - **`reviewer.set`**：写入或清除审查模型的配置。
     - 参数严格校验，有多余字段就拒绝：
       - 协议只能是 `openai_compatible` 或 `anthropic`；
       - Base URL 必须是 `https`，只有回环地址允许 `http`；
       - 模型名不能为空；
       - 单价、超时都要在合理范围内。超时上限仍是 20 秒，与 ADR-032 一致。
     - Key 有两种给法：
       - 明文只随这一次调用传入，Guard 立刻用 DPAPI 加密保存，复用 M3 的 `LlmConfigStore.WithProtectedKey`；
       - 只写环境变量名。绝不自动读取任何环境变量里的 Key。
     - 支持「只改其他字段、保留已存的 Key」，以及「清除整个配置」（`off`）。
     - 写文件要原子，先写临时文件再替换。写完后，下一次审查就用新配置，不用重启 Guard。
     - 已经在进行中的审查继续用它开始时的配置。
     - 每次修改都写审计，审计里**不能带 Key**。
2. **Guard `status` 补熔断列表**
   - 新增 `breakers` 数组，每项包含 `name`、`tripped_at`、`reason`，数据来自 `breakers` 表。
   - 原来的 `breaker` 字段保留，兼容现有的调用方。
   - 原因文字可能带路径等不可信内容，要先过 `DisplaySanitizer` 再输出。

## 测试（改动 Guard，必须附对抗测试）
- **只能从审批管道设置**：
  - MCP 管道（大脑）上没有 `reviewer.set` 和 `reviewer.get`，调用会被拒绝；
  - 大脑用 `write_text`、`create_new_file`、`move` 去写或替换 Guard 配置目录里的 `reviewer.json`，一律被拒，返回 `self_files_denied`。
- **Key 不外泄**：用一个随机生成的假 Key 调 `reviewer.set` 后：
  - `reviewer.get`、`status`、审计、日志、错误信息里都没有这个 Key；
  - 扫描测试数据目录下的全部文件，都找不到这个 Key 的明文。
- **参数校验**：下面这些都要被拒绝，原有配置保持不变：
  - Base URL 是非回环的 `http`、`file:` 或别的协议；
  - 模型名为空；
  - 有多余字段；
  - 单价为负数；
  - 超时超过 20 秒。
- **配置生效**：
  - 设置之后 `reviewer_configured` 变成 `true`，下一次审查用的是新配置（用假审查服务验证）；
  - 设为 `off` 后回到「没配置」。
- **只拦不放的语义不变**：配置坏了、Key 解不开时，按「没配置」或「判断不了」处理，绝不会因此放行。
- **熔断列表**：
  - 触发两个熔断后，`status.breakers` 里有两项，名字、时间、原因都对；
  - 原因里带双向控制符时，输出的是转义后的文字。
- 已有测试不准修改或放宽；策略核心分支覆盖保持 100%。

## 约束
- 遵守根目录 `AGENTS.md`。
- 只改这个工作树里的这些文件：
  - `src/Xiansi.Guard/`；
  - `tests/Xiansi.Guard.Tests/`、`tests/Xiansi.Guard.RedTeam.Tests/`；
  - `docs/adr/ADR-034-*.md`；
  - `docs/handoff/Guard-审查配置.md`；
  - `docs/security/threat-model-M1.md`。
- **不要动** Shell、Core、Supervisor、Common、`ui/`、`src/Xiansi.Analyzers/`、`tools/`、`scripts/`。控制台和 Shell 那边的对接，等这一轮和 Shell 桥接都合并后另做。
- 不做 git 写操作，不下载新包，不读取或使用任何真实 Key。
- 不碰真实的桌面、下载目录和回收站。临时文件只放 `D:\Xiansi\_spike\reviewer-config-*\`。

## 交付
- 先 `. .\scripts\env.ps1`，再跑 `.\scripts\build.ps1`（含二进制扫描）、`.\scripts\test.ps1` 和 `.\scripts\test-m3.ps1 -All`，结果写进交接文档。
- 你的隔离桌面上有两项环境失败，照实列出：MXC 管道测试、Shell 托盘自检。
- `docs/handoff/Guard-审查配置.md` 写明：
  - 两个新方法的参数和返回格式，控制台和 Shell 对接时照着它做；
  - 改了什么、对应哪个测试；
  - 已知问题。
- `ADR-034` 写清楚：审查模型配置为什么只走审批管道、由 Guard 保存。
- 最终回复用中文，写明测试结果，以及需要用户同意或配合的事项。
