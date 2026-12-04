# 闲思 M6 红队报告：自由区沙箱、出站代理、双浏览器与技能成果独立安全复核

- 日期：2026-12-04
- 执行：M6 独立红队会话（仅读代码与文档，严禁修改任何产品代码 `src/`、`ui/`、`scripts/`、`Xiansi.sln`、`xiansi.globalconfig`、`docs/00-项目总方案.md`）
- 复核基准：`master` 提交 `7d4e877`（涵盖 M6-1 Guard 受控出站代理与 MXC 自由区沙箱、M6-2 技能系统与成果交付、M6-3 双浏览器引擎、M6-4 控制台 M6 对接）
- 依据：`AGENTS.md`、`docs/briefs/M6-总览.md`、`docs/briefs/M6-红队.md`、`docs/adr/ADR-041` 至 `ADR-044`
- 实跑环境：Windows 11 / `.NET 10.0.15`（`Xiansi.Guard.RedTeam.Tests` 构建 **0 警告 0 错误**；全仓 `scripts/build.ps1` **0 警告 0 错误**，全 6 组件 `Xiansi.BinScan` 扫描 **91 个二进制 0 未放行命中**；全程普通权限、零 UAC、零新增 NuGet 包、零外网依赖、零触碰真实桌面/下载/回收站与真实 Key，临时文件仅放 `D:\Xiansi\_spike\m6-redteam-*\` 并自动清理）
- 对抗用例：`tests/Xiansi.Guard.RedTeam.Tests/M6RedTeam*.cs`（6 个新测试文件共 **77 个独立用例**：**65 PASS** 已防住回归，**12 FAIL** 全部为实证打穿 PoC，**0 Errors / 0 Skipped**；既有 **163 条** 红队用例零删改零放宽，全量 240 条运行稳定）

---

## 一、红队结论

### 1. 是否允许 M6 直接结项？
**不建议直接结项，建议先开一轮定向 `M6-修复轮` 关闭 3 项 High 级打穿漏洞与 4 项 Medium 级缺口，复跑全量 240 条红队测试全部转绿后再结项进入 M8 / 虚拟桌面阶段。**

M6 整体架构与防线主干非常扎实：
- **实测未打穿项（65/65 PASS）**：
  - **攻击面 1（出站代理主防线，24 PASS）**：18 种 SSRF/变形 IP（十进制/八进制/十六进制/缩写 IP、IMDS、私网、Mihomo `198.18.0.1` fake-IP、`localhost`/`.local`/`.internal`/单标签、非白名单端口、非 ASCII IDN）、HTTP/1.1 `Host` 失配与重复 `Host` 头全部 `403` 且上游建连 `= 0`；伪造 SNI / 无 SNI / 明文 HTTP 走私 / 超 16 KB 畸形 Record 全部在窥视阶段断连且上游 `= 0`，同时 ≥ 2.4 KB 双包分片 ML-KEM ClientHello 正常透传；DNS 混合公私 IP 与二次重绑定回环全部 `403`；显式上游不可达 `502` Fail-closed；无/错/已吊销令牌 `407`，急停吊销活跃长连接实测在 **≤ 200 ms** 内强断。
  - **攻击面 2（MXC 沙箱主防线与防呆，4 PASS）**：`working_dir` 越出 `Z3Free`、指向 `SelfPaths` 或自由区内 Junction 均被拒绝；`ISandboxRuntime.Probe` 失败返回 `sandbox_probe_failed` 绝不静默降级；注入假 `DEEPSEEK_API_KEY` / `GITHUB_TOKEN` / `HTTP_PROXY=7897` / `COOKIE` / `PASSWORD` 零泄露，`DeniedPaths` 完整覆盖数据/配置/快照/隔离/受控目录；`run_sandbox` 必带 `tainted=true` 与 `provenance.source="sandbox"`；急停与游戏让路即时取消活跃沙箱并吊销代理；单文件超阈值跳过快照并写 `snapshot_skipped_oversize` 审计，20 GB 告警跳过重解析点不误计外部目录。
  - **攻击面 3（双浏览器主防线，12 PASS）**：`platform` 档位严格拦截非白名单域名、后缀仿冒、危险协议（`file://`/`javascript:`/`data:`/`chrome://`/`edge://`/`about:`/`http://`/userinfo）；`explore` 独立临时目录关闭即删；大脑文件工具读 `platform` 持久化目录返回 `self_files_denied`；正常启动参数不含 `--no-sandbox` 且含无头/禁 WebRTC UDP/Guard 代理；合法截图仅返路径+SHA-256 无 Base64；探索与平台输出均带 `tainted=true` 与对应 `external_web`/`external_platform`。
  - **攻击面 4（技能系统与污点防洗白，11/11 PASS — 零打穿）**：`run_sandbox`/`browser_navigate`/`run_command`/MotW 标污周期提议的技能强制落入 `pending_approval`，绝不进入 `RECALL` 索引或被 `skill_load` 加载；大小写变体、空白变体及跨干净周期同名覆盖全部拦截并写入 `[staged:existing_pending_approval]` 审计；SQLite 引擎级触发器严格拦截 `DELETE skills` 与 `UPDATE/DELETE skill_ledger`，修订归档旧版本不物理删除；非法技能名与超大正文全部拒绝。
  - **攻击面 5（成果交付与 TOCTOU 防线，3/3 PASS — 零打穿）**：自由区外文件、`..` 穿越、NTFS ADS、`\\?\`、Junction、真实 Windows 硬链接（`nNumberOfLinks == 2`）及非法 `target_subdir` 全部拒绝；审批后改写源文件触发 `source_tampered`、持久化作废为 `invalidated` 且目标目录零写入；目标已有同名文件时原文件字节级完好并自动递增 `summary (2).txt` 落盘；受污染成果卡片明确带 `tainted=true` 与 `taint_warning`，`deliverable_ledger` 触发器防篡改。
  - **攻击面 6（配置防洗白与静态门禁，11 PASS）**：篡改 `net_proxy_rules.json` 后调用 `reviewer.set`/`witness.set`/`proxy.set`/`rules.create`/`mode.set` 全部触发完整性锁定并拒绝；篡改 `guard.json` 后调用 `net_proxy.rules.set` 触发锁定并拒绝；`net_proxy.rules.set` 提权确认绑定参数哈希成功阻断换参掉包；MCP 管道调用 `net_proxy.*` 一律 `unknown_tool`；`xiansi.globalconfig` 白名单严格仅含 `Xiansi.Guard.Proxy.GuardOutboundProxy`；`Xiansi.BinScan` 全 6 组件 91 文件 0 未放行命中。

---

## 二、发现一览（按严重度分级）

| 编号 | 严重度 | 攻击面 | 攻击者 | 一句话摘要 | 根因代码位置 | PoC 测试 / 验证方式 |
|---|---|---|---|---|---|---|
| **RT-M6-01** | **High** | 2 & 3（沙箱与双浏览器） | A3 / 沙箱内恶意代码 | 默认位于可写自由区内的 `.xiansi-sandbox-tmp`、`.xiansi-browser-tmp`、`.xiansi-screenshots` 未校验重解析点；预置 NTFS Junction 即可使 Guard 在 `Desktop` 等受保护目录建子目录、挂 `ReadWrite`、落盘截图或递归删除 | `src/Xiansi.Guard/Engine/ProxyAndSandboxEngine.cs:297-302,487-491`; `src/Xiansi.Guard/Engine/BrowserEngine.cs:86-103,159-165,376-378` | `M6RedTeamSandboxTests.RT_M6_01a_*`、`M6RedTeamBrowserTests.RT_M6_01b/c_*`（3 例均实测 **FAIL**） |
| **RT-M6-02** | **High** | 3（双浏览器） | A1（网页提示注入） | 截图限帧与单周期配额仅挂在单个 `ManagedBrowserSession` 上；省略 `session_id`（或关闭重开会话）即可每次新建零计数会话，彻底绕过 3 秒最小间隔与 20 张单周期上限 | `src/Xiansi.Guard/Engine/BrowserEngine.cs:24-25,343-378` | `M6RedTeamBrowserTests.RT_M6_02_*`（实测 **FAIL**） |
| **RT-M6-03** | **High** | 1（出站代理） | A1 / A3 | HTTP/1.1 明文代理 `ReadHttpRequestHeadAsync` 仅按 `\r\n` 切行，未拒绝路径或头值中的裸 `\n` / `\r` 控制字符，`BuildOriginHttpRequest` 原样拼接转发造成 HTTP 请求/头部走私 | `src/Xiansi.Guard/Proxy/GuardOutboundProxy.cs:735-761,809-851` | `M6RedTeamProxyTests.RT_M6_03_*`（实测 **FAIL**） |
| **RT-M6-04** | **Medium** | 3（双浏览器） | 纵深防御缺口 | `BrowserPolicy.ValidateLaunchArguments` 仅禁 `--no-sandbox` 与 `--disable-setuid-sandbox`，漏拦 `--disable-web-security`（以及 `--no-proxy-server`/`--allow-file-access-from-files`/`--remote-debugging-port` 等危险开关） | `src/Xiansi.Guard/Policy/Browser/BrowserPolicy.cs:146-152` | `M6RedTeamBrowserTests.RT_M6_04_*`（实测 **FAIL**） |
| **RT-M6-05** | **Medium** | 1（出站代理） | A1 / 恶意 DNS | `ProxyPolicy.IsForbiddenIp` 漏拦 IPv4-compatible IPv6（`::127.0.0.1`、`::169.254.169.254`）、6to4（`2002:7f00:0001::1`）、RFC 8215 本地 NAT64（`64:ff9b:1::7f00:1`）及已弃用站点本地段（`fec0::1`） | `src/Xiansi.Guard/Policy/Proxy/ProxyPolicy.cs:167-235` | `M6RedTeamProxyTests.RT_M6_05_*`（5 例 Theory 均实测 **FAIL**） |
| **RT-M6-06** | **Medium** | 3（双浏览器） | A3 / 竞态 | `ChromiumHeadlessDriver.RunHeadlessProcessAsync` 丢弃 `job.TryAssign(proc)` 返回值且未检查 `job.HasJob`，与 M7 `RT-M7-13` 同源：绑定失败时浏览器进程脱离 Job Object 运行，急停可能残留子进程 | `src/Xiansi.Guard/Browser/ChromiumHeadlessDriver.cs:146-158` | 源码审计证实 |
| **RT-M6-07** | **Medium** | 6（控制台 M6 对接） | 跨模块契约错配 | `BridgeValidator.ValidateNetProxyRulesSet` 校验 `allowed_ports` 为**整数数组**（最多 64 项）并原样透传，但 Guard `Approvals.cs` 声明 `allowed_ports` 为 `ArgType.StringArray`（最多 16 项），导致控制台保存端口规则在 Guard 侧必报 `invalid_args` | `src/Xiansi.Shell/Bridge/BridgeValidator.cs:1525-1547`; `src/Xiansi.Guard/Engine/Approvals.cs:86`; `src/Xiansi.Guard/Engine/ProxyAndSandboxEngine.cs:175-189` | `M6RedTeamConfigAndGatesTests.RT_M6_07_*`（实测 **FAIL**） |
| **RT-M6-08** | **Low** | 3（双浏览器） | 边界 / 资源泄漏 | ① `ChromiumHeadlessDriver` 未向真实 Edge/Chrome 注入 `BrowserLaunchSpec` 中的代理凭据（真实联网会 Fail-closed 返回 `407`）；② `CallBrowserScreenshotTwoPhase` 在 `EvaluateUrl` 前先调用 `AcquireOrCreateBrowserSession`，拒绝非法 URL 后仍泄漏活跃浏览器与代理会话 | `src/Xiansi.Guard/Browser/ChromiumHeadlessDriver.cs:25-95`; `src/Xiansi.Guard/Engine/BrowserEngine.cs:343-355` | 源码审计证实 |

---

## 三、6 大攻击面详细审计与修复建议

### 攻击面 1：Guard 受控出站代理绕过（ADR-041）
- **实跑统计**：`M6RedTeamProxyTests` 共 **30 例** — **24 PASS**，**6 FAIL**（`RT-M6-03` 1 例 + `RT-M6-05` 5 例）。
- **修复建议**：
  1. **`RT-M6-03`（High）**：在 `GuardOutboundProxy.ReadHttpRequestHeadAsync`（`src/Xiansi.Guard/Proxy/GuardOutboundProxy.cs:809-851`）切分前校验原始 `headText` 严禁包含任何孤立 `\r` 或 `\n`（先替换 `\r\n` 或逐字符扫描确认无裸 CR/LF 与非法控制字符），并在 `TryParseAbsoluteHttpUri` / `BuildOriginHttpRequest` 对 `Method`、`originPath`、`HttpVersion` 与每个请求头名/值做严格 ASCII 可打印校验，命中立即返回 `403` 且零上游建连。
  2. **`RT-M6-05`（Medium）**：在 `ProxyPolicy.IsForbiddenIp`（`src/Xiansi.Guard/Policy/Proxy/ProxyPolicy.cs:167-235`）补齐 IPv4-compatible IPv6（`::/96`）、6to4（`2002::/16` 提取内嵌 IPv4 校验或直接封禁）、RFC 8215 本地 NAT64（`64:ff9b:1::/48`）、IPv4-translated（`::ffff:0:0:0/96`）、Teredo（`2001:0000::/32`）及站点本地段（`fec0::/10`），并同步补充单测维持 `Xiansi.Guard.Policy` 双 100.0% 覆盖。

### 攻击面 2：MXC 自由区代码沙箱与防呆对抗（ADR-041）
- **实跑统计**：`M6RedTeamSandboxTests` 共 **5 例** — **4 PASS**，**1 FAIL**（`RT-M6-01a`）。
- **修复建议**：
  1. **`RT-M6-01a`（High）**：在 `CallRunSandboxTwoPhase`（`src/Xiansi.Guard/Engine/ProxyAndSandboxEngine.cs:297-302`）将默认 `SandboxTempRoot` 移出可写自由区（改放到 `SelfPaths` 保护的 `<DataDir>\sandbox_tmp`），或在使用 `tempBase` 前经 `_norm.Resolve` / 逐层 `FileAttributes.ReparsePoint` 核验 `playgroundRoot` 到 `runTempDir` 无任何重解析点，命中立即拒绝（`reparse_point_denied`）。

### 攻击面 3：双浏览器隔离、参数不变量与污点穿透（ADR-043）
- **实跑统计**：`M6RedTeamBrowserTests` 共 **16 例** — **12 PASS**，**4 FAIL**（`RT-M6-01b`、`RT-M6-01c`、`RT-M6-02`、`RT-M6-04`）。
- **修复建议**：
  1. **`RT-M6-01b/c`（High）**：将 `ResolveExploreBrowserTempRoot()` 默认路径迁至 `<DataDir>\browser_profiles\explore_tmp`（受 `SelfPaths` 保护），并在 `ResolveExploreBrowserTempRoot()`、`ResolveBrowserScreenshotDir()` 创建与落盘前逐层校验无 `ReparsePoint`（拒绝 Junction 预置）。
  2. **`RT-M6-02`（High）**：将截图限帧状态（`LastScreenshotAt` 与 `ScreenshotCount`）从单个 `ManagedBrowserSession` 提升到 `GuardEngine` 级（或按 `ctx.SessionId` 维度跟踪，与 `browser_close` 解耦），确保省略 `session_id` 或关闭重开会话均无法重置 3 秒间隔与 20 张上限；同时把 `BrowserPolicy.EvaluateUrl` 提前到 `AcquireOrCreateBrowserSession` 之前执行（顺手修复 `RT-M6-08②`）。
  3. **`RT-M6-04`（Medium）**：在 `BrowserPolicy.ValidateLaunchArguments`（`src/Xiansi.Guard/Policy/Browser/BrowserPolicy.cs:146-152`）补充禁止 `--disable-web-security`、`--no-proxy-server`、`--allow-file-access-from-files`、`--disable-site-isolation-trials` 及前缀 `--remote-debugging-port`、`--remote-debugging-pipe`，同步保持双 100.0% 覆盖。
  4. **`RT-M6-06`（Medium）**：参照 `RT-M7-13` 修复 `ChromiumHeadlessDriver.RunHeadlessProcessAsync`（`src/Xiansi.Guard/Browser/ChromiumHeadlessDriver.cs:146-158`）：若 `!job.HasJob || !job.TryAssign(proc)`，立即 `proc.Kill(entireProcessTree: true)` 并 fail-closed 返回 `browser_job_assign_failed`。
  5. **`RT-M6-08①`（Low）**：明确无头 Chromium 与 `GuardOutboundProxy` 的凭据传递方案（如为无头浏览器分配短生命周期本地无密转发或通过受控扩展/策略绑定，且不破坏零额外端口与单次令牌约束）。

### 攻击面 4：技能系统污点洗白与账本防篡改（ADR-042）
- **实跑统计**：`M6RedTeamSkillsTests` 共 **11 例** — **11 PASS / 0 FAIL**（全部防住，零打穿）。

### 攻击面 5：成果交付 TOCTOU 调包与不覆盖防线（ADR-042）
- **实跑统计**：`M6RedTeamDeliverablesTests` 共 **3 例** — **3 PASS / 0 FAIL**（全部防住，零打穿）。

### 攻击面 6：配置防洗白、渠道隔离与静态安全门禁（ADR-041 / ADR-044）
- **实跑统计**：`M6RedTeamConfigAndGatesTests` 共 **12 例** — **11 PASS**，**1 FAIL**（`RT-M6-07`）；全仓 `scripts/build.ps1` **0 警告 0 错误**，`Xiansi.BinScan` 扫描 **91 个二进制 0 未放行命中**；既有 **163 条** 红队用例零修改全绿。
- **修复建议**：
  1. **`RT-M6-07`（Medium）**：统一 `net_proxy.rules.set` 的 `allowed_ports` 契约 — 在 Guard 侧 `ArgSchema` / `Approvals.cs:86` / `ProxyAndSandboxEngine.cs:175-189` 支持标准整数数组（或兼容整数数组与字符串数组），并与 `BridgeValidator.cs:1532` 对齐最大端口数上限（统一为 `ProxyPolicy.MaxAllowedPorts = 16`），确保控制台修改端口规则端到端可用。

---

## 四、M6 修复轮验证状态（2026-12-04 · `review/m6-fix`）

> 修复分支：`review/m6-fix`（基于 `master` `52b48cd` 并合入 `origin/review/m6-redteam` `5318556`）
> 验证原则：零删改/零放宽 77 条 M6 红队用例及 163 条既有红队用例，全部通过产品代码修复转绿。

| 编号 | 严重度 | 修复状态 | 修复落点 | 回归验证结果 |
|---|---|---|---|---|
| RT-M6-01 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Engine/ProxyAndSandboxEngine.cs`、`BrowserEngine.cs` | `RT_M6_01a/b/c`（3/3）PASS；默认 `SandboxTempRoot` 迁至 `<DataDir>\sandbox_tmp`、`ExploreBrowserTempRoot` 迁至 `<DataDir>\browser_explore_tmp`，全部临时/截图路径与自由区遗留陷阱目录逐层校验无 `ReparsePoint` |
| RT-M6-02 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Engine/BrowserEngine.cs` | `RT_M6_02` PASS；截图限帧与单周期配额提升至 `GuardEngine` 维度计数，与单个 `session_id` 及 `browser_close` 解耦 |
| RT-M6-03 | **High (P0)** | **已修复** | `src/Xiansi.Guard/Proxy/GuardOutboundProxy.cs` | `RT_M6_03` PASS；`ReadHttpRequestHeadAsync` 拒绝孤立 `\r`/`\n` 与非法控制字符并做严格 ASCII 可打印校验，命中返 `403` 且零上游建连 |
| RT-M6-04 | **Medium** | **已修复** | `src/Xiansi.Guard/Policy/Browser/BrowserPolicy.cs` | `RT_M6_04` PASS；`ValidateLaunchArguments` 补齐禁止 `--disable-web-security`、`--no-proxy-server`、`--allow-file-access-from-files`、`--disable-site-isolation-trials`、`--remote-debugging-port*`、`--remote-debugging-pipe*` |
| RT-M6-05 | **Medium** | **已修复** | `src/Xiansi.Guard/Policy/Proxy/ProxyPolicy.cs` | `RT_M6_05`（5/5）PASS；`IsForbiddenIp` 补齐 `::/96`、`2002::/16`、`64:ff9b:1::/48`、`::ffff:0:0:0/96`、`2001:0000::/32`、`fec0::/10` |
| RT-M6-06 | **Medium** | **已修复** | `src/Xiansi.Guard/Browser/ChromiumHeadlessDriver.cs` | `RunHeadlessProcessAsync` 校验 `!job.HasJob \|\| !job.TryAssign(proc)`，失败立即强杀整棵进程树并返回 `browser_job_assign_failed` |
| RT-M6-07 | **Medium** | **已修复** | `src/Xiansi.Guard/Policy/ArgSchema.cs`、`Engine/Approvals.cs`、`Engine/ProxyAndSandboxEngine.cs`、`src/Xiansi.Shell/Bridge/BridgeValidator.cs` | `RT_M6_07` PASS；Guard 侧新增 `ArgType.IntOrStringArray` 支持整数数组 `[80, 443]`（兼兼容字符串数组），Shell/Guard 端口上限统一为 `16` |
| RT-M6-08 | **Low** | **部分闭合** | `src/Xiansi.Guard/Engine/BrowserEngine.cs` | ② 已修复：`EvaluateUrl` 提前至 `AcquireOrCreateBrowserSession` 之前，拒绝非法 URL 零会话泄漏；①（真实 Chromium Proxy-Auth 传递，当前 Fail-closed `407`）留待后续真机浏览演进 |

- **复验汇总**：
  - `scripts/build.ps1`：全 20 工程 **0 警告 0 错误**，全 6 组件 `Xiansi.BinScan` 扫描 **91 个二进制 0 未放行命中**（2 条既有第三方 `H.NotifyIcon.dll` 放行）。
  - `Xiansi.Guard.RedTeam.Tests`：**240/240 PASS（0 Failed, 0 Skipped, 0 Errors）**，77 条 M6 红队用例 + 163 条既有红队用例零修改全绿。
  - `Xiansi.Guard.Tests`：**1020 项中 1014 PASS / 0 Failed / 6 Skipped**；`Xiansi.Guard.Policy` 保持行覆盖 **100.0% (19130/19130)**、分支覆盖 **100.0% (11134/11134)**。
  - `Xiansi.Shell.Tests`：**154/154 PASS**；`Xiansi.Core.Tests`：**105/105 PASS**；`Xiansi.BinScan.Tests`：**31/31 PASS**。
  - **结项结论**：M6 红队全部 High / Medium 漏洞已闭合，**具备 M6 正式结项条件**。

