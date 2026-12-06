# M9 交接：B 站真实持久化平台浏览器执行器与左侧主导航栏一级入口

- **分支**：`feat/bili-real-browser-nav`
- **日期**：2026-12-06
- **遵循规范**：`AGENTS.md`、`docs/adr/ADR-047-M9渠道平台与对外行为护栏.md`

## 1. 做了什么

### 1.1 补齐 B 站真实持久化平台浏览器执行器（彻底解决 `playwright_worker_not_configured`）
- 新增零外部 npm 依赖、基于本机已安装 Edge/Chrome + CDP（Node 内置 `WebSocket`）的持久化平台浏览器执行脚本：
  - `src/Xiansi.Guard/Bilibili/Workers/bili-platform-worker.mjs`
  - 完整覆盖动作闭环：
    1. `login_status`：检测独立持久化 Profile 是否已登录，读取小号昵称与 UID（`mid`）；
    2. `login_start`：弹出独立可视化持久化 B 站登录窗口（`https://passport.bilibili.com/login`）供主人亲手扫码登录，进程树受 Windows Job Object 托管保活，支持急停一键强杀，绝不自动过验证码；同时支持在登录窗口打开期间通过内部回环 `cdp_ws_url` 复用会话执行 `login_status`，避免 `user-data-dir` 锁冲突；
    3. `feed_list` / `like` / `follow` / `comment_post` / `dynamic_post` / `coin`：在持久化登录态下完成读动态与互动，遇 `-352` / `-412` / HTTP `412` 或极验滑块验证码立即返回风控错误触发 `BilibiliCircuitBreaker` 熔断冷却；
    4. `upload_draft`（别名 `video_upload_draft`）& `publish_draft`（别名 `video_publish`）：在 `member.bilibili.com` 经 CDP `DOM.setFileInputFiles` 上传自由区视频与可选封面、填写标题/简介/标签、强制勾选「人工智能合成技术」声明并做 DOM 强断言与 PNG 截图留证后存草稿箱，经主人审批卡片确认后执行发布。
- 增强 `src/Xiansi.Guard/Bilibili/BilibiliPlatformBrowser.cs`：
  - `ChromiumPlaywrightTransport` 新增 `ResolveWorkerScriptPath(...)`，默认构造即自动探测发布目录 `Bilibili/Workers/bili-platform-worker.mjs` 与开发仓库源码路径，开箱即用；
  - 新增硬红线校验 `IsRealBrowserProfileDirectory(...)`，在 C# 传输层与 Node 执行器双层阻断任何对 Chrome/Edge/Firefox/Brave 真实用户配置目录的触碰；
  - 双层强制 `*.bilibili.com` 域名白名单校验（并在 CDP `Fetch` 层拦截非白名单文档跳转）；
  - `ChromiumBilibiliPlatformBrowser.StartQrLoginAsync` 指向 `https://passport.bilibili.com/login`（同步将 `passport.bilibili.com` 加入 `BilibiliPolicy.AllowedPlatformHosts` 并补齐覆盖率测试）；
  - `KillActive()` 同步强杀活跃任务与保活的交互式登录窗口进程树。
- 打包与默认路径接线：
  - `src/Xiansi.Guard/Engine/GuardEngine.cs` 新增可选 `GuardSettings.BilibiliWorkerScriptPath`；
  - `src/Xiansi.Guard/Engine/BilibiliEngine.cs` 默认自动解析内置执行脚本路径；
  - `src/Xiansi.Guard/Xiansi.Guard.csproj` 将 `Bilibili\Workers\bili-platform-worker.mjs` 纳入构建输出与发布输出；
  - `scripts/install/publish-release.ps1` 在发布 `Guard` 组件时校验并确保执行脚本落盘并记入 `manifest.json`。

### 1.2 将 B 站渠道提升至控制台左侧主导航栏一级入口
- `ui/src/App.tsx`：
  - 在 `DOMAINS` 左侧主导航导轨新增独立 `channels` 一级入口（图标 `Tv20Regular`，标签 `B 站`，`data-testid="rail-channels"`），点击一次直达 `BiliChannelPanel`；
  - 将 `bilibili` 从「活动（`activity`）」子标签移除；
  - `channels` 域结构天然预留后续 QQ 渠道并列扩展（未来在 `pages` 加入 `'qq'` 即可自动展开页内渠道子标签）；
  - `visibleTabPages` 改为动态收集所有单页一级导轨域，避免无障碍快捷索引出现重复 `role="tab"`。
- 同步扩充导航测试（零删减既有断言）：
  - `ui/src/App.test.tsx`
  - `ui/src/m8.test.tsx`
  - `ui/src/m9-bili.test.tsx`

### 1.3 新增单测与对抗测试
- `tests/Xiansi.Guard.Tests/Bilibili/BilibiliPlatformBrowserTransportTests.cs`（16 个用例）：
  - 默认构造与模拟发布目录脚本路径自动解析；
  - 显式缺失脚本返回 `playwright_worker_not_configured`；
  - 真实浏览器 Profile 目录（Chrome/Edge/Firefox/Brave）拦截对抗测试；
  - 非白名单域名/协议/userinfo 拦截对抗测试；
  - 直接调用真实 `bili-platform-worker.mjs` 独立拦截非白名单域名与真实 Profile；
  - `-352`/滑块风控触发熔断冷却并阻断后续调用；
  - 交互式 `login_start` 保活、复接 `cdp_ws_url` 及急停 `KillActive()` 强杀验证；
  - 执行脚本静态安全红线校验（零 `--no-sandbox`、零键鼠注入 API、零公网 `0.0.0.0` 监听）。

## 2. 验收结果
- `ui` 前端：`npm run build` 通过（547ms）；`npm test -- --run` 全部通过。
- `Xiansi.Guard`：`BilibiliPlatformBrowserTransportTests` 16/16 通过，`Xiansi.Guard.Tests` B 站相关用例全部通过，`Xiansi.Guard.Policy` 保持 **100.0% 行覆盖与 100.0% 分支覆盖（11650/11650）**。
- `Xiansi.BinScan`：已扫描 91 个二进制文件，**未放行命中 0 条**（仅既有 2 条第三方 `H.NotifyIcon.dll` 放行条目）；`Xiansi.BinScan.Tests` 31/31 通过。

## 3. 已知情况与下一步
- 同一本地仓库目录存在并行任务遗留的未提交 `SmartBilling*Tests.cs` 编译错误（`CS0117` / `XS0002` / `XS0003`），导致整库 `dotnet build Xiansi.sln` 被该外部文件阻断；本项目改动涉及的 `Xiansi.Guard`、`Xiansi.Guard.Tests`、`Xiansi.Guard.RedTeam.Tests`、`Xiansi.BinScan.Tests` 与 `ui` 均零警告零错误通过。
- 尚未执行 `git commit`（遵循 `AGENTS.md`：git 提交前先询问用户）。
- 下一步：确认是否需要提交本分支改动并推送，以及在真机上点击「B 站」一级入口 → 「一键启动扫码登录」验证真实小号扫码闭环。
