# VD-2 简报：控制台虚拟桌面只读画中画对接

> 发布：总负责 · 2026-12-04（**可立即与 VD-1 并行开工**）
> 对应：总方案第 11 节、第 15 节、第 21 节第 59 条；`docs/adr/ADR-045-虚拟桌面与界面操作第一版.md`、`docs/briefs/VD-1-虚拟桌面引擎与UIA操作.md`
> 执行方式：云端前端/宿主执行方（与 VD-1 并行，改动文件严格互不重叠）；总负责评审与合入。
> **先读 `AGENTS.md`、`docs/adr/ADR-045-虚拟桌面与界面操作第一版.md` 与 `docs/briefs/VD-1-虚拟桌面引擎与UIA操作.md`（对齐 5 个 `vd.*` 控制接口契约）。**

---

## 背景

依据 `ADR-045`，闲思虚拟桌面第一版采用「隐藏桌面只读画面流 + UIA 零输入操作 + 控制台画中画实时观看与一键暂停/强停」，绝不切桌面、绝不抢键鼠。本轮（VD-2）在 `Xiansi.Shell` 桥接白名单与 React 控制台上线「虚拟桌面」观察与控制界面，让用户随时看得见 AI 在隐藏桌面上干什么，并能一键暂停或强停。

---

## 范围

### 1. Shell 桥接白名单扩展（`src/Xiansi.Shell/Bridge/`）
- **新增 5 个 Guard 审批管道白名单方法（总数 51 → 56，Guard 29 → 34）**：
  - `vd.status`（无参，查询虚拟桌面运行/暂停状态、当前程序与最近 UIA 动作）；
  - `vd.frame`（可选 `max_width?` 320..1920，拉取最新只读画面帧）；
  - `vd.pause`（可选 `reason?` ≤ 200 字，暂停大脑虚拟桌面操作）；
  - `vd.resume`（无参，恢复运行）；
  - `vd.stop`（可选 `reason?` ≤ 200 字，立即强停并销毁隐藏桌面）。
- **严格校验（`BridgeValidator.cs`）**：拒绝多余未知字段与非法参数，同步更新 `tests/Xiansi.Shell.Tests/ConsoleBridgeTests.cs` 方法总数断言（56 / 34）与 `ui/src/bridge/README.md` 映射表。

### 2. React 控制台「虚拟桌面」面板（`ui/src/`）
严格沿用 `ui/src/bridge/contract.ts`、`mock.ts`、`scenarios.ts` 及 `UntrustedText` 不可信文本隔离规范：
- **导航入口（`App.tsx`）**：新增「虚拟桌面」标签页（并在总览页展示当前是否有活跃虚拟桌面会话及快捷跳转）；
- **实时只读画中画（`VirtualDesktopPanel.tsx`）**：
  - 展示隐藏桌面只读画面预览（支持手动刷新与可开关的定时轮询刷新，如每 1–2 秒拉一帧 `vd.frame`，画面为空或未启动时展示清晰空状态）；
  - 展示当前状态徽章（运行中 / 已暂停 / 未启动）、目标程序名、窗口标题（经 `UntrustedText` 隔离）、最新快照号 `last_snapshot_id` 与最近 UIA 动作摘要；
  - 顶部显眼控制栏：**「暂停 AI 操作」/「恢复运行」** 与 **「强制关闭虚拟桌面」**（明确提示：暂停期间由 Guard 强制拦截，不会切走你的主桌面）；
  - 当最近状态/错误为 `uia_unsupported_surface` 时，弹出温和清晰的中文说明：「该窗口属于自绘界面，当前无法通过无输入 UIA 操作；你可以通过上方画面查看当前状态，或在主桌面直接下新指令」。
- **Mock 与预览场景（`mock.ts` / `scenarios.ts`）**：
  - 完整模拟 5 个 `vd.*` 方法（含 SVG/PNG 占位测试帧、暂停/恢复/强停状态切换）；
  - 新增 `vd_active_stream`（活跃运行中画中画）与 `vd_uia_unsupported`（自绘界面降级提示）两个开发预览场景。

---

## 测试

1. **前端测试与构建**：`cd ui && npm test`（新增 `ui/src/vd2.test.tsx`，覆盖画中画渲染、`UntrustedText` 隔离、暂停/恢复/强停交互、`uia_unsupported_surface` 提示、56 方法映射一致性）与 `npm run build` 0 错误；
2. **Shell 桥接测试**：`tests/Xiansi.Shell.Tests/` 新增 `Vd2ConsoleBridgeTests.cs`，覆盖 5 个新方法白名单、非法参数/多余字段拒收与转发，且 `Xiansi.Shell.Tests` 全量通过；
3. **全仓构建与 BinScan**：`.\scripts\build.ps1` 全 20 工程 0 警告 0 错误、全 6 组件 `BinScan` 0 未放行命中。

---

## 约束与文件边界（与 VD-1 严格互不重叠）

- 遵守 `AGENTS.md` 与 `docs/adr/ADR-045-虚拟桌面与界面操作第一版.md`。**全程免管理员、零 UAC、零新增 NuGet/npm 包、零主桌面输入注入 API、不放宽已有断言。**
- **允许修改/新建范围**：
  - `src/Xiansi.Shell/`、`tests/Xiansi.Shell.Tests/`、`ui/`
  - `docs/handoff/VD-2-控制台虚拟桌面画中画对接.md`
- **严禁修改（留给 VD-1）**：
  - `src/Xiansi.Guard/`、`src/Xiansi.Core/`、`src/Xiansi.Supervisor/`、`src/Xiansi.Agent/`、`src/Xiansi.Confirm/`、`scripts/`、`Xiansi.sln`、`tests/Xiansi.Guard.Tests/`、`tests/Xiansi.Guard.RedTeam.Tests/`、`tests/Xiansi.Core.Tests/`、`docs/00-项目总方案.md`

---

## 交付

1. 推送至 `review/vd-2` 分支（严禁直接推或合入 `master`）；
2. 跑通 `cd ui && npm test && npm run build`、`Xiansi.Shell.Tests` 与 `.\scripts\build.ps1`；
3. 交付 `docs/handoff/VD-2-控制台虚拟桌面画中画对接.md`（写明预览场景与测试结果）。
