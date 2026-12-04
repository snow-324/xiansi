# VD-2 交接文档：控制台虚拟桌面只读画中画对接

> - **分支**：`review/vd-2`（基于最新 `master` `7bb7389`）
> - **对应**：`docs/adr/ADR-045-虚拟桌面与界面操作第一版.md`、`docs/briefs/VD-2-控制台虚拟桌面画中画对接.md`、`docs/briefs/VD-1-虚拟桌面引擎与UIA操作.md`
> - **日期**：2026-12-04

---

## 1. 做了什么

### 1.1 `Xiansi.Shell` 桥接白名单扩展（51 → 56，Guard 29 → 34）
- **`src/Xiansi.Shell/Bridge/BridgeValidator.cs`**：
  - 在 `MethodNames` 与 `GuardMethods` 中新增 5 个 Guard 审批管道透传方法：`vd.status`、`vd.frame`、`vd.pause`、`vd.resume`、`vd.stop`。
  - 严格参数校验与多余字段拒收：
    - `vd.status`、`vd.resume`：要求空对象（`RequireEmptyObject`），拒收任意额外字段。
    - `vd.frame`：仅允许可选 `max_width`（320–1920 精确整数），拒收越界值、非整数与多余字段。
    - `vd.pause`、`vd.stop`：仅允许可选 `reason`（字符串、长度 ≤ 200、禁止控制字符），拒收超长、含控制字符或多余字段。
- **`tests/Xiansi.Shell.Tests/`**：
  - 新增 `Vd2ConsoleBridgeTests.cs`（16 条用例，覆盖 56/34 方法数断言、5 个新方法向 Guard 的透传、非法参数与多余字段拒收）。
  - 同步更新 `ConsoleBridgeTests.cs` 与 `M64ConsoleBridgeTests.cs` 中的白名单总数断言（51 → 56，29 → 34）。

### 1.2 React 控制台「虚拟桌面」只读画中画与开发预览场景（`ui/`）
- **契约与文档**：
  - `ui/src/bridge/contract.ts`：新增 `VirtualDesktopStatus`、`VirtualDesktopFrame`、`VirtualDesktopControlResult`、`VirtualDesktopActionInfo` 类型及 `vd.*` 5 个方法定义，`METHOD_COUNT` 更新为 `56`，`METHOD_TABLE_COMPLETE` 编译期校验通过。
  - `ui/src/bridge/README.md`：同步更新白名单总数（56 / 34）及 3.1 节映射表。
- **Mock 与预览场景**：
  - `ui/src/bridge/mock.ts`：实现 `vd.status`、`vd.frame`、`vd.pause`、`vd.resume`、`vd.stop` 模拟状态机（含 SVG 占位测试帧与暂停/恢复/强停状态切换）。
  - `ui/src/bridge/scenarios.ts`：新增 `vd_active_stream`（活跃运行中画中画，含 `notepad.exe` 预览帧与 UIA `ValuePattern` 动作摘要）与 `vd_uia_unsupported`（自绘界面 `uia_unsupported_surface` 降级提示，含恶意 HTML 与双向控制符 `\u202E` 窗口标题）。
- **页面与导航**：
  - `ui/src/pages/VirtualDesktopPanel.tsx`：实现只读画中画预览（支持手动刷新与可开关的 1.5 秒自动轮询刷新）、运行状态徽章（运行中 / 已暂停 / 未启动）、顶部显眼控制栏（「暂停 AI 操作」/「恢复运行」与「强制关闭虚拟桌面」）、`uia_unsupported_surface` 中文降级提示条，以及经 `UntrustedText` 隔离的目标程序、窗口标题与最近 UIA 动作摘要。
  - `ui/src/App.tsx`：新增「虚拟桌面」标签页。
  - `ui/src/pages/OverviewPage.tsx`：总览页新增「虚拟桌面」区块，展示当前会话状态、窗口标题（`UntrustedText`）与「打开画中画」快捷跳转按钮。
- **前端单测**：
  - 新增 `ui/src/vd2.test.tsx`（6 条用例，覆盖 56 方法一致性、导航切换、总览页快捷跳转、空状态、暂停/恢复/强停交互、`uia_unsupported_surface` 中文提示与 `UntrustedText` 防 XSS / 双向控制符隔离）。
  - 同步更新 `ui/src/bridge/client.test.ts` 方法数断言（51 → 56）。

---

## 2. 验证结果

| 检查项 | 命令 | 结果 |
|---|---|---|
| 前端单测 | `cd ui && npm test` | **PASS**（13 个测试文件，146/146 通过，含 `vd2.test.tsx` 6 条） |
| 前端构建 | `cd ui && npm run build` | **PASS**（Vite 产物生成成功，0 错误） |
| Shell 桥接单测 | `dotnet test tests/Xiansi.Shell.Tests/Xiansi.Shell.Tests.csproj --no-build` | **PASS**（170/170 通过，含 `Vd2ConsoleBridgeTests` 16 条） |
| 全仓构建与 BinScan | `.\scripts\build.ps1` | **PASS**（全 20 工程 0 警告 0 错误；BinScan 扫描 91 个二进制文件，未放行命中 0 条） |

---

## 3. 没做什么与文件边界说明

- 严格遵守 VD-2 文件边界：未触碰 `src/Xiansi.Guard/`、`src/Xiansi.Core/`、`src/Xiansi.Supervisor/`、`src/Xiansi.Agent/`、`src/Xiansi.Confirm/`、`scripts/`、`Xiansi.sln`、`tests/Xiansi.Guard.Tests/`、`tests/Xiansi.Guard.RedTeam.Tests/`、`tests/Xiansi.Core.Tests/`、`docs/00-项目总方案.md`。
- 全程免管理员、零 UAC、零新增 NuGet/npm 包。

---

## 4. 已知问题与下一步

- **与 VD-1 联调对齐**：当前 `vd.status` / `vd.frame` 在 `VirtualDesktopPanel.tsx` 中已兼容 `data_url`（`data:image/...`）或 `image_base64`（配合 `mime_type`）两种图片返回格式，以及 `last_action` 字符串或结构化对象格式；待 `review/vd-1` 与 `review/vd-2` 合入后，建议在真实 Guard 管道上联合跑一轮端到端画中画拉帧与 `vd.pause` / `vd.stop` 实测及红队回归。
