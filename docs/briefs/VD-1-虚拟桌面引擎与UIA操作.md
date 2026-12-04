# VD-1 简报：虚拟桌面引擎、只读画面流与 UIA 零输入操作

> 发布：总负责 · 2026-12-04（**可立即与 VD-2 并行开工**）
> 对应：总方案第 11 节、第 21 节第 59 条；`docs/adr/ADR-045-虚拟桌面与界面操作第一版.md`；参考实现 `spikes/11-virtual-desktop-q10/`
> 执行方式：云端执行方（建议 `4 Neon`，与 VD-2 并行，改动文件严格互不重叠）；总负责评审与合入。
> **先读 `AGENTS.md`、`docs/adr/ADR-045-虚拟桌面与界面操作第一版.md` 与 `spikes/11-virtual-desktop-q10/`。**

---

## 背景

VD-0 已在 Windows 11 主力机普通权限下实证：同会话隐藏桌面 + 原生 STA Worker（零 `SetThreadDesktop`）+ `PrintWindow`（12 ms/帧，96% 非黑）+ UIA 零输入操作（`ValuePattern`/`InvokePattern`）在 **0 UAC、0 禁用 API** 前提下完全跑通。本轮（VD-1）将其正式产品化落入 `Xiansi.Guard`，向大脑提供受控虚拟桌面工具，向控制台提供只读画面流与一键暂停/强停接口。

---

## 范围

### 1. 纯策略层（`src/Xiansi.Guard/Policy/VirtualDesktop/`，必须保持 100% 行与分支覆盖）
- **快照–动作绑定（`VirtualDesktopPolicy`）**：
  - 每次 `vd_snapshot` / `vd_uia_tree` 签发递增唯一 `snapshot_id`（附时间戳与窗口指纹）；
  - `vd_uia_action` 必须携带最新有效 `snapshot_id` 与合法 `element_id`；快照超时（默认 30 秒）、已被新快照取代、或目标句柄/指纹变更 → 立即拒绝 `stale_snapshot`；
- **安全目标门禁**：
  - 禁止启动或操作闲思自身可执行文件/窗口（`Xiansi.*`）、系统安全/提权/配置程序（`regedit`、`mmc`、`taskmgr`、`cmd`/`powershell` 等命令行应走 `run_command`/`run_sandbox` 而非套壳虚拟桌面、`control`/`ms-settings` 等）；
  - 仅允许白名单安全 UIA 动作：`invoke`、`set_value`、`toggle`、`select`（值长度设上限，拒绝控制字符注入）；
  - 当控件树为空或目标不支持所请求 UIA Pattern 时，统一返回结构化错误 `uia_unsupported_surface`（绝不降级坐标点击）；
- **画面流限帧与输出截断**：
  - 抓帧最小间隔（如默认 ≥ 500 ms）与单会话帧缓存上限（环形复用/及时清理，防止写满磁盘）；
  - UIA 控件树序列化节点数与文本长度硬截断（防超大控件树撑爆上下文）。

### 2. 虚拟桌面运行时与原生 STA Worker（`src/Xiansi.Guard/VirtualDesktop/`）
- **严格零禁用 API（复用 VD-0 架构）**：
  - 使用 `CreateDesktopW` 创建隔离隐藏桌面 + `CreateProcessW(STARTUPINFO.lpDesktop, SW_SHOWNOACTIVATE)` 启动目标进程与隐藏桌面原生 STA Worker，**严禁引用或调用 `SetThreadDesktop`、`SwitchDesktop`、`SendInput`、`SetCursorPos`、`SetForegroundWindow`、`SetWindowsHookEx`**；
  - 复用 Job Object（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）托管隐藏桌面内全部进程树；销毁会话时先强杀 Job Object 进程树再 `CloseDesktop`，确保零进程、零桌面句柄残留；
  - 帧文件与临时文件统一落盘在受 `SelfPaths` 保护的 `<DataDir>\vd_frames\`（落盘前逐层校验无 `ReparsePoint`），绝不落在可写自由区或真实桌面；
- **可测试抽象（`IVirtualDesktopDriver`）**：
  - 生产驱动基于 `PrintWindow(PW_RENDERFULLCONTENT)` + 原生隐藏桌面 STA Worker UIA；单测全部注入假驱动替身，确保零弹窗、零 UAC、零主桌面干扰。

### 3. Guard MCP 工具与审批/控制台控制面（`src/Xiansi.Guard/Engine/`）
- **MCP 管道新增 5 个工具**（沙箱与全权限模式按策略受控开放，**所有输出一律强制带 `tainted = true` 与 `provenance.source = "virtual_desktop"`**）：
  - `vd_launch`：在隐藏桌面启动允许的 GUI 目标程序（校验路径安全与禁区）；
  - `vd_snapshot`：抓一帧 `PrintWindow` 画面落盘并签发新 `snapshot_id`（仅返回 `snapshot_id`、`frame_path`、`width`、`height`、`sha256`、`window_title`，不含大段 Base64）；
  - `vd_uia_tree`：枚举当前目标窗口 UIA 控件树并签发 `snapshot_id`（遇自绘返回 `uia_unsupported_surface` 并附最新 `frame_path`）；
  - `vd_uia_action`：凭 `snapshot_id` + `element_id` + `action`（`invoke`/`set_value`/`toggle`/`select`）执行零输入 UIA 动作，并在 Guard 核验动作前后状态与读回值；
  - `vd_close`：关闭虚拟桌面会话、强杀进程树并 `CloseDesktop`。
- **审批管道新增 5 个控制方法**（MCP 管道一律拒绝，供 VD-2 控制台调用，完整 JSON 契约写入交接文档）：
  - `vd.status`：返回 `{ active, paused, session_id, target_app, window_title, last_snapshot_id, frame_count, last_action, updated_at }`；
  - `vd.frame`：返回最新只读画面帧元数据与可供控制台展示的受控图片数据/路径（受限帧保护）；
  - `vd.pause`：进入人工暂停态（Guard 强制拒绝所有大脑 `vd_*` 写调用返回 `vd_paused`，不靠执行器自觉）；
  - `vd.resume`：恢复运行；
  - `vd.stop`：立即强杀全部虚拟桌面进程树并销毁隐藏桌面，写审计日志。
- **急停与游戏让路联动**：
  - `SignalEmergencyStopAtomic()` 与 `IsUserGaming()` 触发时立即调用 `StopAllVirtualDesktops` 强杀全部虚拟桌面进程树并关闭桌面句柄。

---

## 测试（改动 Guard 必须附对抗测试，策略核心双 100% 覆盖）

1. **策略层 100% 覆盖（`tests/Xiansi.Guard.Tests/VirtualDesktop/`）**：完整覆盖 `snapshot_id` 过期/失配/重放拦截、禁启程序/窗口拦截、动作白名单与文本截断、限帧策略、`uia_unsupported_surface` 判定，确保 `Xiansi.Guard.Policy` 行/分支双 **100.0%**；
2. **对抗与隔离测试（假驱动替身）**：
   - 旧 `snapshot_id` 或窗口变动后调 `vd_uia_action` → 强制返回 `stale_snapshot`；
   - `vd.pause` 后大脑调 `vd_launch` / `vd_uia_action` → Guard 强制拒绝 `vd_paused`；
   - 遇自绘 UIA=0 窗口 → 返回 `uia_unsupported_surface` 且附清晰帧路径，绝不尝试坐标点击；
   - 所有 `vd_*` MCP 工具输出必带 `tainted = true`；
   - 急停与游戏让路立即强杀活跃会话并释放句柄；
   - MCP 管道调 `vd.status`/`vd.pause`/`vd.stop` 一律拒绝；
   - 帧目录预置重解析点 → 拒绝 `reparse_point_denied`；
3. **全仓门禁**：`.\scripts\build.ps1` 全 20 工程 0 警告 0 错误、全 6 组件 `Xiansi.BinScan` **0 未放行命中**、`Xiansi.Guard.RedTeam.Tests` **240/240 零回归**。

---

## 约束与文件边界（与 VD-2 严格互不重叠）

- 遵守 `AGENTS.md` 与 `docs/adr/ADR-045-虚拟桌面与界面操作第一版.md`。**全程免管理员、零 UAC、零新增 NuGet 包、严禁调用任何禁用 Win32 API、不改 `docs/00-项目总方案.md`。**
- **允许修改/新建范围**：
  - `src/Xiansi.Guard/Policy/VirtualDesktop/`（新建）
  - `src/Xiansi.Guard/VirtualDesktop/`（新建）
  - `src/Xiansi.Guard/Engine/`（新增 `VirtualDesktopEngine.cs` 及 `GuardEngine.cs`、`GuardTools.cs`、`Approvals.cs`、`Pipeline.cs`、`ProxyAndSandboxEngine.cs` 最小注册与急停联动）
  - `tests/Xiansi.Guard.Tests/VirtualDesktop/`（新建）
  - `docs/handoff/VD-1-虚拟桌面引擎与UIA操作.md`
- **严禁修改（留给 VD-2）**：
  - `src/Xiansi.Shell/`、`tests/Xiansi.Shell.Tests/`、`ui/`、`src/Xiansi.Core/`、`tests/Xiansi.Core.Tests/`、`tests/Xiansi.Guard.RedTeam.Tests/`、`scripts/`、`Xiansi.sln`、`xiansi.globalconfig`、`docs/00-项目总方案.md`
- 测试临时文件仅放 `D:\Xiansi\_spike\vd-1-*\`。

---

## 交付

1. 推送至 `review/vd-1` 分支（严禁直接推或合入 `master`）；
2. 跑通 `.\scripts\build.ps1`、`Xiansi.Guard.Tests`（策略核心双 100.0%）与 `Xiansi.Guard.RedTeam.Tests`（240/240 全绿）；
3. 交付 `docs/handoff/VD-1-虚拟桌面引擎与UIA操作.md`（写明 5 个 MCP 工具与 5 个 `vd.*` 控制接口完整 JSON 契约）。
