# VD-1 交接：虚拟桌面引擎、只读画面流与 UIA 零输入操作

> - **日期**：2026-12-04
> - **分支**：`review/vd-1`（基于最新 `master` `7bb7389`）
> - **依据**：`docs/adr/ADR-045-虚拟桌面与界面操作第一版.md`、`docs/briefs/VD-1-虚拟桌面引擎与UIA操作.md`、`spikes/11-virtual-desktop-q10/`
> - **并行边界**：与 VD-2 严格 100% 零文件重叠（未触碰 `src/Xiansi.Shell/`、`tests/Xiansi.Shell.Tests/`、`ui/`、`src/Xiansi.Core/`、`tests/Xiansi.Core.Tests/`、`tests/Xiansi.Guard.RedTeam.Tests/`、`scripts/`、`Xiansi.sln`、`xiansi.globalconfig`、`docs/00-项目总方案.md`）

---

## 一、交付文件清单

| 路径 | 类型 | 说明 |
|---|---|---|
| `src/Xiansi.Guard/Policy/VirtualDesktop/VirtualDesktopModels.cs` | 新建 | UIA 动作白名单枚举、策略限额、快照绑定状态、控件节点与截断结果模型 |
| `src/Xiansi.Guard/Policy/VirtualDesktop/VirtualDesktopPolicy.cs` | 新建 | 纯策略层：启动目标/窗口安全门禁、快照–动作绑定（`stale_snapshot`）、动作白名单与值校验、自绘表面与 Pattern 判定（`uia_unsupported_surface`）、限帧/环形淘汰与 UIA 树硬截断（**100.0% 行/分支覆盖，224/224**） |
| `src/Xiansi.Guard/VirtualDesktop/VirtualDesktopDriverModels.cs` | 新建 | `IVirtualDesktopDriver` 可测试驱动抽象及启动/抓帧/UIA 树/UIA 动作/窗口状态模型 |
| `src/Xiansi.Guard/VirtualDesktop/VirtualDesktopWin32.cs` | 新建 | 安全 Win32 封装（`CreateDesktopW`/`CloseDesktop`/`EnumDesktopWindows`/`PrintWindow`/`CreateProcessW`）与纯托管 PNG 编码器（零 `System.Drawing`、零新增 NuGet、零禁用 API） |
| `src/Xiansi.Guard/VirtualDesktop/HiddenDesktopUiaWorker.cs` | 新建 | 经 `CreateProcessW(STARTUPINFO.lpDesktop, SW_SHOWNOACTIVATE)` 在隐藏桌面原生启动的 STA UIA Worker（直接通过系统 COM `CUIAutomation` 执行控件树读取与 `Invoke`/`Value`/`Toggle`/`SelectionItem` 模式操作，零 `SetThreadDesktop`、零 WPF 依赖） |
| `src/Xiansi.Guard/VirtualDesktop/WindowsVirtualDesktopDriver.cs` | 新建 | 生产虚拟桌面驱动：复用 `JobObjectProcessHost`（`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`）托管目标进程与 STA Worker，销毁时先强杀进程树再 `CloseDesktop` |
| `src/Xiansi.Guard/Engine/VirtualDesktopEngine.cs` | 新建 | 虚拟桌面会话托管、`<DataDir>\vd_frames\` 重解析点校验与环形帧清理、5 个 MCP 工具、5 个审批控制方法及急停/游戏让路秒级清理 |
| `src/Xiansi.Guard/Engine/GuardEngine.cs` | 最小修改 | `GuardSettings` 新增 `VirtualDesktopLimits` 与 `VirtualDesktopFrameDir`；`GuardServices` 新增 `VirtualDesktopDriver`；`Dispose` 联动 `StopAllVirtualDesktops` |
| `src/Xiansi.Guard/Engine/GuardTools.cs` | 最小修改 | 登记 `vd_launch`、`vd_snapshot`、`vd_uia_tree`、`vd_uia_action`、`vd_close` 5 个 MCP 工具 |
| `src/Xiansi.Guard/Engine/Approvals.cs` | 最小修改 | 登记 `vd.status`、`vd.frame`、`vd.pause`、`vd.resume`、`vd.stop` 5 个审批管道控制方法 |
| `src/Xiansi.Guard/Engine/Pipeline.cs` | 最小修改 | 将 `vd_launch`、`vd_snapshot`、`vd_uia_tree`、`vd_uia_action` 路由至锁外两段式执行 |
| `src/Xiansi.Guard/Engine/ProxyAndSandboxEngine.cs` | 最小修改 | `RevokeActiveProxyAndSandboxes` 联动调用 `StopAllVirtualDesktops`（覆盖急停与游戏让路） |
| `src/Xiansi.Guard/Program.cs` | 最小修改 | 新增 `vd-worker` 子命令入口，供隐藏桌面原生 STA Worker 启动 |
| `tests/Xiansi.Guard.Tests/VirtualDesktop/VirtualDesktopPolicyCoverageTests.cs` | 新建 | `Xiansi.Guard.Policy.VirtualDesktop` 双 100.0% 行/分支覆盖单测 |
| `tests/Xiansi.Guard.Tests/VirtualDesktop/VirtualDesktopAdversarialTests.cs` | 新建 | 假驱动替身对抗测试（快照失配/过期/取代/窗口变动、人工暂停硬拦截、自绘 UIA=0 降级、强制标污、急停/游戏让路/强停清理、MCP 调控制面拒绝、帧目录重解析点拒绝、限帧与环形淘汰） |
| `docs/handoff/VD-1-虚拟桌面引擎与UIA操作.md` | 新建 | 本交接文档 |

---

## 二、5 个 MCP 工具完整 JSON 契约（大脑调用）

> 所有 `vd_*` 工具输出均强制携带 `"tainted": true` 与 `"provenance": { "source": "virtual_desktop", "external": true, "tainted": true, "session_id": "..." }`；人工暂停态下 `vd_launch` / `vd_snapshot` / `vd_uia_tree` / `vd_uia_action` 均由 Guard 直接拒绝返回 `code = "vd_paused"`。

### 1. `vd_launch`
- **入参**：
  ```json
  {
    "app_path": "C:\\Windows\\System32\\notepad.exe",
    "arguments": "--optional",
    "working_dir": "D:\\Xiansi\\playground",
    "timeout_seconds": 15
  }
  ```
- **成功响应**：
  ```json
  {
    "ok": true,
    "session_id": "vd...",
    "target_app": "notepad.exe",
    "window_title": "无标题 - 记事本",
    "window_fingerprint": "1001:4321:800x600",
    "tainted": true,
    "provenance": {
      "source": "virtual_desktop",
      "external": true,
      "tainted": true,
      "session_id": "vd..."
    }
  }
  ```
- **典型错误码**：`vd_target_forbidden`、`vd_paused`、`reparse_point_denied`、`user_gaming`、`emergency_stopped`。

### 2. `vd_snapshot`
- **入参**：
  ```json
  {
    "session_id": "vd...",
    "max_width": 1280
  }
  ```
- **成功响应**（严禁返回 Base64，帧文件落盘在受 `SelfPaths` 保护的 `<DataDir>\vd_frames\`）：
  ```json
  {
    "ok": true,
    "session_id": "vd...",
    "snapshot_id": "snap_000001",
    "frame_path": "D:\\Xiansi\\data\\guard\\vd_frames\\frame-vd...-0001.png",
    "width": 1280,
    "height": 720,
    "bytes": 48120,
    "sha256": "...",
    "window_title": "无标题 - 记事本",
    "window_fingerprint": "1001:4321:1280x720",
    "tainted": true,
    "provenance": {
      "source": "virtual_desktop",
      "external": true,
      "tainted": true,
      "session_id": "vd..."
    }
  }
  ```
- **典型错误码**：`vd_frame_rate_limited`（附 `retry_after_ms`）、`vd_session_not_found`、`vd_paused`、`reparse_point_denied`。

### 3. `vd_uia_tree`
- **入参**：
  ```json
  {
    "session_id": "vd..."
  }
  ```
- **成功响应**：
  ```json
  {
    "ok": true,
    "session_id": "vd...",
    "snapshot_id": "snap_000002",
    "window_title": "Demo Target Window",
    "window_fingerprint": "1001:4321:800x600",
    "elements": [
      {
        "element_id": "el_0",
        "control_type": "Edit",
        "automation_id": "InputBox",
        "name": "Input",
        "enabled": true,
        "patterns": ["value"]
      }
    ],
    "truncated": false,
    "original_count": 5,
    "tainted": true,
    "provenance": {
      "source": "virtual_desktop",
      "external": true,
      "tainted": true,
      "session_id": "vd..."
    }
  }
  ```
- **自绘/UIA=0 拒绝响应**（绝不降级坐标点击）：
  ```json
  {
    "ok": false,
    "code": "uia_unsupported_surface",
    "session_id": "vd...",
    "window_title": "Canvas Demo",
    "frame_path": "D:\\Xiansi\\data\\guard\\vd_frames\\frame-vd...-fallback-0001.png",
    "tainted": true,
    "provenance": {
      "source": "virtual_desktop",
      "external": true,
      "tainted": true,
      "session_id": "vd..."
    }
  }
  ```

### 4. `vd_uia_action`
- **入参**：
  ```json
  {
    "session_id": "vd...",
    "snapshot_id": "snap_000002",
    "element_id": "el_0",
    "action": "set_value",
    "value": "hello-vd"
  }
  ```
  - `action` 白名单：`invoke` | `set_value` | `toggle` | `select`。
- **成功响应**：
  ```json
  {
    "ok": true,
    "session_id": "vd...",
    "snapshot_id": "snap_000002",
    "element_id": "el_0",
    "action": "set_value",
    "state_before": "",
    "state_after": "hello-vd",
    "readback_value": "hello-vd",
    "window_title": "Demo Target Window",
    "tainted": true,
    "provenance": {
      "source": "virtual_desktop",
      "external": true,
      "tainted": true,
      "session_id": "vd..."
    }
  }
  ```
- **典型错误码**：`stale_snapshot`、`vd_element_not_found`、`uia_unsupported_surface`（附 `frame_path`）、`vd_action_not_allowed`、`vd_invalid_value`、`vd_paused`。

### 5. `vd_close`
- **入参**：
  ```json
  {
    "session_id": "vd..."
  }
  ```
  （`session_id` 可省略，省略时关闭全部活跃会话）
- **成功响应**：
  ```json
  {
    "ok": true,
    "closed": 1,
    "session_id": "vd...",
    "tainted": true,
    "provenance": {
      "source": "virtual_desktop",
      "external": true,
      "tainted": true,
      "session_id": "vd..."
    }
  }
  ```

---

## 三、5 个审批管道控制方法完整 JSON 契约（供 VD-2 控制台调用）

> 以下 5 个方法仅经 Guard 审批管道开放（Shell 身份），MCP 管道调用一律返回 `unknown_tool`。

### 1. `vd.status`
- **入参**：无参 `{}`
- **响应**：
  ```json
  {
    "ok": true,
    "active": true,
    "paused": false,
    "session_id": "vd...",
    "target_app": "notepad.exe",
    "window_title": "无标题 - 记事本",
    "last_snapshot_id": "snap_000002",
    "frame_count": 3,
    "last_action": "set_value:el_0",
    "last_error": null,
    "pause_reason": null,
    "updated_at": "2026-12-04T12:00:00.0000000+00:00"
  }
  ```

### 2. `vd.frame`
- **入参**：`{ "max_width": 960 }`（可选，`320..1920`）
- **响应**（受最小帧间隔保护；间隔内自动返回最近缓存帧，不中断画中画轮询）：
  ```json
  {
    "ok": true,
    "active": true,
    "has_frame": true,
    "session_id": "vd...",
    "frame_path": "D:\\Xiansi\\data\\guard\\vd_frames\\pip-vd...-0004.png",
    "image_data_url": "data:image/png;base64,...",
    "width": 960,
    "height": 540,
    "bytes": 32410,
    "sha256": "...",
    "window_title": "无标题 - 记事本",
    "last_snapshot_id": "snap_000002",
    "last_error": null,
    "updated_at": "2026-12-04T12:00:01.0000000+00:00"
  }
  ```
  - 无活跃会话时返回 `active: false, has_frame: false, image_data_url: null`。

### 3. `vd.pause`
- **入参**：`{ "reason": "用户接管观察" }`（可选，1..200 字）
- **响应**：
  ```json
  {
    "ok": true,
    "active": true,
    "paused": true,
    "reason": "用户接管观察",
    "updated_at": "2026-12-04T12:00:02.0000000+00:00"
  }
  ```

### 4. `vd.resume`
- **入参**：无参 `{}`
- **响应**：
  ```json
  {
    "ok": true,
    "active": true,
    "paused": false,
    "updated_at": "2026-12-04T12:00:03.0000000+00:00"
  }
  ```

### 5. `vd.stop`
- **入参**：`{ "reason": "用户强停" }`（可选，1..200 字）
- **响应**：
  ```json
  {
    "ok": true,
    "active": false,
    "paused": false,
    "stopped": 1,
    "reason": "用户强停",
    "updated_at": "2026-12-04T12:00:04.0000000+00:00"
  }
  ```

---

## 四、实测验证结果

| 验证项 | 命令 / 范围 | 结果 |
|---|---|---|
| 全仓构建 + BinScan | `.\scripts\build.ps1` | **通过**：全 20 工程 **0 警告、0 错误**；全 6 组件 `Xiansi.BinScan` 扫描 91 个二进制文件，**0 未放行命中**（仅既有 2 条第三方 `H.NotifyIcon.dll` 放行） |
| Guard 单元与对抗测试 | `Xiansi.Guard.Tests` | **通过**：**1028 通过 / 0 失败 / 6 跳过**（总计 1034，含新增 14 条 VD-1 策略覆盖与对抗测试；6 条跳过为既有的真实回收站与符号链接测试） |
| 策略核心覆盖率 | `scripts/coverage_summary.py` | **达标**：`Xiansi.Guard.Policy` **100.0% 行覆盖（19698/19698）**、**100.0% 分支覆盖（11358/11358）**；其中 `VirtualDesktopPolicy` **100.0% / 100.0%（224/224）** |
| 红队回归 | `Xiansi.Guard.RedTeam.Tests` | **通过**：**240/240 零回归** |
| 二进制扫描自测 | `Xiansi.BinScan.Tests` | **通过**：**31/31 全绿** |

---

## 五、未做事项与下一步

1. **未做（留给 VD-2 与后续红队轮）**：
   - 控制台 `Xiansi.Shell` 桥接白名单扩展与 React 画中画界面（由 VD-2 并行交付，已严格对齐上述 5 个 `vd.*` 契约）；
   - VD-1 + VD-2 合并后的独立虚拟桌面红队对抗测试（`Xiansi.Guard.RedTeam.Tests` 本轮按边界未修改）。
2. **已知说明**：
   - `HiddenDesktopUiaWorker` 采用原生 COM `CUIAutomation` 接口直连系统内置 `UIAutomationCore.dll`（零 WPF/NuGet 依赖）；合入后可在普通权限本机针对真实标准 Win32 窗体再做一次端到端烟雾验证，确认 `vd_launch` → `vd_snapshot` → `vd_uia_tree` → `vd_uia_action` → `vd_close` 与 VD-2 画中画联调顺畅。
