# Guard 交接说明：审查模型配置走审批管道与状态熔断列表

- 日期：2026-12-02
- 执行会话：Gemini，工作树 `.claude/worktrees/guard-reviewer-config`，分支 `agy/guard-reviewer-config`（基于 `16aee73`，**未执行任何 git 写操作**）
- 简报：`docs/briefs/Guard-审查配置.md`（对应总方案第 12.8 节、第 21 节第 48、49 条）
- 新 ADR：`docs/adr/ADR-034-Guard审查模型配置走审批管道与熔断列表.md`
- 同步修订：`docs/security/threat-model-M1.md`

---

## 一句话结论

Guard 审批管道新增 `reviewer.get` / `reviewer.set` 两个显式登记方法，审查模型配置完全不经过 Core、由 Guard 经 DPAPI（复用 M3 `LlmConfigStore.WithProtectedKey`）原子保存到 Guard 配置目录的 `reviewer.json`，支持热更新、在途审查隔离与失败即关闭，且返回值、状态、错误与审计永不外泄 Key；Guard `status` / `guard_status` 新增经 `DisplaySanitizer` 转义后的 `breakers` 熔断详情数组并兼容保留原有 `breaker` 字段。**策略核心保持 100% 行与分支覆盖，未改动 Shell/Core/Supervisor/Common/UI/Analyzers/tools/scripts，未修改或放宽任何既有测试，未下载新包，未读取任何真实 Key，未触碰真实桌面、下载目录和回收站。**

---

## 新接口契约（供控制台与 Shell 对接）

> 以下两个方法**仅在审批管道（TB2）上登记**，不经 Core，不在 MCP 管道暴露。审批帧格式见 ADR-010（`{"id": <n>, "method": "<name>", "params": { ... }}`）。

### 1. `reviewer.get`

- **请求参数**：无参数（`{}` 或省略 `params`；传入任何字段一律返回 `invalid_args`）。
- **返回格式**（永远不返回 Key 明文或密文）：

```jsonc
// 已配置（key_status = "stored"）
{
  "ok": true,
  "configured": true,
  "protocol": "openai_compatible",           // "openai_compatible" | "anthropic" | null
  "base_url": "https://api.example.com/v1",  // string | null
  "model": "gpt-4o-mini",                    // string | null
  "input_price_per_million_cny": 1.25,       // number | null（元 / 百万 token）
  "output_price_per_million_cny": 2.5,       // number | null（元 / 百万 token）
  "timeout_seconds": 15,                     // integer (1..20) | null
  "use_system_proxy": false,                 // boolean | null
  "key_status": "stored",                    // "none" | "stored" | "env"
  "key_env_var": null                        // 仅 key_status = "env" 时为环境变量名（非值），否则 null
}

// 未配置（无 reviewer.json、已 off 或文件损坏）
{
  "ok": true,
  "configured": false,
  "protocol": null,
  "base_url": null,
  "model": null,
  "input_price_per_million_cny": null,
  "output_price_per_million_cny": null,
  "timeout_seconds": null,
  "use_system_proxy": null,
  "key_status": "none",
  "key_env_var": null
}
```

- 当 `key_status = "env"` 但该环境变量在当前进程中未设置或为空时，返回 `configured: false`、`key_status: "env"`、`key_env_var: "<变量名>"`，同时返回已保存的端点非敏感字段。
- 当 `reviewer.json` 里的 `encrypted_api_key` 损坏无法由 DPAPI 解密时，返回 `configured: false`、`key_status: "none"`、`key_env_var: null`。

### 2. `reviewer.set`

- **关闭 / 清除整个配置（`off`）**：

```jsonc
{ "mode": "off" }
```

  - `mode: "off"` 时**禁止附带任何其他字段**（否则返回 `invalid_args`）。
  - 原子删除 `reviewer.json`，写 `reviewer_config_changed` 审计，返回与 `reviewer.get` 相同结构的对象（`configured: false, key_status: "none"`）。

- **设置或更新配置（`mode: "set"`，可省略 `mode`）**：

| 字段 | 类型 | 必填 | 约束 |
|---|---|---|---|
| `mode` | string | 否（默认 `"set"`） | `"set"` \| `"off"` |
| `protocol` | string | `set` 时必填 | `"openai_compatible"` \| `"anthropic"` |
| `base_url` | string | `set` 时必填 | 长度 1..2048；必须为 `https://`，仅回环主机（`localhost`、`127.0.0.0/8`、`[::1]`）允许 `http://`；禁止 `file:` / `ftp:` 等协议、禁止 `user:pass@` 与 `#fragment` |
| `model` | string | `set` 时必填 | 长度 1..256，非空白，不含控制字符 |
| `key_action` | string | `set` 时必填 | `"set"` \| `"env"` \| `"keep"` \| `"clear"` |
| `api_key` | string | 仅 `key_action="set"` 时必填，其余禁止 | 长度 1..4096，非空白，不含 `\r`/`\n`/`\0`；立即经 DPAPI 加密落盘，绝不写日志或审计 |
| `key_env_var` | string | 仅 `key_action="env"` 时必填，其余禁止 | 长度 1..128，匹配 `^[A-Za-z_][A-Za-z0-9_]*$`；仅存变量名，绝不自动读取其他环境变量 |
| `input_price_per_million_cny` | number | 否（默认 `0`） | `0` .. `100000` |
| `output_price_per_million_cny` | number | 否（默认 `0`） | `0` .. `100000` |
| `timeout_seconds` | integer | 否（默认 `20`） | `1` .. `20`（与 ADR-032 共享 20 秒总预算一致） |
| `use_system_proxy` | boolean | 否（默认 `false`） | — |

- **关键语义**：
  - 任何多余字段、类型错误、越界、互斥字段冲突均返回 `ok: false, code: "invalid_args"`，原有 `reviewer.json` 字节级保持不变。
  - `key_action: "keep"` 只修改其他字段并保留既有 DPAPI 密文或环境变量名（若尚无有效 Key 可保留，返回 `invalid_args`）。
  - 写入原子（同目录临时文件 + `Flush(flushToDisk: true)` + `File.Move(overwrite: true)`），无需重启 Guard 立即对下一次审查生效；已在进行的审查继续沿用开始时捕获的配置。
  - 每次成功修改均写 `reviewer_config_changed` 审计（加审批管道通用 `approval` 审计），审计与错误消息均不含 Key。
  - 返回值与 `reviewer.get` 完全一致（不含 Key）。
  - 错误码：`invalid_args`、`key_protect_failed`、`reviewer_not_configurable`、`audit_unavailable`、`internal_error`。

### 3. `status` / `guard_status` 新增 `breakers` 字段

- 保留原有 `breaker`（首个熔断名或 `null`），新增 `breakers` 数组（按 `name` 升序，无熔断时为空数组 `[]`）：

```jsonc
{
  "ok": true,
  "mode": "Sandbox",
  "breaker": "delete_flood",
  "breakers": [
    {
      "name": "delete_flood",
      "tripped_at": "2026-12-02T10:00:00.0000000Z",
      "reason": "3 delete requests within 1h"
    },
    {
      "name": "repeated_error",
      "tripped_at": "2026-12-02T10:05:00.0000000Z",
      "reason": "bad⟦U+202E⟧tool|unknown_tool"
    }
  ],
  "reviewer_configured": true
  // ...其余原有字段保持不变
}
```

- `reason` 输出前经 `DisplaySanitizer.SanitizeReason` 转义双向控制符、零宽字符和控制字符，并将换行折叠为空格。

---

## 改了什么与对应测试

| 条目 | 改动内容 | 修改/新增文件 | 对应测试 |
|---|---|---|---|
| **1. `ArgSchema` 补十进制数类型** | `ArgType.Number`、`MinDecimal` / `MaxDecimal` 与 `ToJsonSchema()` 支持，及 `ToolArgs.OptDecimal` / `Has` | `src/Xiansi.Guard/Policy/ArgSchema.cs`、`src/Xiansi.Guard/Engine/GuardTools.cs` | `ArgSchemaNumberTests`（11 项全绿，`ArgSchema` 行与分支覆盖 100%） |
| **2. `LlmSemanticReviewer` 原子配置管理与失败即关闭** | 新增 `IConfigurableSemanticReviewer` / `ReviewerConfigView` / `ReviewerConfigUpdate`；实现 `GetConfigView`、`TryApplyConfig`（复用 `LlmConfigStore.WithProtectedKey`、同目录临时文件 flush + `File.Move` 原子替换、短叶锁 `_configLock` 不跨网络持锁）；校验协议/Base URL（https 或回环 http）/模型名/单价/超时/环境变量名；配置存在但损坏或 Key 解不开时 `IsConfigured=false` 且 `ReviewWithBudget` 返回 `Unsure`（绝不放行） | `src/Xiansi.Guard/Platform/Interfaces.cs`、`src/Xiansi.Guard/Platform/LlmSemanticReviewer.cs` | `ReviewerConfigAdversarialTests`：`Invalid_reviewer_set_parameters_*`、`Live_reload_keep_key_env_var_and_off_*`、`In_flight_review_continues_with_starting_config_*`、`Broken_config_or_undecryptable_key_fails_closed_*`；`ReviewerConfigRedTeamTests.Bit_flipped_dpapi_ciphertext_*` |
| **3. 审批管道登记 `reviewer.get`/`reviewer.set` 与审计脱敏** | 仅在 `GuardEngine.ApprovalMethods` 登记两个新方法，不在 MCP 暴露；`RuntimeZones` 同步保护 `IConfigurableSemanticReviewer.ConfigPath` 属 `SelfPaths`；`Pipeline.Summarize` 对敏感字段及 `reviewer.set` 非白名单字段一律脱敏为 `[REDACTED]`；每次修改写 `reviewer_config_changed` 审计 | `src/Xiansi.Guard/Engine/Approvals.cs`、`src/Xiansi.Guard/Engine/GuardEngine.cs`、`src/Xiansi.Guard/Engine/Pipeline.cs` | `ReviewerConfigAdversarialTests`：`Brain_cannot_call_reviewer_get_or_set_on_mcp_and_cannot_modify_reviewer_json`、`Fake_key_never_leaks_in_responses_status_audit_errors_or_any_data_file`、`Named_pipe_channels_expose_reviewer_methods_only_on_approval_pipe_not_mcp`；`ReviewerConfigRedTeamTests.Brain_cannot_tamper_with_reviewer_json_*` |
| **4. `status` 补 `breakers` 列表与消毒** | `GuardEngine` 新增 `LoadTrippedBreakers` / `RefreshBreakerCache` 与 `_lastKnownBreakers` 缓存；`ToolStatus` / `ToolStatusFastStopped`（及 `ApStatus`）输出 `breakers` 数组并对 `reason` 过 `DisplaySanitizer.SanitizeReason`，保留原 `breaker` 字段 | `src/Xiansi.Guard/Engine/GuardEngine.cs`、`src/Xiansi.Guard/Engine/FileTools.cs`、`src/Xiansi.Guard/Engine/Approvals.cs` | `ReviewerConfigAdversarialTests.Status_includes_breakers_array_with_sanitized_reasons_and_preserves_breaker_field`；`ReviewerConfigRedTeamTests.Bidi_and_control_chars_in_breaker_reason_are_escaped_in_status` |
| **5. 决策文档与威胁模型** | 新增 ADR-034，同步更新 M1 威胁模型（审批方法数、TB2 审查配置隔离、状态熔断列表、已覆盖威胁与覆盖率数据） | `docs/adr/ADR-034-Guard审查模型配置走审批管道与熔断列表.md`、`docs/security/threat-model-M1.md` | — |

---

## 构建、扫描与测试结果汇总

全部测试均在 PowerShell 下先运行 `. .\scripts\env.ps1` 后执行，全程离线、零新包、零真实模型与零真实 Key，新增测试临时目录严格限定在 `D:\Xiansi\_spike\reviewer-config-*\` 并已自动清理。

### 1. `.\scripts\build.ps1`（Debug 构建 + 二进制扫描）

- **18 个解决方案项目 + `Xiansi.Guard.RedTeam.Tests`**：**0 警告 0 错误**。
- **`Xiansi.BinScan`**：扫描 **76** 个二进制文件；未放行命中 **0** 条；已放行第三方命中 **2** 条（既有 `H.NotifyIcon.dll` 放行项）。

### 2. `.\scripts\test.ps1`（Guard 单元测试 + 红队测试 + BinScan 测试 + Coverlet 覆盖率）

| 项目 / 指标 | 结果 | 说明 |
|---|---|---|
| `Xiansi.Guard.Tests` | **459 通过 / 6 跳过 / 1 环境失败**（总计 466，含新增 19 项：`ArgSchemaNumberTests` 11 + `ReviewerConfigAdversarialTests` 8 全绿） | **唯一失败（隔离桌面已知环境失败）**：`PipeChannelTests.Process_inside_mxc_container_cannot_open_either_pipe`（MXC 容器探针退出码 `-1073741502` / `STATUS_DLL_INIT_FAILED`）。<br>6 项跳过：5 项 `RealRecycleBinIntegrationTests`（默认跳过）+ 1 项 `LinkTests.Symbolic_links_are_rejected`（账户无符号链接特权）。 |
| `Xiansi.Guard.RedTeam.Tests` | **47 通过 / 0 失败 / 1 跳过**（总计 48，含新增 3 项 `ReviewerConfigRedTeamTests` 全绿） | 1 项跳过为既有保留断言 `RT12b`（留 M7）。 |
| `Xiansi.BinScan.Tests` | **31 / 31 全绿**（4.02s） | 零回归。 |
| **策略核心覆盖率**（`Xiansi.Guard.Policy`） | **行 100.0%（1790/1790），分支 100.0%（1372/1372）** | **达到 100% 要求**（其中 `ArgSchema` 164/164 全覆盖）。 |
| Guard 整体覆盖率（不含 CsWin32） | 行 78.7%（10554/13416），分支 74.9%（4198/5608） | 其中 `Engine` 行 90.2% / 分支 83.1%，`Storage` 行 85.9% / 分支 76.5%。 |

### 3. `.\scripts\test-m3.ps1 -All`（M3 全部 + M2 全部）

| 测试项目 | 结果 | 说明 |
|---|---|---|
| `Xiansi.M3.Tests` | **45 / 45 全绿**（23.48s） | 含 `SemanticReviewerTests` 全部既有测试（20 秒硬截断、提示注入拦截、费用统计等）零回归。 |
| `Xiansi.Common.Tests` | **52 / 52 全绿**（0.81s） | 零回归。 |
| `Xiansi.Core.Tests` | **88 / 88 全绿**（4.23s） | 零回归。 |
| `Xiansi.Shell.Tests` | **19 / 20 通过 / 1 环境失败**（5.09s） | **隔离桌面已知环境失败**：`ShellUiSelfTest.Selftest_creates_tray_and_webview_offscreen_and_exits_zero`（退出码 1）。 |
| `Xiansi.Supervisor.Tests` | **119 / 119 全绿**（102.12s） | 含真实四进程端到端与 8 轮随机强杀风暴，一次全过。 |

---

## 已知问题与下一步

1. **隔离桌面两项已知环境失败**：`PipeChannelTests.Process_inside_mxc_container_cannot_open_either_pipe` 与 `ShellUiSelfTest.Selftest_creates_tray_and_webview_offscreen_and_exits_zero`，需在正常交互式桌面复跑确认。
2. **控制台与 Shell 侧对接待合并后开展**：按简报约束本轮未改动 `ui/` 与 `src/Xiansi.Shell/`；待本分支与并行「M4 Shell 桥接」分支均合入后，Shell 白名单补充 `reviewer.get` / `reviewer.set` 原样转发、总览页直接消费 `status.breakers`（注意 `ui/src/bridge/contract.ts` 中 `BreakerStatus` 字段名目前为 `detail`，对接时将 Guard 的 `reason` 映射为 `detail` 或统一字段名），控制台模型页改为调用 Guard 的 `reviewer.get` / `reviewer.set`。
3. **同用户进程篡改 `reviewer.json`（A3）**：`reviewer.json` 独立于 `guard.json` 的 `config_hash`（避免配置审查模型触发完整性锁定）；防大脑（A1）已全覆盖，防同用户恶意进程（A3）按总方案第 35 条留待 M7 统一加固。
4. **未执行任何 git 写操作**：工作树改动待评审确认后按安排提交与合并。
