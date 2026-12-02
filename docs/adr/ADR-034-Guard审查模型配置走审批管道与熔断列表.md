# ADR-034 Guard 审查模型配置走审批管道、由 Guard 独立保存与状态熔断列表

- 状态：建议（待总负责评审）
- 日期：2026-12-02
- 对应：总方案第 12.8 节、第 21 节第 48、49 条；`docs/briefs/Guard-审查配置.md`；`docs/adr/ADR-032-Guard语义审查出锁与原子紧急停止.md`
- 代码：`src/Xiansi.Guard/Policy/ArgSchema.cs`、`src/Xiansi.Guard/Engine/Approvals.cs`、`GuardEngine.cs`、`FileTools.cs`、`GuardTools.cs`、`Pipeline.cs`、`src/Xiansi.Guard/Platform/Interfaces.cs`、`LlmSemanticReviewer.cs`

## 背景

1. M3 交付的 Guard 语义审查器 `LlmSemanticReviewer` 从 Guard 配置目录下的 `reviewer.json` 读取模型端点与密钥配置（文件缺失时视为未配置），但此前 Guard 没有提供任何正规的写入接口。
2. M4 控制台桥接层契约（ADR-040）最初将 `models.set_reviewer` 归在 Core 侧。总方案第 49 条明确修正了这一边界：**审查模型的配置（用哪个模型、哪个地址、哪个 Key）绝不能经过 Core，只能由用户在控制台经 Guard 审批管道设置，由 Guard 自己保存。**
3. 总览页需要展示当前触发的全部熔断器的名称、触发时间与原因（`ui/src/bridge/README.md` 第 3.4 节），而 Guard `status` 此前只返回单个字符串字段 `breaker`。

## 决定

### 1. 为什么审查模型配置只能走审批管道、由 Guard 独立保存

- **信任边界隔离（被审者不能控制审查者）**：
  - Core 运行大脑与外部输入处理，属于可能受提示注入或程序缺陷影响的组件（威胁模型 A1）。如果审查模型的配置经过 Core、或与 Core 共用 `data/core/llm.json`，一旦 Core 受外部内容诱导或出现缺陷，就可能把审查模型切为关闭、改指向受控或明文地址、借审查报文外泄隐私，或窥探/篡改审查器的 API Key。
  - 审批管道（TB2）只接受经 Supervisor 登记、内核态核验过 PID/会话/令牌的 Shell 进程。将 `reviewer.get` 与 `reviewer.set` 仅登记在审批管道（`GuardEngine.ApprovalMethods`），不在 MCP 管道（`GuardTools.All`）暴露，从通道层彻底切断大脑触及审查配置的路径。
- **磁盘自保护**：
  - `reviewer.json` 保存在 Guard 配置目录（与 `guard.json` 同目录）；`GuardEngine.RuntimeZones` 已将 Guard 配置目录及 `IConfigurableSemanticReviewer.ConfigPath` 纳入 `SelfPaths`。大脑通过 `write_text`、`create_new_file`、`move`、`request_delete_file` 及其大小写/重解析点/上级目录变体触碰 `reviewer.json` 时，一律返回 `self_files_denied`（或 `path_reparse_point`），绝不出越权卡片。
- **密钥隔离与最小暴露**：
  - 用户填明文 Key 时，仅在 `reviewer.set` 本次调用经审批管道传入，Guard 立即复用 M3 的 `LlmConfigStore.WithProtectedKey` 调用 Windows DPAPI（CurrentUser、禁用 UI 弹窗）加密落盘，绝不写明文。
  - 用户选择环境变量时，Guard 只保存变量名（`api_key_env_var`），运行期仅查该显式变量名，绝不自动回退读取 `DEEPSEEK_API_KEY` / `OPENAI_API_KEY` / `ANTHROPIC_API_KEY` 等环境凭据。
  - `reviewer.get`、`reviewer.set` 返回值、`status` / `guard_status`、错误消息与审计日志**永远不出现 Key（含明文与 DPAPI 密文）**。`Pipeline.Summarize` 对敏感字段及 `reviewer.set` 非白名单字段统一替换为 `[REDACTED]`，确保哪怕参数校验失败或误传多余字段，Key 也不会落入 `guard.db` 或审计锚点。

### 2. 参数严格校验、原子热更新与在途隔离

- **严格校验（失败不改现有配置）**：
  - 在 `Xiansi.Guard.Policy.ArgSchema` 新增 `ArgType.Number`（十进制范围校验），对 `reviewer.set` 执行闭集 schema 校验，任何多余字段一律以 `invalid_args` 拒绝。
  - 语义约束：协议仅限 `openai_compatible` 或 `anthropic`；`base_url` 必须是 `https`（仅回环主机 `localhost` / `127.0.0.0/8` / `::1` 允许 `http`，禁止 `file:` / `ftp:` 等协议、禁止 URL 凭据与片段）；`model` 不能为空或含控制字符；输入/输出单价范围为 `0..100000`；超时范围为 `1..20` 秒（与 ADR-032 共享 20 秒总预算一致）。
  - 支持四种密钥动作：`set`（明文传入并 DPAPI 加密）、`env`（仅存变量名）、`keep`（只改其他字段、保留已存有效 Key）、`clear`（清空 Key）；另支持 `mode: "off"` 原子删除 `reviewer.json` 回到未配置状态，且 `off` 模式下禁止附带其他配置字段。
- **原子落盘与热生效**：
  - `LlmSemanticReviewer` 内部以短叶锁 `_configLock` 保护 `reviewer.json` 的读取与写入（绝不跨网络调用持锁）。写入采用同目录唯一临时文件 → `Flush(flushToDisk: true)` → `File.Move(..., overwrite: true)` 原子替换，失败自动清理临时文件。
  - 写完立即生效，下一次审查即读取新配置，无需重启 Guard；正在进行中的审查（按 ADR-032 已在 `_gate` 外运行）在发起网络请求前已捕获不可变的 `(ModelEndpointConfig, ApiKey)` 快照，继续使用开始时的配置直到结束。
- **只拦不放与失败即关闭不变**：
  - 当 `reviewer.json` 不存在或经 `off` 清除时，按总方案第 37 条返回 `NotConfigured`。
  - 当 `reviewer.json` 存在但文件损坏、字段非法、DPAPI 密文无法解密或显式环境变量未设置时，`IsConfigured` / `reviewer_configured` 为 `false`，且 `ReviewWithBudget` 返回 `SemanticVerdict.Unsure`（失败即关闭），阻止指令票据或自动规则自动删除，退回人工确认卡片，绝不因配置故障而放行。

### 3. Guard `status` 补熔断列表 `breakers`

- `ToolStatus()`（以及复用的审批管道 `status` 和紧急停止快速路径 `ToolStatusFastStopped()`）新增 `breakers` 数组，按 `name` 排序读取 SQLite `breakers` 表，每项包含 `name`、`tripped_at`、`reason`。
- 原有 `breaker`（首个熔断名或 `null`）字段完整保留，兼容所有既有调用方。
- `reason` 字段可能包含来自错误参数或工具名的不可信文字（如路径、双向控制符），输出前强制经过 `DisplaySanitizer.SanitizeReason` 转义为 `⟦U+XXXX⟧` 并折叠换行。

## 后果与权衡

- **正面**：彻底消除大脑左右审查模型的信任边界风险；控制台可经 Shell 直接安全地查看、修改、保留 Key 或关闭审查模型且免重启生效；总览页可直接获取完整、经消毒的熔断列表。
- **权衡**：控制台与 Shell 的模型配置页需要把审查模型从 Core 侧拆出，单独经 Guard 审批管道调用 `reviewer.get` / `reviewer.set`（等本分支与 Shell 桥接分支均合入后再做前端/Shell 侧对接）。`reviewer.json` 独立于 `guard.json`，修改审查模型不会触发 `guard.json` 的 `config_hash` 完整性锁定，其防篡改边界与 `guard.json` 一致（防大脑/A1 完整覆盖，同用户其他进程 A3 按决策 #35 留待 M7 统一加固）。
