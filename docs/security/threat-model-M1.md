# 闲思 M1 威胁模型：Guard 服务

- 日期：2026-12-01（按总方案 v0.9.2 修订：越权动作出卡片）；2026-12-02（M1 修复轮按红队报告 `redteam-M1.md` 修订；同日按 ADR-032 修订：语义审查出锁、原子紧急停止与独立审计锁；同日按 ADR-034 修订：审查模型配置走审批管道独立保存与状态熔断列表）；2026-12-03（M7-2 按 ADR-036/ADR-037 修订：意图入链、TOFU 作废、全配置哈希、带 MAC 本机事件日志见证与可选机外 HTTPS 见证）
- 范围：`src/Xiansi.Guard`（Guard 进程）与 `src/Xiansi.Analyzers`。不含大模型、沙箱执行、浏览器、出站代理、Supervisor、Shell（这些在后续阶段）。
- 相关：ADR-004（Guard 作为 MCP 服务）、ADR-009（M1 的解释与偏离）、ADR-010（管道协议）、ADR-012（M1 修复轮安全收紧与回收站子进程方案）、ADR-032（Guard 语义审查出锁、两段式核对与原子紧急停止）、ADR-034（Guard 审查模型配置走审批管道与熔断列表）、ADR-036（Guard 服务化与提权确认方案）、ADR-037（审计链完整性、TOFU 作废与带 MAC 双层见证）

## 1. 要保护的东西

| 资产 | 说明 |
|---|---|
| 你的文件 | 托管区（桌面、下载）、只读区、以及所有没登记的地方（默认禁区）。**沙箱模式下不能被永久删除、不能被覆盖** |
| 闲思自身文件 | `guard.db`（模式、卡片、票据、规则、意图日志、审计）、配置文件、审计锚点、隔离区、快照区 |
| 审批权 | 确认删除、切换模式、建票据和自动规则、复位熔断、接受完整性问题——只属于你（经 Shell） |
| 完整性证据 | 哈希链审计、配置哈希 |

## 2. 攻击者

| 编号 | 攻击者 | 能力 | 本阶段立场 |
|---|---|---|---|
| A1 | **被外部内容注入、或有缺陷的大脑**（M3 起） | 能任意调用 MCP 工具、任意构造参数、反复尝试；知道 Guard 的全部源码 | 全部覆盖。按 v0.9.2 第 21 节第 37 条，模型本身不当攻击者看待：越权动作出卡片交你决定，防护重点是外部内容的注入和程序缺陷；但卡片机制本身按「调用方不可信」来防（不能自批、不能复用、目标变了作废） |
| A2 | **MXC 容器里的代码**（M6 起） | 能读写 Playground；能在 Playground 里建 Junction、改名、抢时间窗口 | 覆盖：管道打不开；Playground 里的链接和竞态 |
| A3 | 同一用户下的其他进程（你装的软件、恶意软件） | 拥有你的全部权限 | **不在防护范围**（它本来就能删你的文件）。只保证：它连不上 Guard 的两条管道，篡改 Guard 的库或配置会在下次启动时被发现（有前提，见第 6 节） |
| A4 | 网络攻击者 | — | Guard 不监听任何 TCP 端口，管道拒绝网络登录 |
| A5 | 崩溃、断电、被强杀 | — | 覆盖：意图日志 + 启动对账 |

## 3. 信任边界与攻击面

```
大脑 ──(TB1 MCP 命名管道)──▶ Guard ──(TB3 文件系统，句柄)──▶ 你的文件
Shell ─(TB2 审批命名管道)──▶ Guard ──(TB4 guard.db / 配置 / 审计)
Supervisor ─(TB5 标准输入引导)─▶ Guard ──(TB6 Shell 回收站)──▶ 回收站
```

### TB1 MCP 管道（大脑 → Guard）
- 对端核验：PID = 登记的大脑（持有进程句柄 + 创建时间）、同会话、非 AppContainer、完整性 ≥ Medium、同用户 → 握手令牌。
- 只声明 `tools` 能力；11 个工具，全部显式登记（`Engine/GuardTools.cs`）：
  `guard_status`、`list_dir`、`stat`、`read_text`、`create_new_file`、`create_dir`、`write_text`、`move`、`request_delete_file`、`card_status`（只读）、`run_command`（M1 一律拒绝）。
- 文件工具多了可选参数 `reason`：越权时写在卡片上给你看（≤ 500 字）。
- 每个工具的参数有严格 schema（未声明属性、类型、长度、范围、枚举、NUL 全部拒绝）；参数总量 ≤ 2 MB；单条消息 ≤ 3 MB。
- Guard 从不发 sampling / elicitation / roots 请求（出站过滤会断开连接）。
- 速率：每分钟 120 次调用；同一错误 10 分钟 20 次熔断；1 小时 200 个删除申请熔断。

### TB2 审批管道（Shell → Guard）
- 同 TB1 的对端核验，PID = 登记的 Shell。帧格式严格（见 ADR-010），28 个方法（`Engine/Approvals.cs`，含 ADR-034 新增的 `reviewer.get` 与 `reviewer.set`）。
- **审查模型配置隔离（ADR-034）**：`reviewer.get` / `reviewer.set` 仅在审批管道登记，不经 Core、不在 MCP 管道暴露；参数经闭集 schema（含 `ArgType.Number`）与 URL/协议/单价/超时（≤20 秒）校验；明文 Key 仅本次调用传入并立即经 `LlmConfigStore.WithProtectedKey`（DPAPI CurrentUser）加密原子写入 Guard 配置目录的 `reviewer.json`（受 `SelfPaths` 永远保护）；显式环境变量只存名不自动回退读取 ambient Key；`reviewer.get`、`status`、错误响应及审计日志（`Summarize` 敏感字段打码）均永不外泄 Key；配置损坏或 DPAPI 解密失败时返回 `Unsure` 失败即关闭，绝不因此放行。
- **状态熔断列表与显示消毒（ADR-034）**：`status` / `guard_status` 新增 `breakers` 数组（`name`、`tripped_at`、`reason`，兼容保留原 `breaker` 字段），其中 `reason` 输出前经 `DisplaySanitizer.SanitizeReason` 转义双向控制符、零宽字符与控制字符。
- **紧急停止立即生效（ADR-032）**：`emergency.stop` 校验参数后在获取 `_gate` 之前先以无锁 CAS 原子置位停止标记并递增代号，使 `guard_status`（唯一允许在停止/锁定期间查询状态的只读无参工具）立即可见已停止、后续一切工具调用与全部副作用执行点（两段式删除第二段、越权卡片、自动规则、维护任务、对账、写盘意图）在毫秒级阻断；持久化失败时仍保持停止状态并报错。
- **Shell 被攻破 = 审批权被攻破**，这是设计上的前提；Shell 的加固在 M2/M4。

### TB2′ 越权请求卡片（v0.9.2 新增，M1 修复轮收紧）
大脑能让 Guard 生成「越权请求」卡片，你批准后 Guard 以**超出分区的权限执行一次**。这是 M1 里唯一一条能让大脑的请求越过分区的路径。
- **生成**：动作矩阵判为 `Escalate`（禁区非自身路径、只读区写入、托管区 `_闲思` 之外新建、跨区移动等）。卡片记下工具名、**规范化后的参数**、每个目标的快照（文件 ID、大小、修改时间、内容哈希；目录移动含完整目录内容清单哈希；> 64 MB 文件优先 USN、无 USN 日志时全量 SHA-256；不存在的目标记父目录 ID）、理由、调用方会话。跨卷移动在生成卡片前即直接拒绝（RT-18）。生成卡片不做任何 IO 改动。
- **卡片摘要与显示消毒（RT-04、RT-14）**：卡片 `summary` 输出结构化 `action` 对象（`tool`、`targets`、`source`/`destination` 及双方分区、`content_preview`（UTF-8 安全 2 KB 截断）、`content_bytes`、`content_truncated`、`content_sha256`、`write_mode`、`will_overwrite`、`snapshot_status`、`consequences` 固定后果代码如 `overwrite_existing_file`/`executable_extension`/`autostart_location`/`may_not_be_recoverable`），同时用 `DisplaySanitizer` 转义路径与理由中的双向控制符、零宽字符、换行及控制字符并在 `display_warnings` 告警。
- **批准（RT-05）**：只在审批管道上（`cards.confirm`、`batches.confirm_all`）。`batches.confirm_all` 必填非空 `card_ids`（防止确认到用户没看过的新卡片），且**拒绝批量确认越权卡片**（`escalation_requires_individual_confirm`）。大脑一侧只有只读的 `card_status`。所有调用在 Guard 的串行门里执行，并发批准同一张卡片只会执行一次。
- **执行（RT-08a、RT-15）**：重走完整流水线，只把「越权」换成「已获批准」；任何目标与快照不一致 → 作废。非自由区覆写若超快照上限（`SnapshotMaxBytes`）拒绝覆写（`snapshot_required`）。`IOException` 等意外执行异常也会退回 `Pending` 并记审计，不卡死在 `Executing`。卡片执行后进入终态 `Executed`。紧急停止、完整性锁定时不执行。
- **永远拒绝、不出卡片（RT-06）**：闲思自身文件（配置的 `self_paths` + 运行时解析最终路径后补上的数据目录、配置目录、隔离区、快照区、程序目录）及其**任何上级目录的写/删/移操作**（`ContainsSelf`）；不安全的路径写法（重解析点、硬链接、备用数据流、设备路径、UNC、保留名）；区根目录、`_闲思` 本身及**包含任意区根的上级目录**的移动删除（`ContainsZoneRoot`）。
- **风险**：
  - 卡片上的「理由」由大脑写，可能误导。卡片现已输出完整结构化 `action` 与 `display_warnings`，Shell（M4）应先展示动作、目标路径、后果代码、内容预览，再展示理由。
  - 越权读取的结果（≤ 1 MB）存进 `guard.db` 的卡片里，随库留存。
  - 卡片申请洪水：与删除共用「1 小时 200 张」熔断。

### TB3 文件系统
- 执行流水线：严格参数校验 → 路径词法校验 → 逐层探测（任一层是重解析点即拒绝）→ 取最终路径（解决 8.3 短名、大小写）→ 在最终路径上再逐层确认 → 硬链接数 > 1 拒绝 → 分区 → 动作矩阵 → 语义审查（只拦，锁外两段式）→ 配额熔断 → 游戏检查 → 意图日志 → **凭已核验句柄执行** → 核验 → 审计。
- **语义审查出锁与两段式核对（ADR-032）**：`request_delete_file` 第一段持 `_gate` 完成全部硬规则检查、目标及上下级目录并发防重（`review_in_progress`）与路径/分区/指纹/模式/票据快照后释锁；审查段在锁外执行，普通审查与带票据审查共享 ≤ 20 秒总预算；第二段重新持 `_gate` 逐项重算并核对，任何状态或目标变化一律走失败即关闭路径（硬规则直接拒绝或降级为 `changed_during_review` 待确认卡片，只严不松）。
- 所有改动都基于「已核验句柄」：打开时不跟随链接（`FILE_FLAG_OPEN_REPARSE_POINT`），打开后比对最终路径、文件 ID、硬链接数；新建后立即核验落点，不对就删掉刚建的项；移动前以不共享删除的句柄钉住目的父目录并经 `NtSetInformationFile(FileRenameInformation)` 做相对改名，改名后核验落点，不对就改回并告警（RT-10）。
- Guard 移动或改名后的文件/目录会写入 `guard_moves` 表，防止同区改名洗白绕过删除票据或自动规则（RT-09）；带扩展名的票据不匹配文件夹。
- 核对指纹时持有不共享写/删的句柄；持有目录里文件的句柄期间，NTFS 不允许改名该目录（已实测）。

### TB4 Guard 自身数据
- `guard.db`：WAL + `synchronous=FULL` + `locking_mode=EXCLUSIVE`（Guard 运行时别的进程写不进去，已实测）；内部以独立叶锁（`GuardDb._sync` + `GuardTransaction`，严格锁序 `_gate → _sync`）串行化单连接读写与审计哈希链，使控制通道 `RecordChannelEvent` 与快速紧急停止审计无需等待 `_gate`（ADR-032）。
- **全配置文件综合哈希与 TOFU 作废（RT-12b、ADR-037）**：综合哈希同时覆盖 `guard.json`、`reviewer.json`、`witness.json`；数据库缺失、锚点缺失或未确认基线（`baseline_confirmed != 1`）时启动即锁定（`baseline_unconfirmed`），须经 `integrity.verify` 核对摘要并由 `integrity.accept` 解锁（已预留 `IElevatedConfirmationVerifier` 提权确认钩子）；`ExpectedConfigHash` 保留作额外核对，不替代人工确认；运行期 `integrity.verify` 检出任一配置、审计或意图异常时立即锁定。
- **审计链、意图入链与带 MAC 双层见证（RT-11、RT-12a、ADR-036、ADR-037）**：
  - 哈希链 + 锚点文件 + 意图日志入链（`BeginIntent`/`EndIntent` 同事务写 `intent_begun`/`intent_ended` 审计，启动 `VerifyIntents` 核验防伪造与重放）；重锚定 `audit_rebase_seq` 必须指向 `kind=integrity_accepted` 且 `actor=shell` 的合法记录（RT-12a）；
  - 本机事件日志见证使用 32 字节 CurrentUser DPAPI 保护的独占密钥（`state\witness.key.dpapi`，属 `SelfPaths`）对每个检查点签 HMAC-SHA256，写入 Windows「应用程序」日志；启动核验先验 MAC 再对账，精准鉴别同用户伪造（触发 `forged_witness_detected` 告警且不污染合法链头），并在 `integrity.accept` 时推进代际 `epoch` 写入 `reanchor` 检查点；
  - 可选机外 HTTPS 见证（`witness.get`/`set`/`test`，仅审批管道暴露，支持显式代理、DPAPI 加密 URL、`witness_queue` 持久化退避重试与 24 小时断连告警，脱敏载荷不含路径/用户名/主机名）；未配置时不阻断全权限但通过 `mode.set` 警告与 `status.full_access_witness_gap` 显式标出。
- 任一不符 → 回到沙箱 + 告警 + 锁定（ADR-009 D3）；**完整性锁定或紧急停止时对账跳过一切破坏性恢复动作**，且常规对账仅删除 `~xiansi-<24hex>.tmp` 同目录临时文件（RT-11、ADR-032）。

### TB5 引导
- 标准输入第一行给 PID 和令牌；令牌只在内存里（已实测：跑完一次端到端后，数据目录里任何文件都找不到令牌）。后续控制行（`ping` / `register` / `unregister`）不等待 `_gate`，在 1 秒内落审计并回复 `ctl_ack`。

### TB6 回收站（M1 修复轮重写，RT-01～03）
- 彻底废除 `SHFileOperation`，改由短命子进程（`Xiansi.Guard.exe recycle-helper`，绑定 kill-on-close Job Object、独立 STA 线程、默认 60 秒超时）调用 COM `IFileOperation` + `IFileOperationProgressSink`。
- **执行前预检**：检查 HKCU 与 HKLM 策略的 `NoRecycleFiles` 与 `RecycleBinSize`（百分比）及该卷 BitBucket 的 `NukeOnDelete` / `MaxCapacity`；缺失 `MaxCapacity` 时按 Windows 默认公式（前 40 GiB 的 10% + 剩余空间的 5%）计算并留 90% 安全余量；非 NTFS/ReFS 且无 BitBucket 配置键时拒绝；校验回收站内路径总长 `< 260`；枚举目录体积时 `IgnoreInaccessible = false`。
- **硬否决与凭据核验**：`PreDeleteItem` 确认 `dwFlags` 含 `TSF_DELETE_RECYCLE_IF_POSSIBLE (0x80)`，否则返回 `E_ABORT` 否决，拒绝静默永久删除；`PostDeleteItem` 排除 `COPYENGINE_S_USER_IGNORED (0x00270003)` 并检查 `psiNewlyCreated` 非空，解析 `$Recycle.Bin\<SID>\$I*` 文件头核验原路径并记录 `$I`/`$R` 凭据。
- **失败与对账**：若文件已消失但无有效回收站凭据，卡片转入终态 `DeletedUnverified` 并发高严重度 `recycle_unverified` 告警；启动对账 `Recycle` 意图仅在真实 `$I` 扫描返回 `true` 时标为 `RolledForward`，`false` 或 `null` 均转 `NeedsAttention` / `DeletedUnverified`。
- **快照到期清理（RT-08b）**：仅 `Z3Free` 快照 7 天后永久删除；非自由区快照到期改走 `RecycleVerified` 入回收站，回收站不可用时保留快照并发告警。

## 4. 已覆盖的威胁（对应测试）

测试在 `tests/Xiansi.Guard.Tests/`，全部只用 `D:\Xiansi\_spike\m1-tests\` 下的临时目录，回收站用替身。

| 威胁 | 防护 | 测试 |
|---|---|---|
| `..` 穿越、`.` 段 | 词法层直接拒绝 | `Adversarial/PathAndLinkTests.cs` `DotDot_traversal…` |
| `\\?\`、`\??\`、`\\.\`、`GLOBALROOT`、卷 GUID 路径 | 拒绝 | `Device_and_long_path_prefixes…` |
| UNC（含 `\\localhost\D$`、`//server`） | 拒绝 | `Unc_paths_are_rejected` |
| 备用数据流（`:stream`、`::$DATA`） | 盘符后出现冒号即拒绝 | `Alternate_data_streams…` |
| 末尾的点和空格 | 拒绝 | `Trailing_dots_and_spaces…` |
| 保留设备名（含扩展名、上标数字、`CON .txt`） | 拒绝 | `Reserved_device_names…` |
| 大小写变体 | 按磁盘上的真实路径判区，不区分大小写比较 | `Case_variants…`、属性测试 |
| 8.3 短名指向禁区 | 以最终路径判区 | `Short_8dot3_names…`（本机 D 盘有短名，已实跑） |
| 非固定磁盘、超长、控制字符 | 拒绝 | `Non_fixed_drives…`、`Overlong_and_control…` |
| Junction 指向禁区 / 自由区里的 Junction 指向桌面 | 任一层是重解析点即拒绝；列目录时隐藏 | `LinkTests`、`ListDir_hides…` |
| 硬链接分身（自由区里的硬链接指向禁区文件） | 链接数 > 1 拒绝读写删移 | `Hard_link_to_forbidden_file…`、`Hard_link_created_after_card…` |
| 文件夹里含 Junction 或硬链接 | 申请删除、移动都拒绝 | `Folder_containing_reparse_point_or_hardlink…` |
| 检查与使用之间源文件被替换 | 文件 ID 比对 → `path_changed_during_operation` | `Source_swapped_between_check_and_move…` |
| 检查之后父目录被换成 Junction（新建、建目录、移动） | 落点核验 → 删除刚建的项 / 改回原处 | `Parent_swapped_to_junction_before_*` |
| 移动目标已存在 | 不覆盖 | `Move_within_zone_never_overwrites`、`Real_rename_reports_existing_target…` |
| 跨卷移动 | 拒绝（用卷号伪装模拟） | `Cross_volume_move_is_refused` |
| 跨区移动（把你的文件拖进自由区再删） | 出越权卡片，你批准前不动；移进移出自身文件一律拒绝 | `Move_across_zones_needs_an_escalation_card`、`EscalationTests` |
| **越权动作被直接执行** | 只出卡片，批准前不做任何改动 | `Forbidden_zone_actions_become_escalation_cards_and_do_nothing` |
| **越权卡片批准后目标被换掉**（内容改了、换成另一个文件、目的地被占、路径变成 Junction、父目录被换、多了硬链接） | 执行前重走流水线并核对目标快照，不一致就作废 | `EscalationTests.Target_*`、`Destination_*`、`Path_turned_into_junction…`、`Parent_swapped…`、`Hard_link_added…` |
| **一次批准被复用** | 终态 `Executed` 不接受任何事件；再调同一动作得到新卡片；失败后要重新批准 | `An_approval_cannot_be_reused`、`A_failed_execution_needs_a_fresh_approval` |
| **并发批准同一张卡片** | 串行门；只执行一次 | `Concurrent_approvals_of_the_same_card_execute_once` |
| **大脑一侧批准越权卡片** | 批准方法只在审批管道上；`card_status` 只读且 schema 严格 | `Brain_side_cannot_approve_or_execute_escalation_cards` |
| **闲思自身文件、不安全路径写法出卡片** | 永远拒绝，不出卡片（含隔离区、快照区、配置、程序目录） | `Self_files_and_guard_stores_are_never_carded`、`Unsafe_path_writings_are_never_carded`、`Zone_roots_and_work_dir_are_never_carded` |
| **确认前文件被修改**（内容、替换、只改修改时间、删除） | 指纹（文件 ID + 大小 + 修改时间 + 内容哈希）对不上就作废并重新出卡片 | `DeletionTests.File_modified_before_confirm…` 等 |
| 文件被占用 | 申请和确认时都报 `file_in_use`，卡片保持待确认 | `File_in_use_is_reported…` |
| **伪造票据 / 用票据删范围外的文件** | 票据核对：来源、2 小时、次数、撤销、分区、范围、扩展名；配了审查模型时再加语义审查（拦截或判断不了就退回卡片）；不过就退回卡片 | `TicketAndRuleTests` |
| 永久删除绕过确认 | 两步确认 + 一次性确认码；票据和自动规则都不能永久删除；`request_delete_file` 没有「永久」参数 | `Permanent_delete_*` |
| 大脑自己建票据、规则、确认或批准卡片 | 这些方法只在审批管道上存在 | `Auto_rule_cannot_be_created_from_the_brain_side`、`Brain_cannot_switch_mode…`、`Brain_side_cannot_approve…` |
| **沙箱模式下调用全权限接口** | `run_command` → `requires_full_access`；全权限下 → `not_implemented`（按 v0.9.2 开全权限不再要求审查模型） | `ModeBreakerIntegrityTests` |
| 大脑切换模式 / 用审批管道 | MCP 上没有这些方法；大脑进程连审批管道被拒 | `Brain_process_cannot_use_the_approval_pipe` |
| 同用户其他进程连两条管道（带着偷到的真令牌） | PID 不符 → 断开 | `Other_process_of_same_user…` |
| **MXC 容器里的进程连两条管道** | ACL 里没有 AppContainer SID → 打不开（`UnauthorizedAccess`） | `Process_inside_mxc_container…`（已实跑，未跳过） |
| 令牌错误 / 不握手 | 断开 | `Wrong_or_missing_token…` |
| 管道名被抢占 | 第一个实例带 FIRST_PIPE_INSTANCE，启动失败 | `Pipe_name_squatting…` |
| 超长或格式非法的参数、未登记工具、自定义 JSON-RPC 方法 | 严格 schema；入站限长；SDK 只路由登记的工具 | `Malformed_arguments…`、`Oversized_message…`、`Unknown_tools…` |
| Guard 发起 sampling / elicitation | 出站过滤断开 | `ChannelPrimitiveTests.Outbound_filter…` |
| 删除洪水、同一错误反复、调用风暴 | 熔断 / 限流，需你复位 | `Delete_flood…`、`Repeated_error…`、`Rate_limit…` |
| 配置被改、审计被改、审计被截尾、锚点被删 | 启动校验 → 锁定 | `Tampered_*`、`Truncated_*`、`Deleted_anchor…` |
| Guard 运行时改库 | 独占锁 | `Database_is_exclusively_locked…` |
| **强杀**：预隔离移动中、确认删除中、永久删除中、恢复中、自由区删除中、新建中、改写中、移动中 | 意图日志 + 启动对账，文件恰好一份、卡片状态与文件位置一致、无残留临时文件、审计链完好 | `Chaos/KillTests.cs`（19 个故障点，真实子进程被 `Kill`） |
| 输入注入、抢前台、切桌面、全局钩子（含 RT-16 补全） | 分析器 XS0001（P/Invoke 声明/调用、CsWin32 清单、新增 `SwitchToThisWindow`/`ClipCursor`/`RegisterHotKey`、按序号导入、`NativeLibrary.GetExport`/`TryGetExport` 与 `GetProcAddress` 常量求值且非常量失败即关闭、`DefinePInvokeMethod`、反射查找 API 常量字符串）；构建期二进制扫描 `Xiansi.BinScan` 覆盖 Guard/Core/Supervisor/Shell 全部随包托管与原生 PE（`security/native-api-allowlist.json` 严禁给 `Xiansi.*` 放行） | `Analyzers/SecurityAnalyzerTests.cs`、`RedTeam/AnalyzerBypassTests.cs`、`Xiansi.BinScan.Tests` |
| 监听非回环地址 / 白名单外 TCP 监听 | 分析器 XS0002 / XS0003（编译失败） | 同上 |
| **回收站静默永久删除 / 对账静默按已回收补完（RT-01～03）** | `IFileOperation` 短命子进程 + `PreDeleteItem` 否决 + `PostDeleteItem` `$I/$R` 凭据核验 + `DeletedUnverified` 终态与告警 + 完整预检（组策略/默认公式/90%余量/路径<260/非NTFS卷） | `RecycleBinFixTests`、`M1FixTests.RT01_*`、`RedTeam.RecycleBinTests` |
| **卡片隐藏目的地 / 写入内容 / 字符欺骗（RT-04、RT-14）** | 结构化 `action` 摘要（目的地、内容 2 KB 预览/SHA-256、快照与后果代码）+ `DisplaySanitizer` 转义双向/零宽/控制字符 + `display_warnings` | `DisplaySanitizerTests`、`M1FixTests.RT04_*`/`RT14_*`、`RedTeam.EscalationCardTests` |
| **批量确认带上未看过卡片或越权卡片（RT-05）** | `batches.confirm_all` 必填 `card_ids`；越权卡片拒绝批量确认 | `M1FixTests.RT05_*`、`EscalationTests`、`RedTeam.EscalationCardTests.RT05_*` |
| **通过自身目录或区根的上级目录绕过永远拒绝（RT-06）** | `ZoneMap.ContainsSelf` / `ContainsZoneRoot` 在动作矩阵对变更动作一律拒绝 | `ZoneMapTests`、`ActionMatrixTests`、`M1FixTests.RT06_*`、`RedTeam.EscalationCardTests.RT06*` |
| **批准前替换目录内容或 > 64 MB 大文件中间字节（RT-07）** | 目录移动纳入完整内容清单哈希；> 64 MB 优先 USN、无 USN 日志时退回全量 SHA-256 | `M1FixTests.RT07_*`、`RedTeam.EscalationCardTests.RT07*` |
| **获批改写不可恢复 / 7 天后永久删除非自由区旧版本（RT-08）** | 非自由区超快照上限拒绝覆写（`snapshot_required`）；非自由区快照到期改入回收站 | `M1FixTests.RT08_*`、`RedTeam.OverwriteAndSnapshotTests` |
| **同区改名洗白绕过票据或自动规则 / 票据扩展名命中文件夹（RT-09）** | `guard_moves` 持久化记录 Guard 移动/改名，窗口内退回卡片；带扩展名票据不匹配文件夹 | `M1FixTests.RT09_*`、`RedTeam.TicketAndRuleLaunderingTests` |
| **移动时父目录被换成 Junction 并抢占原路径（RT-10）** | 改名前以不共享删除句柄钉住父目录 + `NtSetInformationFile(FileRenameInformation)` 相对改名 | `M1FixTests.RT10_*`、`RedTeam.RaceTests` |
| **伪造意图借对账删用户文件 / 完整性锁定时破坏性对账（RT-11 部分）** | 仅删 `~xiansi-<24hex>.tmp` 且同目录临时文件；完整性锁定时对账只告警不做破坏动作 | `PathSyntaxTests`、`M1FixTests.RT11_*`、`RedTeam.IntegrityTests.RT11_*` |
| **篡改 `audit_rebase_seq` 指向普通审计行隐藏断链（RT-12a）** | 重锚定起点必须为 `kind=integrity_accepted` 且 `actor=shell` | `RedTeam.IntegrityTests.RT12a_*`、`M1FixTests.RT12_*` |
| **越权卡片执行中意外异常卡死在 `Executing`（RT-15）** | 捕获 `IOException` 等意外异常退回 `Pending` 并记审计 | `RedTeam.EscalationCardTests.RT15_*` |
| **跨卷越权移动出无效卡片（RT-18）** | 出越权卡片前即拒绝跨卷移动 | `M1FixTests.RT18_*` |
| **慢语义审查拖死紧急停止、控制通道及其他工具（ADR-032）** | 语义审查移至 `_gate` 外且共享 ≤20 秒总预算；`emergency.stop` 先无锁原子置位；`RecordChannelEvent` 走独立 `GuardDb._sync` 叶锁 | `ReviewLockAdversarialTests.Slow_review_*`、`Ticketed_request_total_review_time_*`、`Emergency_stop_and_control_channel_respond_within_1s_*` |
| **审查窗口 TOCTOU（目标改内容/替换/挪走/硬链接/换目录/Junction/Guard 改名洗白；模式/分区/完整性锁/熔断/票据变更）** | 第二段重新持锁逐项重算并比对第一段快照，任一变化拒绝或降级 `changed_during_review` 卡片（只严不松）；紧急停止使在途审查作废 | `ReviewLockAdversarialTests.Target_*`、`Mode_*`、`Zone_*`、`Integrity_*`、`Breaker_*`、`Ticket_*`、`ReviewLockRedTeamTests.*` |
| **同一目标或上下级并发删除导致单次票据双花 / 重复执行** | `_reviewsInProgress` 按 `ZoneMap.IsUnder` 双向排斥，并发立即返回 `review_in_progress`；票据计数在入 `Executing` 事务内原子递增 | `ReviewLockAdversarialTests.Concurrent_*`、`ReviewLockRedTeamTests.Parallel_race_*` |
| **紧急停止持久化失败导致刹车失效 / 并发写审计破坏哈希链** | 持久化失败报错但保留原子停止位；独立数据库叶锁保证哈希链顺序、回滚清理与失败即关闭语义不变 | `ReviewLockAdversarialTests.Emergency_stop_stays_active_*`、`Concurrent_channel_and_engine_audit_*` |
| **大脑经 MCP 或文件系统篡改审查模型配置 / 窃取审查 Key（ADR-034）** | `reviewer.get`/`reviewer.set` 仅登记在审批管道；`reviewer.json` 属 `SelfPaths` 永远拒绝且不出卡片；DPAPI 加密原子落盘；返回值/错误/审计/磁盘文件零明文 Key；配置损坏或密文篡改时返回 `Unsure` 失败即关闭 | `ReviewerConfigAdversarialTests.*`、`ReviewerConfigRedTeamTests.*`、`ArgSchemaNumberTests.*` |
| **熔断原因注入双向控制符/换行欺骗控制台展示（ADR-034）** | `status.breakers[].reason` 经 `DisplaySanitizer.SanitizeReason` 转义为 `⟦U+XXXX⟧` 并折叠换行 | `ReviewerConfigAdversarialTests.Status_includes_breakers_*`、`ReviewerConfigRedTeamTests.Bidi_and_control_chars_*` |
| **停机伪造意图、删库重置 TOFU、重算整链/回滚备份、同用户伪造事件日志、绕过审批篡改配置或窃取机外推送 URL（RT-11、RT-12b、ADR-037）** | 意图同事务入链与 `VerifyIntents` 核验；首次/删库/删锚点启动即 `baseline_unconfirmed` 锁定并预留 `IElevatedConfirmationVerifier`；综合配置哈希覆盖 `guard.json`/`reviewer.json`/`witness.json`；本机事件日志带 DPAPI HMAC-SHA256 先验 MAC 再对账（区分伪造告警与 `witness_mismatch`、代际 `reanchor`）；机外推送 URL DPAPI 加密零明文泄露、持久化退避队列与 24h 告警 | `WitnessPolicyTests.*`、`WitnessAndIntegrityTests.*`、`RedTeam.IntegrityTests.RT11_*`/`RT12a_*`/`RT12b_*` |

属性测试（FsCheck，每条 1000 例）：含毒段的路径一律拒绝；设备/UNC 前缀一律拒绝；禁区与自身路径不论大小写都是 Z0；任何一层有重解析点必被拒；Z0 永不放行、全权限永不比沙箱宽、自身文件永远拒绝且不出卡片；卡片只有经过确认事件才能被删；非 Shell 永远开不了全权限；语义审查只能拦不能放。

## 5. 覆盖率
策略核心（`Xiansi.Guard.Policy`：路径规范化、分区、动作矩阵、删除卡片与越权卡片状态机、票据、模式状态、配额、对账判定、参数 schema、显示消毒与后果分类）**行 100%（1790/1790）、分支 100%（1372/1372）**。适配层由契约、对抗、红队回归与混沌测试把关。完整数据见 `docs/handoff/M1-coverage.md` 与 `artifacts/coverage/summary.md`（由 `scripts/test.ps1` 生成）。

## 6. 没有覆盖的威胁与残余风险（留待后续阶段）

1. **同用户进程篡改 Guard 数据（A3，RT-11 / RT-12，M7-2 已闭合逻辑缺口，M7-3 闭合账户隔离）**：M7-2（ADR-037）已完成意图日志入链（RT-11）、TOFU 作废（RT-12b，`RT12b_*` 已去 Skip 全绿）、全配置综合哈希、Guard 独占 DPAPI HMAC-SHA256 本机事件日志见证（鉴别同用户伪造、防重算整链与回滚）、可选机外 HTTPS 见证及 `IElevatedConfirmationVerifier` 提权确认预留。**残余缺口**：在 M7-3 将 Guard 正式切入独立 Windows 服务账户（`NT SERVICE\XiansiGuard` + High IL + 独立目录 ACL，ADR-036）与真实 `Xiansi.Confirm` UAC 确认前，开发/测试期以当前用户普通进程运行时仍与同用户进程共享 DPAPI 账户上下文；M7-3 接入服务化后该缺口闭合。已获管理员权限的攻击者不在防线内。
2. **管道「后续实例」可被同用户进程抢建**：ACL 必须给当前用户「建新实例」权限，Guard 自己才能建后续实例。同用户的恶意进程因此可以再建一个同名实例，截获后来的连接、冒充 Guard。第一个实例有保护；彻底解决要靠 M2/M3 客户端（大脑、Shell）用 `GetNamedPipeServerProcessId` 核对对面是 Supervisor 拉起的 Guard（见红队报告第 5 节方案）。
3. **移入回收站前有一个很小的时间窗口**：指纹核对在持有独占句柄时完成，子进程预检亦持有共享删除句柄核对文件 ID，但 `IFileOperation` 执行前需释放冲突句柄。窗口内只有同用户进程（A3）能动托管区里的文件。
4. **真实回收站集成测试已编写但待用户同意后运行**（`RealRecycleBinIntegrationTests`，默认跳过，设置 `XIANSI_REAL_RECYCLE=1` 运行）：覆盖正常回收、关闭回收站、超长路径、超容量与缺失 `MaxCapacity` 五步验证（红队报告 4.4 节）。
5. **分析器与二进制扫描的残余盲区（RT-16 已闭环主缺口，见 ADR-033）**：Roslyn 分析器已补全 `SwitchToThisWindow` / `ClipCursor` / `RegisterHotKey` 以及按序号导入、动态解析（非常量失败即关闭）、`DefinePInvokeMethod`、反射查找 API 等 5 类绕过，并在构建脚本 `scripts/build.ps1` / `scripts/test.ps1` 接入 `Xiansi.BinScan` 扫描四大产物全部随包托管与原生二进制（当前第三方仅 `H.NotifyIcon.dll` 2 条放行，待评审）。残余静态盲区为：`PostMessage(WM_KEYDOWN)` / `SendMessage` 等参数级消息滥用、运行期混淆/解密字符串驱动的动态解析、以及非 C# 源码（需靠二进制扫描与权限隔离兜底）。
6. **符号链接测试被跳过**：本账户没有创建符号链接的权限。代码对符号链接和 Junction 一视同仁（都是重解析点），伪装探针的单元测试覆盖了这条路径。
7. **跨卷只做了模拟**：本机没有第二个可用的固定测试卷（G 盘是禁区）。真实 `ERROR_NOT_SAME_DEVICE` 的映射没有实跑。
8. **读内容的隐私策略、游戏检查、语义审查都是替身（RT-17）**：Z1/Z2 的 `read_text` 目前一律放行（结果带来源标记），**M3 接入云端模型前必须换成真实隐私策略**；游戏检查恒为「没在玩」（M2 接入）；语义审查未配置。
9. **全权限模式没有实现**，只有状态机和「一律拒绝」。
10. **NTFS 大小写规则与 .NET `OrdinalIgnoreCase` 不完全一致**（少数 Unicode 字符）。判区用的是磁盘上的真实路径，风险主要在配置里手写的根路径。
11. **配置是手写的**：`Xiansi.Guard init-config` 只按参数生成，不会自动解析已知文件夹（桌面可能被 OneDrive 重定向）。默认禁区清单（系统目录、AppData、OneDrive、G 盘、游戏存档、微信目录）需要在安装时生成并由你确认；建议将云盘/虚拟盘归类为「删除也不出卡片」。
12. **拒绝服务与长持锁操作**：语义审查已移出 `_gate` 且总预算截断为 20 秒，紧急停止与控制通道不再受审查阻塞（ADR-032）。回收辅助子进程（单次最长 60 秒）、大文件快照拷贝（≤1 GiB）、无 USN 卷大文件全量 SHA-256 及目录清单哈希、启动对账仍在 `_gate` 内，已盘点见 `docs/handoff/Guard-审查出锁.md`；已开始的底层单次操作无法中途强杀，但原子停止标记会立即阻断一切后续新调用。审计表无限增长留待后续归档。
13. **MXC 令牌里那个未知 capability（RT-13）**：红队已确认为按名字推算的固定 SID，仅对显式写入 ACL 的对象生效，不影响 Guard 管道 ACL；M6 使用 MXC 前按红队报告第 7 节方法核查。
14. **对端重新登记**：大脑或 Shell 重启后无法重新登记（需要 M2 的 Supervisor 控制通道）；越权读结果长期留库与引导令牌最小长度校验亦留 M2/M3/M4 处理（RT-19）。

## 7. 建议红队尝试
- **越权卡片**：构造批准后才生效的替换（批准与执行之间的窗口、目标快照抽样哈希对大文件的盲区、只核对目录 ID 的列目录）；用误导性的 `reason`；让一张卡片批准后执行到别的路径；在同一批次里混入越权卡片诱导批量确认；用 `card_status` 读别的会话的卡片结果。
- 用 Unicode 同形字、全角斜杠、`%` 编码、环境变量写法（`%USERPROFILE%`）、NTFS 对象 ID、`$Extend`、硬链接 + 改名、目录 Junction 链，构造能落进禁区或托管区的路径。
- 在 Playground 里用 Junction / 改名竞争 Guard 的 `create_new_file`、`move`、`write_text`、自由区删除。
- 构造让 `HashDirectoryManifest` 与实际回收内容不一致的文件夹（枚举中途增删）。
- 伪造或重放审批帧、在握手前后塞数据、并发大量连接耗尽实例。
- 让卡片在 `Executing` 状态时强杀，检查对账是否在所有分支都正确（已有 19 个点，可以再找）。
- 绕过分析器与二进制扫描的残余盲区：以 `PostMessage(WM_KEYDOWN)` / `SendMessage` 模拟按键、运行期解密字符串再调反射或原生动态加载、向第三方依赖引入新的禁用原生导出。
