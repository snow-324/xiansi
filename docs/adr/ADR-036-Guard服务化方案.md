# ADR-036 Guard Windows 服务化与提权确认方案

- 状态：已采纳
- 日期：2026-12-03
- 关联：总方案第 12.10 节、第 21 节第 55、56 条；调研 `docs/research/07-Guard服务化调研.md`；实测工具 `spikes/09-guard-service/` 与结果 `D:\Xiansi\_spike\m7-0\results\`

---

## 一、背景与动机

全权限模式下，大脑执行的命令（攻击者 A3）以用户账户运行。当 Guard 也以同一用户账户运行时，A3 与 Guard 处于同一安全主体，存在难以彻底闭合的本机防篡改缺口：篡改 `guard.db` / `guard.json` / `reviewer.json`、强杀或调试 Guard 进程、重放或伪造本机事件日志、劫持同用户命名管道或替换程序目录中的可执行文件。

按总方案第 55、56 条拍板决定，将 Guard 安装为独立 Windows 服务（虚拟账户 `NT SERVICE\XiansiGuard`），将闲思全套可执行文件部署至 `C:\Program Files\Xiansi\`，并对「打开/延长全权限、修改安全配置、解除完整性锁定」三类高危操作采用「UAC 安全桌面 + 高完整性确认窗口」完成人机鉴权。

本 ADR 基于 M7-0 在目标主力机（Windows 11 Build 26200）完成的 `S1`–`S11` 完整实测（含重启服务与重启整台电脑）定稿服务化架构与工程边界。

---

## 二、M7-0 实测关键证据摘要（2026-12-03）

| 实测项 | 关键实测结果 | 架构结论 |
|---|---|---|
| **S1** UAC 基线 | 本机当时为 `EnableLUA=1, ConsentPromptBehaviorAdmin=5, PromptOnSecureDesktop=0`（未达最高档） | 安装器与 Guard 启动自检**只读核查**，不达标时在控制台显式告警并引导用户手动将 UAC 调至最高档（`2`/`1`），绝不擅改注册表 |
| **S2** 服务身份 | `NT SERVICE\XiansiGuardSpike`（确定性 SID `S-1-5-80-...`），**Session 0**，**High IL (`0x3000`)**，特权严格裁剪为 2 项：`SeChangeNotifyPrivilege`、`SeImpersonatePrivilege`；Profile 独立位于 `C:\Windows\ServiceProfiles\...` | 虚拟账户无需管理密码、自带高完整性与隔离用户目录，且可用 `sc privs` 最小化裁剪 |
| **S3** DPAPI 跨重启 | CurrentUser 范围 `CryptProtectData`（无 `LOCAL_MACHINE`）跨首次安装、重启服务、**重启整台电脑**累计 **3/3 解密成功且 SHA-256 匹配**；普通用户直读密文 `ACCESS_DENIED (0x80070005)`；拿密文副本自解失败 `0x8009000B` | Guard 独占的 API Key、见证 URL、事件日志 HMAC 密钥全部直接用虚拟账户 CurrentUser DPAPI 封装，跨整机重启可靠且对同机普通用户完全不可解 |
| **S4** 抗同用户攻击 | 普通用户对服务（6 类写/停/删/改 DACL）、数据目录（列目录/建文件/改名/WRITE_DAC）、服务进程（5 类高危 + `QUERY_LIMITED_INFORMATION`）、抢建同名管道全部返回 **`ERROR_ACCESS_DENIED (5)`**；仅允许 `QUERY_STATUS`/`QUERY_CONFIG` | A3 无法停服务、无法读写或改名 Guard 数据目录、无法调试/终止服务进程、无法抢建管道 |
| **S5** 管道双向核验 | 显式 SDDL + `FILE_FLAG_FIRST_PIPE_INSTANCE` + `PIPE_REJECT_REMOTE_CLIENTS`；客户端 `GetSecurityInfo(OWNER)` 精确核对服务 SID，成功识破普通进程 `console` 冒充 | 所有连向 Guard 的客户端（Shell/Supervisor/Core/Confirm）发送任何业务帧前必须先核对管道 Owner SID == 确定性服务 SID |
| **S6** 模拟与跨身份隔离区 | 模拟态改名成功、独占快照成功且用户不可读、模拟态尝试读服务 `state\dpapi.bin` 被拒（`win32=5`）；**S6.3a 关键假设验证成功**：模拟态开源文件句柄（`DELETE\|SYNCHRONIZE + OPEN_REPARSE_POINT`）→ `RevertToSelf` → 服务态 `NtSetInformationFile(FileRenameInformation=10)` 以 `quarantine\` 句柄为 `RootDirectory` 直接改名搬运返回 **`NTSTATUS=0x00000000 (win32=0)`** | **采用跨身份零拷贝原子搬运主路径**，保留「模拟读 → 服务写 → 核对哈希 → 用户态送回收站」作为跨卷退路 |
| **S7** 回收站复核 | 用户会话 `IFileOperation` 回收文件后，服务模拟用户成功读取 `$I` 并精确核对原路径与字节大小 | 回收动作留在用户会话执行，Guard 模拟用户独立复核 `$I` 元数据 |
| **S8** 事件日志 + 服务 MAC | 普通用户可用同名来源写入伪造事件；服务独占 DPAPI HMAC-SHA256 精确通过 2/2、拦下伪造 1/1；`wevtutil gl Application` 证实普通用户组（`IU`/`BU`/`AU`/`WD`）无 Clear (`0x4`) 权限 | 本机事件日志见证**必须带服务独占密钥的 HMAC-SHA256**，消除同用户伪造风险；普通用户清不掉日志 |
| **S9** 提权确认（UAC） | 普通权限（`IL=0x2000`）自行确认被拒；普通进程对高权限确认窗口 `OpenProcess(PROCESS_VM_READ)` 被拒（`win32=5`）；UAC 后高权限窗口仅凭 `actionId` 从服务拉取摘要并确认，服务核验 `TokenElevation=true && IL>=0x3000 && UserSid==安装用户` 通过 | 三类高敏操作的确认防掉包、防模拟点击、防读内存全部闭环 |
| **S10** 出站网络 | 服务默认代理为空（读不到用户 `HKCU` 的 `127.0.0.1:7897`）；传入显式代理后 `HTTP 200` | Guard 服务需出站访问审查模型或机外见证时，支持独立持久化显式上游代理配置，不依赖用户 `HKCU` |
| **S11** 安装/卸载顺序铁律 | 实测发现：未执行 `sc create` + `sc sidtype unrestricted` 时服务 SID 状态为「非活动」，`icacls` 报 `ERROR_NONE_MAPPED`；卸载若先 `sc delete` 再 `icacls /remove:g` 同理 | 安装器必须先 `sc create` + `sc sidtype unrestricted` 再 `icacls`；卸载器必须先 `sc stop` → 交还目录并移掉服务 ACE → 最后 `sc delete` |

---

## 三、核心架构决策

### 1. 服务身份与运行形态
- **正式服务名**：`XiansiGuard`，账户 `NT SERVICE\XiansiGuard`，`sidtype unrestricted`，纯 CsWin32 实现 SCM 控制分发（`StartServiceCtrlDispatcherW`、`RegisterServiceCtrlHandlerExW`、`SetServiceStatus`），不引入额外 NuGet 依赖。
- **启动与打包**：
  - 安装至 `C:\Program Files\Xiansi\`（整套组件：Guard / Confirm / Supervisor / Core / Shell / Agent 均位于仅 Administrators/SYSTEM 可写的程序目录，升级由用户点一次 UAC 完成）。
  - 鉴于主力机系统目录未必预装 .NET 10 运行时（.NET 10 可能仅在用户开发工具链目录），生产安装包采用 **win-x64 自包含发布**，彻底不依赖用户可写路径，启动时调用 `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)` 锁死 DLL 搜索路径。
- **最小特权与服务 DACL**：
  - `sc privs XiansiGuard SeChangeNotifyPrivilege/SeImpersonatePrivilege`。
  - 服务 SDDL 采用调研 07 第 2.4 节 DACL：`D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)`，并**拼接保留 `sc sdshow` 读出的默认 `S:` SACL**。
  - 配置失败恢复 `sc failure ... reset= 86400 actions= restart/5000/restart/15000/restart/60000` 及 `failureflag 1`。
- **开发/测试双模式（严守全程免管理员硬规则）**：
  - `Xiansi.Guard` 同时保留 `service`（生产 SCM 模式）与 `console`（开发与自动化测试模式）。
  - 全部单元测试、红队测试、端到端测试均在普通权限下以 `console` 模式 + 可注入替身（`IElevatedConfirmationVerifier`、`IEventLogWitness`、`IDpapiProtector`）运行，开发与测试全程零 UAC。

### 2. 数据目录隔离与防抢注安装/卸载规范
- **Guard 独占数据目录**（如 `D:\XiansiGuard\` 或安装选定路径）：包含 `state/`、`quarantine/`、`snapshots/`、`audit/`。
- **安装防抢注**：若目标数据目录已存在，安装器**立即中止**并提示核查属主，绝不向普通用户预先建好的目录或联接点写入。
- **安装顺序铁律（S11 实测固化）**：
  1. 校验管理员权限（绝不自行提权）+ 数据目录防抢注检查；
  2. 复制程序到 `C:\Program Files\Xiansi\`；
  3. `sc create` → `sc sidtype unrestricted`（激活确定性服务 SID）→ `sc privs` → `sc sdshow` 备份并合并 `S:` 后 `sc sdset` → `sc failure`/`failureflag`；
  4. 创建数据目录，`icacls /setowner *S-1-5-32-544`，`/inheritance:r /grant:r` 仅授 `SYSTEM (F)`、`Administrators (F)`、`*<ServiceSid> (M)`；
  5. 注册事件来源 `Xiansi.Guard`；记录安装元数据（含安装用户 SID）；启动服务。
- **卸载顺序铁律（S11 实测固化）**：
  1. `sc stop` 等待 `STOPPED`（此时暂不删服务，保持服务 SID 处于活动态）；
  2. **不删除数据目录**：把属主与完全控制权交还安装用户（优先从安装元数据读取 `userSid`），调用 `icacls /remove:g *<ServiceSid> /T /C` 清理服务 ACE；
  3. 最后 `sc delete` 删除服务、移除事件来源与 `C:\Program Files\Xiansi\`。

### 3. 命名管道安全边界与防抢注
- 管道 SDDL：`O:<ServiceSid>D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;<ServiceSid>)(A;;0x00120183;;;<UserSid>)S:(ML;;NW;;;ME)`。
  - 首实例强制带 `FILE_FLAG_FIRST_PIPE_INSTANCE` 与 `PIPE_REJECT_REMOTE_CLIENTS`；
  - 对用户 SID 精确授 `0x00120183`（`FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|READ_CONTROL|SYNCHRONIZE`），**显式剥离 `FILE_CREATE_PIPE_INSTANCE (0x0004)` 与 `WRITE_DAC`**；
  - 客户端连接管道使用相同精确访问掩码 `0x00120183` + `SECURITY_SQOS_PRESENT|SECURITY_IMPERSONATION`，发任何字节前用 `GetSecurityInfo(OWNER)` 校验 Owner SID == 服务 SID。

### 4. 文件操作、隔离区搬运与回收站分工
- **用户目录操作**：Guard 处理文件读写/改名请求时，通过 `ImpersonateNamedPipeClient` 模拟调用方用户身份打开目标句柄，操作结束在 `finally` 中立即 `RevertToSelf`。
- **同卷隔离区搬运主路径（S6.3a 实证）**：模拟态以 `DELETE|SYNCHRONIZE + FILE_FLAG_OPEN_REPARSE_POINT` 打开源文件句柄 → `RevertToSelf` → 服务态打开 `quarantine\` 句柄 → 调用 `NtSetInformationFile(FileRenameInformation=10)` 以 `RootDirectory` 原子搬运入隔离区。跨卷时退回「模拟读 → 服务写 → 核对 SHA-256 → 委托用户会话送回收站」。
- **回收站**：由用户会话组件以 `IFileOperation` 执行回收并返回 `$I` 路径，Guard 模拟用户读取 `$I` 复核原路径与大小（S7 实证）。

### 5. 三类高敏操作的 UAC 提权确认机制（总方案第 56 条）
- **适用范围**（仅以下三类需弹一次 UAC，日常删除/命令审批卡片仍在普通权限控制台点按钮）：
  1. 打开或延长全权限模式；
  2. 修改安全配置（安全规则、红线、审查模型、见证地址、代理等）；
  3. 解除完整性锁定（`integrity.accept`）。
- **协议流程（S9 实证）**：
  1. Shell/审批端提交待确认动作，Guard 生成短效一次性 `actionId` 与动作摘要，存入服务端内存（绝不由客户端传摘要给确认窗口）；
  2. Shell 经 `ShellExecuteExW("runas")` 启动 `C:\Program Files\Xiansi\Confirm\Xiansi.Confirm.exe --action <actionId>`；
  3. 提权后的确认窗口先核对管道 Owner SID，再凭 `actionId` 从 Guard 拉取动作摘要展示给用户，用户显式确认后向 Guard 回传确认；
  4. Guard 经 `ImpersonateNamedPipeClient` + `OpenThreadToken(openAsSelf: true)` 严格核验三条件：`TokenElevation == true`、`IntegrityLevel >= 0x3000 (High)`、`UserSid == 安装用户 SID`，全部满足且动作未过期、未重放才放行。

### 6. 本机事件日志见证（服务独占 MAC）与出站代理
- **事件日志见证**：Guard 首次启动生成 32 字节随机 HMAC-SHA256 密钥并以虚拟账户 CurrentUser DPAPI 存入 `state/`。每条写入 Windows「应用程序」日志（来源 `Xiansi.Guard`）的检查点均附带 HMAC-SHA256。启动核验读回日志时，**先验 MAC 再对账**：无效 MAC 的同用户伪造条目被直接识别并告警（不污染真链头，同时记录伪造告警），从根源解决 M7-2 原方案中「普通用户可伪造事件日志条目」的缺口。
- **出站网络与显式代理**：因服务账户默认读不到用户 `HKCU` 代理（S10 实证），Guard 为审查模型请求与机外见证推送支持独立配置显式上游代理（如 `http://127.0.0.1:7897`），经安全配置管道保存。

---

## 四、对后续里程碑的重排与影响

1. **编号顺延**：本文件定稿为 **ADR-036**；重写后的 M7-2 及后续各轮 ADR 从 **ADR-037** 起顺延。
2. **M7-2（重写后立即开工）**：
   - 本机事件日志见证改为**服务独占 DPAPI HMAC-SHA256 签名 + 核验**（含伪造鉴别与重新锚定）；
   - 意图入链（RT-11）、TOFU 作废（RT-12b）、全配置文件哈希覆盖照旧；
   - 机外 HTTPS 见证保留为可选增强项（未配时仍可开全权限，但 `status` 与 `mode.set` 显式标出缺口）；
   - 为 `integrity.accept` 与安全配置变更预留提权确认验证接口（`IElevatedConfirmationVerifier`，测试期用普通权限替身）。
3. **第二轮重排**：
   - **M7-3（命令执行与 Guard 服务化接入）**：接通 M7-1 `ICommandClassifier`，引入用户会话命令执行器 `Xiansi.Agent`（负责在用户会话跑 `run_command` 与 `IFileOperation` 回收），Guard 接入真实服务宿主、跨身份隔离区搬运与 `Xiansi.Confirm` 提权确认；
   - **M7-4（进程与文件加固，范围缩减）**：Guard 已由 Windows 服务账户 + High IL 天然隔离，**不再需要对 Guard 做 `OWNER RIGHTS` 进程加固和受限令牌**；仅保留 Shell / Core / Supervisor / Agent 的进程加固与部署至 `C:\Program Files\Xiansi\` 的打包安装脚本。
4. **第三轮**：M7-5 控制台对接（关键权限卡片、见证/代理配置、链头显示、UAC 确认入口、UAC 基线告警）+ M7 全量红队测试。

---

## 五、残余风险与已知前提

1. **UAC 最高档依赖用户手动设置（S1）**：若用户未将 UAC 调至「始终通知 + 安全桌面」（`ConsentPromptBehaviorAdmin=2, PromptOnSecureDesktop=1`），同用户进程可能利用低档 UAC 自动提权绕过，威胁整个 Windows 账户边界。Guard 启动期只读检测并在控制台持续高亮提示，不越权修改系统注册表。
2. **已获得管理员权限的攻击者不在防线内**：服务化与 UAC 边界防的是同用户普通进程（A3）；一旦攻击者已获管理员权限（或用户误点恶意 UAC），其可直接操作服务和系统。
3. **本机 `S10` 代理变化**：若用户更换本地代理端口，需同步更新 Guard 的显式上游代理设置。
