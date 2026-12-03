# 07 · Guard 服务化调研

> 日期：2026-12-03 · 依据：总方案第 5 / 12.10 节及第 21 节第 35、55 条、调研 05、ADR-012 / 020 / 021 / 022 / 034、仓库代码现状与 Windows 11 10.0.26200 只读环境检查。

---

## 一、核心结论

1. **服务账户**：首选虚拟账户 `NT SERVICE\XiansiGuard`（配 `SERVICE_SID_TYPE_UNRESTRICTED` 与 `sc privs` 裁剪），零密码维护、SID 独立且不引入 `LocalSystem` 权限面 [1][2]。
2. **职责拆分**：Guard 服务专职策略判定、审批验签、审计链、独占配置/快照/隔离区与出站代理；需要用户会话/桌面/Shell 的能力（回收站、全权限命令、MXC 容器、无头浏览器、前台全屏检测）下沉至用户会话执行器 `Xiansi.Agent`。
3. **文件与回收站**：常规文件 IO 由服务在单次系统调用窗口内短时 `ImpersonateNamedPipeClient` 凭句柄操作并立即 `RevertToSelf`（不改用户目录 ACL，保留防 TOCTOU 与独占快照）；回收站由 `Xiansi.Agent` 拉起 `recycle-helper`，Guard 模拟态亲自核验 `$I/$R`。
4. **服务防护与急停**：程序放 `C:\Program Files\Xiansi\Guard\`，数据与隔离区仅授 `SYSTEM` / `Administrators` / 服务 SID；服务 SDDL 禁止非提权用户停服或改配置，「急停」走内部原子模式切换。
5. **审批真实性（关键）**：仅服务化挡不住全权限命令读 Shell 内存或注入点击；高危操作（切全权限、关键权限卡片、永久删除、改配置/规则、解锁）须采用「Guard 挑战 + Windows Hello 硬件签章 + 公钥验签」[12][13]。
6. **双模式复用**：通过宿主与验真接口解耦，生产走 SCM 服务模式，开发/测试保留普通进程 + stdin 模式，测试全程免 UAC。
7. **环境基线**：本机只读核查显示 UAC 尚未切到最高档，上线前须由用户调为「始终通知 + 安全桌面」；即便开启，全权限下仍存在搭便车提权与界面掉包等残余风险。

---

## 二、九项核心问题调研

### 2.1 服务账户选型

| 维度 | `NT SERVICE\XiansiGuard`（虚拟账户） | `LocalService` | `NetworkService` | `LocalSystem` | 专用本地标准用户 |
|---|---|---|---|---|---|
| 最小权限 | **极优**：独立 SID，可 `sc privs` 裁剪 | 中：多服务共享 SID，须叠 `sidtype` | 中：同左，带机器网络身份 | **极差**：最高权限含 `SeTcbPrivilege` | **优**：独立账户，无 `SeImpersonate` |
| 保护数据目录 | **极优**：仅授服务 SID + Admins/SY | 弱：同账户其他服务可读写 | 弱：同左 | 强（但自身越权） | **极优** |
| 出站 HTTPS | **支持**（单机直连；域内作机器账户） | 支持（匿名网络） | 支持 | 支持 | 支持 |
| DPAPI 范围 | `CurrentUser` 绑定服务 SID【待核实】 | 多 `LocalService` 共享 | 多 `NetworkService` 共享 | `SYSTEM` 共享 | 完整独立用户配置与 DPAPI |
| 跨会话管道 | **支持**（DACL 授主用户读写） | 支持 | 支持 | 支持 | 支持 |
| 以用户起进程 | 不可调 `WTSQueryUserToken`；`CreateProcessAsUser` 需模拟+高危特权 | 同左 | 同左 | **支持**（持 `SeTcbPrivilege`） | **不支持** |

- **能挡住 / 挡不住**：虚拟账户与专用本地用户均可阻断非提权用户读写数据、杀进程或注入；均挡不住提权后的管理员/SYSTEM。注意：`NT SERVICE\*` 默认带 `SeImpersonatePrivilege`，若 Guard 自身被 RCE，存在 Potato 类提权到 `SYSTEM` 的风险面；若不用管道模拟，可用 `sc privs` 剥离 [1][3]。
- **代价与复杂度**：虚拟账户**低**（免管密码，`sc showsid XiansiGuard` 确定性生成与机器无关的 SID `S-1-5-80-3292122873-1340949165-3795742650-3849688870-870838367`）；专用本地用户**中**（须建账户、设强密码、配 `SeServiceLogonRight` 与隐藏登录）。
- **推荐**：**首选 `NT SERVICE\XiansiGuard` + `SERVICE_SID_TYPE_UNRESTRICTED`** [1][2]；仅当实测虚拟账户 DPAPI 持久化受阻时退选专用本地标准用户。

### 2.2 文件操作与回收站的执行位置

- **三种做法对比**：
  - **(a) 给用户桌面/下载加服务 SID 的 ACE，服务直操**：保留防 TOCTOU，但须改用户个人目录 ACL，新建文件属主变服务 SID，易与 OneDrive 冲突；且**全权限模式需读写用户任意路径，不可能全盘改 ACL**，也解决不了回收站。复杂度中，副作用高。
  - **(b) 服务模拟（`ImpersonateNamedPipeClient`）用户令牌直操**：需服务保留 `SeImpersonatePrivilege` 且客户端以默认 `SECURITY_IMPERSONATION` 连管道 [4]。
    - *模拟谁才安全*：Core 与 Shell 虽同属日常用户，但 Core 不可信（可降级为 `SECURITY_IDENTIFICATION` 致拒服）；且**绝不可在模拟态下操作 Guard 自身文件**。应只在单次用户文件 IO 窗口内模拟已登记用户态通道（如 `Xiansi.Agent` / 控制通道）令牌、打开句柄后**立即 `RevertToSelf`**，快照落入服务独占区与审计写库均在服务身份完成。
    - *优劣*：零改动用户目录 ACL，完整保留现有路径规范化、钉住父目录与 `NtSetInformationFile` 相对改名（ADR-012）；代价是保留 `SeImpersonatePrivilege` 的 Potato 面（仅 Guard 被 RCE 时触发）。复杂度低～中。
  - **(c) 用户会话执行器 `Xiansi.Agent` 执行签发动作**：可剥离 `SeImpersonatePrivilege`。沙箱模式无同用户恶意命令，安全性够用；全权限下恶意命令本就能改用户文件，劫持执行器不增权，但 **Guard 绝不可经 `DuplicateHandle` 将 `guard.db`/快照区写句柄传给执行器** [5]。跨进程传文件句柄防 TOCTOU 复杂且在全权限下挡不住执行器被同用户篡改。复杂度中高。
- **回收站**：按用户 SID 隔离（`<卷根>\$Recycle.Bin\<SID>`），`IFileOperation` 依赖用户会话 STA 与 `HKCU\...\BitBucket\Volume`，Session 0 直接调用易失败【待核实】。**必须由用户会话 `Xiansi.Agent` 拉起短命 `Xiansi.Guard.exe recycle-helper`**（Job `KILL_ON_JOB_CLOSE`），回传 `$I/$R` 路径后，**Guard 短时模拟用户亲自解析 `$I` 核对原路径与大小（二次验真）**。
- **推荐**：**常规文件工具走 (b) 短时模拟 + 立即 `RevertToSelf`；回收站走 (c) 用户会话 `recycle-helper` + Guard 二次验真**。若评审要求彻底剥离 `SeImpersonatePrivilege`，常规文件 IO 可退回 (c) 并经管道传快照字节给 Guard 独占落盘。

### 2.3 全权限模式下的命令执行

须在用户会话、非提权用户身份、无窗口运行，弹窗程序放隐藏桌面（`CreateDesktop`，禁 `SwitchDesktop`）。

- **服务直接启动**：调 `WTSQueryUserToken` 拿用户主令牌**硬性要求 `LocalSystem` + `SeTcbPrivilege`** [6]，虚拟账户不可用；若改走模拟令牌转主令牌 + `CreateProcessAsUser` [7]，须额外保 `SeAssignPrimaryTokenPrivilege` 与 `SeIncreaseQuotaPrivilege`，且 Session 0 跨会话在 `WinSta0` 建隐藏桌面涉及跨 Window Station DACL 难题，复杂度与风险极高。
- **极小 `LocalSystem` 代理进程**：隔离主 Guard 但引入常驻 `SYSTEM` 攻击面与运维成本，得不偿失。
- **交给用户会话执行器 `Xiansi.Agent`**：天生在用户 `WinSta0` 与 Medium IL，零特权直接调 `CreateDesktop`、`CREATE_NO_WINDOW` 与 `KILL_ON_JOB_CLOSE` Job。全权限恶意命令虽可杀/劫持执行器，但无高于自身的权限，也改不了 Guard 与审计链（被杀由 Supervisor 重启告警）。复杂度**低**。
- **推荐**：**交给用户会话执行器 `Xiansi.Agent`**。

### 2.4 隔离服务不被用户账户进程干扰

- **五类对象防护**：
  1. **服务对象 DACL**：禁止非提权用户停服（`WP`）、启服（`RP`）、改配置（`DC`）、删服务（`SD`）或改 DACL（`WD`）[2]。建议 SDDL：
     `D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)`
     `BA` 在拆分令牌中为 Deny-Only，仅 UAC 提权后生效；`IU`/`SU` 仅留只读查询（去掉 `CR` 自定义控制）。
  2. **程序目录**：放 `C:\Program Files\Xiansi\Guard\`（仅 `TrustedInstaller`/`SYSTEM`/`Administrators` 可写，`Users` 仅 `RX`）。勿放 D 盘普通目录，避免同用户重命名父目录偷换路径。
  3. **数据与隔离区目录 ACL**：独立根目录 `D:\XiansiGuard\`（放 `guard.db`、`config\`、`snapshots\`、D 盘 `quarantine\`）与 C 盘隔离区 `C:\ProgramData\Xiansi\quarantine\`，关闭继承，仅授 `SYSTEM:(OI)(CI)F`、`Administrators:(OI)(CI)F`、`NT SERVICE\XiansiGuard:(OI)(CI)M`（须防父目录被同用户重命名）。
  4. **服务进程本身**：Session 0 独立服务 SID + 高完整性级别【待核实：具体为 System `0x4000` 或 High `0x3000`】；非提权用户（Medium IL，无 `SeDebugPrivilege`）结束、注入、调试均 `ACCESS_DENIED`。
  5. **命名管道 DACL 与验真**：`AUTO_START` 早于用户登录启动，首实例强制 `FirstPipeInstance`。Owner 设服务 SID；DACL 仅授服务自身含 `FILE_CREATE_PIPE_INSTANCE`，授主用户 SID **仅读写（禁 `FILE_CREATE_PIPE_INSTANCE` 与 `WRITE_DAC`）**，拒绝 `NETWORK` 与 `ANONYMOUS` [8]。客户端发令牌前用 `GetSecurityInfo(OWNER_SECURITY_INFORMATION)` 核对管道 Owner SID == 服务 SID [9]，辅以服务端映像路径核对【待核实：Medium IL 对服务进程调 `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` 是否放行】。
- **「急停」与停止服务**：**禁止非提权用户停服**。「急停」是 Guard 内部无锁切回沙箱、拒接新工具的状态切换（ADR-032），走审批管道；允许普通用户停服会让恶意命令一行 `sc stop` 致盲审计。
- **同用户进程仍能做的攻击**：
  - **DLL 搜索顺序**：服务启动锁工作目录至安装目录、调 `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32 | LOAD_LIBRARY_SEARCH_APPLICATION_DIR)`，P/Invoke 均设 `DllImportSearchPath.System32`。
  - **环境变量**：改 `HKCU\Environment` 不影响服务，但会注入用户会话里的 Shell/Supervisor/Core/Agent（如 `DOTNET_STARTUP_HOOKS`）。
  - **COM 注册**：改 `HKCU\Software\Classes` 不影响服务自身，但可劫持用户会话里 `recycle-helper` 的 `IFileOperation`（故须 Guard 二次验真 `$I/$R`）。
  - **冒充/劫持控制台与自启**：可改 `HKCU\...\Run`、注入 Shell/Supervisor 或偷令牌（见 2.5 节）。

### 2.5 审批来源的真实性（关键问题）

- **问题**：全权限命令与 Shell 同为日常用户 Medium IL（`0x2000`），可 `OpenProcess(PROCESS_VM_READ)` 偷审批令牌直连管道，或绕过 UIPI 向 Shell 注入点击、篡改 WebView2 DOM。
- **候选做法评估**：
  1. **控制台 High IL 运行**：`requireAdministrator` 可挡 Medium IL 读内存与 UIPI 注入，但每次登录弹 UAC，且高权跑 WebView2 攻击面过大，**不推荐**。`uiAccess=true`（MediumPlus `0x2100`）可挡 UIPI 注入，但默认 `NO_WRITE_UP` 不自动防读内存，且强制要求本机受信任根签名的代码签名与 `Program Files` 部署，自身还易成提权跳板 [10][11]，**不作主力**。
  2. **Windows Hello 硬件签名**：Guard 对高危动作发一次性挑战 `SHA256(action_id || summary_hash || nonce || exp)`，Shell 唤起系统认证弹窗签名，Guard 用预存公钥验签。
     - 三条路径：① Win32 **`webauthn.dll`（`WebAuthNAuthenticatorGetAssertion`）** [12]：无需 Sparse Package，直接由 Windows Hello 硬件签名【待核实：无域个人 Win11 免 UAC 表现】；② **CNG TPM（`MS_PLATFORM_CRYPTO_PROVIDER`）+ `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG`**：免 Sparse Package，每次弹系统强保护框【待核实：是否跑安全桌面及防 Medium IL 注入】；③ WinRT **`KeyCredentialManager`** [13]：需用户级 Sparse Package，部署偏重。
     - *边界*：**即便 Shell 内存被偷光，攻击者也伪造不出硬件签名**；但挡不住 Shell 深度被注入后的「界面掉包（WYSIWYS）」（看到 A、实际签 B）。复杂度中。
  3. **安全桌面凭据框（`CredUIPromptForWindowsCredentials` + `CREDUIWIN_SECURE_PROMPT`）**：在安全桌面展示自定义动作摘要 [14]，但**不产生可供 Guard 验签的密码学证明**，Medium IL 攻击者可直接跳过调用伪造确认；把 Windows 明文密码交服务校验既涉密又体验差。**不单独采用**。
  4. **服务在用户会话拉起专用确认进程**：用户身份拉起仍同 IL；高权/安全桌面拉起需 `LocalSystem` 且违背隔离原则，复杂度极高，**不推荐**。
  5. **服务核对客户端映像路径与签名**：个人项目无商业签名且挡不住同用户直接向合法 `Xiansi.Shell.exe` 注入代码，**仅作辅助纵深**。
  6. **带外确认（手机推送 / 未来 QQ 主人号）**：完全脱离本机用户会话，可封死 WYSIWYS，适合作为可选增强。
- **推荐（分级确认）**：沙箱日常审批、查状态、急停沿用现行审批管道；**高危根动作**（切全权限、关键权限卡片、永久删除、改 Guard 配置/审查模型/规则、解除锁定）强制要求 **Guard 挑战 + Windows Hello 硬件签名**（优先实测 `WebAuthN` 与 CNG 强保护二选一），配合 Shell 装入 `Program Files` + `OWNER RIGHTS (S-1-3-4)` 进程防注入。
- **UAC「始终通知 + 安全桌面」（`ConsentPromptBehaviorAdmin=2`, `PromptOnSecureDesktop=1`）下仍能免弹窗提权的手法** [15]：
  - 微软明言 UAC 非安全边界；最高档可**封死几乎全部经典 auto-elevate 静默绕过**（`fodhelper`、`eventvwr`、COM `ICMLuaUtil`、`SilentCleanup` 等都会触发安全桌面弹窗）。
  - **仍存四类路径**：① **搭便车劫持用户后续主动提权**（改同用户 PowerShell Profile、用户 `PATH`、下载目录安装包或快捷方式，等用户自点 UAC）；② **本机第三方高权服务/驱动/计划任务配置缺陷**或未修补 Windows LPE 漏洞；③ **借用户常驻的高权程序**加载用户可写配置/插件；④ **社工伪造时机诱导点 UAC**。

### 2.6 Supervisor 与 Guard 的关系调整

- **生命周期与 SCM 恢复**：Guard 脱离 Supervisor Job，改由 SCM 自启与监护；Supervisor 仅监护 Core、Shell 与 `Xiansi.Agent`。恢复策略：`sc failure XiansiGuard reset= 86400 actions= restart/5000/restart/15000/restart/60000` + `sc failureflag XiansiGuard 1` [16]；短时连崩保护改为 Guard 内部计数超限后进安全锁定模式。
- **控制通道与身份核对**：新增第三条专用命名管道 **`xiansi.guard.control`**（独立于 MCP/审批，单活独占连接）。客户端统一改用 `GetSecurityInfo` 校验管道 Owner SID == `NT SERVICE\XiansiGuard` SID（不再依赖 Supervisor 下发 Guard PID，服务重启换 PID 自动无缝重连）；Guard 校验控制管道对端映像路径位于 `C:\Program Files\Xiansi\Supervisor\Xiansi.Supervisor.exe`、同活跃会话、非 AppContainer/Low IL。因全权限下同用户仍可能注入 Supervisor 篡改登记，高危审批安全根上移至 2.5 节硬件签名。
- **双模式复用代码**：接入 `Microsoft.Extensions.Hosting.WindowsServices` [17]，抽象宿主生命周期、管道 ACL/验真与执行后端三接口：`service` 子命令跑 SCM 模式，`run` 子命令保留现行普通进程 + stdin 模式，开发与 1372+ 自动化测试零 UAC、策略核心零改动。

### 2.7 DPAPI 与已有密钥迁移

- **服务账户保护范围**：沿用现有 `DpapiSecretProtector.cs` 的 `CryptProtectData(..., CRYPTPROTECT_UI_FORBIDDEN)` **默认 `CurrentUser` 范围** [18]，主密钥绑定 `NT SERVICE\XiansiGuard` SID 并由 LSA 机密保护。**严禁加 `CRYPTPROTECT_LOCAL_MACHINE`**，否则本机任意普通用户可解出审查 Key。
  - **【待核实】**：须实测 Win11 26200 下虚拟账户 `CryptProtectData(CurrentUser)` 的主密钥落盘及重启后解密稳定性；若遇 `NTE_BAD_KEY_STATE`，改用 TPM KSP 封装 256 位 DEK 存于独占目录，或退选专用本地账户。
- **已有密钥迁移**：原 `reviewer.json` 用日常用户 DPAPI 加密，切服务后必然解密失败（按 ADR-034 自动进 `IsConfigured=false` / `Unsure` 失败即关闭）。**推荐部署后由用户在控制台重填一次审查 Key**（经 `reviewer.set` 送服务重加密），简单无残留；也可由升级向导在用户态解开后经已验真管道提交并清零内存。
- **用户能否解密**：**非提权用户不能**（ACL 读不到文件 + DPAPI 主密钥不同）；仅提权管理员/SYSTEM 原则上可提取 LSA 机密解密。

### 2.8 其他受影响能力逐项评估

| 能力 | Session 0 / 服务账户障碍 | 推荐解法 |
|---|---|---|
| **检测游戏**（全屏/GPU） | `SHQueryUserNotificationState`、`GetForegroundWindow`、`DwmGetWindowAttribute` 受 Session 0 隔离失效 [19]；进程枚举可用；NVML/PDH GPU 计数【待核实】 | 前台全屏与通知状态交由用户会话（Shell/Agent）采集上报（信号仅触发让路暂停，偏安全方向）；Guard 保留进程名清单与可选 GPU 采集。 |
| **MXC 进程容器** | 依赖 AppContainer 与用户配置环境，Session 0 虚拟账户大概率不可用【待核实】 | 交用户会话 `Xiansi.Agent` 启动托管（仅沙箱模式使用；容器内为 Low IL AppContainer，连不上 Guard 管道）。 |
| **无头浏览器** | Session 0 下 Chromium AppContainer 沙箱易失败（绝不可 `--no-sandbox`）且缺 GPU 上下文 | 交 `Xiansi.Agent` 用 Job 托管两个 Chromium；**Guard 内置出站代理**留在服务进程，强制浏览器走服务代理做 DNS/内网拦截与白名单。 |
| **Windows 事件日志** | **无障碍且更强**：安装时管理员可注册专用源 | 管理员注册 `HKLM\...\EventLog\Application\XiansiGuard`，运行期服务直写链头锚点，非提权用户不可清空或改源。 |
| **系统代理设置** | 用户代理（`127.0.0.1:7897`）在 `HKCU`，服务账户 `.NET HttpClient.DefaultProxy` 读不到 [20]（关 Mihomo TUN 即失效） | 在 Guard 独占配置中显式保存上游代理地址（经审批管道配置），不依赖 `HKCU` 自动发现。 |

### 2.9 安装、卸载与升级

- **安装步骤**（1 免提权，2–9 需**管理员 PowerShell**）：
  1. `[普通用户]` `dotnet publish` 输出到 `D:\Xiansi\_spike\publish\guard`。
  2. `[管理员]` 复制到 `C:\Program Files\Xiansi\Guard\`（保持默认 `Program Files` ACL）。
  3. `[管理员]` 创建虚拟账户服务 [16]：
     `sc.exe create XiansiGuard binPath= "\"C:\Program Files\Xiansi\Guard\Xiansi.Guard.exe\" service --data \"D:\XiansiGuard\" --config \"D:\XiansiGuard\config\guard.json\"" start= auto obj= "NT SERVICE\XiansiGuard" DisplayName= "Xiansi Guard Service"`
  4. `[管理员]` 启用独立 SID 并裁剪特权（若不走模拟则去掉 `SeImpersonatePrivilege`）：
     `sc.exe sidtype XiansiGuard unrestricted`
     `sc.exe privs XiansiGuard SeChangeNotifyPrivilege/SeImpersonatePrivilege`
  5. `[管理员]` 设服务 DACL：
     `sc.exe sdset XiansiGuard "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)"`
  6. `[管理员]` 设崩溃自动恢复：
     `sc.exe failure XiansiGuard reset= 86400 actions= restart/5000/restart/15000/restart/60000`
     `sc.exe failureflag XiansiGuard 1`
  7. `[管理员]` 注册事件源：`New-EventLog -LogName Application -Source XiansiGuard`。
  8. `[管理员]` 建立并锁死数据目录与 C 盘隔离区 ACL：
     `icacls "D:\XiansiGuard" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "NT SERVICE\XiansiGuard:(OI)(CI)M"`（`C:\ProgramData\Xiansi\quarantine` 同理）。
  9. `[管理员]` `sc.exe start XiansiGuard` 并 `sc.exe query XiansiGuard` 核查。
- **升级**（`[管理员]`）：校验新包哈希 → `sc.exe stop XiansiGuard` → 备份旧版并仅替换 `C:\Program Files\Xiansi\Guard\` → **绝不删除或重置 `D:\XiansiGuard\` 数据与 ACL** → 按需 `sc.exe config` → `sc.exe start XiansiGuard`。
- **卸载**（`[管理员]`，**绝不删数据与隔离区**）：`sc.exe stop XiansiGuard` → `sc.exe delete XiansiGuard` → 删除 `C:\Program Files\Xiansi\Guard\` 与事件源项 → 对 `D:\XiansiGuard\` 和 `C:\ProgramData\Xiansi\quarantine\` 执行 `icacls "<目录>" /grant "<日常用户SID>:(OI)(CI)F" /T` 并移除 `NT SERVICE\XiansiGuard` ACE，原样交还用户查看审计与恢复文件。

---

## 三、推荐架构与现有设计改造清单

```text
[Session 0 · NT SERVICE\XiansiGuard（SCM 托管、AUTO_START、程序在 C:\Program Files\Xiansi\Guard\）]
  Guard Service（独占 D:\XiansiGuard\：guard.db / config / snapshots / quarantine；内置出站代理）
    ▲ 控制管道 xiansi.guard.control  ▲ 审批管道 xiansi.guard.approval  ▲ MCP 管道 xiansi.guard.mcp
    │ (仅主用户读写，Owner=服务SID)  │ (高危动作须 Windows Hello 验签)  │ (Core 唯一工具入口)
    ▼                                ▼                                ▼
[Session 1+ · 日常用户 Medium IL（HKCU\Run 启动，程序在 C:\Program Files\Xiansi\）]
  Supervisor ──┬── Shell（WPF + WebView2 控制台、审批、触发 Windows Hello 签名、前台游戏信号）
               ├── Core（大脑循环、core.db、LLM Router，仅连 MCP 管道）
               └── Xiansi.Agent（短命 recycle-helper、全权限隐藏桌面命令、MXC 容器、无头浏览器）
```

**现有设计必改点**：
1. **控制通道**：`ControlChannel` 拆出 `xiansi.guard.control` 命名管道实现（单活连接锁 + 映像路径核对），保留 stdin 实现供测试。
2. **身份核对**：`Peers.cs` 移除「同 Session 且同 UserSid」硬编码；`PipeServerVerifier.cs` 改为 `GetSecurityInfo` 核对管道 Owner SID == 服务 SID；管道 DACL 去掉主用户 `CreateNewInstance`。
3. **审批协议**：高危方法增两阶段挑战—签名握手（下发 `challenge` → Windows Hello 断言 → 服务公钥验签）。
4. **回收与文件 IO**：`ShellRecycleBin` 服务模式下经 `Xiansi.Agent` 派发 `recycle-helper`，Guard 模拟态二次核验 `$I/$R`；`Win32FileSystem` 接入短时模拟与 `RevertToSelf` 守卫。
5. **游戏信号与代理**：前台全屏/通知状态迁至用户会话上报；`LlmSemanticReviewer` 与出站代理支持显式上游代理配置。
6. **DPAPI 与双模式**：保持 `CurrentUser` DPAPI；`Program.cs` 增 `service` 子命令走 `WindowsServiceLifetime`，现行 `run` 与自动化测试零改动。

---

## 四、残余风险（开启 UAC「始终通知 + 安全桌面」后）

| 残余风险 | 严重度 | 说明与缓解 |
|---|---|---|
| **搭便车劫持用户后续提权** | **高** | 全权限恶意命令改同用户 PowerShell Profile、`PATH` 或待装程序，等用户自点 UAC 获 High IL。缓解：命令分类器拦 Profile/启动项写入；管理员终端加 `-NoProfile`；全权限限时开启。 |
| **Shell 被注入后界面掉包（WYSIWYS）** | **中高** | 恶意命令注入 Shell 后，趁用户按 Windows Hello 批 A 时偷换成 B 的挑战。缓解：弹窗尽量呈现动作摘要；Shell 装 `Program Files` + `S-1-3-4` 进程加固；未来叠加手机/QQ 带外确认。 |
| **全权限绕过 Guard 改用户文件/读 Core 凭据** | **中（已接受）** | 全权限命令即同用户进程（总方案 5.6 节已明示）。缓解：默认沙箱模式、限时全权限、开文件历史记录；Guard 独占快照与隔离区保底。 |
| **第三方高权服务/系统 LPE 漏洞** | **中** | 共享主机边界。缓解：及时打补丁，关闭不必要高权服务。 |
| **Guard 自身 RCE + `SeImpersonate` 提权** | **低～中** | 仅 Guard 被攻破时可借 Potato 提权 SYSTEM。缓解：保持 Guard 极小攻击面；若后续文件 IO 改走 Agent，可彻底剥离该特权。 |

---

## 五、实测清单

> `[管理员]` 由用户本人在管理员 PowerShell 执行；`[普通用户]` 在 `D:\Xiansi\_spike\` 运行，严禁触发 UAC、不碰真实桌面/下载/回收站。

| # | 实测项（覆盖待核实点） | 权限 | 操作步骤 | 观察点与通过标准 |
|---|---|---|---|---|
| 1 | **UAC 最高档基线** | `[管理员]` | 核查并设置 `HKLM\...\Policies\System`：`EnableLUA=1`、`ConsentPromptBehaviorAdmin=2`、`PromptOnSecureDesktop=1` | 三项值达标；运行经典 auto-elevate 触发安全桌面弹窗而非静默提权。 |
| 2 | **虚拟账户 IL 与特权【待核实】** | `[管理员]` | 建临时服务 `XiansiGuardSpike`（`obj= "NT SERVICE\XiansiGuardSpike"`、`sidtype unrestricted`），服务写日志输出自身 SID、IL 与特权，测后 `sc delete` | 确认精确 IL（`0x4000` 或 `0x3000`）、默认是否含 `SeImpersonatePrivilege` 及 `sc privs` 裁剪生效。 |
| 3 | **虚拟账户 DPAPI 持久化【待核实】** | `[管理员]` | 临时服务调 `CryptProtectData(CurrentUser)` 加密测试串写 `D:\Xiansi\_spike\dpapi.bin`；重启服务及重启系统后解密；普通用户尝试解密 | 服务重启前后均成功；普通用户失败；若报 `NTE_BAD_KEY_STATE` 则改测 TPM KSP 或专用本地账户。 |
| 4 | **服务防干扰与跨会话管道【待核实】** | `[管理员]`+`[普通用户]` | 按 2.9 节设 SDDL 与 `D:\Xiansi\_spike\guard_acl` ACL，服务建 `FirstPipeInstance` 管道；普通用户试 `sc stop`、读写目录、杀进程、抢建管道、`GetSecurityInfo` 验 Owner SID 及 `OpenProcess(QUERY_LIMITED)` | `sc stop`/写目录/杀进程/抢建管道均 `ACCESS_DENIED`；客户端通管道且 Owner SID 一致；记录 `OpenProcess(QUERY_LIMITED)` 结果。 |
| 5 | **短时模拟与回收站核验【待核实】** | `[管理员]`+`[普通用户]` | 服务调 `ImpersonateNamedPipeClient` 改名 `D:\Xiansi\_spike\u.txt` 并 `RevertToSelf` 写独占快照；对比 Session 0 模拟态与用户会话跑 `recycle-helper` | 短时模拟成功且不改用户目录 ACL；验证 Session 0 调 `IFileOperation` 表现，确认用户会话执行 + 服务核 `$I` 稳定。 |
| 6 | **Windows Hello 签名选型【待核实】** | `[普通用户]` | 在 `D:\Xiansi\_spike\` 分别以最小 PoC 测：① `webauthn.dll` `WebAuthNAuthenticatorGetAssertion`；② CNG `MS_PLATFORM_CRYPTO_PROVIDER` + `NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG` | 观察是否免 UAC 弹系统认证框、是否免 Sparse Package、公钥独立验签成功与防 Medium IL 注入表现；二选一定型。 |
| 7 | **Session 0 下 MXC 与 NVML/PDH【待核实】** | `[管理员]` | 临时服务内运行 `MxcContainer.Probe(null)` 及 `nvmlInit_v2` / PDH `GPU Engine` 查询 | 确认 MXC 在 Session 0 是否受限（佐证下沉 Agent）；确认服务能否直读 RTX 4060 Ti 占用。 |

---

## 参考来源

1. Microsoft Learn, *Understand Service Accounts (Virtual Accounts)*: https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-service-accounts
2. Microsoft Learn, *Service Security and Access Rights*: https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights
3. Microsoft Learn, *SERVICE_REQUIRED_PRIVILEGES_INFOW*: https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_required_privileges_infow
4. Microsoft Learn, *ImpersonateNamedPipeClient*: https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-impersonatenamedpipeclient
5. Microsoft Learn, *DuplicateHandle*: https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle
6. Microsoft Learn, *WTSQueryUserToken*: https://learn.microsoft.com/en-us/windows/win32/api/wtsapi32/nf-wtsapi32-wtsqueryusertoken
7. Microsoft Learn, *CreateProcessAsUserW*: https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw
8. Microsoft Learn, *Named Pipe Security and Access Rights*: https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights
9. Microsoft Learn, *GetSecurityInfo*: https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getsecurityinfo
10. Microsoft Learn, *Mandatory Integrity Control*: https://learn.microsoft.com/en-us/windows/win32/secauthz/mandatory-integrity-control
11. Microsoft Learn, *How UAC works (UIPI / uiAccess)*: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works
12. Microsoft Learn, *WebAuthNAuthenticatorGetAssertion (webauthn.h)*: https://learn.microsoft.com/en-us/windows/win32/api/webauthn/nf-webauthn-webauthnauthenticatorgetassertion
13. Microsoft Learn, *KeyCredentialManager*: https://learn.microsoft.com/en-us/uwp/api/windows.security.credentials.keycredentialmanager
14. Microsoft Learn, *CredUIPromptForWindowsCredentialsW*: https://learn.microsoft.com/en-us/windows/win32/api/wincred/nf-wincred-creduipromptforwindowscredentialsw
15. Microsoft Learn, *UAC Group Policy and registry settings*: https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration
16. Microsoft Learn, *sc.exe create / failure / sdset*: https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/sc-create
17. Microsoft Learn, *Create a Windows Service using BackgroundService (.NET)*: https://learn.microsoft.com/en-us/dotnet/core/extensions/windows-service
18. Microsoft Learn, *CryptProtectData (dpapi.h)*: https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata
19. Microsoft Learn, *SHQueryUserNotificationState*: https://learn.microsoft.com/en-us/windows/win32/api/shellapi/nf-shellapi-shqueryusernotificationstate
20. Microsoft Learn, *HttpClient.DefaultProxy (.NET)*: https://learn.microsoft.com/en-us/dotnet/api/system.net.http.httpclient.defaultproxy

---

## 总负责评审（2026-12-03）

**结论：主体采纳。** 下面这些作为实测和 ADR 的基础：
- 虚拟账户 `NT SERVICE\XiansiGuard`；程序放 `Program Files`，数据目录只授服务账户和管理员；
- 服务 DACL；管道核对 Owner SID；
- 全权限命令交给用户会话里的执行器 `Xiansi.Agent`；回收站由用户会话执行，再由服务复核；
- 急停不等于停服务；
- DPAPI 用服务账户范围，你在控制台重填一次审查 Key；
- 开发测试保留普通进程模式。

已核对：服务 SID 与 `sc.exe showsid XiansiGuard` 的结果一致。

### 要修正或补充的地方
1. **隔离区搬运跨两个身份，文中没有给出做法。**
   - 难点：用户文件要移进只有服务能写的隔离区。模拟用户时写不进隔离区，服务身份又碰不到用户文件。
   - 候选：以用户身份打开源文件句柄（带 `DELETE`），恢复服务身份后，凭这个句柄改名进隔离区目录。系统改名时按哪个身份检查目标目录的权限，要实测。
   - 不行就退回：先复制进隔离区，核对无误后把原件送进回收站。
   - 列为实测第 8 项。
2. **目录属主与抢注。**
   - 普通用户可以在安装前抢先建好 `D:\XiansiGuard` 或 `C:\ProgramData\Xiansi`，成为属主；属主天然能改 DACL。
   - 安装时必须把属主设成 Administrators（`icacls /setowner`）。目录已存在、属主又不对时，拒绝安装。
   - 现有数据目录 `D:\Xiansi\data` 的属主是你的账户，不能原地沿用，要迁到新目录。
3. **事件日志见证。**
   - 「普通用户不能清空应用程序日志」是对的；但普通用户可以用同一个来源名写伪造条目，注册来源挡不住。文中「不可改源」的说法不准确。
   - 见证条目要带一个 MAC，密钥只有服务持有；核验时验 MAC。
   - 来源名统一用 `Xiansi.Guard`。
4. **服务 DACL。**
   - Windows 默认就不让交互用户停止或启动服务。文中 SDDL 相对默认值的实际变化，是去掉了 `CR`（自定义控制）。
   - `sc sdset` 会整体替换安全描述符，要连同默认的 `S:` 审计部分一起写。
   - 实测第 4 项照此核对。
5. **审批真实性还有一个候选没有比较：每次高危审批由你点一次 UAC。**
   - 做法：
     - Shell 拉起一个提权的小确认窗口；
     - 窗口直接向 Guard 取动作摘要并显示，你在这个窗口里确认；
     - Guard 核对对端令牌确实是提权的。
   - 好处：
     - UAC 同意框在安全桌面上；
     - 确认窗口是高完整性，普通权限的进程读不了也点不了；
     - 摘要不会被掉包。
   - 代价：
     - 要改「只有装服务时提权」这条硬规则；
     - 你会被训练得常点 UAC，一旦误点了恶意程序的 UAC，损失是整台机器。
   - 对比 Windows Hello：不改硬规则，但它的弹窗不显示动作内容，防掉包只能靠 Shell 加固。
   - 建议：实测第 6 项两种都试，再由你选。
6. **Windows Hello 的边界还要实测。**
   - PIN 输入框所在进程的完整性级别；
   - 同用户进程能否截获或代输 PIN；
   - 本机是否已经设置了 Windows Hello。
7. **程序位置。**
   - 推荐 Shell、Supervisor、Core 也装进 `Program Files`，防止同用户进程替换程序文件。
   - 代价：升级任何组件都要你点 UAC。这扩大了硬规则里「升级 Guard 服务」的范围，要你拍板。
8. **实测第 1 项**不需要运行提权绕过程序来验证。你在「用户账户控制设置」里调到最高档即可，实测时只读核对注册表值。

### 对后续的影响
- **M7-1**：不受影响。
- **M7-2 重写**：
  - 事件日志见证改为由服务写，条目带 MAC；
  - TOFU 作废照旧；
  - 机外见证降为可选。
- **原 M7-4**：对 Guard 的 `OWNER RIGHTS` 进程加固和受限令牌不再需要，因为服务账户已经隔离；只剩 Shell 和执行器的加固。
- **M7-3 命令执行**：改为由用户会话执行器 `Xiansi.Agent` 运行。
- **下一步**：
  - 写服务化实测简报。实测工具由 agy 写，需要管理员的步骤由你执行；
  - 实测结果出来后，写 ADR，定审批方式。

### 拍板（2026-12-03，总方案第 56 条）
- **第 5 条：审批照常规做法。**
  - 日常审批照旧点按钮；
  - 打开或延长全权限、改安全配置、解除完整性锁定这三类，由你点一次 UAC，在提权的确认窗口里确认；
  - 不用 Windows Hello，第 6 条随之不再需要，实测里不测 Windows Hello。
- **第 7 条：同意。** 闲思整套装进 `C:\Program Files\Xiansi\`，升级时你点 UAC。
- **下一步**：服务化实测，见 `docs/briefs/M7-0-服务化实测.md`。
