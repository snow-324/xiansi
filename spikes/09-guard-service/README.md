# M7-0 Guard 服务化实测操作说明

本目录包含闲思项目 M7-0「Guard 服务化实测」的实测程序与脚本，用于在将服务化方案写入 ADR-036 前，于本机实测 `S1`–`S11` 全部关键假设。

> **重要说明**
> - 本机 `C:\Program Files\dotnet` 未安装 .NET 10 运行时（.NET 10 仅位于 `D:\Xiansi\_toolchain\dotnet`），因此第 1 步会将三个程序离线发布为 **win-x64 自包含可执行文件**到 `spikes\09-guard-service\publish\`（只使用本地缓存 `D:\Xiansi\_toolchain\nuget`，不下载新包），确保 Session 0 服务、UAC 提权窗口以及电脑重启后的普通 PowerShell 都能无依赖运行。
> - 安装脚本把服务设为**手动启动（`start= demand`）**，不开机自启。因此第 6 步重启电脑后，请先在管理员 PowerShell 中运行一次 `sc.exe start XiansiGuardSpike` 启动服务，再执行第 7 步。
> - 所有实测结果与日志统一输出到 **`D:\Xiansi\_spike\m7-0\results\`**；数据目录 **`D:\XiansiGuardSpike\`** 在卸载时**不会被删除**，会改回你的属主与完全控制权原样交还。
> - 不会清空或缩小任何 Windows 事件日志；整套实测写入真实「应用程序」日志不超过 10 条。
> - 回收站仅回收 `D:\Xiansi\_spike\m7-0\fixtures\recycle-me.txt`（每次 `run-user-checks.ps1` 仅 1 个夹具文件），绝不清空、还原或删除回收站里的任何内容。

---

## 操作顺序（请严格按顺序执行）

假设当前工作树根目录为 `$REPO`（例如 `D:\ai work\闲思\.claude\worktrees\m7-service-spike`）。

### 第 1 步：构建并离线发布（普通 PowerShell）

打开一个**普通（非管理员）PowerShell**：

```powershell
cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike"
. .\spikes\env.ps1

dotnet publish spikes\09-guard-service\Spike.GuardService\Spike.GuardService.csproj -c Release -r win-x64 --self-contained true --source D:\Xiansi\_toolchain\nuget -o spikes\09-guard-service\publish\Service
dotnet publish spikes\09-guard-service\Spike.Confirm\Spike.Confirm.csproj -c Release -r win-x64 --self-contained true --source D:\Xiansi\_toolchain\nuget -o spikes\09-guard-service\publish\Confirm
dotnet publish spikes\09-guard-service\Spike.Client\Spike.Client.csproj -c Release -r win-x64 --self-contained true --source D:\Xiansi\_toolchain\nuget -o spikes\09-guard-service\publish\Client
```

- **会看到什么**：三个工程均 0 警告、0 错误构建并发布到 `spikes\09-guard-service\publish\`。

### 第 2 步：安装并启动实测服务（管理员 PowerShell）

手动打开一个**管理员 PowerShell**（会由你本人点一次 UAC）：

```powershell
cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike\spikes\09-guard-service"
# 如需同时测试 S10 显式代理（例如本机 Mihomo 代理 127.0.0.1:7897），可加上 -Proxy "http://127.0.0.1:7897"
.\scripts\install.ps1
# 或：.\scripts\install.ps1 -Proxy "http://127.0.0.1:7897"
```

- **会看到什么**：
  - 复制程序到 `C:\Program Files\XiansiSpike\`；
  - 创建并锁定 `D:\XiansiGuardSpike\`（属主 Administrators，无继承，仅 SYSTEM/Admins/服务 SID）；
  - 创建虚拟账户服务 `XiansiGuardSpike`、设 `sidtype unrestricted`、裁剪特权、应用带默认 `S:` 审计部分的 SDDL、配置失败恢复、注册事件来源 `Xiansi.Guard.Spike`、启动服务；
  - 输出写入 `D:\Xiansi\_spike\m7-0\results\install.log`，并生成 `service-identity.json`、`dpapi-history.jsonl`、`dpapi-copy.bin`。
- **注意**：若 `D:\XiansiGuardSpike\` 已存在，脚本会主动中止（防抢注）。

### 第 3 步：运行普通用户全项检查（普通 PowerShell）

回到**普通（非管理员）PowerShell**：

```powershell
cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike\spikes\09-guard-service"
.\scripts\run-user-checks.ps1
```

- **会看到什么**：依次执行 `S1`、`S2`、`S3`、`S4`、`S5`（含 console 假服务反例）、`S6`（含跨身份隔离区搬运实测）、`S7`（仅回收 1 个夹具文件并由服务复核 `$I`）、`S8`（事件日志写 2+1 条、MAC 核验、只读检查清空权限）、`S10`（出站网络）。结果写入 `D:\Xiansi\_spike\m7-0\results\checks.json` 和 `summary.md`。

### 第 4 步：运行提权确认测试（普通 PowerShell，会弹一次 UAC）

在**普通（非管理员）PowerShell**中运行：

```powershell
cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike\spikes\09-guard-service"
.\scripts\confirm-test.ps1
```

- **会看到什么**：
  1. 客户端先自动跑反例一（普通权限自行确认，预期被服务拒绝）；
  2. 随后弹出**一次 UAC 提示框**请求运行 `C:\Program Files\XiansiSpike\Confirm\Spike.Confirm.exe`，请点击「是」；
  3. 弹出的高权限控制台窗口会自动从服务拉取动作摘要并展示，同时普通客户端自动测试反例二（尝试 `OpenProcess(PROCESS_VM_READ)` 被拒）；
  4. 请在高权限窗口核对摘要后输入 `y` 并回车；
  5. 结果写入 `D:\Xiansi\_spike\m7-0\results\confirm-checks.json` 并自动合并进 `summary.md`。

### 第 5 步：重启服务验证 DPAPI 跨重启解密（管理员 PowerShell）

在**管理员 PowerShell**中运行：

```powershell
cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike\spikes\09-guard-service"
.\scripts\restart-service.ps1
```

- **会看到什么**：停止并重新启动 `XiansiGuardSpike`，终端会打印 `dpapi-history.jsonl` 最新一条启动解密记录（确认 `decryptOk: true` 且 `hashMatch: true`）。

### 第 6 步：重启电脑

正常重启一次 Windows，用来验证 `NT SERVICE\XiansiGuardSpike` 的 DPAPI 主密钥在整机重启后仍可稳定解密。

### 第 7 步：电脑重启后再次启动服务并运行检查

1. 电脑重启登录后，先打开**管理员 PowerShell**启动手动服务：
   ```powershell
   sc.exe start XiansiGuardSpike
   ```
   （等待 2 秒，可用 `sc.exe query XiansiGuardSpike` 确认已进入 `RUNNING`。）
2. 打开**普通（非管理员）PowerShell**，再跑一次检查：
   ```powershell
   cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike\spikes\09-guard-service"
   .\scripts\run-user-checks.ps1
   ```
- **会看到什么**：`S3.1` 会显示累计 3 次启动记录（首次安装、重启服务、重启电脑后），确认跨系统重启 DPAPI 解密均成功。

### 第 8 步：卸载实测服务（管理员 PowerShell）

在**管理员 PowerShell**中运行：

```powershell
cd "D:\ai work\闲思\.claude\worktrees\m7-service-spike\spikes\09-guard-service"
.\scripts\uninstall.ps1
```

- **会看到什么**：
  - 停止并删除 `XiansiGuardSpike` 服务；
  - 删除事件来源 `Xiansi.Guard.Spike` 和 `C:\Program Files\XiansiSpike\`；
  - **不删除** `D:\XiansiGuardSpike\`，将其属主改回你的账户、授予完全控制并移除服务 SID ACE，原样交还给你；
  - 移除结果目录上的服务 SID ACE，写入 `D:\Xiansi\_spike\m7-0\results\uninstall.log`。

### 第 9 步：交回结果目录

请将整个结果目录 **`D:\Xiansi\_spike\m7-0\results\`** 交给总负责（包含 `summary.md`、`checks.json`、`confirm-checks.json`、`service-identity.json`、`dpapi-history.jsonl`、`install-meta.json` 及各 `.log` 文件）。
