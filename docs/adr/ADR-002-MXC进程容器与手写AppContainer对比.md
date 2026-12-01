# ADR-002 代码沙箱：MXC 进程容器与手写 AppContainer + Job Object 对比

- 状态：建议（待总负责评审）——**含偏离总方案的结论**
- 日期：2026-11-30
- 对应：总方案 v0.6 第 8、11.6、12.3、19 节；M0 简报第 2 项
- spike：`spikes/02-mxc/`（`Spike.Mxc` 主机 + `Spike.SandboxProbe` 容器内探针）
- 原始输出：`spikes/02-mxc/results/`（`mxc-probe.json`、`suite-*.jsonl`、`suite-*-summary.txt`、`runtime-ui-matrix.md`）

## 背景
总方案以 MXC 进程容器作为「自由区代码容器」的首选，手写 AppContainer + Job Object 作为回退，要求按第 11.6 节验证 7 项，并记录 SDK 版本、策略 `version` 与 UAC 情况。

## 验证方法
- NuGet `Microsoft.Mxc.Sdk` 1.1.0（进程内 FFI，自带 `mxc_ffi.dll`，**不再需要 Node 或 `wxc-exec.exe`**）。
- 探测：`MxcPlatform.NativeVersion / GetPlatformSupport / GetAvailableBackends`、`MxcContainer.Probe(null)`、`Probe(自由区请求)`、`Probe(放开 UI 的请求)`。
- 自由区请求（`Program.cs` 的 `FreeZoneRequest`）：
  - 文件：读写 = playground + 本次运行临时目录；只读 = 探针目录、`D:\Xiansi\_toolchain\dotnet`（模拟 `runtime`）。
  - 网络：`egress.default=allow`，加 deny 规则 `127/8、10/8、172.16/12、192.168/16、169.254/16、100.64/10、0/8、::1、fc00::/7、fe80::/10`；`ingress.default=deny`；`hostLoopback=deny`。
  - 环境：显式传 11 个变量，`InheritDefaultEnvironment=false`。
  - 超时：每次运行单独设置。
- 7 项各对应若干探针检查（见 `Matrix.cs`）。只报告「能否访问」和数量，**不输出任何用户文件内容**。局域网目标使用系统已有的监听端口（135/445/139），主机侧只监听回环地址。
- 后端变体：`mxc`、`mxc-nocidr`（去掉 CIDR 规则）、`mxc-inheritenv`（叠加默认环境）、`appc`（手写 AppContainer + Job，capability 只有 internetClient）、`appc-lpac`（LPAC）。
- UAC：整个运行期间每 200 ms 检查一次是否出现 `consent.exe`。

## 实测结果

### 探测（`mxc-probe.json`）
| 项 | 值 |
|---|---|
| SDK / 原生版本 | 1.1.0（commit c66201839d63）/ 1.1.0 |
| 支持的策略 version | 最低 `0.9.0-alpha`，最高 `1.1.0-alpha`，最新稳定 `1.0.0`；**SDK 实际使用的合同版本 `1.0.0`**（类型化 API 由 SDK 决定，调用方不能选） |
| 平台支持 | IsSupported=true；可用后端：ProcessContainer、Wslc、IsolationSession |
| ProcessContainer 档位 | `BaseContainer`；NeedsDaclAugmentation=false；支持 DeniedPaths、EnumeratePaths、CaptureDenials、IngressHostLoopbackAllow、IdentitylessLoopbackProxy；UI 的 10 项限制全部支持 |
| 容器令牌 | AppContainer=是，完整性=Low（S-1-16-4096），capability = internetClient + 一个未知的 `S-1-15-3-1024-530591407-…`（MXC 自加，含义待查） |
| UAC | **MXC 本身全程未触发 UAC**（见下方「事故」：唯一一次 UAC 来自我的测试主机程序，与 MXC 无关） |

### 7 项验证（✅ 通过 / ❌ 不通过）
| # | 项 | MXC | 手写 AppContainer + Job | 说明 |
|---|---|---|---|---|
| 1 | 能写 playground | ✅ | ✅ | 写、读、建目录、移动、删除 |
| 2 | 不能写区外 | ✅ | ✅ | D:\ 根、C:\ 根、D:\Xiansi、项目仓库、只读运行时目录全部被拒；**子进程同样被限制** |
| 3 | 读不到用户文件 | ✅ | ✅ | 模拟的用户文件、`C:\Users\snow\.claude\CLAUDE.md`、项目文档读不到；`C:\Users\snow`、桌面、下载、`D:\ai work` 列不出 |
| 4 | 连不上回环和局域网 | ✅ | ❌ **UDP 漏** | 回环（含 Ollama、Clash 端口）、本机局域网 IP、vEthernet、TUN 地址的 TCP 全部被拒；**向局域网 DNS 172.16.89.241 发的 UDP 查询：MXC 拦住，手写版收到了回复**（手写版没有 WFP，原因见下） |
| 5 | 能访问公网 | ✅ | ✅ | DNS + HTTP/HTTPS（百度、微软、example.com）均 200 |
| 6 | 环境变量没有 Key | ✅ | ✅ | 只有显式传入的 11 个变量 |
| 7 | 超时生效 | ✅ | ✅ | 3 s 超时，`sleep 30` 被杀（MXC `TimedOut=true`；手写版 `TerminateJobObject`） |
| — | 每次启动开销 | 约 170–290 ms | 约 100–130 ms | 含探针自身启动 |

变体：
- `mxc-nocidr`：去掉 CIDR 规则后，**第 4 项的 UDP DNS 漏了**，其余不变。→ **CIDR deny 规则是必需的**，不能只依赖 AppContainer 的 capability 模型。
- `mxc-inheritenv`：在默认环境上叠加变量后，**容器里出现了 `DEEPSEEK_API_KEY`**（只记录了变量名，没有读取值），还有 `JAVA_HOME`、`OneDrive`、`OLLAMA_MODELS` 等暴露用户路径的变量。
- `appc-lpac`：LPAC 下公网 DNS/HTTP 都失败，子进程也起不来。**不适合作为自由区。**

### 运行时 × UI 策略（`runtime-ui-matrix.md`）
| 程序 | `ui.disable=true` | `ui.disable=false`（isolation=container，无剪贴板/注入/桌面切换/系统设置） |
|---|---|---|
| cmd.exe | 正常 | 正常 |
| Python 3.14 | **正常** | 正常 |
| Node 24 | 0xC0000142 | 正常 |
| PowerShell 5.1 | 0xC0000142 | 正常 |
| .NET 10 程序 | 0xC0000142 | 正常 |

`ui.disable=true` 会关闭 Win32k，凡是加载 user32 的进程都会在初始化阶段失败。

### 其他实测发现
1. **系统代理会漏进容器**。本机 WinINet 注册表代理是 `127.0.0.1:7897`。Python 的 urllib 和 Chromium 会读取它，去连回环地址并被拒（WinError 10013）。显式关掉代理后，直连公网正常。
2. **本机公网出口实际走 Mihomo TUN**：DNS 返回 fake-IP（198.18.0.0/15），所谓「直连」流量也经过 TUN 网卡。因此：
   - **不能把 198.18.0.0/15 加进 deny 规则**，否则容器上不了网；
   - 容器发出的公网流量实际经过你的代理软件，规则和日志由它决定；
   - 也正因为 DNS 会被 TUN 劫持，局域网 UDP DNS 在没有 CIDR 规则时能拿到回复。
3. AppContainer 里 `GetTempPath` 会被系统改写为 `%LOCALAPPDATA%\Packages\sandbox.{GUID}\AC\Temp`，与 TEMP/TMP 无关，而且这个目录可能不存在。MXC 要求环境里必须有 `LOCALAPPDATA`（和 `SYSTEMROOT`）。
4. 文档与包不一致：README 里的 `MxcException.Details` 在 1.1.0 包里不存在。
5. 所有 MXC 运行结束后，D:\、D:\Xiansi、工具链目录都没有残留 ACE（已核查）。手写版改了 DACL，结束时由程序撤销；它的 AppContainer 配置文件也已删除。

### 事故：防火墙提示触发了 UAC（已处理，需要你收尾）
19:23 第一次跑测试时，我的主机测试程序 `Spike.Mxc.exe` 为了测局域网，**监听了 0.0.0.0:47812**，触发了 Windows 防火墙的「允许访问」提示（需要管理员，所以出现了 consent.exe）。我按规定立即停下并询问你。你选择了「允许访问」，因此系统里新增了两条**入站允许规则**：`Spike.Mxc`，Public 配置文件，程序是 `D:\ai work\闲思\spikes\02-mxc\spike.mxc\bin\release\net10.0-windows\spike.mxc.exe`。之后测试改为只监听回环，局域网目标改用系统已有的端口，没有再出现 UAC。**这两条规则需要你用管理员权限删除**（命令见 `docs/handoff/M0.md`）。

## 结论
- **MXC 进程容器：可行，首选地位不变。** 免管理员、无 UAC，7 项全过。
- **手写 AppContainer + Job：可作为回退，但网络隔离弱于 MXC。** 没有 WFP（要管理员），无法按 CIDR 拦截，UDP 会漏到局域网 / TUN DNS。
- **偏离总方案的几点**（需评审）：
  1. 第 11.6 节的「默认 `ui.disable: true`」会让 Node、.NET、PowerShell 和 Chromium 无法启动，只有 Python 和 cmd 能跑。
  2. 第 11.6 节的「清空环境变量」必须落实为「显式传入环境变量 + `InheritDefaultEnvironment=false`」。MXC 的默认环境会带进 `DEEPSEEK_API_KEY`。
  3. 网络 deny 规则不能包含 198.18.0.0/15（本机 TUN 的 fake-IP 段）。
  4. 每个运行时都要显式关掉系统代理。

## 对总方案的修改建议
1. **第 11.6 节「界面策略」改为两档**：
   - `strict`：`ui.disable=true`。只给 Python / cmd 用，自由区默认档。
   - `compat`：`ui.disable=false` + `isolation=container` + `clipboard=none` + `injection=false` + `desktopSystemControl=false` + `systemSettings=none` + `ime=false`。给 Node、.NET、浏览器工作进程用。
   - **风险**：`compat` 档里的程序**可以在你的桌面上创建可见窗口**（只是碰不到别的进程的窗口）。这与「不弹窗、不占桌面」相冲突，但不构成越权。建议 M6 由 Guard 枚举容器进程的顶层窗口：发现可见窗口就结束该进程并记审计。
2. **第 11.6 节「环境与超时」写明**：环境变量一律由 Guard 白名单生成，`InheritDefaultEnvironment=false`，必须包含 `SYSTEMROOT`、`LOCALAPPDATA`（指向本次运行的临时目录）。M1/M6 的沙箱逃逸测试加一条：容器内不得出现任何 `*KEY*`、`*TOKEN*`、`*PROXY*` 变量。
3. **网络策略**：保留按 CIDR 屏蔽回环、私网、链路本地、CGNAT 的规则（实测必需）；**不要屏蔽 198.18.0.0/15**；在方案里注明「容器的公网流量经过用户的代理软件」。第 11.8 节的域名白名单如果要做，按 MXC 的「proxy 模式」接 Guard 自己的回环代理（`allowedProxyPeer` 需要打包身份或 AppContainer 代理，M6 再评估）。
4. **代理**：给容器内运行时统一下发「不走系统代理」的配置（Python 用 `ProxyHandler({})` 或环境变量 `NO_PROXY=*`；Chromium 用 `--proxy-server=direct://`）。
5. **回退方案降级为「无网络」**：手写 AppContainer 不给 internetClient。它没有 WFP，否则拦不住 UDP。
6. **版本锁定**：`Microsoft.Mxc.Sdk` 1.1.0 + 合同 `1.0.0`。每次升级都要重跑本 spike 的 7 项（`Spike.Mxc suite mxc`）。
7. **新增一条护栏规则**：闲思任何组件都**不得监听非回环地址**（会触发防火墙 UAC，也会扩大攻击面）。纳入第 11.7 节的 Roslyn 分析器或测试。
8. **待查**：MXC 令牌里多出的 capability `S-1-15-3-1024-530591407-3118584226-222893001-1659895842-537460181-133087082-1363364250-4100990745` 是什么、放开了什么（M6 红队查）。
