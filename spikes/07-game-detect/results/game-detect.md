# 游戏判定与降频实测

## EcoQoS / 优先级
- SetProcessInformation(ProcessPowerThrottling)=True，读回 ControlMask=0x1 StateMask=0x1（True）
- SetPriorityClass(BELOW_NORMAL)=True，读回 0x4000（0x4000=BELOW_NORMAL）；Process.PriorityClass=BelowNormal

## 游戏清单来源
- Steam：SteamPath=d:/game/steam，库 2 个，common 目录 2 个
- Epic：未安装（无 Manifests 目录）
- Minecraft：按进程名 Minecraft.Windows.exe / MinecraftLauncher.exe，以及窗口标题含 Minecraft 的 javaw.exe
- 启动时索引游戏库 exe 名：61 个，耗时 1362 ms（之后缓存）；默认排除：wallpaper32,wallpaper64,webwallpaper32,steamwebhelper,vrmonitor,vrserver,vrcompositor,vrdashboard
- 优化版匹配（排除清单生效）当前命中：无

## NVML
- 已加载（System32\nvml.dll，随驱动提供），初始化 54 ms；GPU0=NVIDIA GeForce RTX 4060 Ti，驱动 616.56

## 本机当前状态（一次完整检查）
- SHQueryUserNotificationState = QUNS_ACCEPTS_NOTIFICATIONS
- 前台窗口：class=Chrome_WidgetWin_1 进程=C:\Users\snow\AppData\Local\Programs\antigravity\Antigravity.exe 覆盖整屏=False 无边框=False → 覆盖整屏无边框=False
- 游戏清单命中：Steam: wallpaper64.exe
- GPU 占用（NVML）：50%
- 判定（原始做法）：在打游戏
- 判定（优化版 + 排除清单）：不在打游戏；命中=无

## 判定逻辑自测（不可见窗口，不上屏）
- 全屏无边框 WS_POPUP: 可见=0x0 覆盖整屏=True 无边框=True → 判定=True（期望 True） PASS
- 全屏带边框 WS_OVERLAPPEDWINDOW: 可见=0x0 覆盖整屏=False 无边框=False → 判定=False（期望 False） PASS
- 小尺寸 WS_POPUP: 可见=0x0 覆盖整屏=False 无边框=True → 判定=False（期望 False） PASS

## 单次检查开销（BELOW_NORMAL + EcoQoS 下，200 次）
- 逐个取路径 + 不含 GPU：总耗时 平均 22.732 / P50 22.403 / P99 32.144 ms；CPU 时间约 23.594 ms/次
  - SHQueryUserNotificationState 平均 0.346 / P50 0.316 / P99 1.192；前台窗口几何 平均 0.123 / P50 0.120 / P99 0.228；进程匹配 平均 22.255 / P50 21.945 / P99 31.767
- 逐个取路径 + 含 NVML：总耗时 平均 21.626 / P50 21.449 / P99 24.033 ms；CPU 时间约 21.641 ms/次
  - SHQueryUserNotificationState 平均 0.346 / P50 0.318 / P99 1.433；前台窗口几何 平均 0.126 / P50 0.120 / P99 0.318；进程匹配 平均 21.137 / P50 20.940 / P99 23.552；NVML 平均 0.011 / P50 0.010 / P99 0.028
- 优化版匹配 + 含 NVML：总耗时 平均 7.626 / P50 7.518 / P99 9.724 ms；CPU 时间约 7.188 ms/次
  - SHQueryUserNotificationState 平均 0.311 / P50 0.295 / P99 0.815；前台窗口几何 平均 0.149 / P50 0.146 / P99 0.248；进程匹配 平均 7.153 / P50 7.024 / P99 9.195；NVML 平均 0.009 / P50 0.008 / P99 0.013
