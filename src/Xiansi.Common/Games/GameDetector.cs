namespace Xiansi.Common.Games;

public sealed record GameDetectorOptions
{
    /// <summary>游戏库目录（Steam 的 steamapps\common、Epic 的安装目录等）。</summary>
    public IReadOnlyList<string> GameDirs { get; init; } = [];

    /// <summary>用户手动添加的程序：进程名（不含扩展名）或完整路径。</summary>
    public IReadOnlyList<string> ExtraPrograms { get; init; } = [];

    /// <summary>
    /// 排除清单（进程名，不含扩展名，不区分大小写）：装在游戏库里、但不是游戏的常驻程序。
    /// 默认：Wallpaper Engine、steamwebhelper、SteamVR。命中排除清单的进程既不算「游戏清单命中」，也不算「前台全屏」。
    /// </summary>
    public IReadOnlySet<string> Excluded { get; init; } = DefaultExcluded;

    public bool UseGpu { get; init; }

    public int GpuThresholdPercent { get; init; } = 80;

    public static IReadOnlySet<string> DefaultExcluded { get; } = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "wallpaper32", "wallpaper64", "webwallpaper32", "wallpaperservice32", "wallpaperservice32_c",
        "steamwebhelper", "vrmonitor", "vrserver", "vrcompositor", "vrdashboard", "vrstartup", "vrwebhelper",
    };
}

/// <summary>
/// 游戏判定（总方案 6.2、ADR-007）。满足任意一条即「在打游戏」：
/// 独占全屏或 D3D 全屏；前台是覆盖整个屏幕的无边框窗口；命中游戏清单（带排除清单）；GPU 占用（可选）。
/// 判定结果写明命中的是哪个进程。游戏库的 exe 名在构造时索引一次，之后每次只比对进程名，名字命中才取完整路径。
/// </summary>
public sealed class GameDetector
{
    private static readonly string[] MinecraftNames = ["Minecraft.Windows", "MinecraftLauncher", "Minecraft"];

    private readonly IGameSignals _signals;
    private readonly GameDetectorOptions _o;
    private readonly HashSet<string> _libraryExeNames;
    private readonly string[] _dirPrefixes;
    private readonly HashSet<string> _extraNames;
    private readonly string[] _extraPaths;
    private readonly HashSet<string> _extraPathNames;
    private readonly object _customLock = new();
    private HashSet<string> _dynamicExtraNames = new(StringComparer.OrdinalIgnoreCase);

    public GameDetector(IGameSignals signals, GameDetectorOptions? options = null, Func<string, IEnumerable<string>>? enumerateExe = null)
    {
        _signals = signals;
        _o = options ?? new GameDetectorOptions();
        _dirPrefixes = [.. _o.GameDirs.Select(d => Path.GetFullPath(d).TrimEnd('\\') + "\\")];
        _extraNames = new HashSet<string>(_o.ExtraPrograms.Where(p => !p.Contains('\\') && !p.Contains('/')).Select(NameOnly), StringComparer.OrdinalIgnoreCase);
        _extraPaths = [.. _o.ExtraPrograms.Where(p => p.Contains('\\') || p.Contains('/')).Select(Path.GetFullPath)];
        _extraPathNames = new HashSet<string>(_extraPaths.Select(NameOnly), StringComparer.OrdinalIgnoreCase);
        enumerateExe ??= DefaultEnumerate;
        _libraryExeNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var d in _o.GameDirs)
        {
            foreach (var f in enumerateExe(d))
            {
                _libraryExeNames.Add(Path.GetFileNameWithoutExtension(f));
            }
        }
    }

    /// <summary>启动时索引到的游戏库 exe 名数量（供日志）。</summary>
    public int IndexedExeCount => _libraryExeNames.Count;

    /// <summary>内置游戏规则数（Minecraft 内置名 + 自动发现的游戏库 exe 名数量）。</summary>
    public int BuiltinCount => MinecraftNames.Length + _libraryExeNames.Count;

    /// <summary>动态更新用户自定义游戏进程清单（如 <c>eldenring.exe</c>），线程安全，立即生效。</summary>
    public void UpdateCustomProcesses(IEnumerable<string> customProcesses)
    {
        ArgumentNullException.ThrowIfNull(customProcesses);
        var next = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var item in customProcesses)
        {
            if (string.IsNullOrWhiteSpace(item))
            {
                continue;
            }

            var name = NameOnly(item.Trim());
            if (!string.IsNullOrWhiteSpace(name))
            {
                next.Add(name);
            }
        }

        lock (_customLock)
        {
            _dynamicExtraNames = next;
        }
    }

    public GameVerdict Detect()
    {
        var fg = _signals.GetForegroundWindow();
        var fgName = fg?.ProcessImage is { } img ? Path.GetFileNameWithoutExtension(img) : null;
        var fgExcluded = fgName != null && _o.Excluded.Contains(fgName);

        if (!fgExcluded)
        {
            var quns = _signals.QueryNotificationState();
            if (quns is UserNotificationState.RunningD3DFullScreen or UserNotificationState.Busy or UserNotificationState.PresentationMode)
            {
                return new GameVerdict(true, GameSignal.ExclusiveFullscreen, fg?.ProcessImage ?? fgName, "SHQueryUserNotificationState=" + quns);
            }

            if (fg is { CoversMonitorBorderless: true })
            {
                return new GameVerdict(true, GameSignal.BorderlessFullscreen, fg.ProcessImage ?? fg.ClassName, "foreground borderless window covers the monitor, class=" + fg.ClassName);
            }
        }

        if (MatchList() is { } hit)
        {
            return hit;
        }

        if (_o.UseGpu && _signals.GpuUtilizationPercent() is { } gpu && gpu >= _o.GpuThresholdPercent)
        {
            return new GameVerdict(true, GameSignal.Gpu, fg?.ProcessImage ?? fgName, $"gpu={gpu}%");
        }

        return GameVerdict.NotGaming;
    }

    private GameVerdict? MatchList()
    {
        HashSet<string> dynamicExtra;
        lock (_customLock)
        {
            dynamicExtra = _dynamicExtraNames;
        }

        foreach (var p in _signals.EnumerateProcesses())
        {
            var n = p.Name;
            if (_o.Excluded.Contains(n))
            {
                continue;
            }

            if (MinecraftNames.Contains(n, StringComparer.OrdinalIgnoreCase))
            {
                return new GameVerdict(true, GameSignal.GameList, n, "Minecraft");
            }

            if (n.Equals("javaw", StringComparison.OrdinalIgnoreCase) && _signals.GetMainWindowTitle(p.Pid)?.Contains("Minecraft", StringComparison.OrdinalIgnoreCase) == true)
            {
                return new GameVerdict(true, GameSignal.GameList, n, "Minecraft (Java), window title");
            }

            var isDynamicExtra = dynamicExtra.Contains(n);
            var maybeLibrary = _libraryExeNames.Contains(n);
            var maybeExtra = _extraNames.Contains(n) || _extraPathNames.Contains(n);
            if (!maybeLibrary && !maybeExtra && !isDynamicExtra)
            {
                continue;
            }

            // 名字命中才取完整路径：防同名误报；用户自定义进程清单即使因反作弊无法取完整路径也按进程名让路
            var path = _signals.GetProcessImagePath(p.Pid);
            if (isDynamicExtra)
            {
                return new GameVerdict(true, GameSignal.GameList, path ?? (n + ".exe"), "user-configured custom game");
            }

            if (path == null)
            {
                continue;
            }

            if (_extraNames.Contains(n) || _extraPaths.Contains(path, StringComparer.OrdinalIgnoreCase))
            {
                return new GameVerdict(true, GameSignal.GameList, path, "user-added program");
            }

            if (maybeLibrary && _dirPrefixes.Any(d => path.StartsWith(d, StringComparison.OrdinalIgnoreCase)))
            {
                return new GameVerdict(true, GameSignal.GameList, path, "game library");
            }
        }

        return null;
    }

    private static string NameOnly(string s) => Path.GetFileNameWithoutExtension(s);

    private static IEnumerable<string> DefaultEnumerate(string dir)
    {
        if (!Directory.Exists(dir))
        {
            return [];
        }

        return Directory.EnumerateFiles(dir, "*.exe", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = FileAttributes.ReparsePoint });
    }
}
