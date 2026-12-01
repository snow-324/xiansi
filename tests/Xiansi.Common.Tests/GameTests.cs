using Xiansi.Common.Games;
using Xiansi.M2.Testing;

namespace Xiansi.Common.Tests;

internal sealed class FakeSignals : IGameSignals
{
    public UserNotificationState Quns { get; set; } = UserNotificationState.AcceptsNotifications;
    public ForegroundWindowInfo? Foreground { get; set; } = new("Chrome_WidgetWin_1", @"C:\Program Files\Chrome\chrome.exe", false, false);
    public List<(int Pid, string Name, string? Path, string? Title)> Procs { get; } = [];
    public int? Gpu { get; set; }
    public int PathLookups { get; private set; }

    public UserNotificationState QueryNotificationState() => Quns;

    public ForegroundWindowInfo? GetForegroundWindow() => Foreground;

    public IReadOnlyList<RunningProcess> EnumerateProcesses() => [.. Procs.Select(p => new RunningProcess(p.Pid, p.Name))];

    public string? GetProcessImagePath(int pid)
    {
        PathLookups++;
        return Procs.First(p => p.Pid == pid).Path;
    }

    public string? GetMainWindowTitle(int pid) => Procs.First(p => p.Pid == pid).Title;

    public int? GpuUtilizationPercent() => Gpu;
}

public sealed class GameDetectorTests
{
    private const string Steam = @"D:\fake\steam\steamapps\common";

    private static GameDetector Make(FakeSignals s, GameDetectorOptions? o = null, string[]? exes = null) =>
        new(s, o ?? new GameDetectorOptions { GameDirs = [Steam] }, _ => exes ?? [Steam + @"\Game\game.exe", Steam + @"\Wallpaper\wallpaper64.exe", Steam + @"\bin\steamwebhelper.exe"]);

    [Fact]
    public void Nothing_means_not_gaming()
    {
        var s = new FakeSignals();
        Assert.False(Make(s).Detect().IsGaming);
    }

    [Theory]
    [InlineData(UserNotificationState.RunningD3DFullScreen)]
    [InlineData(UserNotificationState.Busy)]
    [InlineData(UserNotificationState.PresentationMode)]
    public void Exclusive_fullscreen_states_count_and_name_the_foreground_process(UserNotificationState q)
    {
        var s = new FakeSignals { Quns = q, Foreground = new("UnityWndClass", Steam + @"\Game\game.exe", true, false) };
        var v = Make(s).Detect();
        Assert.True(v.IsGaming);
        Assert.Equal(GameSignal.ExclusiveFullscreen, v.Signal);
        Assert.EndsWith("game.exe", v.Process);
    }

    [Theory]
    [InlineData(UserNotificationState.AcceptsNotifications)]
    [InlineData(UserNotificationState.QuietTime)]
    [InlineData(UserNotificationState.NotPresent)]
    [InlineData(UserNotificationState.App)]
    [InlineData(UserNotificationState.Unknown)]
    public void Other_notification_states_do_not_count(UserNotificationState q)
    {
        Assert.False(Make(new FakeSignals { Quns = q }).Detect().IsGaming);
    }

    [Fact]
    public void Borderless_window_covering_the_monitor_counts()
    {
        var s = new FakeSignals { Foreground = new("SDL_app", @"C:\games\x.exe", CoversMonitor: true, Borderless: true) };
        var v = Make(s).Detect();
        Assert.Equal(GameSignal.BorderlessFullscreen, v.Signal);
        Assert.Equal(@"C:\games\x.exe", v.Process);
    }

    [Fact]
    public void Fullscreen_window_with_a_frame_or_a_small_borderless_window_does_not_count()
    {
        Assert.False(Make(new FakeSignals { Foreground = new("w", @"C:\a.exe", CoversMonitor: true, Borderless: false) }).Detect().IsGaming);
        Assert.False(Make(new FakeSignals { Foreground = new("w", @"C:\a.exe", CoversMonitor: false, Borderless: true) }).Detect().IsGaming);
    }

    [Fact]
    public void No_foreground_window_is_fine()
    {
        Assert.False(Make(new FakeSignals { Foreground = null }).Detect().IsGaming);
    }

    [Fact]
    public void Running_process_from_a_game_library_counts_and_names_the_process()
    {
        var s = new FakeSignals();
        s.Procs.Add((10, "svchost", @"C:\Windows\System32\svchost.exe", null));
        s.Procs.Add((11, "game", Steam + @"\Game\game.exe", null));
        var v = Make(s).Detect();
        Assert.Equal(GameSignal.GameList, v.Signal);
        Assert.Equal(Steam + @"\Game\game.exe", v.Process);
        // 只有名字命中的进程才取完整路径
        Assert.Equal(1, s.PathLookups);
    }

    [Fact]
    public void Same_exe_name_outside_the_library_is_not_a_game()
    {
        var s = new FakeSignals();
        s.Procs.Add((11, "game", @"C:\Tools\game.exe", null));
        Assert.False(Make(s).Detect().IsGaming);
    }

    [Theory]
    [InlineData("wallpaper64", @"\Wallpaper\wallpaper64.exe")]
    [InlineData("steamwebhelper", @"\bin\steamwebhelper.exe")]
    [InlineData("WALLPAPER64", @"\Wallpaper\wallpaper64.exe")]
    public void Default_exclusions_keep_wallpaper_engine_and_steam_helpers_from_looking_like_games(string name, string rel)
    {
        // ADR-007：Wallpaper Engine 装在 Steam 库里，没有排除清单就会永远认为在打游戏
        var s = new FakeSignals();
        s.Procs.Add((20, name, Steam + rel, null));
        Assert.False(Make(s).Detect().IsGaming);
    }

    [Fact]
    public void Steamvr_processes_are_excluded_by_default()
    {
        var s = new FakeSignals();
        foreach (var n in new[] { "vrmonitor", "vrserver", "vrcompositor", "vrdashboard" })
        {
            s.Procs.Add((30 + n.Length, n, Steam + @"\SteamVR\bin\" + n + ".exe", null));
        }

        var d = new GameDetector(s, new GameDetectorOptions { GameDirs = [Steam] },
            _ => ["vrmonitor", "vrserver", "vrcompositor", "vrdashboard"]);
        Assert.False(d.Detect().IsGaming);
    }

    [Fact]
    public void Excluded_foreground_process_does_not_trigger_fullscreen_signals()
    {
        var s = new FakeSignals
        {
            Quns = UserNotificationState.Busy,
            Foreground = new("WorkerW", Steam + @"\Wallpaper\wallpaper64.exe", true, true),
        };
        Assert.False(Make(s).Detect().IsGaming);
    }

    [Fact]
    public void Exclusions_are_configurable()
    {
        var s = new FakeSignals();
        s.Procs.Add((20, "wallpaper64", Steam + @"\Wallpaper\wallpaper64.exe", null));
        var d = Make(s, new GameDetectorOptions { GameDirs = [Steam], Excluded = new HashSet<string>() });
        Assert.True(d.Detect().IsGaming);
    }

    [Theory]
    [InlineData("Minecraft.Windows")]
    [InlineData("MinecraftLauncher")]
    public void Minecraft_is_recognised_by_process_name(string name)
    {
        var s = new FakeSignals();
        s.Procs.Add((40, name, @"C:\Program Files\WindowsApps\x.exe", null));
        Assert.Equal(GameSignal.GameList, Make(s).Detect().Signal);
    }

    [Fact]
    public void Java_minecraft_needs_the_window_title()
    {
        var s = new FakeSignals();
        s.Procs.Add((41, "javaw", @"C:\java\javaw.exe", "Minecraft 1.21"));
        Assert.True(Make(s).Detect().IsGaming);
        var s2 = new FakeSignals();
        s2.Procs.Add((41, "javaw", @"C:\java\javaw.exe", "IntelliJ IDEA"));
        Assert.False(Make(s2).Detect().IsGaming);
    }

    [Fact]
    public void User_added_programs_by_name_or_full_path()
    {
        var s = new FakeSignals();
        s.Procs.Add((50, "mygame", @"E:\mygame\mygame.exe", null));
        Assert.True(Make(s, new GameDetectorOptions { ExtraPrograms = ["mygame"] }).Detect().IsGaming);
        Assert.True(Make(s, new GameDetectorOptions { ExtraPrograms = [@"E:\mygame\mygame.exe"] }).Detect().IsGaming);
        Assert.False(Make(s, new GameDetectorOptions { ExtraPrograms = [@"F:\other\mygame.exe"] }).Detect().IsGaming);
    }

    [Fact]
    public void Gpu_signal_is_off_by_default_and_works_when_enabled()
    {
        var s = new FakeSignals { Gpu = 99 };
        Assert.False(Make(s).Detect().IsGaming);
        var v = Make(s, new GameDetectorOptions { UseGpu = true, GpuThresholdPercent = 80 }).Detect();
        Assert.Equal(GameSignal.Gpu, v.Signal);
        s.Gpu = 40;
        Assert.False(Make(s, new GameDetectorOptions { UseGpu = true, GpuThresholdPercent = 80 }).Detect().IsGaming);
        s.Gpu = null;
        Assert.False(Make(s, new GameDetectorOptions { UseGpu = true }).Detect().IsGaming);
    }

    [Fact]
    public void Library_exe_names_are_indexed_once_at_construction()
    {
        var enumerations = 0;
        var s = new FakeSignals();
        var d = new GameDetector(s, new GameDetectorOptions { GameDirs = [Steam] }, _ =>
        {
            enumerations++;
            return [Steam + @"\a\a.exe", Steam + @"\b\b.exe"];
        });
        for (var i = 0; i < 5; i++)
        {
            d.Detect();
        }

        Assert.Equal(1, enumerations);
        Assert.Equal(2, d.IndexedExeCount);
    }

    [Fact]
    public void Verdict_text_names_the_process()
    {
        var v = new GameVerdict(true, GameSignal.GameList, @"D:\g\x.exe", "game library");
        Assert.Contains(@"D:\g\x.exe", v.ToString());
        Assert.Equal("not_gaming", GameVerdict.NotGaming.ToString());
    }
}

public sealed class GameLibraryDiscoveryTests : IDisposable
{
    private readonly M2Temp _t = new("games");

    public void Dispose() => _t.Dispose();

    [Fact]
    public void Steam_libraries_come_from_libraryfolders_vdf()
    {
        var steam = _t.Dir("steam");
        var lib2 = _t.Dir("steamlib2");
        Directory.CreateDirectory(Path.Combine(steam, "steamapps", "common"));
        Directory.CreateDirectory(Path.Combine(lib2, "steamapps", "common"));
        File.WriteAllText(Path.Combine(steam, "steamapps", "libraryfolders.vdf"),
            "\"libraryfolders\"\n{\n\t\"0\"\n\t{\n\t\t\"path\"\t\t\"" + steam.Replace(@"\", @"\\") + "\"\n\t}\n\t\"1\"\n\t{\n\t\t\"path\"\t\t\"" + lib2.Replace(@"\", @"\\") + "\"\n\t}\n}\n");
        var dirs = GameLibraryDiscovery.Discover(steam, Path.Combine(_t.Root, "no-epic"));
        Assert.Equal(2, dirs.Count);
        Assert.All(dirs, d => Assert.EndsWith(@"steamapps\common", d));
    }

    [Fact]
    public void Epic_manifests_give_install_locations_and_broken_ones_are_skipped()
    {
        var man = _t.Dir("epic");
        File.WriteAllText(Path.Combine(man, "a.item"), "{\"InstallLocation\":\"" + _t.Path_("epicgame").Replace(@"\", @"\\") + "\"}");
        File.WriteAllText(Path.Combine(man, "b.item"), "{not json");
        File.WriteAllText(Path.Combine(man, "c.item"), "{\"Other\":1}");
        var dirs = GameLibraryDiscovery.Discover(steamPath: string.Empty, epicManifestDir: man);
        Assert.Single(dirs);
        Assert.EndsWith("epicgame", dirs[0]);
    }

    [Fact]
    public void Missing_everything_gives_an_empty_list()
    {
        Assert.Empty(GameLibraryDiscovery.Discover(steamPath: string.Empty, epicManifestDir: _t.Path_("nope")));
    }

    [Fact]
    public void Detector_default_enumeration_indexes_real_exe_files_and_skips_missing_dirs()
    {
        var common = _t.Dir("lib");
        File.WriteAllText(Path.Combine(_t.Dir("lib\\g1"), "g1.exe"), string.Empty);
        var s = new FakeSignals();
        var d = new GameDetector(s, new GameDetectorOptions { GameDirs = [common, _t.Path_("missing")] });
        Assert.Equal(1, d.IndexedExeCount);
    }
}
