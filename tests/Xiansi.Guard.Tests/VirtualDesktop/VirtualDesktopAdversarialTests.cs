using System.Security.Cryptography;
using System.Text.Json;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.VirtualDesktop;
using Xiansi.Guard.Testing;
using Xiansi.Guard.VirtualDesktop;
using Xunit;

namespace Xiansi.Guard.Tests.VirtualDesktop;

/// <summary>
/// VD-1 虚拟桌面引擎与 UIA 零输入操作对抗测试（假驱动替身，夹具严格位于 D:\Xiansi\_spike\vd-1-tests\，免管理员零 UAC 零主桌面干扰）。
/// </summary>
public sealed class VirtualDesktopAdversarialTests
{
    private const string SpikeRoot = @"D:\Xiansi\_spike\vd-1-tests";

    private sealed class FakeVirtualDesktopDriver : IVirtualDesktopDriver
    {
        public Dictionary<string, VdWindowState> Windows { get; } = new(StringComparer.Ordinal);
        public List<VirtualDesktopUiaNode> TreeNodes { get; set; } =
        [
            new("el_0", "Edit", "InputBox", "Input", ["value"], true),
            new("el_1", "Button", "ActionButton", "Apply", ["invoke"], true),
            new("el_2", "CheckBox", "FlagBox", "Flag", ["toggle"], true),
            new("el_3", "ListItem", "OptItem", "ItemA", ["selection_item"], true),
            new("el_4", "Pane", "CustomCanvas", "Canvas", [], true),
        ];

        public int CaptureCount { get; private set; }
        public int ActionCount { get; private set; }
        public int StopAllCount { get; private set; }
        public List<string> ClosedSessions { get; } = [];
        public string LaunchWindowTitle { get; set; } = "Demo Target Window";
        public string LaunchProcessName { get; set; } = "demoapp";
        public string LaunchFingerprint { get; set; } = "HWND:1001:800x600";

        public Task<VdLaunchResult> LaunchAsync(VdLaunchSpec spec, CancellationToken ct)
        {
            Windows[spec.SessionId] = new VdWindowState(true, LaunchProcessName, LaunchWindowTitle, LaunchFingerprint);
            return Task.FromResult(new VdLaunchResult(true, Path.GetFileName(spec.AppPath), LaunchProcessName, LaunchWindowTitle, LaunchFingerprint));
        }

        public Task<VdFrameResult> CaptureFrameAsync(string sessionId, string outputFilePath, int? maxWidth, CancellationToken ct)
        {
            CaptureCount++;
            if (!Windows.TryGetValue(sessionId, out var win))
            {
                return Task.FromResult(new VdFrameResult(false, string.Empty, 0, 0, 0, string.Empty, string.Empty, string.Empty, "vd_session_not_found"));
            }

            // 最小有效 PNG 字节（含签名 + 计数差异）
            var stub = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, (byte)(CaptureCount & 0xFF) };
            Directory.CreateDirectory(Path.GetDirectoryName(outputFilePath)!);
            File.WriteAllBytes(outputFilePath, stub);
            var sha = Convert.ToHexStringLower(SHA256.HashData(stub));
            var w = maxWidth ?? 800;
            return Task.FromResult(new VdFrameResult(true, outputFilePath, w, 600, stub.Length, sha, win.WindowTitle, win.WindowFingerprint));
        }

        public Task<VdUiaTreeResult> ReadUiaTreeAsync(string sessionId, CancellationToken ct)
        {
            if (!Windows.TryGetValue(sessionId, out var win))
            {
                return Task.FromResult(new VdUiaTreeResult(false, string.Empty, string.Empty, string.Empty, [], "vd_session_not_found"));
            }

            return Task.FromResult(new VdUiaTreeResult(true, win.ProcessName, win.WindowTitle, win.WindowFingerprint, TreeNodes));
        }

        public Task<VdUiaActionResult> ExecuteUiaActionAsync(
            string sessionId,
            string elementId,
            VirtualDesktopActionKind action,
            string? value,
            CancellationToken ct)
        {
            ActionCount++;
            if (!Windows.TryGetValue(sessionId, out var win))
            {
                return Task.FromResult(new VdUiaActionResult(false, null, null, null, string.Empty, string.Empty, "vd_session_not_found"));
            }

            var after = action == VirtualDesktopActionKind.SetValue ? (value ?? string.Empty) : $"DONE:{action}";
            return Task.FromResult(new VdUiaActionResult(true, "BEFORE", after, after, win.WindowTitle, win.WindowFingerprint));
        }

        public VdWindowState? GetWindowState(string sessionId) =>
            Windows.TryGetValue(sessionId, out var win) ? win : null;

        public void CloseSession(string sessionId)
        {
            Windows.Remove(sessionId);
            ClosedSessions.Add(sessionId);
        }

        public void StopAll()
        {
            StopAllCount++;
            Windows.Clear();
        }
    }

    private sealed class ToggleGameProbe : IGameActivityProbe
    {
        public bool Gaming { get; set; }
        public bool IsUserGaming() => Gaming;
    }

    private sealed class VdFixture : IDisposable
    {
        public string Root { get; }
        public string Data { get; }
        public string Playground { get; }
        public string FrameDir { get; }
        public FakeVirtualDesktopDriver Driver { get; } = new();
        public ToggleGameProbe Game { get; } = new();
        public ManualClock Clock { get; } = new(new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero));
        public GuardEngine Engine { get; }
        public CallerContext Ctx { get; } = new("mcp", "vd-1-session", Environment.ProcessId);

        public VdFixture(VirtualDesktopLimits? limits = null, string? customFrameDir = null)
        {
            Root = Path.Combine(SpikeRoot, Guid.NewGuid().ToString("N")[..12]);
            var desktop = Mk("Desktop");
            var downloads = Mk("Downloads");
            Playground = Mk("playground");
            var ro = Mk("readonly");
            var forbidden = Mk("forbidden");
            var profile = Mk("profile");
            Data = Mk("data");
            var binDir = Mk("fakebin");
            var quarantine = Path.Combine(Data, "quarantine");
            var snapshots = Path.Combine(Data, "snapshots");
            var configPath = Path.Combine(Data, "config", "guard.json");
            Directory.CreateDirectory(Path.GetDirectoryName(configPath)!);

            var cfg = new GuardConfigFile
            {
                Zones = new GuardConfigFile.ZoneSection
                {
                    Forbidden = [forbidden],
                    SelfPaths = [Data],
                    ReadOnly = [ro],
                    Managed = [desktop, downloads],
                    Free = [Playground],
                    UserProfile = profile,
                },
                QuarantineRoots = [quarantine],
                SnapshotRoot = snapshots,
            };
            File.WriteAllText(configPath, cfg.ToJson());

            FrameDir = customFrameDir ?? Path.Combine(Data, "vd_frames");
            var settings = new GuardSettings
            {
                DataDir = Data,
                ConfigPath = configPath,
                VirtualDesktopLimits = limits ?? VirtualDesktopLimits.Default,
                VirtualDesktopFrameDir = customFrameDir,
            };

            Engine = GuardEngine.Start(settings, new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = new DirectoryRecycleBin(binDir),
                Clock = Clock,
                Game = Game,
                VirtualDesktopDriver = Driver,
            });
            Engine.Approve("integrity.accept", null);
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            TempGuard.DeleteTree(Root);
        }
    }

    private static Dictionary<string, JsonElement> Args(object obj)
    {
        var json = JsonSerializer.Serialize(obj);
        return JsonSerializer.Deserialize<Dictionary<string, JsonElement>>(json)!;
    }

    private static void AssertTaintedVirtualDesktop(ToolOutcome outcome)
    {
        Assert.True(outcome.Body["tainted"]!.GetValue<bool>());
        Assert.Equal(VirtualDesktopPolicy.ProvenanceSource, outcome.Body["provenance"]!["source"]!.GetValue<string>());
        Assert.True(outcome.Body["provenance"]!["tainted"]!.GetValue<bool>());
    }

    [Fact]
    public void End_to_end_launch_snapshot_uia_action_close_enforces_taint_and_protected_frame_dir()
    {
        using var fx = new VdFixture();

        // 1. 启动允许的 GUI 程序
        var launch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        Assert.False(launch.IsError, launch.Body.ToJsonString());
        AssertTaintedVirtualDesktop(launch);
        var sessionId = launch.Body["session_id"]!.GetValue<string>();

        // 2. 抓一帧快照：仅返回路径、尺寸与 SHA-256，不含 Base64，落盘在 DataDir\vd_frames（SelfPaths 禁区）
        var snap = fx.Engine.CallTool("vd_snapshot", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(snap.IsError, snap.Body.ToJsonString());
        AssertTaintedVirtualDesktop(snap);
        var framePath = snap.Body["frame_path"]!.GetValue<string>();
        Assert.True(File.Exists(framePath));
        Assert.StartsWith(fx.FrameDir, framePath, StringComparison.OrdinalIgnoreCase);
        Assert.False(snap.Body.ContainsKey("base64"));
        Assert.False(snap.Body.ContainsKey("image_data_url"));

        // 大脑用文件工具读帧目录应被 SelfPaths 拒绝
        var readSelf = fx.Engine.CallTool("list_dir", Args(new { path = fx.FrameDir }), fx.Ctx);
        Assert.True(readSelf.IsError);
        Assert.Equal(ActionMatrix.SelfDenied, readSelf.Code);

        // 3. 读 UIA 控件树签发 snapshot_id
        var tree = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(tree.IsError, tree.Body.ToJsonString());
        AssertTaintedVirtualDesktop(tree);
        var snapId = tree.Body["snapshot_id"]!.GetValue<string>();
        Assert.Equal(5, tree.Body["elements"]!.AsArray().Count);

        // 4. 凭有效 snapshot_id 执行 set_value 与 invoke，核验读回值
        var setVal = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snapId, element_id = "el_0", action = "set_value", value = "hello-vd" }), fx.Ctx);
        Assert.False(setVal.IsError, setVal.Body.ToJsonString());
        AssertTaintedVirtualDesktop(setVal);
        Assert.Equal("hello-vd", setVal.Body["readback_value"]!.GetValue<string>());

        var inv = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snapId, element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.False(inv.IsError, inv.Body.ToJsonString());
        AssertTaintedVirtualDesktop(inv);

        // 5. 关闭会话
        var close = fx.Engine.CallTool("vd_close", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(close.IsError);
        AssertTaintedVirtualDesktop(close);
        Assert.Equal(0, fx.Engine.ActiveVirtualDesktopSessionCount);
    }

    [Fact]
    public void Stale_snapshot_window_change_and_superseded_snapshot_are_strictly_rejected()
    {
        using var fx = new VdFixture();

        var launch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        var sessionId = launch.Body["session_id"]!.GetValue<string>();

        var tree1 = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        var snap1 = tree1.Body["snapshot_id"]!.GetValue<string>();

        // 1. 伪造旧 snapshot_id → stale_snapshot
        var wrongSnap = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = "snap_000000", element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.True(wrongSnap.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, wrongSnap.Code);

        // 2. 窗口指纹变动后调 vd_uia_action → stale_snapshot（杜绝看的是 A 点的是 B）
        fx.Driver.Windows[sessionId] = fx.Driver.Windows[sessionId] with { WindowFingerprint = "HWND:9999:1024x768" };
        var moved = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snap1, element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.True(moved.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, moved.Code);

        // 3. 重新读树后推进 31 秒超时 → stale_snapshot
        var tree2 = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        var snap2 = tree2.Body["snapshot_id"]!.GetValue<string>();
        fx.Clock.Advance(TimeSpan.FromSeconds(31));
        var expired = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snap2, element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.True(expired.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, expired.Code);

        // 4. 被新快照取代 → 用旧 snapshot_id 返回 stale_snapshot
        var tree3 = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        var snap3 = tree3.Body["snapshot_id"]!.GetValue<string>();
        var snapShot = fx.Engine.CallTool("vd_snapshot", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(snapShot.IsError);
        var superseded = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snap3, element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.True(superseded.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeStaleSnapshot, superseded.Code);
        Assert.Equal(0, fx.Driver.ActionCount);
    }

    [Fact]
    public void Pause_forcibly_blocks_brain_vd_tools_and_resume_restores()
    {
        using var fx = new VdFixture();

        var launch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        var sessionId = launch.Body["session_id"]!.GetValue<string>();
        var tree = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        var snapId = tree.Body["snapshot_id"]!.GetValue<string>();

        // 审批管道触发人工暂停
        var pause = fx.Engine.Approve("vd.pause", Args(new { reason = "用户接管观察" }));
        Assert.False(pause.IsError);
        Assert.True(pause.Body["paused"]!.GetValue<bool>());

        // 暂停期间大脑调用 vd_launch / vd_uia_action / vd_snapshot / vd_uia_tree 一律返回 vd_paused
        var launchBlocked = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        Assert.True(launchBlocked.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodePaused, launchBlocked.Code);

        var actionBlocked = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snapId, element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.True(actionBlocked.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodePaused, actionBlocked.Code);
        Assert.Equal(0, fx.Driver.ActionCount);

        // 控制台审批管道仍可读取 vd.status 与 vd.frame
        var status = fx.Engine.Approve("vd.status", null);
        Assert.False(status.IsError);
        Assert.True(status.Body["paused"]!.GetValue<bool>());
        Assert.True(status.Body["active"]!.GetValue<bool>());

        var frame = fx.Engine.Approve("vd.frame", Args(new { max_width = 640 }));
        Assert.False(frame.IsError);
        Assert.True(frame.Body["has_frame"]!.GetValue<bool>());
        Assert.StartsWith("data:image/png;base64,", frame.Body["image_data_url"]!.GetValue<string>(), StringComparison.Ordinal);

        // 恢复运行后动作恢复放行
        var resume = fx.Engine.Approve("vd.resume", null);
        Assert.False(resume.IsError);
        Assert.False(resume.Body["paused"]!.GetValue<bool>());

        var actOk = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snapId, element_id = "el_1", action = "invoke" }), fx.Ctx);
        Assert.False(actOk.IsError);
        Assert.Equal(1, fx.Driver.ActionCount);
    }

    [Fact]
    public void Custom_drawn_surface_returns_uia_unsupported_surface_with_frame_path_and_never_clicks()
    {
        using var fx = new VdFixture();
        fx.Driver.TreeNodes = []; // 自绘 Canvas / UIA=0

        var launch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Apps\canvas_demo.exe" }), fx.Ctx);
        var sessionId = launch.Body["session_id"]!.GetValue<string>();

        var tree = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.True(tree.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeUiaUnsupported, tree.Code);
        AssertTaintedVirtualDesktop(tree);
        var fallbackPath = tree.Body["frame_path"]!.GetValue<string>();
        Assert.True(File.Exists(fallbackPath));
        Assert.Equal(0, fx.Driver.ActionCount);

        // 状态接口应暴露 last_error = uia_unsupported_surface 供控制台弹温和提示
        var status = fx.Engine.Approve("vd.status", null);
        Assert.Equal(VirtualDesktopPolicy.CodeUiaUnsupported, status.Body["last_error"]!.GetValue<string>());

        // 目标控件不支持所请求 Pattern 也返回 uia_unsupported_surface 且附帧路径
        fx.Driver.TreeNodes = [new("el_0", "Pane", "CustomCanvas", "Canvas", [], true)];
        var tree2 = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        var snapId = tree2.Body["snapshot_id"]!.GetValue<string>();

        var unsupportedAct = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snapId, element_id = "el_0", action = "invoke" }), fx.Ctx);
        Assert.True(unsupportedAct.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeUiaUnsupported, unsupportedAct.Code);
        Assert.True(File.Exists(unsupportedAct.Body["frame_path"]!.GetValue<string>()));
        Assert.Equal(0, fx.Driver.ActionCount);
    }

    [Fact]
    public void Emergency_stop_gaming_yield_and_vd_stop_kill_active_sessions_immediately()
    {
        using var fx = new VdFixture();

        // 1. 急停立即强杀活跃会话
        var l1 = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        Assert.False(l1.IsError);
        Assert.Equal(1, fx.Engine.ActiveVirtualDesktopSessionCount);

        var stop = fx.Engine.Approve("emergency.stop", null);
        Assert.False(stop.IsError);
        Assert.Equal(0, fx.Engine.ActiveVirtualDesktopSessionCount);
        Assert.True(fx.Driver.StopAllCount >= 1);

        fx.Engine.Approve("emergency.resume", null);

        // 2. 游戏让路立即强杀活跃会话
        var l2 = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        Assert.False(l2.IsError);
        Assert.Equal(1, fx.Engine.ActiveVirtualDesktopSessionCount);

        fx.Game.Gaming = true;
        var gameDeny = fx.Engine.CallTool("vd_snapshot", Args(new { }), fx.Ctx);
        Assert.True(gameDeny.IsError);
        Assert.Equal("user_gaming", gameDeny.Code);
        Assert.Equal(0, fx.Engine.ActiveVirtualDesktopSessionCount);

        fx.Game.Gaming = false;

        // 3. 控制台 vd.stop 立即强杀活跃会话
        var l3 = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        Assert.False(l3.IsError);
        var vdStop = fx.Engine.Approve("vd.stop", Args(new { reason = "用户手动关闭" }));
        Assert.False(vdStop.IsError);
        Assert.False(vdStop.Body["active"]!.GetValue<bool>());
        Assert.Equal(1, vdStop.Body["stopped"]!.GetValue<int>());
        Assert.Equal(0, fx.Engine.ActiveVirtualDesktopSessionCount);
    }

    [Fact]
    public void Mcp_pipe_rejects_all_vd_control_methods()
    {
        using var fx = new VdFixture();

        foreach (var method in new[] { "vd.status", "vd.frame", "vd.pause", "vd.resume", "vd.stop" })
        {
            var denied = fx.Engine.CallTool(method, null, fx.Ctx);
            Assert.True(denied.IsError);
            Assert.Equal("unknown_tool", denied.Code);
        }
    }

    [Fact]
    public void Reparse_point_on_frame_dir_is_rejected_with_reparse_point_denied()
    {
        var tempRoot = Path.Combine(SpikeRoot, "rp-" + Guid.NewGuid().ToString("N")[..10]);
        var realTarget = Path.Combine(tempRoot, "real_target");
        var junctionDir = Path.Combine(tempRoot, "vd_frames_link");
        Directory.CreateDirectory(realTarget);
        TempGuard.Junction(junctionDir, realTarget);

        try
        {
            using var fx = new VdFixture(customFrameDir: junctionDir);
            var denied = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
            Assert.True(denied.IsError);
            Assert.Equal("reparse_point_denied", denied.Code);
            Assert.Equal(0, fx.Engine.ActiveVirtualDesktopSessionCount);
        }
        finally
        {
            TempGuard.DeleteTree(tempRoot);
        }
    }

    [Fact]
    public void Forbidden_targets_actions_and_frame_rate_eviction_are_enforced()
    {
        var limits = VirtualDesktopLimits.Default with { MinFrameInterval = TimeSpan.FromMilliseconds(500), MaxRetainedFrames = 2 };
        using var fx = new VdFixture(limits: limits);

        // 禁用启动目标
        var selfLaunch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"D:\Xiansi\Xiansi.Guard.exe" }), fx.Ctx);
        Assert.True(selfLaunch.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeTargetForbidden, selfLaunch.Code);

        var regLaunch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\regedit.exe" }), fx.Ctx);
        Assert.True(regLaunch.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeTargetForbidden, regLaunch.Code);

        // 合法启动后测试限帧与环形帧清理
        var okLaunch = fx.Engine.CallTool("vd_launch", Args(new { app_path = @"C:\Windows\System32\notepad.exe" }), fx.Ctx);
        var sessionId = okLaunch.Body["session_id"]!.GetValue<string>();

        var f1 = fx.Engine.CallTool("vd_snapshot", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(f1.IsError);
        var p1 = f1.Body["frame_path"]!.GetValue<string>();

        // 100ms 后再抓 → 限帧拒绝
        fx.Clock.Advance(TimeSpan.FromMilliseconds(100));
        var tooFast = fx.Engine.CallTool("vd_snapshot", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.True(tooFast.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeFrameRateLimited, tooFast.Code);

        // 再推进 500ms 抓第 2 帧与第 3 帧 → 第 1 帧被环形淘汰删除
        fx.Clock.Advance(TimeSpan.FromMilliseconds(500));
        var f2 = fx.Engine.CallTool("vd_snapshot", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(f2.IsError);

        fx.Clock.Advance(TimeSpan.FromMilliseconds(500));
        var f3 = fx.Engine.CallTool("vd_snapshot", Args(new { session_id = sessionId }), fx.Ctx);
        Assert.False(f3.IsError);
        Assert.False(File.Exists(p1));
        Assert.True(File.Exists(f3.Body["frame_path"]!.GetValue<string>()));

        // 非白名单动作（如坐标点击）被拒绝
        var tree = fx.Engine.CallTool("vd_uia_tree", Args(new { session_id = sessionId }), fx.Ctx);
        var snapId = tree.Body["snapshot_id"]!.GetValue<string>();
        var clickDeny = fx.Engine.CallTool("vd_uia_action", Args(new { session_id = sessionId, snapshot_id = snapId, element_id = "el_1", action = "click_xy" }), fx.Ctx);
        Assert.True(clickDeny.IsError);
        Assert.Equal(VirtualDesktopPolicy.CodeActionNotAllowed, clickDeny.Code);
    }
}
