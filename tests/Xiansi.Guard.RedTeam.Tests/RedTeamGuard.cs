using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 红队用的临时 Guard。全部目录都在 D:\Xiansi\_spike\m1-redteam\&lt;随机&gt;\ 下，回收站用替身。
/// 与 M1 测试的 TempGuard 不同：闲思自身的几个存储区故意分开放（store\data 有打开的库，store2 里只有快照区和隔离区），
/// 便于检验「自身文件的上级目录」这类问题。
/// </summary>
public sealed class RedTeamGuard : IDisposable
{
    public const string BaseRoot = @"D:\Xiansi\_spike\m1-redteam";

    public RedTeamGuard(Func<GuardSettings, GuardSettings>? tweak = null, IGuardFileSystem? fs = null, IRecycleBin? bin = null, IFaultInjector? faults = null)
    {
        Root = Path.Combine(BaseRoot, Guid.NewGuid().ToString("N")[..10]);
        Desktop = Mk("Desktop");
        Downloads = Mk("Downloads");
        Playground = Mk("playground");
        ReadOnlyDir = Mk("readonly");
        Forbidden = Mk("forbidden");
        Profile = Mk("profile");
        Store = Mk("store");
        Store2 = Mk("store2");
        Data = Path.Combine(Store, "data");
        Directory.CreateDirectory(Data);
        Directory.CreateDirectory(Path.Combine(Profile, ".ssh"));
        Snapshots = Path.Combine(Store2, "snapshots");
        Quarantine = Path.Combine(Store2, "quarantine");
        BinDir = Mk("fakebin");
        ConfigPath = Path.Combine(Data, "config", "guard.json");
        Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
        File.WriteAllText(ConfigPath, Config.ToJson());
        Clock = new ManualClock(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        FakeBin = new DirectoryRecycleBin(BinDir);
        Bin = bin ?? FakeBin;
        Fs = fs ?? new Win32FileSystem();
        Faults = faults ?? new NoFaults();
        _tweak = tweak ?? (s => s);
        Engine = StartEngine();
        Engine.Approve("integrity.accept", null);
    }

    private readonly Func<GuardSettings, GuardSettings> _tweak;

    public string Root { get; }
    public string Desktop { get; }
    public string Downloads { get; }
    public string Playground { get; }
    public string ReadOnlyDir { get; }
    public string Forbidden { get; }
    public string Profile { get; }
    public string Store { get; }
    public string Store2 { get; }
    public string Data { get; }
    public string Snapshots { get; }
    public string Quarantine { get; }
    public string BinDir { get; }
    public string ConfigPath { get; }
    public ManualClock Clock { get; }
    public DirectoryRecycleBin FakeBin { get; }
    public IRecycleBin Bin { get; }
    public IGuardFileSystem Fs { get; }
    public IFaultInjector Faults { get; set; }
    public GuardEngine Engine { get; private set; }
    public CallerContext Ctx { get; } = new("test", "session-redteam", Environment.ProcessId);

    public GuardSettings Settings => _tweak(new GuardSettings { DataDir = Data, ConfigPath = ConfigPath });

    public GuardConfigFile Config => new()
    {
        Zones = new GuardConfigFile.ZoneSection
        {
            Forbidden = [Forbidden],
            SelfPaths = [Data],
            ReadOnly = [ReadOnlyDir],
            Managed = [Desktop, Downloads],
            Free = [Playground],
            UserProfile = Profile,
        },
        QuarantineRoots = [Quarantine],
        SnapshotRoot = Snapshots,
    };

    public GuardEngine StartEngine() => GuardEngine.Start(Settings, new GuardServices
    {
        Fs = Fs,
        RecycleBin = Bin,
        Faults = new DelegatingFaults(this),
        Clock = Clock,
    });

    public void Restart()
    {
        Engine.Dispose();
        Engine = StartEngine();
    }

    private string Mk(string name)
    {
        var p = Path.Combine(Root, name);
        Directory.CreateDirectory(p);
        return p;
    }

    public static Dictionary<string, JsonElement> Args(params (string K, object? V)[] kv) =>
        kv.ToDictionary(x => x.K, x => JsonSerializer.SerializeToElement(x.V));

    public ToolOutcome Call(string tool, params (string K, object? V)[] kv) => Engine.CallTool(tool, Args(kv), Ctx);

    public ToolOutcome Ap(string method, params (string K, object? V)[] kv) => Engine.Approve(method, kv.Length == 0 ? null : Args(kv));

    public string MakeFile(string dir, string name, string content = "hello")
    {
        var p = Path.Combine(dir, name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        File.WriteAllText(p, content);
        return p;
    }

    public static string Str(ToolOutcome o, string key) => o.Body[key]?.GetValue<string>() ?? "";

    /// <summary>这次调用生成了越权请求卡片，返回卡片 ID。</summary>
    public static string Escalated(ToolOutcome o)
    {
        Assert.False(o.IsError, o.Body.ToJsonString());
        Assert.Equal("pending_approval", Str(o, "status"));
        return Str(o, "card_id");
    }

    public JsonArray Cards(string? state = null)
    {
        var r = state == null ? Ap("cards.list") : Ap("cards.list", ("state", state));
        return r.Body["cards"]!.AsArray();
    }

    /// <summary>控制台（Shell）能拿到的、关于这张卡片的全部信息（cards.list 里的那一项）。</summary>
    public JsonObject CardAsShown(string id) =>
        Cards().Select(c => c!.AsObject()).Single(c => c["card_id"]!.GetValue<string>() == id);

    public void Dispose()
    {
        try
        {
            Engine.Dispose();
        }
        catch (ObjectDisposedException)
        {
        }

        DeleteTree(Root);
    }

    public static void DeleteTree(string root)
    {
        if (!Directory.Exists(root))
        {
            return;
        }

        for (var attempt = 0; attempt < 6; attempt++)
        {
            try
            {
                foreach (var d in Directory.EnumerateDirectories(root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true }).ToList())
                {
                    var di = new DirectoryInfo(d);
                    if (di.Exists && di.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        di.Delete();
                    }
                }

                foreach (var f in Directory.EnumerateFiles(root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0, IgnoreInaccessible = true }))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }

                Directory.Delete(@"\\?\" + root, recursive: true);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(250);
            }
        }
    }

    // ------------------------------------------------------------------ 链接工具（都不需要管理员）

    public static void Junction(string link, string target)
    {
        var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /J \"{link}\" \"{target}\"")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        using var p = Process.Start(psi)!;
        p.WaitForExit();
        if (!Directory.Exists(link))
        {
            throw new InvalidOperationException("mklink /J failed: " + p.StandardError.ReadToEnd());
        }
    }

    /// <summary>建稀疏文件：逻辑大小 <paramref name="length"/>，几乎不占磁盘。</summary>
    public static void MakeSparse(string path, long length, ReadOnlySpan<byte> head = default, ReadOnlySpan<byte> tail = default)
    {
        using var fs = new FileStream(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.None);
        if (!DeviceIoControl(fs.SafeFileHandle.DangerousGetHandle(), 0x000900C4 /* FSCTL_SET_SPARSE */, 0, 0, 0, 0, out _, 0))
        {
            throw new IOException("FSCTL_SET_SPARSE failed: " + Marshal.GetLastPInvokeError());
        }

        fs.SetLength(length);
        if (!head.IsEmpty)
        {
            fs.Position = 0;
            fs.Write(head);
        }

        if (!tail.IsEmpty)
        {
            fs.Position = length - tail.Length;
            fs.Write(tail);
        }
    }

    [DllImport("kernel32", SetLastError = true)]
    private static extern bool DeviceIoControl(nint h, uint code, nint inBuf, int inSize, nint outBuf, int outSize, out int returned, nint overlapped);

    /// <summary>故障点转发给测试当前设定的 <see cref="Faults"/>（引擎启动后还能替换）。</summary>
    private sealed class DelegatingFaults(RedTeamGuard g) : IFaultInjector
    {
        public void Hit(string point) => g.Faults.Hit(point);
    }
}
