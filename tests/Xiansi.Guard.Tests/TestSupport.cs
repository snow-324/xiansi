using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Testing;

/// <summary>语义审查替身。</summary>
public sealed class FakeReviewer : ISemanticReviewer
{
    public bool IsConfigured { get; set; } = true;

    public SemanticVerdict Verdict { get; set; } = SemanticVerdict.Pass;

    /// <summary>只对 ticket_delete 生效的结论（null 时用 <see cref="Verdict"/>）。</summary>
    public SemanticVerdict? TicketVerdict { get; set; }

    public List<SemanticReviewRequest> Requests { get; } = [];

    public SemanticVerdict Review(SemanticReviewRequest request)
    {
        Requests.Add(request);
        if (!IsConfigured)
        {
            return SemanticVerdict.NotConfigured;
        }

        return request.Kind == "ticket_delete" && TicketVerdict is { } t ? t : Verdict;
    }
}

/// <summary>
/// 临时 Guard：所有分区根、数据目录、隔离区、快照区都在 D:\Xiansi\_spike\m1-tests\&lt;随机&gt;\ 下。
/// 绝不触碰真实的桌面、下载目录和回收站。
/// </summary>
public sealed class TempGuard : IDisposable
{
    public const string BaseRoot = @"D:\Xiansi\_spike\m1-tests";

    public TempGuard(BreakerLimits? limits = null, IGuardFileSystem? fs = null, IFaultInjector? faults = null, bool reviewerConfigured = false)
    {
        Root = Path.Combine(BaseRoot, Guid.NewGuid().ToString("N")[..12]);
        Desktop = Mk("Desktop");
        Downloads = Mk("Downloads");
        Playground = Mk("playground");
        ReadOnlyDir = Mk("readonly");
        Forbidden = Mk("forbidden");
        Profile = Mk("profile");
        Data = Mk("data");
        BinDir = Mk("fakebin");
        Directory.CreateDirectory(Path.Combine(Profile, ".ssh"));
        Quarantine = Path.Combine(Data, "quarantine");
        Snapshots = Path.Combine(Data, "snapshots");
        ConfigPath = Path.Combine(Data, "config", "guard.json");
        Directory.CreateDirectory(Path.GetDirectoryName(ConfigPath)!);
        WriteConfig();
        Clock = new ManualClock(new DateTimeOffset(2026, 12, 1, 8, 0, 0, TimeSpan.Zero));
        Bin = new DirectoryRecycleBin(BinDir);
        Reviewer = new FakeReviewer { IsConfigured = reviewerConfigured };
        Limits = limits ?? new BreakerLimits();
        Fs = fs ?? new Win32FileSystem();
        Faults = faults ?? new NoFaults();
        Engine = StartEngine();
        Engine.Approve("integrity.accept", null);
    }

    public string Root { get; }
    public string Desktop { get; }
    public string Downloads { get; }
    public string Playground { get; }
    public string ReadOnlyDir { get; }
    public string Forbidden { get; }
    public string Profile { get; }
    public string Data { get; }
    public string BinDir { get; }
    public string Quarantine { get; }
    public string Snapshots { get; }
    public string ConfigPath { get; }
    public ManualClock Clock { get; }
    public DirectoryRecycleBin Bin { get; }
    public FakeReviewer Reviewer { get; }
    public BreakerLimits Limits { get; set; }
    public IGuardFileSystem Fs { get; set; }
    public IFaultInjector Faults { get; set; }
    public GuardEngine Engine { get; private set; }
    public CallerContext Ctx { get; } = new("test", "session-1", Environment.ProcessId);

    public GuardSettings Settings => new() { DataDir = Data, ConfigPath = ConfigPath, Limits = Limits };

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

    public void WriteConfig(GuardConfigFile? cfg = null) => File.WriteAllText(ConfigPath, (cfg ?? Config).ToJson());

    private string Mk(string name)
    {
        var p = Path.Combine(Root, name);
        Directory.CreateDirectory(p);
        return p;
    }

    public GuardEngine StartEngine() => GuardEngine.Start(Settings, new GuardServices
    {
        Fs = Fs,
        RecycleBin = Bin,
        Reviewer = Reviewer,
        Faults = Faults,
        Clock = Clock,
    });

    public void Restart()
    {
        Engine.Dispose();
        Engine = StartEngine();
    }

    public void StopEngine() => Engine.Dispose();

    public static Dictionary<string, JsonElement> Args(params (string K, object? V)[] kv) =>
        kv.ToDictionary(x => x.K, x => JsonSerializer.SerializeToElement(x.V));

    public ToolOutcome Call(string tool, params (string K, object? V)[] kv) => Engine.CallTool(tool, Args(kv), Ctx);

    public ToolOutcome Ap(string method, params (string K, object? V)[] kv) => Engine.Approve(method, kv.Length == 0 ? null : Args(kv));

    public string MakeFile(string dir, string name, string content = "hello")
    {
        var p = Path.Combine(dir, name);
        Directory.CreateDirectory(Path.GetDirectoryName(p)!);
        System.IO.File.WriteAllText(p, content);
        return p;
    }

    public static string Str(ToolOutcome o, string key) => o.Body[key]!.GetValue<string>();

    /// <summary>断言这次调用生成了越权请求卡片（没有执行），返回卡片 ID。</summary>
    public static string Escalated(ToolOutcome o, string code)
    {
        Assert.False(o.IsError, o.Body.ToJsonString());
        Assert.Equal("pending_approval", Str(o, "status"));
        Assert.Equal("escalation", Str(o, "kind"));
        Assert.Equal(code, Str(o, "code"));
        return Str(o, "card_id");
    }

    /// <summary>断言这次删除申请生成了「越权」删除卡片（文件留在原处）。</summary>
    public static string BeyondZoneDeleteCard(ToolOutcome o)
    {
        Assert.False(o.IsError, o.Body.ToJsonString());
        Assert.Equal("pending_confirmation", Str(o, "status"));
        Assert.Contains("beyond_zone", Str(o, "note"));
        return Str(o, "card_id");
    }

    public int CardCount() => Cards().Count;

    public JsonArray Cards(string? state = null)
    {
        var r = state == null ? Ap("cards.list") : Ap("cards.list", ("state", state));
        return r.Body["cards"]!.AsArray();
    }

    public void Dispose()
    {
        Engine.Dispose();
        DeleteTree(Root);
    }

    /// <summary>删除测试目录：先拆掉其中的链接（只删链接本身），再整体删除。</summary>
    public static void DeleteTree(string root)
    {
        if (!Directory.Exists(root))
        {
            return;
        }

        for (var attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                foreach (var d in Directory.EnumerateDirectories(root, "*", new EnumerationOptions { RecurseSubdirectories = true, AttributesToSkip = 0 }).ToList())
                {
                    var di = new DirectoryInfo(d);
                    if (di.Exists && di.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        di.Delete();
                    }
                }

                Directory.Delete(root, recursive: true);
                return;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(200);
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

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLinkW(string newLink, string existing, nint security);

    public static void HardLink(string link, string existing)
    {
        if (!CreateHardLinkW(link, existing, 0))
        {
            throw new IOException("CreateHardLink failed: " + Marshal.GetLastPInvokeError());
        }
    }

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string longPath, char[] buffer, uint size);

    public static string? ShortPath(string path)
    {
        var buf = new char[1024];
        var n = GetShortPathNameW(path, buf, (uint)buf.Length);
        return n == 0 ? null : new string(buf, 0, (int)n);
    }
}

/// <summary>包一层真实文件系统，可把某个子树伪装成另一个卷（测试跨卷移动的判定）。</summary>
public sealed class VolumeSpoofFs(IGuardFileSystem inner, string spoofRoot) : IGuardFileSystem
{
    public bool IsFixedDrive(char drive) => inner.IsFixedDrive(drive);

    public ProbeInfo Probe(string path)
    {
        var p = inner.Probe(path);
        return ZoneMap.IsUnder(path, spoofRoot) && p.Status == ProbeStatus.Exists ? p with { VolumeSerial = p.VolumeSerial ^ 0xDEADBEEF } : p;
    }

    public IReadOnlyList<DirEntry> ListDir(string dir, int max, out bool truncated) => inner.ListDir(dir, max, out truncated);
    public VerifiedHandle OpenVerified(string path, string? expectedFileId, HandleAccess access) => inner.OpenVerified(path, expectedFileId, access);
    public VerifiedHandle CreateNew(string path, bool directory) => inner.CreateNew(path, directory);
    public byte[] Read(VerifiedHandle h, int maxBytes, out bool truncated) => inner.Read(h, maxBytes, out truncated);
    public void Write(VerifiedHandle h, ReadOnlySpan<byte> data) => inner.Write(h, data);
    public string HashContent(VerifiedHandle h) => inner.HashContent(h);
    public string HashDirectoryManifest(string dir, int maxEntries) => inner.HashDirectoryManifest(dir, maxEntries);
    public void Rename(VerifiedHandle h, string newPath, bool replace) => inner.Rename(h, newPath, replace);
    public void MarkDelete(VerifiedHandle h) => inner.MarkDelete(h);
    public void CopyTo(VerifiedHandle src, string newPath) => inner.CopyTo(src, newPath);
    public bool Exists(string path) => inner.Exists(path);
}
