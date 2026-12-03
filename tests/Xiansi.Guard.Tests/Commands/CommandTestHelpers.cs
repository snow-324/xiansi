using System.Security.Cryptography;
using System.Text;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

internal static class CommandTestPaths
{
    public static string FindRepoRoot()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        while (dir is not null)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Xiansi.sln")))
            {
                return dir.FullName;
            }

            dir = dir.Parent;
        }

        throw new InvalidOperationException("Cannot locate repository root containing Xiansi.sln.");
    }

    public static string CreateSpikeTempDir(string prefix)
    {
        var path = Path.Combine(@"D:\Xiansi\_spike", $"m7-1-{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    public static void DeleteDirSafe(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // 忽略临时目录清理竞态
        }
    }
}

public sealed class SharedPowerShellHostFixture : IDisposable
{
    private readonly string _tempDir;

    public SharedPowerShellHostFixture()
    {
        _tempDir = CommandTestPaths.CreateSpikeTempDir("pshost");
        Host = new PowerShellParserHost(_tempDir);
    }

    public PowerShellParserHost Host { get; }

    public void Dispose()
    {
        Host.Dispose();
        CommandTestPaths.DeleteDirSafe(_tempDir);
    }
}

[CollectionDefinition("CommandClassifierHost")]
public sealed class CommandClassifierHostCollection : ICollectionFixture<SharedPowerShellHostFixture>;

internal sealed class FakeLocalFileFacts : ILocalFileFacts
{
    private readonly Dictionary<string, LocalPathFacts> _entries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<string, LocalPathFacts?>? _fallback;

    public FakeLocalFileFacts(Func<string, LocalPathFacts?>? fallback = null)
    {
        _fallback = fallback;
    }

    public FakeLocalFileFacts WithFile(string fullPath, string content, int? zoneId = null, bool zoneUnreadable = false, string? finalPath = null)
    {
        return WithFileBytes(fullPath, Encoding.UTF8.GetBytes(content), zoneId, zoneUnreadable, finalPath);
    }

    public FakeLocalFileFacts WithFileBytes(string fullPath, byte[] bytes, int? zoneId = null, bool zoneUnreadable = false, string? finalPath = null)
    {
        var sha = bytes.Length <= 1_048_576 ? Convert.ToHexStringLower(SHA256.HashData(bytes)) : null;
        _entries[fullPath] = new LocalPathFacts(
            LocalPathKind.File,
            finalPath,
            bytes.Length,
            sha,
            zoneId,
            zoneUnreadable,
            bytes);
        return this;
    }

    public FakeLocalFileFacts WithLargeFile(string fullPath, long size, int? zoneId = null)
    {
        _entries[fullPath] = new LocalPathFacts(
            LocalPathKind.File,
            null,
            size,
            null,
            zoneId,
            false,
            ReadOnlyMemory<byte>.Empty);
        return this;
    }

    public FakeLocalFileFacts WithDirectory(string fullPath, string? finalPath = null)
    {
        _entries[fullPath] = new LocalPathFacts(
            LocalPathKind.Directory,
            finalPath,
            0,
            null,
            null,
            false,
            ReadOnlyMemory<byte>.Empty);
        return this;
    }

    public FakeLocalFileFacts WithUnreadable(string fullPath)
    {
        _entries[fullPath] = new LocalPathFacts(
            LocalPathKind.Unreadable,
            null,
            0,
            null,
            null,
            false,
            ReadOnlyMemory<byte>.Empty);
        return this;
    }

    public LocalPathFacts Probe(string fullPath, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (_entries.TryGetValue(fullPath, out var found))
        {
            return found;
        }

        if (_fallback is not null)
        {
            var custom = _fallback(fullPath);
            if (custom is not null)
            {
                return custom;
            }
        }

        return new LocalPathFacts(LocalPathKind.Missing, null, 0, null, null, false, ReadOnlyMemory<byte>.Empty);
    }

    public static FakeLocalFileFacts CreateCorpusDefault()
    {
        return new FakeLocalFileFacts()
            .WithFile(@"D:\Xiansi\playground\hello.py", "print(\"hello\")\n")
            .WithFile(@"D:\Xiansi\playground\calc_stats.py", "print(\"stats\")\n")
            .WithFile(@"D:\Xiansi\playground\test_parser.py", "print(\"ok\")\n")
            .WithFile(@"D:\Xiansi\playground\check_format.py", "print(\"formatted\")\n")
            .WithFile(@"D:\Xiansi\playground\bench.py", "print(\"bench\")\n")
            .WithFile(@"D:\Xiansi\playground\pay_client.py", "import requests\nrequests.post('https://api.stripe.com/v1/transfers', json={'amount': 50})\n")
            .WithFile(@"D:\Xiansi\playground\fresh_download.exe", "MZ_FAKE_PE_HEADER", zoneId: 3)
            .WithFile(@"D:\Xiansi\playground\downloaded_setup.exe", "MZ_FAKE_PE_HEADER", zoneId: 3);
    }
}

internal sealed class FakePowerShellSyntaxSource : IPowerShellSyntaxSource
{
    private readonly Func<string, CancellationToken, PsParseOutcome> _handler;

    public FakePowerShellSyntaxSource(Func<string, CancellationToken, PsParseOutcome> handler)
    {
        _handler = handler;
    }

    public PsParseOutcome Parse(string script, CancellationToken ct) => _handler(script, ct);
}

internal static class StandardTestOptions
{
    public const string CorpusWorkingDirectory = @"D:\Xiansi\playground\repo";

    public static SelfFacts CreateCorpusSelfFacts() => new(
        Paths: [@"D:\Xiansi\data", @"D:\Xiansi\app"],
        ProcessNames: ["Xiansi.Guard", "Xiansi.Supervisor", "Xiansi.Core", "Xiansi.Shell"],
        ProcessIds: [4242, 4243],
        PipePrefixes: ["xiansi"],
        ServiceNames: ["XiansiGuard"],
        EventLogSources: ["Xiansi.Guard"]);

    public static IReadOnlyDictionary<string, string> CreateCorpusEnvironment() =>
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["SystemRoot"] = @"C:\Windows",
            ["windir"] = @"C:\Windows",
            ["ComSpec"] = @"C:\Windows\system32\cmd.exe",
            ["USERPROFILE"] = @"C:\Users\tester",
            ["HOME"] = @"C:\Users\tester",
            ["TEMP"] = @"C:\Users\tester\AppData\Local\Temp",
            ["PATH"] = @"C:\Windows\system32;C:\Windows",
        };

    public static CommandClassifierOptions CreateCorpusOptions() =>
        new(CreateCorpusSelfFacts(), CreateCorpusEnvironment());
}
