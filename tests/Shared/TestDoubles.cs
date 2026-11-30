using System.Text.Json;
using Xiansi.Guard.Platform;

namespace Xiansi.Guard.Testing;

/// <summary>回收站替身：把项移进测试目录，并记下原路径。测试里绝不碰真实回收站。</summary>
public sealed class DirectoryRecycleBin : IRecycleBin
{
    private readonly string _dir;

    public DirectoryRecycleBin(string dir)
    {
        _dir = dir;
        Directory.CreateDirectory(dir);
    }

    public bool FailNext { get; set; }

    public int Count => Directory.GetFiles(_dir, "*.json").Length;

    public void Recycle(string path)
    {
        if (FailNext)
        {
            FailNext = false;
            throw new GuardIoException(IoCodes.RecycleUnavailable, 0, "fake failure");
        }

        var id = Guid.NewGuid().ToString("N");
        var slot = Path.Combine(_dir, id);
        Directory.CreateDirectory(slot);
        var dst = Path.Combine(slot, Path.GetFileName(path));
        if (Directory.Exists(path))
        {
            Directory.Move(path, dst);
        }
        else
        {
            File.Move(path, dst);
        }

        File.WriteAllText(Path.Combine(_dir, id + ".json"), JsonSerializer.Serialize(new { original = path, stored = dst }));
    }

    public bool? Contains(string originalPath)
    {
        foreach (var f in Directory.GetFiles(_dir, "*.json"))
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(f));
            if (string.Equals(doc.RootElement.GetProperty("original").GetString(), originalPath, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}

/// <summary>手动时钟。</summary>
public sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    private DateTimeOffset _now = start;

    public override DateTimeOffset GetUtcNow() => _now;

    public void Advance(TimeSpan by) => _now += by;
}

/// <summary>混沌测试的故障注入：命中指定点时通知测试进程并挂起，等待被强杀。</summary>
public sealed class HangAtFault(string point, Action onHit) : IFaultInjector
{
    public void Hit(string p)
    {
        if (p == point)
        {
            onHit();
            Thread.Sleep(Timeout.Infinite);
        }
    }
}

/// <summary>在指定故障点执行一个动作（用于模拟「检查与使用之间」的并发替换）。</summary>
public sealed class ActAtFault(string point, Action act) : IFaultInjector
{
    public int Hits { get; private set; }

    public void Hit(string p)
    {
        if (p == point)
        {
            Hits++;
            act();
        }
    }
}
