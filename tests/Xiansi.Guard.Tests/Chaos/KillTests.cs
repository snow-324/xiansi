using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Chaos;

/// <summary>
/// 混沌测试：在预隔离移动、确认删除、永久删除、恢复、自由区删除、新建、改写、移动的各个故障点强杀 Guard 进程，
/// 重启后按意图日志对账：不能丢文件，也不能残留半完成的状态。
/// </summary>
public sealed class KillTests : IDisposable
{
    private readonly TempGuard g = new();

    public void Dispose() => g.Dispose();

    public static string HostExe()
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));
        var config = dir.Parent!.Name; // bin\<Debug|Release>\net10.0-windows\
        while (dir.Name != "tests")
        {
            dir = dir.Parent!;
        }

        return Path.Combine(dir.FullName, "Xiansi.Guard.TestHost", "bin", config, "net10.0-windows", "Xiansi.Guard.TestHost.exe");
    }

    /// <summary>启动 Guard 子进程，跑到故障点后强杀。返回子进程输出（用于诊断）。</summary>
    private string RunAndKill(string fault, string scenario, params string[] extra)
    {
        g.StopEngine();
        var psi = new ProcessStartInfo(HostExe())
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in new[] { "chaos", g.Data, g.ConfigPath, g.BinDir, fault, scenario }.Concat(extra))
        {
            psi.ArgumentList.Add(a);
        }

        using var p = Process.Start(psi)!;
        var output = new System.Text.StringBuilder();
        var ready = new TaskCompletionSource();
        p.OutputDataReceived += (_, e) =>
        {
            if (e.Data == null)
            {
                return;
            }

            lock (output)
            {
                output.AppendLine(e.Data);
            }

            if (e.Data.StartsWith("READY", StringComparison.Ordinal))
            {
                ready.TrySetResult();
            }
        };
        p.ErrorDataReceived += (_, e) =>
        {
            lock (output)
            {
                output.AppendLine("ERR " + e.Data);
            }
        };
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();
        var ok = ready.Task.Wait(TimeSpan.FromSeconds(60));
        p.Kill(entireProcessTree: true);
        p.WaitForExit(10000);
        Assert.True(ok, "故障点没有命中：" + output);
        g.Restart();
        return output.ToString();
    }

    private void AssertNoHalfState()
    {
        using var c = new SqliteConnection($"Data Source={Path.Combine(g.Data, "guard.db")};Mode=ReadOnly;Pooling=False");
        // 库由 Guard 独占：通过 Guard 自己的接口检查
        Assert.Equal("ok", Str(g.Ap("integrity.verify"), "audit"));
        Assert.Equal(0L, (long)g.Engine.Db.Scalar("SELECT COUNT(*) FROM intents WHERE state='begun'")!);
        Assert.Equal(0L, (long)g.Engine.Db.Scalar("SELECT COUNT(*) FROM cards WHERE state='Executing'")!);
        foreach (var root in new[] { g.Downloads, g.Desktop, g.Playground })
        {
            Assert.Empty(Directory.GetFiles(root, "~xiansi-*", SearchOption.AllDirectories));
        }

        Assert.False((bool)g.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
    }

    private int Copies(string name) =>
        new[] { g.Downloads, g.Desktop, g.Playground, g.Quarantine, g.BinDir, g.Snapshots }
            .Where(Directory.Exists)
            .Sum(d => Directory.GetFiles(d, name, SearchOption.AllDirectories).Length);

    private string NewCard(string name, bool preQuarantine)
    {
        g.Ap("settings.set_pre_quarantine", ("enabled", preQuarantine));
        var f = g.MakeFile(g.Downloads, name, "payload-" + name);
        var r = g.Call("request_delete_file", ("path", f), ("reason", "chaos"));
        Assert.False(r.IsError, r.Body.ToJsonString());
        return Str(r, "card_id");
    }

    private Xiansi.Guard.Engine.CardRow Card(string id) => g.Engine.LoadCard(id)!;

    [Theory]
    [InlineData("quarantine.after_intent")]
    [InlineData("quarantine.after_move")]
    public void Kill_during_pre_quarantine_move(string fault)
    {
        g.Ap("settings.set_pre_quarantine", ("enabled", true));
        var f = g.MakeFile(g.Downloads, "pq.bin", "precious");
        RunAndKill(fault, "request-delete", f);
        AssertNoHalfState();
        Assert.Equal(1, Copies("pq.bin"));
        var card = Assert.Single(g.Engine.LoadCards("1=1"));
        Assert.Equal(Xiansi.Guard.Policy.CardState.Pending, card.State);
        Assert.True(File.Exists(card.CurrentPath), "卡片记录的位置必须就是文件实际所在的位置");
        Assert.Equal(fault == "quarantine.after_move" ? Xiansi.Guard.Policy.CardLocation.Quarantined : Xiansi.Guard.Policy.CardLocation.InPlace, card.Location);
        // 之后照常可以拒绝（隔离区里的会被放回原处）
        Assert.False(g.Ap("cards.reject", ("card_id", card.Id)).IsError);
        Assert.Equal("precious", File.ReadAllText(f));
    }

    [Theory]
    [InlineData("card.after_intent", false)]
    [InlineData("card.before_recycle", false)]
    [InlineData("card.after_io", true)]
    [InlineData("card.after_intent", true)]
    public void Kill_during_confirm(string fault, bool quarantined)
    {
        var id = NewCard("c.bin", quarantined);
        RunAndKill(fault, "confirm", id);
        AssertNoHalfState();
        Assert.Equal(1, Copies("c.bin"));
        var card = Card(id);
        if (fault == "card.after_io")
        {
            Assert.Equal(Xiansi.Guard.Policy.CardState.Recycled, card.State);
            Assert.Equal(1, g.Bin.Count);
        }
        else
        {
            Assert.Equal(Xiansi.Guard.Policy.CardState.Pending, card.State);
            Assert.True(File.Exists(card.CurrentPath));
            Assert.Equal(0, g.Bin.Count);
            Assert.Equal("Recycled", Str(g.Ap("cards.confirm", ("card_id", id)), "status"));
        }
    }

    [Theory]
    [InlineData("card.after_intent")]
    [InlineData("card.after_io")]
    public void Kill_during_permanent_delete(string fault)
    {
        var id = NewCard("p.bin", false);
        var nonce = Str(g.Ap("cards.confirm", ("card_id", id), ("permanent", true)), "confirm_nonce");
        RunAndKill(fault, "confirm-permanent", id, nonce);
        AssertNoHalfState();
        var card = Card(id);
        if (fault == "card.after_io")
        {
            Assert.Equal(Xiansi.Guard.Policy.CardState.PermanentlyDeleted, card.State);
            Assert.Equal(0, Copies("p.bin"));
        }
        else
        {
            // 回滚到待确认：永久删除必须重新走两次确认
            Assert.Equal(Xiansi.Guard.Policy.CardState.Pending, card.State);
            Assert.Equal(1, Copies("p.bin"));
        }
    }

    [Theory]
    [InlineData("card.after_intent")]
    [InlineData("card.after_io")]
    public void Kill_during_restore_from_quarantine(string fault)
    {
        var id = NewCard("r.bin", true);
        RunAndKill(fault, "reject", id);
        AssertNoHalfState();
        Assert.Equal(1, Copies("r.bin"));
        var card = Card(id);
        Assert.True(File.Exists(card.CurrentPath));
        Assert.Equal(fault == "card.after_io" ? Xiansi.Guard.Policy.CardState.Restored : Xiansi.Guard.Policy.CardState.Pending, card.State);
    }

    [Theory]
    [InlineData("zdelete.after_intent")]
    [InlineData("zdelete.after_io")]
    public void Kill_during_free_zone_delete(string fault)
    {
        var f = g.MakeFile(g.Playground, "z.bin", "z");
        RunAndKill(fault, "free-delete", f);
        AssertNoHalfState();
        Assert.Equal(1, Copies("z.bin"));
        Assert.Equal(fault == "zdelete.after_intent", File.Exists(f));
    }

    [Theory]
    [InlineData("create.after_intent")]
    [InlineData("create.before_rename")]
    [InlineData("create.after_io")]
    public void Kill_during_create(string fault)
    {
        var target = Path.Combine(g.Playground, "new.txt");
        RunAndKill(fault, "create", target);
        AssertNoHalfState();
        Assert.Equal(fault == "create.after_io", File.Exists(target));
        if (File.Exists(target))
        {
            Assert.Equal("chaos", File.ReadAllText(target));
        }
    }

    [Theory]
    [InlineData("write.after_intent")]
    [InlineData("write.after_io")]
    public void Kill_during_write_rolls_back_from_snapshot(string fault)
    {
        var f = g.MakeFile(g.Playground, "w.txt", "before");
        RunAndKill(fault, "write", f);
        AssertNoHalfState();
        Assert.Equal("before", File.ReadAllText(f));
    }

    [Theory]
    [InlineData("move.after_intent")]
    [InlineData("move.after_io")]
    public void Kill_during_move(string fault)
    {
        var src = g.MakeFile(g.Downloads, "m.bin", "m");
        var dst = Path.Combine(g.Downloads, "m2.bin");
        RunAndKill(fault, "move", src, dst);
        AssertNoHalfState();
        Assert.Equal(1, Copies("m.bin") + Copies("m2.bin"));
        Assert.Equal(fault == "move.after_io", File.Exists(dst));
    }
}
