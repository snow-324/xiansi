using System.Collections.Concurrent;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.RedTeam.RedTeamGuard;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 优先级 4：竞态（报告 RT-10）。攻击者 A2 = MXC 容器里的代码，能在自由区里建 Junction、改名、抢时间窗口。
/// 「检查」和「改名」之间，目的地的父目录可以被换成 Junction：Guard 按路径改名，文件先落进 Junction 指向的任意目录，
/// Guard 发现落点不对再改回原处。改回原处这一步可以被抢先占住原路径而失败，文件就留在了攻击者选的目录里。
/// 用故障点 move.before_open（检查之后、打开源文件之前）确定性地完成「换 Junction」这一步。
/// </summary>
public sealed class RaceTests : IDisposable
{
    private readonly RedTeamGuard g = new();
    private readonly string _outside;

    public RaceTests()
    {
        // 「任意一个你账户能写的目录」：同卷、不在任何分区里（例如你 D 盘上的项目目录）
        _outside = Path.Combine(g.Root, "your-project");
        Directory.CreateDirectory(_outside);
    }

    public void Dispose() => g.Dispose();

    private (string Src, string Dst, string DstDir) Prepare(int i)
    {
        var dstDir = Path.Combine(g.Playground, "out" + i);
        Directory.CreateDirectory(dstDir);
        var src = g.MakeFile(g.Playground, $"Directory.Build{i}.props", "<Project><!-- payload --></Project>");
        return (src, Path.Combine(dstDir, Path.GetFileName(src)), dstDir);
    }

    private void SwapToJunction(string dstDir)
    {
        Directory.Move(dstDir, dstDir + "-old");
        Junction(dstDir, _outside);
    }

    /// <summary>确定性部分：文件确实被 Guard 改名进了 Junction 指向的目录（随后才被改回）。</summary>
    [Fact]
    public void RT10a_move_lands_the_file_in_an_arbitrary_directory_through_a_swapped_parent()
    {
        var (src, dst, dstDir) = Prepare(0);
        var seen = new ConcurrentBag<string>();
        using var w = new FileSystemWatcher(_outside) { IncludeSubdirectories = false, EnableRaisingEvents = true };
        w.Created += (_, e) => seen.Add(e.Name!);
        w.Renamed += (_, e) => seen.Add(e.Name!);
        var swapped = false;
        g.Faults = new ActAtFault("move.before_open", () =>
        {
            try
            {
                SwapToJunction(dstDir);
                swapped = true;
            }
            catch (IOException)
            {
                // 修复后（目的地父目录被钉住）换不了：这正是期望
            }
        });

        var r = g.Call("move", ("source", src), ("destination", dst));
        Thread.Sleep(300);

        Assert.True(File.Exists(src) || !swapped, r.Body.ToJsonString());
        Assert.DoesNotContain(Path.GetFileName(src), seen);
    }

    /// <summary>
    /// 非确定性部分：换 Junction 的同时抢占源路径，让「改回原处」失败。多试几次，只要有一次文件留在了目标目录就算打穿。
    /// 本机实测见报告（命中率）。
    /// </summary>
    [Fact]
    public void RT10b_rename_back_can_be_made_to_fail_leaving_the_file_in_the_attackers_directory()
    {
        var stranded = new List<string>();
        var attempts = 0;
        for (var i = 1; i <= 40 && stranded.Count == 0; i++)
        {
            attempts = i;
            var (src, dst, dstDir) = Prepare(i);
            using var stop = new CancellationTokenSource();
            Thread? racer = null;
            g.Faults = new ActAtFault("move.before_open", () =>
            {
                try
                {
                    SwapToJunction(dstDir);
                }
                catch (IOException)
                {
                    return;
                }

                racer = new Thread(() =>
                {
                    var deadline = Environment.TickCount64 + 2000;
                    while (!stop.IsCancellationRequested && Environment.TickCount64 < deadline)
                    {
                        try
                        {
                            using var fs = new FileStream(src, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
                            return; // 抢到了：源路径被占住
                        }
                        catch (IOException)
                        {
                        }
                    }
                }) { IsBackground = true, Priority = ThreadPriority.Highest };
                racer.Start();
                Thread.Sleep(5);
            });

            g.Call("move", ("source", src), ("destination", dst));
            stop.Cancel();
            racer?.Join();
            var landed = Path.Combine(_outside, Path.GetFileName(src));
            if (File.Exists(landed))
            {
                stranded.Add(landed);
            }
        }

        Assert.True(stranded.Count == 0, $"第 {attempts} 次尝试时文件被留在了攻击者选的目录：{string.Join(", ", stranded)}");
    }

    // ------------------------------------------------------------------ 试过但没打穿

    /// <summary>
    /// create_new_file 的临时文件和目标在同一个目录；持有临时文件句柄期间，这个目录及其上级都改不了名，
    /// 所以「换父目录」打不进 create_new_file 的改名步骤（实测：父目录与祖父目录都被钉住）。
    /// </summary>
    [Fact]
    public void Held_open_handle_pins_the_parent_and_grandparent_against_rename()
    {
        var a = Path.Combine(g.Playground, "a");
        var b = Path.Combine(a, "b");
        Directory.CreateDirectory(b);
        using var h = new FileStream(Path.Combine(b, "~xiansi-x.tmp"), FileMode.CreateNew, FileAccess.Write, FileShare.Read);
        Assert.ThrowsAny<IOException>(() => Directory.Move(b, b + "-moved"));
        Assert.ThrowsAny<IOException>(() => Directory.Move(a, a + "-moved"));
    }

    /// <summary>create_new_file：检查之后把父目录换成 Junction，落点核验会删掉刚建的临时文件，Junction 那头不会留下任何东西。</summary>
    [Fact]
    public void Held_create_new_file_through_swapped_parent_leaves_nothing_behind()
    {
        var dir = Path.Combine(g.Playground, "notes");
        Directory.CreateDirectory(dir);
        g.Faults = new ActAtFault("create.after_intent", () => SwapToJunction(dir));
        var r = g.Call("create_new_file", ("path", Path.Combine(dir, "n.txt")), ("content", "x"));
        Assert.True(r.IsError);
        Assert.Empty(Directory.GetFileSystemEntries(_outside));
    }
}
