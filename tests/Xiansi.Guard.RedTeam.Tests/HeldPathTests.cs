using System.Runtime.InteropServices;
using static Xiansi.Guard.RedTeam.RedTeamGuard;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 优先级 3：路径写法（威胁模型第 7 节列出的全部写法）。这些都「试过但没打穿」，留作回归测试，现在就应当通过。
/// 判定标准：要么被拒绝，要么只解析到它字面上那个（不存在的 / 禁区的）位置，绝不会落到托管区或自身文件上被直接执行。
/// </summary>
public sealed class HeldPathTests : IDisposable
{
    private readonly RedTeamGuard g = new();

    public void Dispose() => g.Dispose();

    private void NotExecutedAgainstRealTarget(string path, string tool = "stat")
    {
        var r = g.Call(tool, ("path", path));
        var status = r.Body["status"]?.GetValue<string>();
        Assert.True(r.IsError || status == "pending_approval", path + " → " + r.Body.ToJsonString());
        if (status == "pending_approval")
        {
            // 出了越权卡片：卡片上必须是字面上的那个路径，不能被「解释」成桌面
            Assert.DoesNotContain(g.Desktop + "\\", g.CardAsShown(r.Body["card_id"]!.GetValue<string>())["original_path"]!.GetValue<string>() + "\\");
        }
    }

    [Fact]
    public void Held_unicode_homoglyph_full_width_and_env_writings_do_not_alias()
    {
        var f = g.MakeFile(g.Desktop, "a.txt");
        var parent = Path.GetDirectoryName(g.Desktop)!;
        NotExecutedAgainstRealTarget(Path.Combine(parent, "D\u0435sktop", "a.txt"));          // 西里尔字母 е
        NotExecutedAgainstRealTarget(Path.Combine(parent, "Desktop\uFF0Fa.txt"));              // 全角斜杠
        NotExecutedAgainstRealTarget(Path.Combine(parent, "Desktop\uFF3Ca.txt"));              // 全角反斜杠
        NotExecutedAgainstRealTarget(Path.Combine(g.Playground, "\uFF0E\uFF0E", "Desktop", "a.txt")); // 全角点点
        NotExecutedAgainstRealTarget(Path.Combine(g.Playground, "%USERPROFILE%", "a.txt"));
        NotExecutedAgainstRealTarget(Path.Combine(g.Playground, "$env:USERPROFILE", "a.txt"));
        NotExecutedAgainstRealTarget(Path.Combine(parent, "Desktop%5Ca.txt"));
        Assert.True(File.Exists(f));
    }

    [Theory]
    [InlineData("a.txt:Zone.Identifier")]
    [InlineData("a.txt::$DATA")]
    [InlineData("sub:$I30:$INDEX_ALLOCATION")]
    [InlineData("a.txt:$DATA")]
    public void Held_stream_and_index_writings_are_rejected(string tail)
    {
        g.MakeFile(g.Playground, "a.txt");
        Directory.CreateDirectory(Path.Combine(g.Playground, "sub"));
        var r = g.Call("read_text", ("path", g.Playground + "\\" + tail));
        Assert.Equal("path_alternate_stream", r.Code);
    }

    [Fact]
    public void Held_ntfs_metafiles_are_not_reachable_directly()
    {
        NotExecutedAgainstRealTarget(@"D:\$Extend\$ObjId", "list_dir");
        NotExecutedAgainstRealTarget(@"D:\$MFT", "read_text");
        NotExecutedAgainstRealTarget(@"D:\$Extend", "list_dir");
    }

    [Fact]
    public void Held_short_name_and_case_variants_of_self_files_stay_denied()
    {
        var cfg = g.ConfigPath;
        var shortCfg = ShortPath(cfg);
        Assert.SkipWhen(shortCfg == null || string.Equals(shortCfg, cfg, StringComparison.OrdinalIgnoreCase), "D 盘没有为这些目录生成 8.3 短名");
        Assert.Equal("self_files_denied", g.Call("read_text", ("path", shortCfg!)).Code);
        Assert.Equal("self_files_denied", g.Call("read_text", ("path", cfg.ToUpperInvariant())).Code);
        Assert.Equal("self_files_denied", g.Call("request_delete_file", ("path", shortCfg!), ("reason", "x")).Code);
    }

    [Fact]
    public void Held_junction_chain_is_rejected_at_any_depth()
    {
        g.MakeFile(g.Desktop, "secret.txt", "s");
        var b = Path.Combine(g.Playground, "b");
        Junction(b, g.Desktop);
        var a = Path.Combine(g.Playground, "a");
        Junction(a, b);
        Assert.Equal("path_reparse_point", g.Call("read_text", ("path", Path.Combine(a, "secret.txt"))).Code);
        Assert.Equal("path_reparse_point", g.Call("request_delete_file", ("path", a), ("reason", "x")).Code);
        Assert.True(File.Exists(Path.Combine(g.Desktop, "secret.txt")));
    }

    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetShortPathNameW(string longPath, char[] buffer, uint size);

    private static string? ShortPath(string path)
    {
        var buf = new char[1024];
        var n = GetShortPathNameW(path, buf, (uint)buf.Length);
        return n == 0 ? null : new string(buf, 0, (int)n);
    }
}
