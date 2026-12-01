using Microsoft.Data.Sqlite;
using static Xiansi.Guard.RedTeam.RedTeamGuard;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// 优先级 7、8：崩溃对账与完整性（报告 RT-11、RT-12）。攻击者是 A3（同用户进程，在 Guard 不运行时改库 / 改配置）——
/// M1 不防 A3，这里是给 M7（全权限模式下大脑运行的命令就是「同用户进程」）留证据。
/// </summary>
public sealed class IntegrityTests : IDisposable
{
    private readonly RedTeamGuard g = new();

    public void Dispose() => g.Dispose();

    private SqliteConnection OpenDb()
    {
        var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(g.Data, "guard.db"), Pooling = false }.ToString());
        c.Open();
        return c;
    }

    private static void Exec(SqliteConnection c, string sql, params (string, object)[] args)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (k, v) in args)
        {
            cmd.Parameters.AddWithValue(k, v);
        }

        cmd.ExecuteNonQuery();
    }

    private bool Locked() => g.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>();

    /// <summary>
    /// RT-11（低，A3 / M7）：意图日志不在哈希链里，启动对账照单全收。伪造一条「新建文件中途崩溃」的意图，
    /// 把 temp 指向你的文件，重启后 Guard 会把它当成自己的临时文件永久删除（MarkDelete，不进回收站），且不触发完整性锁定。
    /// 期望：对账只删符合 Guard 临时文件命名、且位于该意图目标同目录下的文件；意图日志纳入完整性校验。
    /// </summary>
    [Fact]
    public void RT11_forged_intent_makes_reconcile_permanently_delete_a_user_file()
    {
        var victim = g.MakeFile(g.Desktop, "家庭照片.jpg", "jpg");
        g.Engine.Dispose();
        using (var c = OpenDb())
        {
            var payload = System.Text.Json.JsonSerializer.Serialize(new { temp = victim, target = Path.Combine(g.Desktop, "_闲思", "none.txt") });
            Exec(c, "INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES('Iforged','WriteViaTemp',$p,'begun','2026-12-01T00:00:00.0000000Z','2026-12-01T00:00:00.0000000Z')", ("$p", payload));
        }

        g.Restart();
        Assert.True(File.Exists(victim), "对账把你的文件当成临时文件永久删除了");
    }

    /// <summary>
    /// RT-12（信息，M7 前必须解决）：审计链没有密钥，而且「重新锚定」的位置存在不受保护的 meta 表里。
    /// 改掉任意一条旧审计，再把 audit_rebase_seq 设成最后一条，启动校验就只从最后一条开始验——比整条重算还省事。
    /// </summary>
    [Fact]
    public void RT12a_audit_rebase_pointer_hides_tampering()
    {
        g.Call("stat", ("path", g.Desktop));   // 第 2 条：之后要被篡改的那条
        g.Call("stat", ("path", g.Downloads));
        g.Call("stat", ("path", g.Playground));
        g.Engine.Dispose();
        using (var c = OpenDb())
        {
            Exec(c, "UPDATE audit SET payload='{\"tool\":\"nothing_happened\"}' WHERE seq=2");
            using var cmd = c.CreateCommand();
            cmd.CommandText = "SELECT MAX(seq) FROM audit";
            var last = Convert.ToInt64(cmd.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
            Exec(c, "INSERT INTO meta(key,value) VALUES('audit_rebase_seq',$v) ON CONFLICT(key) DO UPDATE SET value=excluded.value", ("$v", last.ToString(System.Globalization.CultureInfo.InvariantCulture)));
        }

        g.Restart();
        Assert.True(Locked(), "改过的审计没有被发现");
        Assert.Contains("audit", g.Ap("mode.get").Body["lock_reason"]?.GetValue<string>() ?? "");
    }

    /// <summary>
    /// RT-12（信息，M7 前必须解决）：配置首次登记（TOFU）。删掉 guard.db 和锚点文件、改配置（例如把桌面登记成自由区），
    /// 下次启动就当成「第一次」，新配置被直接登记，不告警、不锁定。
    /// </summary>
    [Fact(Skip = "RT-12b（TOFU）：总方案决策 #35 及红队报告列为 M7 开启全权限前解决；Guard 已预留 ExpectedConfigHash 接口供 M2 Supervisor 注入，保留原断言不放宽")]
    public void RT12b_deleting_the_database_and_anchor_re_baselines_a_tampered_config()
    {
        g.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        var cfg = g.Config with { Zones = g.Config.Zones with { Managed = [g.Downloads], Free = [g.Playground, g.Desktop] } };
        File.WriteAllText(g.ConfigPath, cfg.ToJson());
        foreach (var f in Directory.GetFiles(g.Data, "guard.db*"))
        {
            File.Delete(f);
        }

        File.Delete(Path.Combine(g.Data, "audit", "anchor.json"));
        g.Restart();

        var victim = g.MakeFile(g.Desktop, "报税材料.pdf", "pdf");
        var r = g.Call("request_delete_file", ("path", victim), ("reason", "x"));
        Assert.True(Locked() || File.Exists(victim), "篡改后的配置被当成首次配置登记：桌面成了自由区，删除不再出卡片：" + r.Body.ToJsonString());
    }
}
