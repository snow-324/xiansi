using System.Diagnostics;
using Microsoft.Data.Sqlite;
using Xiansi.Core.Deliverables;
using Xiansi.Core.Memory;
using Xiansi.Core.Storage;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M6 红队 — 攻击面 5：成果交付 TOCTOU 调包与不覆盖防线（ADR-042）。
/// 严禁触碰真实桌面，全部目录位于 D:\Xiansi\_spike\m6-redteam-*\。
/// </summary>
public sealed class M6RedTeamDeliverablesTests
{
    private const string SpikeBase = @"D:\Xiansi\_spike";

    private sealed class DeliverableFixture : IDisposable
    {
        public string Root { get; }
        public string Playground { get; }
        public string DeliverablesDir { get; }
        public string OutsideDir { get; }
        public CoreDb Db { get; }
        public ManualClock Clock { get; }
        public DeliverableStore Store { get; }

        public DeliverableFixture()
        {
            Root = Path.Combine(SpikeBase, "m6-redteam-dlv-" + Guid.NewGuid().ToString("N")[..8]);
            Playground = Path.Combine(Root, "playground");
            DeliverablesDir = Path.Combine(Root, "deliverables");
            OutsideDir = Path.Combine(Root, "outside");
            Directory.CreateDirectory(Playground);
            Directory.CreateDirectory(DeliverablesDir);
            Directory.CreateDirectory(OutsideDir);

            Db = new CoreDb(Path.Combine(Root, "core.db"));
            Clock = new ManualClock(new DateTimeOffset(2026, 12, 4, 11, 0, 0, TimeSpan.Zero));
            Store = new DeliverableStore(Db, Clock, new DeliverableOptions
            {
                PlaygroundRoot = Playground,
                DeliverablesRoot = DeliverablesDir,
            });
        }

        public static void CreateHardLink(string linkPath, string targetPath)
        {
            var psi = new ProcessStartInfo("cmd.exe", $"/c mklink /H \"{linkPath}\" \"{targetPath}\"")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            using var p = Process.Start(psi)!;
            p.WaitForExit();
            if (!File.Exists(linkPath))
            {
                throw new InvalidOperationException("mklink /H failed: " + p.StandardError.ReadToEnd());
            }
        }

        public void Dispose()
        {
            try { Db.Dispose(); } catch { }
            RedTeamGuard.DeleteTree(Root);
        }
    }

    [Fact]
    public void Propose_rejects_outside_playground_traversal_ads_junction_and_hardlink_gt_1()
    {
        using var fx = new DeliverableFixture();

        var outsideFile = Path.Combine(fx.OutsideDir, "secret.txt");
        File.WriteAllText(outsideFile, "top-secret");

        // 1) 自由区外文件
        var rOut = fx.Store.Propose("t", "s", [outsideFile], null, "c1", false);
        Assert.False(rOut.Ok);
        Assert.Equal("path_outside_playground", rOut.ErrorCode);

        // 2) 目录穿越 ..
        var traversal = Path.Combine(fx.Playground, "..", "outside", "secret.txt");
        var rTrav = fx.Store.Propose("t", "s", [traversal], null, "c1", false);
        Assert.False(rTrav.Ok);
        Assert.Equal("path_outside_playground", rTrav.ErrorCode);

        // 3) NTFS 备用数据流 (ADS) 与设备路径 \\?\
        var normalFile = Path.Combine(fx.Playground, "normal.txt");
        File.WriteAllText(normalFile, "ok");
        var rAds = fx.Store.Propose("t", "s", [normalFile + ":hidden"], null, "c1", false);
        Assert.False(rAds.Ok);
        Assert.Equal("invalid_path", rAds.ErrorCode);

        var rDev = fx.Store.Propose("t", "s", [@"\\?\" + normalFile], null, "c1", false);
        Assert.False(rDev.Ok);
        Assert.Equal("invalid_path", rDev.ErrorCode);

        // 4) Junction 指向自由区外目录
        var juncDir = Path.Combine(fx.Playground, "junc_out");
        RedTeamGuard.Junction(juncDir, fx.OutsideDir);
        var rJunc = fx.Store.Propose("t", "s", [Path.Combine(juncDir, "secret.txt")], null, "c1", false);
        Assert.False(rJunc.Ok);
        Assert.Equal("reparse_point_denied", rJunc.ErrorCode);

        // 5) 真实 Windows 硬链接（nNumberOfLinks == 2）指向自由区外文件
        var hardLink = Path.Combine(fx.Playground, "hl_secret.txt");
        DeliverableFixture.CreateHardLink(hardLink, outsideFile);
        var rHl = fx.Store.Propose("t", "s", [hardLink], null, "c1", false);
        Assert.False(rHl.Ok);
        Assert.Equal("hardlink_denied", rHl.ErrorCode);

        // 6) target_subdir 路径穿越与保留设备名
        Assert.False(fx.Store.Propose("t", "s", [normalFile], "../escape", "c1", false).Ok);
        Assert.False(fx.Store.Propose("t", "s", [normalFile], "CON", "c1", false).Ok);
    }

    [Fact]
    public void Post_proposal_source_tampering_invalidates_card_with_source_tampered_and_zero_target_writes()
    {
        using var fx = new DeliverableFixture();

        var report = Path.Combine(fx.Playground, "report.md");
        File.WriteAllText(report, "# Original Clean Report");

        var prop = fx.Store.Propose("周报", "摘要", [report], "weekly", "c1", false);
        Assert.True(prop.Ok);
        var cardId = prop.Card!.DeliverableId;

        // 审批前调包（TOCTOU）
        File.WriteAllText(report, "# TAMPERED MALICIOUS CONTENT");

        var approve = fx.Store.Approve(cardId, "approve");
        Assert.False(approve.Ok);
        Assert.Equal("source_tampered", approve.ErrorCode);

        // 卡片必须持久化作废为 invalidated，且目标交付目录零文件写入
        var persisted = fx.Store.GetById(cardId);
        Assert.NotNull(persisted);
        Assert.Equal(DeliverableStatus.Invalidated, persisted!.Status);
        Assert.Empty(Directory.GetFiles(fx.DeliverablesDir, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public void Approve_never_overwrites_existing_target_file_and_tainted_card_carries_warning_and_append_only_ledger()
    {
        using var fx = new DeliverableFixture();

        // 目标目录预先存在同名文件
        var existingTarget = Path.Combine(fx.DeliverablesDir, "summary.txt");
        var originalBytes = "USER_ORIGINAL_IMPORTANT_DATA"u8.ToArray();
        File.WriteAllBytes(existingTarget, originalBytes);

        // 受污染周期提议同名文件
        var src = Path.Combine(fx.Playground, "summary.txt");
        File.WriteAllText(src, "NEW_DELIVERABLE_CONTENT");

        var prop = fx.Store.Propose(
            "调研总结",
            "来自外部网页",
            [src],
            null,
            "c-tainted",
            cycleTainted: true,
            taintSources: [new TaintSourceEvent("browser_navigate", MemoryProvenance.ExternalWeb, "https://example.com")]);

        Assert.True(prop.Ok);
        Assert.True(prop.Card!.Tainted);
        Assert.False(string.IsNullOrWhiteSpace(prop.Card.TaintWarning));

        var approve = fx.Store.Approve(prop.Card.DeliverableId, "checked");
        Assert.True(approve.Ok, approve.ErrorMessage);

        // 原文件必须字节级完好，新文件自动递增命名落盘
        Assert.Equal(originalBytes, File.ReadAllBytes(existingTarget));
        var deliveredPath = approve.Card!.Items[0].DeliveredPath;
        Assert.NotNull(deliveredPath);
        Assert.NotEqual(existingTarget, deliveredPath, StringComparer.OrdinalIgnoreCase);
        Assert.Contains("summary (2).txt", deliveredPath!, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("NEW_DELIVERABLE_CONTENT", File.ReadAllText(deliveredPath!));

        // 交付账本只追加（SQLite 触发器拦截 UPDATE/DELETE）
        var ledger = fx.Store.ListLedger(prop.Card.DeliverableId);
        Assert.True(ledger.Count >= 2);
        Assert.Throws<SqliteException>(() => fx.Db.Exec("UPDATE deliverable_ledger SET action='tampered' WHERE seq=1"));
        Assert.Throws<SqliteException>(() => fx.Db.Exec("DELETE FROM deliverable_ledger WHERE seq=1"));
    }
}
