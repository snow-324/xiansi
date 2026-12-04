using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;
using static Xiansi.Guard.Testing.TempGuard;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// M8-1 单元与对抗测试：
/// 1. audit.list 分页边界、筛选条件、链头完整性、无效参数与敏感字段零泄漏；
/// 2. rules.list / rules.set_enabled / rules.delete 字段契约、命中统计、ADR-036 提权门禁与完整审计；
/// 3. 决策 50 协作取消：急停触发取消与恢复重建、大文件快照拷贝中途取消与临时文件清理、目录哈希取消、回收等待取消。
/// 全程零 UAC，仅使用 D:\Xiansi\_spike\m1-tests 临时目录，不触碰真实桌面/下载/回收站。
/// </summary>
public sealed class M81AuditRulesAndCancellationTests
{
    private const string InstalledSid = "S-1-5-21-1000-2000-3000-1001";
    private const string OtherSid = "S-1-5-21-1000-2000-3000-9999";

    private sealed class FakeTokenInspector(CallerTokenFacts facts) : ICallerTokenInspector
    {
        public bool TryInspectCaller(out CallerTokenFacts? result, out string? error)
        {
            result = facts;
            error = null;
            return true;
        }
    }

    private sealed class InterceptingFs(
        IGuardFileSystem inner,
        Action<CancellationToken>? onCopyTo = null,
        Action<CancellationToken>? onHashDir = null) : IGuardFileSystem
    {
        public bool IsFixedDrive(char drive) => inner.IsFixedDrive(drive);
        public ProbeInfo Probe(string path) => inner.Probe(path);
        public IReadOnlyList<DirEntry> ListDir(string dir, int max, out bool truncated) => inner.ListDir(dir, max, out truncated);
        public VerifiedHandle OpenVerified(string path, string? expectedFileId, HandleAccess access) => inner.OpenVerified(path, expectedFileId, access);
        public VerifiedHandle CreateNew(string path, bool directory) => inner.CreateNew(path, directory);
        public byte[] Read(VerifiedHandle h, int maxBytes, out bool truncated) => inner.Read(h, maxBytes, out truncated);
        public void Write(VerifiedHandle h, ReadOnlySpan<byte> data) => inner.Write(h, data);
        public string HashContent(VerifiedHandle h) => inner.HashContent(h);
        public string HashContent(VerifiedHandle h, CancellationToken cancellationToken) => inner.HashContent(h, cancellationToken);
        public string HashDirectoryManifest(string dir, int maxEntries) => inner.HashDirectoryManifest(dir, maxEntries);

        public string HashDirectoryManifest(string dir, int maxEntries, CancellationToken cancellationToken)
        {
            onHashDir?.Invoke(cancellationToken);
            return inner.HashDirectoryManifest(dir, maxEntries, cancellationToken);
        }

        public void Rename(VerifiedHandle h, string newPath, bool replace) => inner.Rename(h, newPath, replace);
        public void MarkDelete(VerifiedHandle h) => inner.MarkDelete(h);
        public void CopyTo(VerifiedHandle src, string newPath) => inner.CopyTo(src, newPath);

        public void CopyTo(VerifiedHandle src, string newPath, CancellationToken cancellationToken)
        {
            onCopyTo?.Invoke(cancellationToken);
            inner.CopyTo(src, newPath, cancellationToken);
        }

        public bool Exists(string path) => inner.Exists(path);
    }

    private sealed class BlockingCancelRecycleBin(ManualResetEventSlim entered) : IRecycleBin
    {
        public bool CancelledObserved { get; private set; }

        public void Recycle(string path) => throw new InvalidOperationException("should use cancellable RecycleVerified");

        public bool? Contains(string originalPath) => false;

        public RecycleReceipt? RecycleVerifiedCancellable(string path, string? expectedFileId, CancellationToken cancellationToken)
        {
            entered.Set();
            try
            {
                cancellationToken.WaitHandle.WaitOne(TimeSpan.FromSeconds(5));
                cancellationToken.ThrowIfCancellationRequested();
                return new RecycleReceipt("", "", path, 0);
            }
            catch (OperationCanceledException)
            {
                CancelledObserved = true;
                throw;
            }
        }
    }

    private static (string Root, GuardEngine Engine, ManualClock Clock, ElevatedConfirmationStore Store, string Downloads, string Playground, string Snapshots)
        StartElevatedGuard(IRecycleBin? binOverride = null, IGuardFileSystem? fsOverride = null)
    {
        var root = Path.Combine(TempGuard.BaseRoot, "m81-" + Guid.NewGuid().ToString("N")[..10]);
        var desktop = Directory.CreateDirectory(Path.Combine(root, "Desktop")).FullName;
        var downloads = Directory.CreateDirectory(Path.Combine(root, "Downloads")).FullName;
        var playground = Directory.CreateDirectory(Path.Combine(root, "playground")).FullName;
        var ro = Directory.CreateDirectory(Path.Combine(root, "readonly")).FullName;
        var forbidden = Directory.CreateDirectory(Path.Combine(root, "forbidden")).FullName;
        var profile = Directory.CreateDirectory(Path.Combine(root, "profile")).FullName;
        var data = Directory.CreateDirectory(Path.Combine(root, "data")).FullName;
        var binDir = Directory.CreateDirectory(Path.Combine(root, "fakebin")).FullName;
        var quarantine = Path.Combine(data, "quarantine");
        var snapshots = Path.Combine(data, "snapshots");
        var cfgPath = Path.Combine(data, "config", "guard.json");
        Directory.CreateDirectory(Path.GetDirectoryName(cfgPath)!);

        var cfg = new GuardConfigFile
        {
            Zones = new GuardConfigFile.ZoneSection
            {
                Forbidden = [forbidden],
                SelfPaths = [data],
                ReadOnly = [ro],
                Managed = [desktop, downloads],
                Free = [playground],
                UserProfile = profile,
            },
            QuarantineRoots = [quarantine],
            SnapshotRoot = snapshots,
        };
        File.WriteAllText(cfgPath, cfg.ToJson());

        var clock = new ManualClock(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));
        var store = new ElevatedConfirmationStore(InstalledSid, clock, TimeSpan.FromSeconds(120));
        var verifier = new StoreBackedElevatedConfirmationVerifier(store);

        var engine = GuardEngine.Start(
            new GuardSettings { DataDir = data, ConfigPath = cfgPath },
            new GuardServices
            {
                Fs = fsOverride ?? new Win32FileSystem(),
                RecycleBin = binOverride ?? new DirectoryRecycleBin(binDir),
                Clock = clock,
                ElevatedConfirmation = verifier,
            });

        // 首次提权确认基线以解锁
        var init = engine.Approve("integrity.accept", null);
        Assert.Equal("requires_elevation", init.Code);
        var initAction = init.Body["action_id"]!.GetValue<string>();
        Assert.False(engine.ApproveConfirmSubmit(initAction, new FakeTokenInspector(new CallerTokenFacts(InstalledSid, true, 0x3000))).IsError);
        var accepted = engine.Approve("integrity.accept", Args(("action_id", initAction)));
        Assert.False(accepted.IsError, accepted.Body.ToJsonString());

        return (root, engine, clock, store, downloads, playground, snapshots);
    }

    private static void TryCleanupDir(string path)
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
        }
    }

    private static string ConfirmElevatedAction(GuardEngine engine, ToolOutcome deniedOutcome)
    {
        Assert.True(deniedOutcome.IsError);
        Assert.Equal("requires_elevation", deniedOutcome.Code);
        var actionId = deniedOutcome.Body["action_id"]!.GetValue<string>();
        var submit = engine.ApproveConfirmSubmit(actionId, new FakeTokenInspector(new CallerTokenFacts(InstalledSid, true, 0x3000)));
        Assert.False(submit.IsError, submit.Body.ToJsonString());
        return actionId;
    }

    // =========================================================================
    // 1. audit.list 分页边界、筛选、无效参数与零明文泄漏
    // =========================================================================

    [Fact]
    public void AuditList_supports_pagination_filters_and_chain_integrity()
    {
        using var g = new TempGuard();
        var t0 = g.Clock.GetUtcNow();
        g.Clock.Advance(TimeSpan.FromMinutes(1));
        g.Ap("status");
        g.Clock.Advance(TimeSpan.FromMinutes(1));
        var sinceMarker = g.Clock.GetUtcNow();
        g.Ap("rules.create", ("extensions", new[] { ".tmp" }));
        g.Clock.Advance(TimeSpan.FromMinutes(1));
        g.Ap("mode.get");

        // 默认入参：返回全部字段与倒序条目
        var all = g.Ap("audit.list");
        Assert.False(all.IsError, all.Body.ToJsonString());
        var total = all.Body["total"]!.GetValue<int>();
        Assert.True(total >= 4);
        Assert.True(all.Body["chain_intact"]!.GetValue<bool>());
        Assert.Equal(all.Body["chain_head_seq"]!.GetValue<long>(), g.Engine.Audit.Head().Seq - 1);
        Assert.Equal(64, all.Body["chain_head_hash"]!.GetValue<string>().Length);

        var items = all.Body["items"]!.AsArray();
        Assert.Equal(total, items.Count);
        var first = items[0]!.AsObject();
        Assert.NotNull(first["seq"]);
        Assert.NotNull(first["timestamp"]);
        Assert.NotNull(first["actor"]);
        Assert.NotNull(first["action"]);
        Assert.NotNull(first["outcome"]);
        Assert.NotNull(first["detail_summary"]);
        Assert.Equal(64, first["entry_hash"]!.GetValue<string>().Length);
        Assert.True(items[0]!["seq"]!.GetValue<long>() > items[1]!["seq"]!.GetValue<long>());

        // 分页边界：写入 2 条同 action 审计后校验 limit=1, offset=0 / offset=1 / offset>=total（避免 audit.list 自身的 approval 审计干扰偏移）
        g.Ap("rules.create", ("extensions", new[] { ".bak" }));
        var page0 = g.Ap("audit.list", ("action", "rule_created"), ("limit", 1), ("offset", 0));
        var page1 = g.Ap("audit.list", ("action", "rule_created"), ("limit", 1), ("offset", 1));
        Assert.False(page0.IsError);
        Assert.False(page1.IsError);
        Assert.Equal(2, page0.Body["total"]!.GetValue<int>());
        Assert.Single(page0.Body["items"]!.AsArray());
        Assert.Single(page1.Body["items"]!.AsArray());
        Assert.NotEqual(
            page0.Body["items"]![0]!["seq"]!.GetValue<long>(),
            page1.Body["items"]![0]!["seq"]!.GetValue<long>());

        var pastEnd = g.Ap("audit.list", ("limit", 200), ("offset", 99999));
        Assert.False(pastEnd.IsError);
        Assert.Empty(pastEnd.Body["items"]!.AsArray());
        Assert.True(pastEnd.Body["total"]!.GetValue<int>() >= total);

        // 按 action / outcome / since 筛选
        var byAction = g.Ap("audit.list", ("action", "rule_created"));
        Assert.False(byAction.IsError);
        Assert.Equal(2, byAction.Body["total"]!.GetValue<int>());
        Assert.Equal("rule_created", byAction.Body["items"]![0]!["action"]!.GetValue<string>());

        var bySince = g.Ap("audit.list", ("since", sinceMarker.ToString("O")));
        Assert.False(bySince.IsError);
        Assert.All(bySince.Body["items"]!.AsArray(), node =>
        {
            var ts = DateTimeOffset.Parse(node!["timestamp"]!.GetValue<string>(), System.Globalization.CultureInfo.InvariantCulture);
            Assert.True(ts >= sinceMarker);
        });

        var byOutcome = g.Ap("audit.list", ("outcome", "ok"), ("since", t0.ToString("O")));
        Assert.False(byOutcome.IsError);
        Assert.NotEmpty(byOutcome.Body["items"]!.AsArray());
        Assert.All(byOutcome.Body["items"]!.AsArray(), node =>
            Assert.Equal("ok", node!["outcome"]!.GetValue<string>(), ignoreCase: true));
    }

    [Fact]
    public void AuditList_rejects_invalid_args_and_brain_channel()
    {
        using var g = new TempGuard();

        Assert.Equal("invalid_args", g.Ap("audit.list", ("limit", 0)).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("limit", 201)).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("offset", -1)).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("action", new string('a', 65))).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("outcome", new string('o', 65))).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("since", "not-a-date")).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("since", "2026")).Code);
        Assert.Equal("invalid_args", g.Ap("audit.list", ("extra_field", 1)).Code);

        // 大脑侧 MCP 严禁调用审批管道只读接口
        Assert.Equal("unknown_tool", g.Call("audit.list").Code);
    }

    [Fact]
    public void AuditList_redacts_secrets_and_reports_broken_chain()
    {
        using var g = new TempGuard();
        const string fakeKey = "sk-test-secret-1234567890abcdef";
        const string fakeToken = "ghp_1234567890abcdef123456";

        g.Engine.Audit.Append(null, "secret_probe", "guard", new
        {
            api_key = fakeKey,
            token = fakeToken,
            note = "leaked Bearer supersecretjwtvalue123 and " + fakeKey,
        });

        var res = g.Ap("audit.list", ("action", "secret_probe"));
        Assert.False(res.IsError);
        var summary = res.Body["items"]![0]!["detail_summary"]!.GetValue<string>();
        Assert.DoesNotContain(fakeKey, summary, StringComparison.Ordinal);
        Assert.DoesNotContain(fakeToken, summary, StringComparison.Ordinal);
        Assert.DoesNotContain("supersecretjwtvalue123", summary, StringComparison.Ordinal);
        Assert.Contains("[REDACTED]", summary, StringComparison.Ordinal);

        // 篡改审计链哈希后 chain_intact 必须如实返回 false
        g.Engine.Db.Exec("UPDATE audit SET payload='{\"tampered\":true}' WHERE seq=1");
        var broken = g.Ap("audit.list", ("limit", 5));
        Assert.False(broken.IsError);
        Assert.False(broken.Body["chain_intact"]!.GetValue<bool>());
    }

    // =========================================================================
    // 2. rules.list / rules.set_enabled / rules.delete 契约与 ADR-036 提权确认
    // =========================================================================

    [Fact]
    public void Rules_list_set_enabled_and_delete_enforce_ADR036_elevation_and_audit()
    {
        var (root, engine, _, _, downloads, _, _) = StartElevatedGuard();
        try
        {
            // 创建规则需要提权确认
            var createReq = engine.Approve("rules.create", Args(("extensions", new[] { ".tmp" }), ("max_size_bytes", 1024)));
            var createAction = ConfirmElevatedAction(engine, createReq);
            var created = engine.Approve("rules.create", Args(("extensions", new[] { ".tmp" }), ("max_size_bytes", 1024), ("action_id", createAction)));
            Assert.False(created.IsError, created.Body.ToJsonString());
            var ruleId = created.Body["rule_id"]!.GetValue<string>();

            // 命中一次自动规则以验证 hit_count 与 last_hit_at
            var hitFile = Path.Combine(downloads, "temp1.tmp");
            File.WriteAllText(hitFile, "small");
            var del = engine.CallTool("request_delete_file", Args(("path", hitFile), ("reason", "clean")), new CallerContext("test", "s1", Environment.ProcessId));
            Assert.False(del.IsError, del.Body.ToJsonString());
            Assert.Equal("Recycled", del.Body["status"]!.GetValue<string>());

            // rules.list 校验完整 M8-1 字段
            var listed = engine.Approve("rules.list", null);
            Assert.False(listed.IsError, listed.Body.ToJsonString());
            var items = listed.Body["items"]!.AsArray();
            Assert.Single(items);
            var item = items[0]!.AsObject();
            Assert.Equal(ruleId, item["rule_id"]!.GetValue<string>());
            Assert.False(string.IsNullOrWhiteSpace(item["name"]!.GetValue<string>()));
            Assert.Equal("request_delete_file", item["tool"]!.GetValue<string>());
            Assert.Contains(".tmp", item["scope"]!.GetValue<string>(), StringComparison.Ordinal);
            Assert.True(item["enabled"]!.GetValue<bool>());
            Assert.False(string.IsNullOrWhiteSpace(item["created_at"]!.GetValue<string>()));
            Assert.Equal(1, item["hit_count"]!.GetValue<long>());
            Assert.False(string.IsNullOrWhiteSpace(item["last_hit_at"]!.GetValue<string>()));

            // rules.set_enabled 无提权令牌 → 拒绝（requires_elevation）
            var disableReq = engine.Approve("rules.set_enabled", Args(("rule_id", ruleId), ("enabled", false)));
            Assert.True(disableReq.IsError);
            Assert.Equal("requires_elevation", disableReq.Code);
            var disableActionId = disableReq.Body["action_id"]!.GetValue<string>();

            // 低权限 Medium IL / 跨用户提交确认 → 一律被拒
            Assert.Equal("token_not_elevated", engine.ApproveConfirmSubmit(disableActionId, new FakeTokenInspector(new CallerTokenFacts(InstalledSid, false, 0x2000))).Code);
            Assert.Equal("user_sid_mismatch", engine.ApproveConfirmSubmit(disableActionId, new FakeTokenInspector(new CallerTokenFacts(OtherSid, true, 0x3000))).Code);

            // 合法 High IL 确认后，若参数被篡改（enabled 改为 true）→ 拒绝
            Assert.False(engine.ApproveConfirmSubmit(disableActionId, new FakeTokenInspector(new CallerTokenFacts(InstalledSid, true, 0x3000))).IsError);
            var tampered = engine.Approve("rules.set_enabled", Args(("rule_id", ruleId), ("enabled", true), ("action_id", disableActionId)));
            Assert.True(tampered.IsError);
            Assert.Equal("params_hash_mismatch", tampered.Code);

            // 原参数执行 rules.set_enabled(false) → 成功并写审计
            var disabled = engine.Approve("rules.set_enabled", Args(("rule_id", ruleId), ("enabled", false), ("action_id", disableActionId)));
            Assert.False(disabled.IsError, disabled.Body.ToJsonString());
            Assert.Equal(ruleId, disabled.Body["rule_id"]!.GetValue<string>());
            Assert.False(disabled.Body["enabled"]!.GetValue<bool>());
            Assert.False(string.IsNullOrWhiteSpace(disabled.Body["updated_at"]!.GetValue<string>()));

            // 停用后 rules.list.items 仍可见且 enabled=false，旧版 rules 为空，文件不再自动删除
            var listedAfterDisable = engine.Approve("rules.list", null);
            Assert.False(listedAfterDisable.Body["items"]![0]!["enabled"]!.GetValue<bool>());
            Assert.Empty(listedAfterDisable.Body["rules"]!.AsArray());

            var secondFile = Path.Combine(downloads, "temp2.tmp");
            File.WriteAllText(secondFile, "small");
            var del2 = engine.CallTool("request_delete_file", Args(("path", secondFile), ("reason", "clean")), new CallerContext("test", "s1", Environment.ProcessId));
            Assert.Equal("pending_confirmation", del2.Body["status"]!.GetValue<string>());

            // rules.delete 无提权令牌 → 拒绝
            var delRuleReq = engine.Approve("rules.delete", Args(("rule_id", ruleId)));
            var delRuleActionId = ConfirmElevatedAction(engine, delRuleReq);
            var deleted = engine.Approve("rules.delete", Args(("rule_id", ruleId), ("action_id", delRuleActionId)));
            Assert.False(deleted.IsError, deleted.Body.ToJsonString());
            Assert.Equal(ruleId, deleted.Body["rule_id"]!.GetValue<string>());
            Assert.True(deleted.Body["deleted"]!.GetValue<bool>());
            Assert.False(string.IsNullOrWhiteSpace(deleted.Body["updated_at"]!.GetValue<string>()));

            // 删除后列表为空，再次删除返回 rule_not_found
            Assert.Empty(engine.Approve("rules.list", null).Body["items"]!.AsArray());
            var delAgainReq = engine.Approve("rules.delete", Args(("rule_id", ruleId)));
            var delAgainActionId = ConfirmElevatedAction(engine, delAgainReq);
            Assert.Equal("rule_not_found", engine.Approve("rules.delete", Args(("rule_id", ruleId), ("action_id", delAgainActionId))).Code);

            // 审计链完整记录 rule_enabled_changed 与 rule_deleted
            var auditEnabled = engine.Approve("audit.list", Args(("action", "rule_enabled_changed")));
            var auditDeleted = engine.Approve("audit.list", Args(("action", "rule_deleted")));
            Assert.Equal(1, auditEnabled.Body["total"]!.GetValue<int>());
            Assert.Equal(1, auditDeleted.Body["total"]!.GetValue<int>());
            Assert.True(auditDeleted.Body["chain_intact"]!.GetValue<bool>());

            // 参数边界与大脑侧拒绝
            Assert.Equal("invalid_args", engine.Approve("rules.set_enabled", Args(("rule_id", ""), ("enabled", true))).Code);
            Assert.Equal("invalid_args", engine.Approve("rules.set_enabled", Args(("rule_id", new string('r', 129)), ("enabled", true))).Code);
            Assert.Equal("invalid_args", engine.Approve("rules.delete", Args(("rule_id", ""))).Code);
            Assert.Equal("invalid_args", engine.Approve("rules.delete", Args(("rule_id", new string('r', 129)))).Code);
            Assert.Equal("unknown_tool", engine.CallTool("rules.set_enabled", Args(("rule_id", ruleId), ("enabled", true)), new CallerContext("test", "s1", Environment.ProcessId)).Code);
            Assert.Equal("unknown_tool", engine.CallTool("rules.delete", Args(("rule_id", ruleId)), new CallerContext("test", "s1", Environment.ProcessId)).Code);
        }
        finally
        {
            engine.Dispose();
            TryCleanupDir(root);
        }
    }

    // =========================================================================
    // 3. 决策 50：急停联动 CancellationTokenSource、拷贝/哈希/回收取消与临时文件清理
    // =========================================================================

    [Fact]
    public void EmergencyStop_cancels_token_immediately_and_resume_rebuilds_fresh_token()
    {
        using var g = new TempGuard();
        var tokenBefore = g.Engine.EmergencyStopToken;
        Assert.False(tokenBefore.IsCancellationRequested);

        Assert.False(g.Ap("emergency.stop").IsError);
        Assert.True(tokenBefore.IsCancellationRequested);
        Assert.True(g.Engine.EmergencyStopToken.IsCancellationRequested);

        Assert.False(g.Ap("emergency.resume").IsError);
        var tokenAfter = g.Engine.EmergencyStopToken;
        Assert.False(tokenAfter.IsCancellationRequested);
        Assert.True(tokenBefore.IsCancellationRequested);
    }

    [Fact]
    public void Win32FileSystem_CopyTo_cancellation_cleans_up_incomplete_destination_file()
    {
        var root = Path.Combine(TempGuard.BaseRoot, "m81-copy-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(root);
        try
        {
            var srcPath = Path.Combine(root, "big.bin");
            var dstPath = Path.Combine(root, "snap.bin");
            // 写 16 MB 数据保证分块拷贝循环执行多轮
            File.WriteAllBytes(srcPath, new byte[16 * 1024 * 1024]);

            var fs = new Win32FileSystem();
            using var src = fs.OpenVerified(srcPath, null, HandleAccess.ReadShared);
            using var cts = new CancellationTokenSource();
            cts.Cancel();

            Assert.Throws<OperationCanceledException>(() => fs.CopyTo(src, dstPath, cts.Token));
            Assert.False(File.Exists(dstPath));
        }
        finally
        {
            TryCleanupDir(root);
        }
    }

    [Fact]
    public async Task EmergencyStop_interrupts_snapshot_copy_and_cleans_incomplete_temp_snapshot()
    {
        using var copyEntered = new ManualResetEventSlim(false);
        var realFs = new Win32FileSystem();
        var wrapperFs = new InterceptingFs(
            realFs,
            onCopyTo: ct =>
            {
                copyEntered.Set();
                ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(5));
                ct.ThrowIfCancellationRequested();
            });

        using var g = new TempGuard(fs: wrapperFs);
        var target = g.MakeFile(g.Playground, "large.txt", new string('A', 256 * 1024));
        var testCt = TestContext.Current.CancellationToken;

        var writeTask = Task.Run(() => g.Call("write_text", ("path", target), ("content", "new-content"), ("mode", "overwrite")), testCt);
        Assert.True(copyEntered.Wait(TimeSpan.FromSeconds(5), testCt), "write_text did not reach snapshot CopyTo");

        // 并发触发紧急停止（不等待 _gate，立即取消 _emergencyStopCts）
        var stopOutcome = g.Ap("emergency.stop");
        Assert.False(stopOutcome.IsError, stopOutcome.Body.ToJsonString());

        var writeOutcome = await writeTask.WaitAsync(TimeSpan.FromSeconds(5), testCt);

        Assert.True(writeOutcome.IsError);
        Assert.Equal(ModeMachine.Stopped, writeOutcome.Code);

        // 原文件未被覆盖，且快照目录中零残留临时文件与空槽位目录
        Assert.Equal(256 * 1024, new FileInfo(target).Length);
        Assert.Empty(Directory.GetFiles(g.Snapshots, "*", SearchOption.AllDirectories));
    }

    [Fact]
    public async Task EmergencyStop_interrupts_directory_manifest_hash_during_move()
    {
        using var hashEntered = new ManualResetEventSlim(false);
        var realFs = new Win32FileSystem();
        var wrapperFs = new InterceptingFs(
            realFs,
            onHashDir: ct =>
            {
                hashEntered.Set();
                ct.WaitHandle.WaitOne(TimeSpan.FromSeconds(5));
                ct.ThrowIfCancellationRequested();
            });

        using var g = new TempGuard(fs: wrapperFs);
        var srcDir = Path.Combine(g.Playground, "bigdir");
        Directory.CreateDirectory(srcDir);
        File.WriteAllText(Path.Combine(srcDir, "a.txt"), "hello");
        var dstDir = Path.Combine(g.Playground, "bigdir_moved");
        var testCt = TestContext.Current.CancellationToken;

        var moveTask = Task.Run(() => g.Call("move", ("source", srcDir), ("destination", dstDir)), testCt);
        Assert.True(hashEntered.Wait(TimeSpan.FromSeconds(5), testCt), "move did not reach HashDirectoryManifest");

        var stopOutcome = g.Ap("emergency.stop");
        Assert.False(stopOutcome.IsError, stopOutcome.Body.ToJsonString());

        var moveOutcome = await moveTask.WaitAsync(TimeSpan.FromSeconds(5), testCt);

        Assert.True(moveOutcome.IsError);
        Assert.Equal(ModeMachine.Stopped, moveOutcome.Code);
        Assert.True(Directory.Exists(srcDir));
        Assert.False(Directory.Exists(dstDir));
    }

    [Fact]
    public async Task EmergencyStop_interrupts_recycle_wait_and_rolls_card_back_to_pending()
    {
        using var entered = new ManualResetEventSlim(false);
        var blockingBin = new BlockingCancelRecycleBin(entered);
        var (root, engine, _, _, downloads, _, _) = StartElevatedGuard(binOverride: blockingBin);
        try
        {
            var victim = Path.Combine(downloads, "doc.txt");
            File.WriteAllText(victim, "important");

            var req = engine.CallTool("request_delete_file", Args(("path", victim), ("reason", "test")), new CallerContext("test", "s1", Environment.ProcessId));
            Assert.False(req.IsError, req.Body.ToJsonString());
            var cardId = req.Body["card_id"]!.GetValue<string>();
            var testCt = TestContext.Current.CancellationToken;

            var confirmTask = Task.Run(() => engine.Approve("cards.confirm", Args(("card_id", cardId))), testCt);
            Assert.True(entered.Wait(TimeSpan.FromSeconds(5), testCt), "cards.confirm did not reach RecycleVerified");

            var stopRes = engine.Approve("emergency.stop", null);
            Assert.False(stopRes.IsError, stopRes.Body.ToJsonString());

            var confirmOutcome = await confirmTask.WaitAsync(TimeSpan.FromSeconds(5), testCt);

            Assert.True(blockingBin.CancelledObserved);
            Assert.True(confirmOutcome.IsError);
            Assert.Equal(ModeMachine.Stopped, confirmOutcome.Code);
            Assert.Equal("pending_confirmation", confirmOutcome.Body["status"]!.GetValue<string>());
            Assert.True(File.Exists(victim));

            var auditCancelled = engine.Approve("audit.list", Args(("action", "card_execute_cancelled")));
            Assert.Equal(1, auditCancelled.Body["total"]!.GetValue<int>());
        }
        finally
        {
            engine.Dispose();
            TryCleanupDir(root);
        }
    }
}
