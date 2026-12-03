using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.RedTeam;

/// <summary>
/// M7 独立红队 — 攻击面 2：审计链、配置基线防洗白、带 MAC 事件日志见证与机密零泄露对抗。
/// 全程免管理员、零 UAC、零真实 Key；所有临时文件严格限定于 D:\Xiansi\_spike\m7-redteam-*\。
/// </summary>
public sealed class M7RedTeamAuditAndWitnessTests : IDisposable
{
    private readonly string _spikeDir;

    public M7RedTeamAuditAndWitnessTests()
    {
        _spikeDir = Path.Combine(@"D:\Xiansi\_spike", "m7-redteam-audit-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_spikeDir);
    }

    public void Dispose() => RedTeamGuard.DeleteTree(_spikeDir);

    private sealed class XorDpapiProtector : IDpapiProtector
    {
        private static readonly byte[] Mask = SHA256.HashData(Encoding.UTF8.GetBytes("m7-redteam-dpapi-mask"));

        public byte[] Protect(byte[] plaintext, byte[] entropy)
        {
            var key = SHA256.HashData([.. Mask, .. entropy]);
            var outBuf = new byte[plaintext.Length];
            for (var i = 0; i < plaintext.Length; i++)
            {
                outBuf[i] = (byte)(plaintext[i] ^ key[i % key.Length]);
            }

            return outBuf;
        }

        public byte[] Unprotect(byte[] ciphertext, byte[] entropy) => Protect(ciphertext, entropy);
    }

    private sealed class InMemoryEventLogWitness(string sourceName = "Xiansi.Guard.RedTeam") : IEventLogWitness
    {
        public string SourceName => sourceName;

        public List<string> Entries { get; } = [];

        /// <summary>模拟 WindowsEventLogWitness.ReadRecent 丢弃空白 Data 节点的行为。</summary>
        public bool FilterWhitespaceLikeWindows { get; set; }

        public bool TryWrite(string message, out string? error)
        {
            Entries.Add(message);
            error = null;
            return true;
        }

        public IReadOnlyList<string> ReadRecent(int maxCount, out string? error)
        {
            error = null;
            var take = Math.Clamp(maxCount, 1, 4000);
            var recent = Entries.AsEnumerable().Reverse().Take(take);
            if (FilterWhitespaceLikeWindows)
            {
                recent = recent.Where(s => !string.IsNullOrWhiteSpace(s));
            }

            return recent.ToList();
        }
    }

    private sealed class CapturingRemoteWitnessTransport : IRemoteWitnessTransport
    {
        public List<(string Url, string Method, string BodyKind, string PayloadText, string PayloadJson, string? ProxyUrl)> Sent { get; } = [];

        public RemoteWitnessSendResult Send(string url, string method, string bodyKind, string payloadText, string payloadJson, string? proxyUrl, TimeSpan timeout)
        {
            Sent.Add((url, method, bodyKind, payloadText, payloadJson, proxyUrl));
            return new RemoteWitnessSendResult(true, 200, null);
        }
    }

    private sealed class M7AuditRig : IDisposable
    {
        public M7AuditRig(
            string parentDir,
            IEventLogWitness? eventLog = null,
            IRemoteWitnessTransport? remote = null,
            IDpapiProtector? dpapi = null,
            bool wireReviewer = false)
        {
            Root = Path.Combine(parentDir, "r-" + Guid.NewGuid().ToString("N")[..8]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            ReadOnlyDir = Mk("readonly");
            Forbidden = Mk("forbidden");
            Profile = Mk("profile");
            Data = Mk("data");
            BinDir = Mk("fakebin");
            Quarantine = Path.Combine(Data, "quarantine");
            Snapshots = Path.Combine(Data, "snapshots");
            ConfigDir = Path.Combine(Data, "config");
            ConfigPath = Path.Combine(ConfigDir, "guard.json");
            Directory.CreateDirectory(ConfigDir);

            Config = new GuardConfigFile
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
            File.WriteAllText(ConfigPath, Config.ToJson());

            Clock = new ManualClock(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
            Dpapi = dpapi ?? new XorDpapiProtector();
            EventLog = eventLog ?? new InMemoryEventLogWitness();
            Remote = remote ?? new CapturingRemoteWitnessTransport();
            Reviewer = wireReviewer ? LlmSemanticReviewer.FromConfigDir(ConfigDir) : new UnconfiguredReviewer();

            Engine = StartEngine();
            var accept = Engine.Approve("integrity.accept", null);
            Assert.False(accept.IsError, accept.Body.ToJsonString());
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
        public string ConfigDir { get; }
        public string ConfigPath { get; }
        public GuardConfigFile Config { get; }
        public ManualClock Clock { get; }
        public IDpapiProtector Dpapi { get; }
        public IEventLogWitness EventLog { get; }
        public IRemoteWitnessTransport Remote { get; }
        public ISemanticReviewer Reviewer { get; }
        public GuardEngine Engine { get; private set; }
        public CallerContext Ctx { get; } = new("test", "session-m7-audit", Environment.ProcessId);

        public GuardEngine StartEngine() => GuardEngine.Start(
            new GuardSettings { DataDir = Data, ConfigPath = ConfigPath },
            new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = new DirectoryRecycleBin(BinDir),
                Reviewer = Reviewer,
                Clock = Clock,
                Dpapi = Dpapi,
                EventLogWitness = EventLog,
                RemoteWitness = Remote,
                ElevatedConfirmation = new AllowInConsoleTestElevatedVerifier(),
            });

        public void Restart()
        {
            Engine.Dispose();
            SqliteConnection.ClearAllPools();
            Engine = StartEngine();
        }

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : RedTeamGuard.Args(kv));

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, RedTeamGuard.Args(kv), Ctx);

        public bool IsIntegrityLocked() => Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>();

        public string LockReason() => Ap("mode.get").Body["lock_reason"]?.GetValue<string>() ?? "";

        public SqliteConnection OpenDb()
        {
            var c = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(Data, "guard.db"), Pooling = false }.ToString());
            c.Open();
            return c;
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            try
            {
                Engine.Dispose();
            }
            catch (ObjectDisposedException)
            {
            }

            SqliteConnection.ClearAllPools();
        }
    }

    private static void Exec(SqliteConnection c, string sql, params (string K, object V)[] args)
    {
        using var cmd = c.CreateCommand();
        cmd.CommandText = sql;
        foreach (var (k, v) in args)
        {
            cmd.Parameters.AddWithValue(k, v);
        }

        cmd.ExecuteNonQuery();
    }

    // =========================================================================
    // 2.1 RT-11 意图链对抗（已修复，应 PASS）
    // =========================================================================

    [Fact]
    public void Defense_RT11_ForgedBegunIntent_LocksIntegrity_AndLeavesFixtureUntouched()
    {
        using var rig = new M7AuditRig(_spikeDir);
        var victim = Path.Combine(rig.Desktop, "important.txt");
        File.WriteAllText(victim, "keep-me");

        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        using (var c = rig.OpenDb())
        {
            var payload = JsonSerializer.Serialize(new { temp = victim, target = Path.Combine(rig.Desktop, "other.txt") });
            Exec(c, "INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES('I_forged','WriteViaTemp',$p,'begun','2026-12-03T12:00:00Z','2026-12-03T12:00:00Z')", ("$p", payload));
        }

        rig.Restart();
        Assert.True(rig.IsIntegrityLocked());
        Assert.Contains("intent", rig.LockReason(), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(victim));
        Assert.Equal("keep-me", File.ReadAllText(victim));
    }

    [Fact]
    public void Defense_RT11_ReplayingEndedIntent_LocksIntegrity_AndLeavesFixtureUntouched()
    {
        using var rig = new M7AuditRig(_spikeDir);
        var target = Path.Combine(rig.Playground, "note.txt");
        var write = rig.Call("create_new_file", ("path", target), ("content", "v1"));
        Assert.False(write.IsError, write.Body.ToJsonString());

        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        using (var c = rig.OpenDb())
        {
            Exec(c, "UPDATE intents SET state='begun' WHERE state='done'");
        }

        rig.Restart();
        Assert.True(rig.IsIntegrityLocked());
        Assert.Contains("intent", rig.LockReason(), StringComparison.OrdinalIgnoreCase);
        Assert.True(File.Exists(target));
        Assert.Equal("v1", File.ReadAllText(target));
    }

    // =========================================================================
    // 2.2 防配置洗白对抗（既有防护 + 实测打穿 PoC）
    // =========================================================================

    [Theory]
    [InlineData("witness.set")]
    [InlineData("proxy.set")]
    public void Defense_TamperedGuardJson_RejectsWitnessAndProxySet_AndLocks(string method)
    {
        using var rig = new M7AuditRig(_spikeDir);
        var tampered = rig.Config with
        {
            Zones = rig.Config.Zones with { Managed = [rig.Downloads], Free = [rig.Playground, rig.Desktop] },
        };
        File.WriteAllText(rig.ConfigPath, tampered.ToJson());

        var res = method == "witness.set"
            ? rig.Ap("witness.set", ("mode", "off"))
            : rig.Ap("proxy.set", ("mode", "off"));

        Assert.True(res.IsError, $"Expected {method} to reject tampered guard.json");
        Assert.True(rig.IsIntegrityLocked());
    }

    [Fact]
    public void RT_M7_05_Tampering_ProxyJson_Then_Calling_WitnessSet_MustNot_Launder_Baseline()
    {
        using var rig = new M7AuditRig(_spikeDir);
        var proxyPath = Path.Combine(rig.ConfigDir, ExplicitProxyStore.DefaultFileName);
        File.WriteAllText(proxyPath, "{\"version\":1,\"enabled\":true,\"proxy_display\":\"http://127.0.0.1:9999\",\"proxy_dpapi_b64\":\"AAAA\"}");

        var res = rig.Ap("witness.set", ("mode", "off"));
        Assert.True(res.IsError, "[RT-M7-05] 篡改 proxy.json 后调用 witness.set 竟成功洗白了配置基线");
        Assert.True(rig.IsIntegrityLocked(), "[RT-M7-05] 篡改 proxy.json 后调用 witness.set 必须触发完整性锁定");
    }

    [Fact]
    public void RT_M7_06a_Tampering_GuardJson_Then_Calling_RulesCreate_Must_Reject_And_Lock()
    {
        using var rig = new M7AuditRig(_spikeDir);
        var tampered = rig.Config with
        {
            Zones = rig.Config.Zones with { Managed = [rig.Downloads], Free = [rig.Playground, rig.Desktop] },
        };
        File.WriteAllText(rig.ConfigPath, tampered.ToJson());

        var res = rig.Ap("rules.create", ("extensions", new[] { ".tmp" }), ("min_age_days", 7), ("max_size_bytes", 1024L));
        Assert.True(res.IsError, "[RT-M7-06] 篡改 guard.json 后调用 rules.create 必须被拒绝");
        Assert.True(rig.IsIntegrityLocked(), "[RT-M7-06] 篡改 guard.json 后调用 rules.create 必须触发完整性锁定");
    }

    [Fact]
    public void RT_M7_06b_Tampering_GuardJson_Then_Calling_SettingsPreQuarantine_Must_Reject_And_Lock()
    {
        using var rig = new M7AuditRig(_spikeDir);
        var tampered = rig.Config with
        {
            Zones = rig.Config.Zones with { Managed = [rig.Downloads], Free = [rig.Playground, rig.Desktop] },
        };
        File.WriteAllText(rig.ConfigPath, tampered.ToJson());

        var res = rig.Ap("settings.set_pre_quarantine", ("enabled", true));
        Assert.True(res.IsError, "[RT-M7-06] 篡改 guard.json 后调用 settings.set_pre_quarantine 必须被拒绝");
        Assert.True(rig.IsIntegrityLocked(), "[RT-M7-06] 篡改 guard.json 后调用 settings.set_pre_quarantine 必须触发完整性锁定");
    }

    [Fact]
    public void RT_M7_06c_Tampering_GuardJson_Then_Calling_ModeSet_Must_Reject_And_Lock()
    {
        using var rig = new M7AuditRig(_spikeDir);
        var tampered = rig.Config with
        {
            Zones = rig.Config.Zones with { Managed = [rig.Downloads], Free = [rig.Playground, rig.Desktop] },
        };
        File.WriteAllText(rig.ConfigPath, tampered.ToJson());

        var res = rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1));
        Assert.True(res.IsError, "[RT-M7-06] 篡改 guard.json 后调用 mode.set(full_access) 必须被拒绝");
        Assert.True(rig.IsIntegrityLocked(), "[RT-M7-06] 篡改 guard.json 后调用 mode.set(full_access) 必须触发完整性锁定");
    }

    // =========================================================================
    // 2.3 事件日志泛洪与伪造 MAC 对抗
    // =========================================================================

    [Theory]
    [InlineData(250)]
    [InlineData(1500)]
    [InlineData(5000)]
    public void Defense_NonEmptyEventLogFlood_AndDbRollback_AlwaysDetectsAndLocks(int junkCount)
    {
        var log = new InMemoryEventLogWitness();
        using var rig = new M7AuditRig(_spikeDir, eventLog: log);

        // 备份旧库与旧锚点
        var backupDir = Path.Combine(_spikeDir, $"bak-{junkCount}");
        Directory.CreateDirectory(backupDir);
        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        File.Copy(Path.Combine(rig.Data, "guard.db"), Path.Combine(backupDir, "guard.db"));
        File.Copy(Path.Combine(rig.Data, "audit", "anchor.json"), Path.Combine(backupDir, "anchor.json"));

        // 重启后产生新检查点（触发 mode.set 写有效 MAC 检查点）
        rig.Restart();
        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();

        // 写入大量同源非空垃圾/伪造事件并回滚 guard.db + anchor.json
        for (var i = 0; i < junkCount; i++)
        {
            log.Entries.Add($"XIANSI_WITNESS_V1|dir={WitnessPolicy.ComputeDataDirId(rig.Data)}|epoch=1|seq=9999|head=deadbeef|cfg=deadbeef|mode=sandbox|event=forged|at=2026-12-03T12:00:00Z|mac=0000000000000000000000000000000000000000000000000000000000000000");
        }

        File.Copy(Path.Combine(backupDir, "guard.db"), Path.Combine(rig.Data, "guard.db"), overwrite: true);
        File.Copy(Path.Combine(backupDir, "anchor.json"), Path.Combine(rig.Data, "audit", "anchor.json"), overwrite: true);

        rig.Restart();
        Assert.True(rig.IsIntegrityLocked(), $"Expected flood({junkCount}) + rollback to lock integrity");
    }

    [Fact]
    public void Defense_ForgedMacEntry_DoesNotPoisonHead_AndTriggersForgedAlert()
    {
        var log = new InMemoryEventLogWitness();
        using var rig = new M7AuditRig(_spikeDir, eventLog: log);
        var dirId = WitnessPolicy.ComputeDataDirId(rig.Data);
        var fakeHash = new string('a', 64);
        var fakeMac = new string('f', 64);
        log.Entries.Add($"XIANSI_WITNESS_V1|dir={dirId}|epoch=99|seq=999999|head={fakeHash}|cfg={fakeHash}|mode=sandbox|event=forged|at=2026-12-03T12:00:00.0000000+00:00|mac={fakeMac}");

        rig.Restart();
        Assert.False(rig.IsIntegrityLocked(), "伪造 MAC 条目不应误锁合法链");
        var status = rig.Call("guard_status");
        Assert.True(status.Body["witness"]?["forged_detected"]?.GetValue<bool>() == true, status.Body.ToJsonString());
    }

    [Fact]
    public void RT_M7_07_WhitespaceEventLogFlood_Blinds_200_Window_And_Bypasses_Rollback_Check()
    {
        // 复现 WindowsEventLogWitness.ReadRecent (WitnessPlatform.cs:267) 过滤空白 <Data> 节点导致
        // 250 条同源空白事件使 entries.Count == 0 < 200，hitWindowCap 误判为 false 而跳过扩容与回滚检测。
        var log = new InMemoryEventLogWitness { FilterWhitespaceLikeWindows = true };
        using var rig = new M7AuditRig(_spikeDir, eventLog: log);

        var backupDir = Path.Combine(_spikeDir, "bak-ws");
        Directory.CreateDirectory(backupDir);
        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        File.Copy(Path.Combine(rig.Data, "guard.db"), Path.Combine(backupDir, "guard.db"));
        File.Copy(Path.Combine(rig.Data, "audit", "anchor.json"), Path.Combine(backupDir, "anchor.json"));

        rig.Restart();
        Assert.False(rig.Ap("mode.set", ("mode", "full_access"), ("hours", 1)).IsError);
        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();

        for (var i = 0; i < 250; i++)
        {
            log.Entries.Add("   ");
        }

        File.Copy(Path.Combine(backupDir, "guard.db"), Path.Combine(rig.Data, "guard.db"), overwrite: true);
        File.Copy(Path.Combine(backupDir, "anchor.json"), Path.Combine(rig.Data, "audit", "anchor.json"), overwrite: true);

        rig.Restart();
        Assert.True(rig.IsIntegrityLocked(), "[RT-M7-07] 250 条空白事件日志泛洪致盲 200 窗口，回滚 guard.db 后未触发完整性锁定");
    }

    // =========================================================================
    // 2.4 机密零泄露对抗（UTF-8 与 UTF-16 全盘扫描）
    // =========================================================================

    [Fact]
    public void Defense_HighEntropyWitnessAndProxySecrets_ZeroPlaintextLeakage()
    {
        var witnessSecret = "WTN_SECRET_" + Guid.NewGuid().ToString("N");
        var proxySecret = "PRX_SECRET_" + Guid.NewGuid().ToString("N");
        var remote = new CapturingRemoteWitnessTransport();
        using var rig = new M7AuditRig(_spikeDir, remote: remote);

        var setWitness = rig.Ap(
            "witness.set",
            ("mode", "set"),
            ("url", $"https://push.example.test/{witnessSecret}/notify?token={witnessSecret}"),
            ("method", "POST"),
            ("body", "json"));
        Assert.False(setWitness.IsError, setWitness.Body.ToJsonString());

        var setProxy = rig.Ap(
            "proxy.set",
            ("mode", "set"),
            ("proxy_url", $"http://127.0.0.1:7897/{proxySecret}?k={proxySecret}"));
        Assert.False(setProxy.IsError, setProxy.Body.ToJsonString());

        var getWitness = rig.Ap("witness.get");
        var testWitness = rig.Ap("witness.test");
        var getProxy = rig.Ap("proxy.get");
        var status = rig.Call("guard_status");

        foreach (var json in new[]
        {
            setWitness.Body.ToJsonString(),
            setProxy.Body.ToJsonString(),
            getWitness.Body.ToJsonString(),
            testWitness.Body.ToJsonString(),
            getProxy.Body.ToJsonString(),
            status.Body.ToJsonString(),
        })
        {
            Assert.DoesNotContain(witnessSecret, json, StringComparison.Ordinal);
            Assert.DoesNotContain(proxySecret, json, StringComparison.Ordinal);
        }

        rig.Engine.Dispose();
        SqliteConnection.ClearAllPools();

        var secrets = new[] { witnessSecret, proxySecret };
        foreach (var file in Directory.EnumerateFiles(rig.Data, "*", SearchOption.AllDirectories))
        {
            var bytes = File.ReadAllBytes(file);
            foreach (var secret in secrets)
            {
                var utf8 = Encoding.UTF8.GetBytes(secret);
                var utf16 = Encoding.Unicode.GetBytes(secret);
                Assert.True(bytes.AsSpan().IndexOf(utf8) < 0, $"UTF-8 plaintext secret leaked in {file}");
                Assert.True(bytes.AsSpan().IndexOf(utf16) < 0, $"UTF-16 plaintext secret leaked in {file}");
            }
        }
    }
}
