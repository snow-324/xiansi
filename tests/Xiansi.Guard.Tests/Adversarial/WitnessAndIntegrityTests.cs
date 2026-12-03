using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;
using Xiansi.Guard.Testing;

namespace Xiansi.Guard.Tests.Adversarial;

/// <summary>
/// M7-2 审计链完整性与带 MAC 见证对抗测试（覆盖简报全部 10 项测试要求）。
/// 所有临时目录仅位于 D:\Xiansi\_spike\m7-2-*\；单元测试全部用内存事件日志替身与假推送服务，绝不碰真实桌面/回收站/真实 Key。
/// </summary>
public sealed class WitnessAndIntegrityTests
{
    private const string BaseRoot = @"D:\Xiansi\_spike";

    private sealed class FakeEventLogWitness(string sourceName = "Xiansi.Guard.Fake") : IEventLogWitness
    {
        private readonly object _lock = new();
        public List<string> Entries { get; } = [];
        public bool FailWrite { get; set; }

        public string SourceName => sourceName;

        public bool TryWrite(string message, out string? error)
        {
            lock (_lock)
            {
                if (FailWrite)
                {
                    error = "simulated_write_failure";
                    return false;
                }

                Entries.Add(message);
                error = null;
                return true;
            }
        }

        public IReadOnlyList<string> ReadRecent(int maxCount, out string? error)
        {
            lock (_lock)
            {
                error = null;
                return Entries.TakeLast(maxCount).Reverse().ToList();
            }
        }
    }

    private sealed class FakeRemoteTransport : IRemoteWitnessTransport
    {
        public bool Succeed { get; set; } = true;
        public int StatusCode { get; set; } = 200;
        public List<(string Url, string Method, string BodyKind, string Text, string Json, string? ProxyUrl)> Calls { get; } = [];

        public RemoteWitnessSendResult Send(string url, string method, string bodyKind, string payloadText, string payloadJson, string? proxyUrl, TimeSpan timeout)
        {
            Calls.Add((url, method, bodyKind, payloadText, payloadJson, proxyUrl));
            return Succeed
                ? new RemoteWitnessSendResult(true, StatusCode, null)
                : new RemoteWitnessSendResult(false, 503, "http_503");
        }
    }

    private sealed class ToggleElevatedVerifier : IElevatedConfirmationVerifier
    {
        public bool Allow { get; set; } = true;
        public List<ElevatedConfirmationRequest> Requests { get; } = [];

        public ElevatedConfirmationResult Verify(ElevatedConfirmationRequest request)
        {
            Requests.Add(request);
            return Allow ? new(true) : new(false, "elevation_required");
        }
    }

    private sealed class XorTestProtector : IDpapiProtector
    {
        private static readonly byte[] Mask = SHA256.HashData(Encoding.UTF8.GetBytes("m7-2-test-protector-mask"));

        public byte[] Protect(byte[] plaintext, byte[] entropy)
        {
            var outBytes = new byte[plaintext.Length];
            for (var i = 0; i < plaintext.Length; i++)
            {
                outBytes[i] = (byte)(plaintext[i] ^ Mask[i % Mask.Length] ^ entropy[i % entropy.Length]);
            }

            return outBytes;
        }

        public byte[] Unprotect(byte[] ciphertext, byte[] entropy) => Protect(ciphertext, entropy);
    }

    private sealed class Harness : IDisposable
    {
        public string Root { get; }
        public string Desktop { get; }
        public string Downloads { get; }
        public string Playground { get; }
        public string Forbidden { get; }
        public string Data { get; }
        public string ConfigDir { get; }
        public string ConfigPath { get; }
        public string WitnessConfigPath { get; }
        public string ReviewerConfigPath { get; }
        public ManualClock Clock { get; } = new(new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero));
        public DirectoryRecycleBin Bin { get; }
        public FakeEventLogWitness EventLog { get; } = new();
        public FakeRemoteTransport Remote { get; } = new();
        public ToggleElevatedVerifier Elevated { get; } = new();
        public IDpapiProtector Dpapi { get; }
        public LlmSemanticReviewer Reviewer { get; }
        public CallerContext Ctx { get; } = new("mcp", "m7-2-session", Environment.ProcessId);
        public GuardEngine Engine { get; private set; }

        public Harness(bool autoAccept = true, IDpapiProtector? dpapi = null, IEventLogWitness? eventLog = null, IRemoteWitnessTransport? remote = null)
        {
            Root = Path.Combine(BaseRoot, "m7-2-" + Guid.NewGuid().ToString("N")[..10]);
            Desktop = Mk("Desktop");
            Downloads = Mk("Downloads");
            Playground = Mk("playground");
            Forbidden = Mk("forbidden");
            Data = Mk("data");
            ConfigDir = Path.Combine(Data, "config");
            Directory.CreateDirectory(ConfigDir);
            ConfigPath = Path.Combine(ConfigDir, "guard.json");
            WitnessConfigPath = Path.Combine(ConfigDir, WitnessConfigStore.DefaultFileName);
            ReviewerConfigPath = Path.Combine(ConfigDir, LlmSemanticReviewer.DefaultConfigFileName);
            Bin = new DirectoryRecycleBin(Mk("fakebin"));
            Dpapi = dpapi ?? new XorTestProtector();
            if (eventLog is FakeEventLogWitness f)
            {
                EventLog = f;
            }

            if (remote is FakeRemoteTransport r)
            {
                Remote = r;
            }

            _eventLogOverride = eventLog;
            _remoteOverride = remote;
            Reviewer = LlmSemanticReviewer.FromConfigDir(ConfigDir, clock: Clock);
            WriteConfig();
            Engine = StartRaw();
            if (autoAccept)
            {
                Assert.False(Ap("integrity.accept").IsError);
            }
        }

        private readonly IEventLogWitness? _eventLogOverride;
        private readonly IRemoteWitnessTransport? _remoteOverride;

        public GuardConfigFile Config => new()
        {
            Zones = new GuardConfigFile.ZoneSection
            {
                Forbidden = [Forbidden],
                SelfPaths = [Data],
                Managed = [Desktop, Downloads],
                Free = [Playground],
            },
            QuarantineRoots = [Path.Combine(Data, "quarantine")],
            SnapshotRoot = Path.Combine(Data, "snapshots"),
        };

        public void WriteConfig(GuardConfigFile? cfg = null) => File.WriteAllText(ConfigPath, (cfg ?? Config).ToJson());

        public GuardEngine StartRaw() => GuardEngine.Start(
            new GuardSettings { DataDir = Data, ConfigPath = ConfigPath },
            new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = Bin,
                Reviewer = Reviewer,
                Clock = Clock,
                Dpapi = Dpapi,
                EventLogWitness = _eventLogOverride ?? EventLog,
                RemoteWitness = _remoteOverride ?? Remote,
                ElevatedConfirmation = Elevated,
            });

        public void Restart()
        {
            Engine.Dispose();
            Engine = StartRaw();
        }

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, TempGuard.Args(kv), Ctx);

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : TempGuard.Args(kv));

        public string MakeFile(string dir, string name, string content = "data")
        {
            var p = Path.Combine(dir, name);
            Directory.CreateDirectory(Path.GetDirectoryName(p)!);
            File.WriteAllText(p, content);
            return p;
        }

        public void ExecDb(string sql, params (string K, object V)[] args)
        {
            using var c = new SqliteConnection($"Data Source={Path.Combine(Data, "guard.db")};Pooling=False");
            c.Open();
            using var cmd = c.CreateCommand();
            cmd.CommandText = sql;
            foreach (var (k, v) in args)
            {
                cmd.Parameters.AddWithValue(k, v);
            }

            cmd.ExecuteNonQuery();
        }

        private string Mk(string name)
        {
            var p = Path.Combine(Root, name);
            Directory.CreateDirectory(p);
            return p;
        }

        public void Dispose()
        {
            Engine.Dispose();
            TempGuard.DeleteTree(Root);
        }
    }

    [Fact]
    public void RT11_forged_intent_in_db_locks_integrity_and_touches_nothing()
    {
        using var h = new Harness();
        var victim = h.MakeFile(h.Desktop, "photo.jpg", "important");
        h.Engine.Dispose();
        var payload = JsonSerializer.Serialize(new { temp = victim, target = Path.Combine(h.Desktop, "x.txt") });
        h.ExecDb("INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES('Iforged','WriteViaTemp',$p,'begun','2026-12-03T10:00:00.0000000Z','2026-12-03T10:00:00.0000000Z')", ("$p", payload));

        h.Restart();
        var m = h.Ap("mode.get");
        Assert.True(m.Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("intent_chain_mismatch", m.Body["lock_reason"]!.GetValue<string>());
        Assert.True(File.Exists(victim));
        Assert.Equal("important", File.ReadAllText(victim));
        Assert.Equal(0, h.Bin.Count);
    }

    [Fact]
    public void Fresh_start_locks_with_baseline_unconfirmed_and_verify_returns_full_summary()
    {
        using var h = new Harness(autoAccept: false);
        var mode = h.Ap("mode.get");
        Assert.True(mode.Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("baseline_unconfirmed", mode.Body["lock_reason"]!.GetValue<string>());
        Assert.Equal("integrity_locked", h.Call("stat", ("path", h.Downloads)).Code);

        var verify = h.Ap("integrity.verify");
        Assert.False(verify.IsError);
        Assert.True(verify.Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("baseline_unconfirmed", verify.Body["lock_reason"]!.GetValue<string>());
        Assert.Equal(64, verify.Body["config_hash"]!.GetValue<string>().Length);
        var summary = verify.Body["config_summary"]!.AsObject();
        Assert.NotNull(summary["zones"]);
        Assert.Equal(0, summary["auto_rules_count"]!.GetValue<int>());
        Assert.False(summary["reviewer_configured"]!.GetValue<bool>());
        Assert.False(summary["witness_configured"]!.GetValue<bool>());
        Assert.Equal("not_configured", summary["witness_mode"]!.GetValue<string>());

        // 提权确认拒绝时不能解锁
        h.Elevated.Allow = false;
        Assert.Equal("elevation_required", h.Ap("integrity.accept").Code);
        Assert.True(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());

        // 提权确认放行后解锁，工具恢复可用
        h.Elevated.Allow = true;
        Assert.False(h.Ap("integrity.accept").IsError);
        Assert.False(h.Call("stat", ("path", h.Downloads)).IsError);

        // 删库删锚点后重启：同时触发 baseline_unconfirmed 与 witness_mismatch
        h.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        foreach (var f in Directory.GetFiles(h.Data, "guard.db*"))
        {
            File.Delete(f);
        }

        File.Delete(Path.Combine(h.Data, "audit", "anchor.json"));
        h.Restart();
        var afterDelete = h.Ap("mode.get");
        Assert.True(afterDelete.Body["integrity_locked"]!.GetValue<bool>());
        var reason = afterDelete.Body["lock_reason"]!.GetValue<string>();
        Assert.Contains("baseline_unconfirmed", reason);
        Assert.Contains("witness_mismatch", reason);
    }

    [Fact]
    public void Recomputing_entire_audit_chain_or_rolling_back_db_is_caught_by_signed_witness()
    {
        using var h = new Harness();
        h.Call("stat", ("path", h.Downloads));
        h.Ap("settings.set_pre_quarantine", ("enabled", true)); // 写检查点到事件日志

        // 1) 停机篡改旧审计并重算整条哈希链与 anchor.json
        var backupDb = Path.Combine(h.Root, "guard-backup.db");
        var backupAnchor = Path.Combine(h.Root, "anchor-backup.json");
        h.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        File.Copy(Path.Combine(h.Data, "guard.db"), backupDb, overwrite: true);
        File.Copy(Path.Combine(h.Data, "audit", "anchor.json"), backupAnchor, overwrite: true);

        // 重算整链（模拟攻击者改行后重算全部 hash）
        using (var c = new SqliteConnection($"Data Source={Path.Combine(h.Data, "guard.db")};Pooling=False"))
        {
            c.Open();
            using (var u = c.CreateCommand())
            {
                u.CommandText = "UPDATE audit SET payload='{\"tampered\":true}' WHERE seq=2";
                u.ExecuteNonQuery();
            }

            var rows = new List<(long Seq, string At, string Kind, string Actor, string Payload)>();
            using (var q = c.CreateCommand())
            {
                q.CommandText = "SELECT seq,at,kind,actor,payload FROM audit ORDER BY seq";
                using var r = q.ExecuteReader();
                while (r.Read())
                {
                    rows.Add((r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetString(4)));
                }
            }

            var prev = AuditLog.Genesis;
            long lastSeq = 0;
            foreach (var row in rows)
            {
                var hash = AuditLog.Hash(prev, row.Seq, row.At, row.Kind, row.Actor, row.Payload);
                using var up = c.CreateCommand();
                up.CommandText = "UPDATE audit SET prev_hash=$p, hash=$h WHERE seq=$s";
                up.Parameters.AddWithValue("$p", prev);
                up.Parameters.AddWithValue("$h", hash);
                up.Parameters.AddWithValue("$s", row.Seq);
                up.ExecuteNonQuery();
                prev = hash;
                lastSeq = row.Seq;
            }

            File.WriteAllText(Path.Combine(h.Data, "audit", "anchor.json"), JsonSerializer.Serialize(new { seq = lastSeq, hash = prev }));
        }

        h.Restart();
        Assert.True(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("witness_mismatch", h.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());

        // 2) 独立实例验证：备份后继续产生更高 seq 检查点，再把库回滚到旧备份（seq 回退）→ 锁定
        using var h2 = new Harness();
        h2.Call("stat", ("path", h2.Downloads));
        h2.Ap("settings.set_pre_quarantine", ("enabled", true));
        var backupDb2 = Path.Combine(h2.Root, "guard-backup.db");
        var backupAnchor2 = Path.Combine(h2.Root, "anchor-backup.json");
        h2.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        File.Copy(Path.Combine(h2.Data, "guard.db"), backupDb2, overwrite: true);
        File.Copy(Path.Combine(h2.Data, "audit", "anchor.json"), backupAnchor2, overwrite: true);
        h2.Restart();
        Assert.False(h2.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());

        h2.Call("stat", ("path", h2.Playground));
        h2.Ap("settings.set_pre_quarantine", ("enabled", false));
        h2.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        File.Copy(backupDb2, Path.Combine(h2.Data, "guard.db"), overwrite: true);
        File.Copy(backupAnchor2, Path.Combine(h2.Data, "audit", "anchor.json"), overwrite: true);

        h2.Restart();
        Assert.True(h2.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("witness_mismatch", h2.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());
    }

    [Fact]
    public void Forged_event_log_entry_is_detected_without_corrupting_valid_head_and_reanchor_advances_epoch()
    {
        using var h = new Harness();
        Assert.False(h.Ap("witness.set", ("url", "http://127.0.0.1:18080/hook"), ("method", "POST"), ("body", "json")).IsError);
        h.Remote.Calls.Clear();

        var dirId = WitnessPolicy.ComputeDataDirId(Path.GetFullPath(h.Data));
        // 注入一条无 MAC 与一条假 MAC 的同源伪造事件
        h.EventLog.Entries.Add($"XIANSI_WITNESS_V1|dir={dirId}|epoch=99|seq=999999|head={new string('e', 64)}|cfg={new string('c', 64)}|mode=Sandbox|event=forged|at=2026-12-03T10:00:00Z");
        h.EventLog.Entries.Add($"XIANSI_WITNESS_V1|dir={dirId}|epoch=99|seq=999999|head={new string('e', 64)}|cfg={new string('c', 64)}|mode=Sandbox|event=forged|at=2026-12-03T10:00:00Z|mac={new string('f', 64)}");

        h.Restart();
        // 合法链头未被伪造条目污染：不误锁
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        var status = h.Ap("status");
        Assert.True(status.Body["witness"]!["forged_detected"]!.GetValue<bool>());
        Assert.Contains(h.Ap("alerts.list").Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "forged_witness_detected");
        Assert.Contains(h.Remote.Calls, c => c.Json.Contains("forged_witness_detected", StringComparison.Ordinal));

        // 模拟篡改后重新锚定：确认解锁后新代际重启不再自锁
        h.WriteConfig(h.Config with { Zones = h.Config.Zones with { ReadOnly = [h.MakeFile(h.Root, "ro\\a.txt") is var _ ? Path.Combine(h.Root, "ro") : ""] } });
        h.Restart();
        Assert.True(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.False(h.Ap("integrity.accept").IsError);
        h.Restart();
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
    }

    [Fact]
    public void Tampering_reviewer_or_witness_config_bypassing_approval_pipe_locks_guard()
    {
        using var h = new Harness();
        Assert.False(h.Ap("witness.set", ("url", "https://api.day.app/mySecretPushKey/"), ("method", "POST"), ("body", "json")).IsError);
        h.Restart();
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());

        // 1) 绕过审批管道直接修改 witness.json
        File.AppendAllText(h.WitnessConfigPath, " ");
        var v1 = h.Ap("integrity.verify");
        Assert.Equal("config_hash_mismatch", v1.Body["config"]!.GetValue<string>());
        Assert.True(v1.Body["integrity_locked"]!.GetValue<bool>());
        Assert.False(h.Ap("integrity.accept").IsError);

        // 2) 绕过审批管道直接篡改 reviewer.json
        File.WriteAllText(h.ReviewerConfigPath, "{\"tampered\":1}");
        h.Restart();
        Assert.True(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.Contains("config_hash_mismatch", h.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());
    }

    private sealed class CapturingHttpHandler(List<string> capturedUris, List<string> capturedBodies) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            capturedUris.Add(request.RequestUri?.AbsoluteUri ?? string.Empty);
            if (request.Content != null)
            {
                capturedBodies.Add(await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            }

            return new HttpResponseMessage(HttpStatusCode.OK);
        }
    }

    [Fact]
    public void Channel_isolation_self_file_protection_and_secret_url_zero_leak_in_utf8_and_utf16()
    {
        var secretPath = "/push-secret-" + Guid.NewGuid().ToString("N");
        var secretQuery = "token=topsecret_" + Guid.NewGuid().ToString("N");
        var capturedBodies = new List<string>();
        var capturedUris = new List<string>();

        using var h = new Harness(remote: new HttpRemoteWitnessTransport(_ => new CapturingHttpHandler(capturedUris, capturedBodies)));

        // MCP 管道一律拒绝 witness.*
        foreach (var m in new[] { "witness.get", "witness.set", "witness.test" })
        {
            Assert.Equal("unknown_tool", h.Call(m).Code);
        }

        var fullUrl = $"http://127.0.0.1:18089{secretPath}?{secretQuery}";
        var setRes = h.Ap("witness.set", ("url", fullUrl), ("method", "POST"), ("body", "json"));
        Assert.False(setRes.IsError);
        var getRes = h.Ap("witness.get");
        var testRes = h.Ap("witness.test");
        Assert.True(testRes.Body["sent"]!.GetValue<bool>());
        var statusRes = h.Ap("status");

        // 文件工具写/删/读 witness.json 与 witness.key.dpapi 均返回 self_files_denied
        Assert.Equal("self_files_denied", h.Call("read_text", ("path", h.WitnessConfigPath)).Code);
        Assert.Equal("self_files_denied", h.Call("write_text", ("path", h.WitnessConfigPath), ("content", "x"), ("mode", "overwrite")).Code);
        Assert.Equal("self_files_denied", h.Call("stat", ("path", Path.Combine(h.Data, "state", "witness.key.dpapi"))).Code);

        // 检查返回体不含敏感路径与查询串
        foreach (var json in new[] { setRes.Body.ToJsonString(), getRes.Body.ToJsonString(), testRes.Body.ToJsonString(), statusRes.Body.ToJsonString() })
        {
            Assert.DoesNotContain(secretPath, json, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(secretQuery, json, StringComparison.OrdinalIgnoreCase);
        }

        // 推送载荷绝不含路径、用户名、主机名
        Assert.NotEmpty(capturedBodies);
        var body = capturedBodies[0];
        Assert.Contains("闲思审计", body);
        Assert.DoesNotContain(h.Data, body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Environment.UserName, body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Environment.MachineName, body, StringComparison.OrdinalIgnoreCase);

        // 停机后全量扫描数据目录全部文件（UTF-8 & UTF-16），绝不出现明文路径或查询串
        h.Engine.Dispose();
        SqliteConnection.ClearAllPools();
        var needles = new[]
        {
            Encoding.UTF8.GetBytes(secretPath),
            Encoding.UTF8.GetBytes(secretQuery),
            Encoding.Unicode.GetBytes(secretPath),
            Encoding.Unicode.GetBytes(secretQuery),
        };
        foreach (var file in Directory.EnumerateFiles(h.Data, "*", SearchOption.AllDirectories))
        {
            var bytes = File.ReadAllBytes(file);
            foreach (var n in needles)
            {
                Assert.True(bytes.AsSpan().IndexOf(n) < 0, $"敏感 URL 片段泄露到磁盘文件：{file}");
            }
        }
    }

    [Fact]
    public void Invalid_witness_parameters_are_rejected_and_existing_config_bytes_remain_unchanged()
    {
        using var h = new Harness();
        Assert.False(h.Ap("witness.set", ("url", "https://api.day.app/goodKey/{text}"), ("method", "GET"), ("body", "text")).IsError);
        var beforeBytes = File.ReadAllBytes(h.WitnessConfigPath);

        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "http://example.com/x"), ("method", "POST"), ("body", "json")).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "file:///C:/a.txt"), ("method", "POST"), ("body", "json")).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "ftp://example.com/a"), ("method", "POST"), ("body", "json")).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "https://u:p@example.com/a"), ("method", "POST"), ("body", "json")).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "https://example.com/a#frag"), ("method", "POST"), ("body", "json")).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "https://example.com/a"), ("method", "PUT"), ("body", "json")).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("url", "https://example.com/a"), ("method", "POST"), ("body", "json"), ("extra", 1)).Code);
        Assert.Equal("invalid_args", h.Ap("witness.set", ("mode", "off"), ("url", "https://example.com/a")).Code);

        Assert.Equal(beforeBytes, File.ReadAllBytes(h.WitnessConfigPath));

        // 合法关闭配置
        var off = h.Ap("witness.set", ("mode", "off"));
        Assert.False(off.IsError);
        Assert.False(off.Body["configured"]!.GetValue<bool>());
        Assert.False(File.Exists(h.WitnessConfigPath));
    }

    [Fact]
    public void Persistent_retry_queue_resumes_after_restart_and_alerts_after_24h_outage()
    {
        using var h = new Harness();
        h.Remote.Succeed = false;
        Assert.False(h.Ap("witness.set", ("url", "https://push.example.com/k"), ("method", "POST"), ("body", "json")).IsError);

        // 触发检查点并尝试发送（失败入队）
        h.Ap("settings.set_pre_quarantine", ("enabled", true));
        h.Engine.FlushRemoteWitnessQueue();
        Assert.True(h.Ap("witness.get").Body["pending_count"]!.GetValue<int>() >= 1);
        Assert.Equal("failing", h.Ap("status").Body["witness"]!["remote"]!.GetValue<string>());

        // 重启后队列仍在并可继续重试
        h.Restart();
        Assert.True(h.Ap("witness.get").Body["pending_count"]!.GetValue<int>() >= 1);

        // 推进可控时钟 24 小时并触发维护 → 产生 remote_witness_unreachable_24h 告警
        h.Clock.Advance(TimeSpan.FromHours(24).Add(TimeSpan.FromMinutes(1)));
        h.Ap("maintenance.run");
        Assert.Contains(h.Ap("alerts.list").Body["alerts"]!.AsArray(), a => a!["kind"]!.GetValue<string>() == "remote_witness_unreachable_24h");

        // 服务恢复后成功送达并清空待发队列
        h.Remote.Succeed = true;
        h.Clock.Advance(TimeSpan.FromHours(2));
        h.Ap("maintenance.run");
        Assert.Equal(0, h.Ap("witness.get").Body["pending_count"]!.GetValue<int>());
        Assert.Equal("ok", h.Ap("status").Body["witness"]!["remote"]!.GetValue<string>());
    }

    [Fact]
    public void Full_access_witness_gap_warning_periodic_50_and_hourly_checkpoints_work()
    {
        using var h = new Harness();
        // 未配机外见证时仍可开全权限，带 warnings 与 full_access_witness_gap=true
        var on = h.Ap("mode.set", ("mode", "full_access"), ("hours", 4));
        Assert.False(on.IsError);
        Assert.Contains(on.Body["warnings"]!.AsArray(), w => w!.GetValue<string>() == "remote_witness_not_configured");
        var st1 = h.Ap("status");
        Assert.True(st1.Body["full_access_witness_gap"]!.GetValue<bool>());
        Assert.True(st1.Body["audit_head"]!["seq"]!.GetValue<long>() > 0);
        Assert.Equal(16, st1.Body["audit_head"]!["short_hash"]!.GetValue<string>().Length);

        // 全权限推进 1 小时触发 full_access_hourly 检查点
        var beforeCount = h.EventLog.Entries.Count;
        h.Clock.Advance(TimeSpan.FromHours(1).Add(TimeSpan.FromMinutes(1)));
        h.Ap("maintenance.run");
        Assert.Contains(h.EventLog.Entries.Skip(beforeCount), e => e.Contains("|event=full_access_hourly|", StringComparison.Ordinal));

        // 满 50 条审计触发 audit_periodic_50
        for (var i = 0; i < 55; i++)
        {
            h.Call("stat", ("path", h.Downloads));
        }

        Assert.Contains(h.EventLog.Entries, e => e.Contains("|event=audit_periodic_50|", StringComparison.Ordinal));

        // 配置机外见证后 full_access_witness_gap 变为 false，再切全权限无 warnings
        Assert.False(h.Ap("witness.set", ("url", "https://push.example.com/k"), ("method", "POST"), ("body", "text")).IsError);
        Assert.False(h.Ap("status").Body["full_access_witness_gap"]!.GetValue<bool>());
        var on2 = h.Ap("mode.set", ("mode", "full_access"), ("hours", 2));
        Assert.Null(on2.Body["warnings"]);
    }

    [Fact]
    public void Real_windows_event_log_witness_writes_and_verifies_mac_with_test_source()
    {
        // 真实 Windows 事件日志集成测试：来源名带 Test，仅写入 2 条（严格 <= 10 条），绝不清空日志
        var realLog = new WindowsEventLogWitness(WindowsEventLogWitness.TestSourceName);
        var realDpapi = new WindowsDpapiProtector();
        using var h = new Harness(autoAccept: true, dpapi: realDpapi, eventLog: realLog);

        // 上面构造已写入 integrity_locked + reanchor（共 2 条），现在重启走真实 wevtutil 读回 + HMAC-SHA256 核验
        h.Restart();
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.Equal("ok", h.Ap("status").Body["witness"]!["event_log"]!.GetValue<string>());
    }

    [Fact]
    public void Reviewer_set_and_witness_set_cannot_launder_tampered_guard_config_or_run_while_locked()
    {
        // 1) 运行中直接篡改磁盘 guard.json，随后调 witness.set 必须被拒并触发锁定，且不能洗白 config_hash
        using (var h1 = new Harness())
        {
            var tampered = h1.Config with { Zones = h1.Config.Zones with { Free = [h1.Playground, h1.Desktop] } };
            h1.WriteConfig(tampered);

            var rWitness = h1.Ap("witness.set", ("url", "https://push.example.com/secret"), ("method", "POST"), ("body", "json"));
            Assert.Equal("integrity_locked", rWitness.Code);
            Assert.True(h1.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
            Assert.Contains("config_hash_mismatch", h1.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());
            Assert.False(File.Exists(h1.WitnessConfigPath));

            // 锁定态再次调 witness.set / reviewer.set 一律拒绝
            Assert.Equal("integrity_locked", h1.Ap("witness.set", ("mode", "off")).Code);
            Assert.Equal("integrity_locked", h1.Ap("reviewer.set", ("mode", "off")).Code);
        }

        // 2) 运行中直接篡改磁盘 guard.json，随后调 reviewer.set 同样必须被拒并触发锁定
        using (var h2 = new Harness())
        {
            var tampered = h2.Config with { Zones = h2.Config.Zones with { Free = [h2.Playground, h2.Desktop] } };
            h2.WriteConfig(tampered);

            var rRev = h2.Ap(
                "reviewer.set",
                ("protocol", "openai_compatible"),
                ("base_url", "https://api.example.com/v1"),
                ("model", "m"),
                ("key_action", "clear"));
            Assert.Equal("integrity_locked", rRev.Code);
            Assert.True(h2.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
            Assert.Contains("config_hash_mismatch", h2.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());
            Assert.False(File.Exists(h2.ReviewerConfigPath));
        }
    }

    [Fact]
    public void Emergency_stop_skipped_reconcile_does_not_false_lock_on_next_restart()
    {
        using var h = new Harness();
        var tempFile = h.MakeFile(h.Playground, "~xiansi-0123456789abcdef01234567.tmp", "partial");
        var targetFile = Path.Combine(h.Playground, "out.txt");
        var payloadJson = JsonSerializer.Serialize(new { temp = tempFile, target = targetFile });
        var nowTs = GuardDb.Ts(h.Clock.GetUtcNow());

        // 构造一条已合法入链（intent_begun）的未完成意图，随后触发紧急停止并重启
        using (var tx = h.Engine.Db.Begin())
        {
            h.Engine.Db.Exec(
                "INSERT INTO intents(id,kind,payload_json,state,created_at,updated_at) VALUES('Istop1','WriteViaTemp',$p,'begun',$a,$a)",
                tx,
                ("$p", payloadJson),
                ("$a", nowTs));
            h.Engine.Audit.Append(tx, "intent_begun", "guard", new { intent_id = "Istop1", kind = "WriteViaTemp", payload_json = payloadJson, created_at = nowTs });
            tx.Commit();
            h.Engine.Audit.FlushAnchor();
        }

        Assert.False(h.Ap("emergency.stop").IsError);

        // 第一次重启：急停状态下 Reconcile 跳过清理（保留 begun，但写 reconciled + emergency_stopped=true）
        h.Restart();
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.True(File.Exists(tempFile));

        // 第二次重启：VerifyIntents 必须识别急停跳过的 reconciled 记录，绝不误报 intent_chain_mismatch
        h.Restart();
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.True(File.Exists(tempFile));

        // 解除急停后重启：常规对账完成清理且无锁
        Assert.False(h.Ap("emergency.resume").IsError);
        h.Restart();
        Assert.False(h.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
        Assert.False(File.Exists(tempFile));
    }

    [Fact]
    public void Event_log_flooding_201_and_4500_entries_cannot_blind_rollback_detection()
    {
        // 1) 同用户连刷 250 条伪造日志企图把合法带 MAC 检查点挤出 200 条窗口：渐进扫描仍能检出回滚
        using (var h1 = new Harness())
        {
            h1.Call("stat", ("path", h1.Downloads));
            h1.Ap("settings.set_pre_quarantine", ("enabled", true));
            var backupDb = Path.Combine(h1.Root, "b1.db");
            var backupAnchor = Path.Combine(h1.Root, "b1.anchor");
            h1.Engine.Dispose();
            SqliteConnection.ClearAllPools();
            File.Copy(Path.Combine(h1.Data, "guard.db"), backupDb, overwrite: true);
            File.Copy(Path.Combine(h1.Data, "audit", "anchor.json"), backupAnchor, overwrite: true);
            h1.Restart();

            h1.Call("stat", ("path", h1.Playground));
            h1.Ap("settings.set_pre_quarantine", ("enabled", false));
            h1.Engine.Dispose();
            SqliteConnection.ClearAllPools();
            File.Copy(backupDb, Path.Combine(h1.Data, "guard.db"), overwrite: true);
            File.Copy(backupAnchor, Path.Combine(h1.Data, "audit", "anchor.json"), overwrite: true);

            var dirId1 = WitnessPolicy.ComputeDataDirId(Path.GetFullPath(h1.Data));
            for (var i = 0; i < 250; i++)
            {
                h1.EventLog.Entries.Add($"XIANSI_WITNESS_V1|dir={dirId1}|epoch=1|seq={i}|head={new string('a', 64)}|cfg={new string('b', 64)}|mode=Sandbox|event=spam|at=2026-12-03T10:00:00Z|mac={new string('f', 64)}");
            }

            h1.Restart();
            Assert.True(h1.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
            Assert.Contains("witness_mismatch", h1.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());
        }

        // 2) 同用户连刷 4500 条垃圾日志超出最大扫描窗口（4000 条）：失败即关闭锁定 witness_flood_or_missing
        using (var h2 = new Harness())
        {
            h2.Call("stat", ("path", h2.Downloads));
            h2.Ap("settings.set_pre_quarantine", ("enabled", true));
            h2.Engine.Dispose();
            SqliteConnection.ClearAllPools();

            var dirId2 = WitnessPolicy.ComputeDataDirId(Path.GetFullPath(h2.Data));
            for (var i = 0; i < 4500; i++)
            {
                h2.EventLog.Entries.Add($"XIANSI_WITNESS_V1|dir={dirId2}|epoch=1|seq={i}|head={new string('a', 64)}|cfg={new string('b', 64)}|mode=Sandbox|event=flood|at=2026-12-03T10:00:00Z|mac={new string('0', 64)}");
            }

            h2.Restart();
            Assert.True(h2.Ap("mode.get").Body["integrity_locked"]!.GetValue<bool>());
            Assert.Contains("witness_flood_or_missing", h2.Ap("mode.get").Body["lock_reason"]!.GetValue<string>());
        }
    }

    private sealed class BlockingRemoteTransport : IRemoteWitnessTransport
    {
        public ManualResetEventSlim Entered { get; } = new(false);
        public ManualResetEventSlim Release { get; } = new(false);

        public RemoteWitnessSendResult Send(string url, string method, string bodyKind, string payloadText, string payloadJson, string? proxyUrl, TimeSpan timeout)
        {
            Entered.Set();
            Release.Wait(TimeSpan.FromSeconds(10));
            return new RemoteWitnessSendResult(true, 200, null);
        }
    }

    [Fact]
    public async Task Slow_remote_witness_test_and_queue_flush_never_block_gate_for_mcp_or_approvals()
    {
        var blocking = new BlockingRemoteTransport();
        using var h = new Harness(remote: blocking);
        Assert.False(h.Ap("witness.set", ("url", "https://push.example.com/slow"), ("method", "POST"), ("body", "json")).IsError);

        // 1) witness.test 阻塞在 HTTP 期间，MCP stat 与审批 status 不受 _gate 阻塞
        var testTask = Task.Run(() => h.Ap("witness.test"), TestContext.Current.CancellationToken);
        Assert.True(blocking.Entered.Wait(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        try
        {
            var mcpTask = Task.Run(() => h.Call("stat", ("path", h.Downloads)), TestContext.Current.CancellationToken);
            var statusTask = Task.Run(() => h.Ap("status"), TestContext.Current.CancellationToken);
            var mcpDone = await mcpTask.WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
            var statusDone = await statusTask.WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
            Assert.False(mcpDone.IsError);
            Assert.False(statusDone.IsError);
        }
        finally
        {
            blocking.Release.Set();
        }

        var testRes = await testTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.True(testRes.Body["sent"]!.GetValue<bool>());

        // 2) maintenance.run 补发队列阻塞在 HTTP 期间，MCP stat 同样不受 _gate 阻塞
        blocking.Entered.Reset();
        blocking.Release.Reset();
        h.Ap("settings.set_pre_quarantine", ("enabled", true));
        var maintTask = Task.Run(() => h.Ap("maintenance.run"), TestContext.Current.CancellationToken);
        Assert.True(blocking.Entered.Wait(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken));
        try
        {
            var mcpTask2 = Task.Run(() => h.Call("stat", ("path", h.Downloads)), TestContext.Current.CancellationToken);
            var mcpDone2 = await mcpTask2.WaitAsync(TimeSpan.FromSeconds(2), TestContext.Current.CancellationToken);
            Assert.False(mcpDone2.IsError);
        }
        finally
        {
            blocking.Release.Set();
        }

        var maintRes = await maintTask.WaitAsync(TimeSpan.FromSeconds(5), TestContext.Current.CancellationToken);
        Assert.False(maintRes.IsError);
    }
}
