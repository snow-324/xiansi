using System.Security.Cryptography;
using Xiansi.Guard.Policy;

namespace Xiansi.Guard.Tests.Policy;

/// <summary>策略核心 WitnessPolicy 单元测试（保证 100% 行与分支覆盖）。</summary>
public sealed class WitnessPolicyTests
{
    private static readonly byte[] TestKey = RandomNumberGenerator.GetBytes(32);

    [Fact]
    public void Composite_config_hash_covers_all_three_files_and_handles_missing()
    {
        var h1 = WitnessPolicy.ComputeCompositeConfigHash("AAAA", null, null);
        var h2 = WitnessPolicy.ComputeCompositeConfigHash("aaaa", "", "");
        var h3 = WitnessPolicy.ComputeCompositeConfigHash("aaaa", "bbbb", null);
        var h4 = WitnessPolicy.ComputeCompositeConfigHash("aaaa", "bbbb", "cccc");
        Assert.Equal(h1, h2);
        Assert.NotEqual(h1, h3);
        Assert.NotEqual(h3, h4);
        Assert.Equal(64, h1.Length);
    }

    [Fact]
    public void DataDirId_is_case_and_trailing_slash_insensitive_and_short_hash_truncates()
    {
        var id1 = WitnessPolicy.ComputeDataDirId(@"D:\Xiansi\data\guard\");
        var id2 = WitnessPolicy.ComputeDataDirId(@"d:\xiansi\data\guard");
        Assert.Equal(id1, id2);
        Assert.Equal(16, id1.Length);
        Assert.Equal("abc", WitnessPolicy.ShortHash("abc"));
        Assert.Equal(new string('a', 16), WitnessPolicy.ShortHash(new string('a', 64)));
    }

    [Fact]
    public void Format_and_verify_event_message_roundtrips_with_and_without_expiry()
    {
        var now = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
        var exp = now.AddHours(2);
        var dirId = WitnessPolicy.ComputeDataDirId(@"D:\Xiansi\_spike\m7-2-unit");
        var cp1 = new WitnessCheckpoint(12, new string('a', 64), new string('b', 64), "Sandbox", "startup", now, dirId, 1);
        var msg1 = WitnessPolicy.FormatEventMessage(cp1, TestKey);
        Assert.True(WitnessPolicy.TryVerifyEventMessage(msg1, TestKey, dirId, out var out1, out var belongs1));
        Assert.True(belongs1);
        Assert.Equal(cp1, out1);

        var cp2 = new WitnessCheckpoint(13, new string('c', 64), new string('d', 64), "FullAccess", "mode|changed\r\n", now, dirId, 2, exp);
        var msg2 = WitnessPolicy.FormatEventMessage(cp2, TestKey);
        Assert.True(WitnessPolicy.TryVerifyEventMessage(msg2, TestKey, dirId, out var out2, out var belongs2));
        Assert.True(belongs2);
        Assert.Equal("mode_changed__", out2!.Event);
        Assert.Equal(exp, out2.ModeExpiresAt);
    }

    [Fact]
    public void TryVerifyEventMessage_rejects_all_malformed_wrong_dir_and_bad_mac_cases()
    {
        var now = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
        var dirId = "0123456789abcdef";
        var cp = new WitnessCheckpoint(5, new string('a', 64), new string('b', 64), "Sandbox", "startup", now, dirId, 1);
        var valid = WitnessPolicy.FormatEventMessage(cp, TestKey);

        // 空白、前缀不对、其他目录
        Assert.False(WitnessPolicy.TryVerifyEventMessage("", TestKey, dirId, out _, out var b0));
        Assert.False(b0);
        Assert.False(WitnessPolicy.TryVerifyEventMessage("OTHER|dir=" + dirId, TestKey, dirId, out _, out var b1));
        Assert.False(b1);
        Assert.False(WitnessPolicy.TryVerifyEventMessage(valid, TestKey, "ffffffffffffffff", out _, out var b2));
        Assert.False(b2);

        // 缺少 mac、非法 hex、错误长度、错误 MAC
        var noMac = valid[..valid.LastIndexOf("|mac=", StringComparison.Ordinal)];
        Assert.False(WitnessPolicy.TryVerifyEventMessage(noMac, TestKey, dirId, out _, out var b3));
        Assert.True(b3);
        Assert.False(WitnessPolicy.TryVerifyEventMessage(noMac + "|mac=NOT_HEX!", TestKey, dirId, out _, out var b4));
        Assert.True(b4);
        Assert.False(WitnessPolicy.TryVerifyEventMessage(noMac + "|mac=abcd", TestKey, dirId, out _, out var b5));
        Assert.True(b5);
        Assert.False(WitnessPolicy.TryVerifyEventMessage(valid, RandomNumberGenerator.GetBytes(32), dirId, out _, out var b6));
        Assert.True(b6);

        // 用真密钥签出的字段缺失/格式坏消息（覆盖所有解析防御分支）
        static string SignRaw(string payload, byte[] key) =>
            payload + "|mac=" + Convert.ToHexStringLower(HMACSHA256.HashData(key, System.Text.Encoding.UTF8.GetBytes(payload)));

        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=bad|seq=1|head=a|cfg=b|mode=S|event=e|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=bad|head=a|cfg=b|mode=S|event=e|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|head=a|cfg=b|mode=S|event=e|at=bad-date", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|head=|cfg=b|mode=S|event=e|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|head=a|cfg=|mode=S|event=e|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|head=a|cfg=b|mode=|event=e|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|head=a|cfg=b|mode=S|event=|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        Assert.False(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|at=2026-12-03T00:00:00Z", TestKey), TestKey, dirId, out _, out _));
        // 坏 exp 字段不阻断解析，只忽略 exp
        Assert.True(WitnessPolicy.TryVerifyEventMessage(SignRaw($"XIANSI_WITNESS_V1|dir={dirId}|epoch=1|seq=1|head=a|cfg=b|mode=S|event=e|at=2026-12-03T00:00:00Z|exp=bad", TestKey), TestKey, dirId, out var cpBadExp, out _));
        Assert.Null(cpBadExp!.ModeExpiresAt);
    }

    [Fact]
    public void EvaluateWitnessLog_distinguishes_forged_rollback_hash_mismatch_and_reanchor()
    {
        var now = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
        var dirId = "0123456789abcdef";
        var h0 = new string('0', 64);
        var h5 = new string('5', 64);
        var h8 = new string('8', 64);
        var cfg = new string('c', 64);

        var cpSeq0 = WitnessPolicy.FormatEventMessage(new WitnessCheckpoint(0, h0, cfg, "Sandbox", "startup", now, dirId, 1), TestKey);
        var cp5 = WitnessPolicy.FormatEventMessage(new WitnessCheckpoint(5, h5, cfg, "Sandbox", "startup", now, dirId, 1), TestKey);
        var cp8Epoch2 = WitnessPolicy.FormatEventMessage(new WitnessCheckpoint(8, h8, cfg, "Sandbox", "reanchor", now, dirId, 2), TestKey);
        var forged = cp5[..cp5.LastIndexOf("|mac=", StringComparison.Ordinal)] + "|mac=" + new string('f', 64);

        // 空日志 + 仅伪造条目
        var rEmpty = WitnessPolicy.EvaluateWitnessLog([], TestKey, dirId, 1, 5, _ => h5);
        Assert.True(rEmpty.Ok);
        Assert.False(rEmpty.ForgedDetected);

        var rOnlyForged = WitnessPolicy.EvaluateWitnessLog([forged, "unrelated"], TestKey, dirId, 1, 5, _ => h5);
        Assert.True(rOnlyForged.Ok);
        Assert.True(rOnlyForged.ForgedDetected);
        Assert.Equal(1, rOnlyForged.ForgedCount);

        // 正常匹配（含 seq=0 与伪造并存：不误锁，标出 forged）
        var rOk = WitnessPolicy.EvaluateWitnessLog([cpSeq0, cp5, forged], TestKey, dirId, 1, 5, s => s == 5 ? h5 : null);
        Assert.True(rOk.Ok);
        Assert.True(rOk.ForgedDetected);
        Assert.Equal(1, rOk.HighestValidEpoch);
        Assert.Equal(5, rOk.HighestValidSeq);

        // 有效代际高于当前库代际（回滚）
        var rEpochRollback = WitnessPolicy.EvaluateWitnessLog([cp5, cp8Epoch2], TestKey, dirId, 1, 10, s => s == 8 ? h8 : h5);
        Assert.False(rEpochRollback.Ok);
        Assert.Equal("witness_mismatch", rEpochRollback.Reason);

        // 数据库 seq 回退
        var rSeqRollback = WitnessPolicy.EvaluateWitnessLog([cp5], TestKey, dirId, 1, 3, _ => h5);
        Assert.False(rSeqRollback.Ok);
        Assert.Equal("witness_mismatch", rSeqRollback.Reason);

        // 链头哈希不匹配
        var rHashMismatch = WitnessPolicy.EvaluateWitnessLog([cp5], TestKey, dirId, 1, 5, _ => new string('9', 64));
        Assert.False(rHashMismatch.Ok);
        Assert.Equal("witness_mismatch", rHashMismatch.Reason);

        // 重新锚定到 epoch=2 后，epoch=1 的旧检查点不再触发失配
        var rReanchored = WitnessPolicy.EvaluateWitnessLog([cp5, cp8Epoch2], TestKey, dirId, 2, 8, s => s == 8 ? h8 : new string('x', 64));
        Assert.True(rReanchored.Ok);
        Assert.False(rReanchored.ForgedDetected);

        // 泛洪致盲防护（expectExistingWitness=true 且找不到任何合法 MAC 锚点）
        var rFloodForged = WitnessPolicy.EvaluateWitnessLog([forged], TestKey, dirId, 1, 5, _ => h5, expectExistingWitness: true, scanTruncated: false);
        Assert.False(rFloodForged.Ok);
        Assert.Equal("witness_flood_or_missing", rFloodForged.Reason);
        Assert.True(rFloodForged.ForgedDetected);

        var rFloodTruncated = WitnessPolicy.EvaluateWitnessLog(["unrelated_noise"], TestKey, dirId, 1, 5, _ => h5, expectExistingWitness: true, scanTruncated: true);
        Assert.False(rFloodTruncated.Ok);
        Assert.Equal("witness_flood_or_missing", rFloodTruncated.Reason);
        Assert.False(rFloodTruncated.ForgedDetected);

        var rEmptyWithExpect = WitnessPolicy.EvaluateWitnessLog([], TestKey, dirId, 1, 5, _ => h5, expectExistingWitness: true, scanTruncated: false);
        Assert.True(rEmptyWithExpect.Ok);
    }

    [Fact]
    public void ValidateRemoteConfig_and_url_validation_cover_all_branches()
    {
        // 合法 https + 显式代理（含默认端口与非默认端口）
        var ok1 = WitnessPolicy.ValidateRemoteConfig("https://api.day.app/secretKey/{text}", "get", "text", "http://127.0.0.1:7897");
        Assert.True(ok1.Ok);
        Assert.Equal("GET", ok1.Method);
        Assert.Equal("text", ok1.Body);
        Assert.Equal("api.day.app", ok1.Host);
        Assert.Equal("http://127.0.0.1:7897", ok1.ProxyDisplay);

        var ok2 = WitnessPolicy.ValidateRemoteConfig("http://localhost:8080/hook", "POST", "JSON", "https://proxy.example.com");
        Assert.True(ok2.Ok);
        Assert.Equal("https://proxy.example.com", ok2.ProxyDisplay);

        var ok3 = WitnessPolicy.ValidateRemoteConfig("http://[::1]:9000/push", "POST", "text", null);
        Assert.True(ok3.Ok);
        Assert.Null(ok3.ProxyDisplay);

        // 各类非法 URL
        Assert.False(WitnessPolicy.ValidateRemoteConfig(null, "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("   ", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/" + new string('a', 2100), "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a b", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a\nb", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("not a uri", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("not-a-uri", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://user:pass@example.com/hook", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/hook#frag", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("http://example.com/hook", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("http://192.168.1.10/hook", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("file:///C:/Windows/win.ini", "POST", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("ftp://example.com/a", "POST", "json", null).Ok);

        // 非法 method / body / proxy_url
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a", "PUT", "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a", null, "json", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a", "POST", "xml", null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a", "POST", null, null).Ok);
        Assert.False(WitnessPolicy.ValidateRemoteConfig("https://example.com/a", "POST", "json", "http://evil.com:8080").Ok);
    }

    [Fact]
    public void Remote_payloads_get_url_retry_delay_outage_and_priority_work()
    {
        var now = new DateTimeOffset(2026, 12, 3, 10, 0, 0, TimeSpan.Zero);
        var cp = new WitnessCheckpoint(42, new string('a', 64), new string('b', 64), "FullAccess", "mode_changed", now, "0123456789abcdef", 1);

        var text = WitnessPolicy.FormatRemotePayloadText(cp);
        Assert.StartsWith("闲思审计", text);
        Assert.Contains("seq=42", text);
        Assert.Contains("head=" + new string('a', 16), text);
        Assert.DoesNotContain(new string('a', 17), text);

        var json = WitnessPolicy.FormatRemotePayloadJson(cp);
        Assert.Contains("\"seq\":42", json);
        Assert.Contains(new string('b', 16), json);

        Assert.Equal("https://api.day.app/k/hello%20world", WitnessPolicy.BuildGetUrl("https://api.day.app/k/{text}", "hello world"));
        Assert.Equal("https://api.day.app/k?text=hi", WitnessPolicy.BuildGetUrl("https://api.day.app/k", "hi"));
        Assert.Equal("https://api.day.app/k?a=1&text=hi", WitnessPolicy.BuildGetUrl("https://api.day.app/k?a=1", "hi"));

        Assert.Equal(TimeSpan.FromMinutes(1), WitnessPolicy.ComputeRetryDelay(0));
        Assert.Equal(TimeSpan.FromMinutes(1), WitnessPolicy.ComputeRetryDelay(1));
        Assert.Equal(TimeSpan.FromMinutes(2), WitnessPolicy.ComputeRetryDelay(2));
        Assert.Equal(TimeSpan.FromMinutes(4), WitnessPolicy.ComputeRetryDelay(3));
        Assert.Equal(TimeSpan.FromMinutes(8), WitnessPolicy.ComputeRetryDelay(4));
        Assert.Equal(TimeSpan.FromMinutes(15), WitnessPolicy.ComputeRetryDelay(5));
        Assert.Equal(TimeSpan.FromMinutes(30), WitnessPolicy.ComputeRetryDelay(6));
        Assert.Equal(TimeSpan.FromMinutes(60), WitnessPolicy.ComputeRetryDelay(7));

        Assert.False(WitnessPolicy.IsRemoteOutageAlertDue(null, now));
        Assert.False(WitnessPolicy.IsRemoteOutageAlertDue(now.AddHours(-23), now));
        Assert.True(WitnessPolicy.IsRemoteOutageAlertDue(now.AddHours(-24), now));

        Assert.True(WitnessPolicy.IsPriorityEvent("integrity_locked"));
        Assert.True(WitnessPolicy.IsPriorityEvent("forged_witness_detected"));
        Assert.False(WitnessPolicy.IsPriorityEvent("startup"));
    }
}
