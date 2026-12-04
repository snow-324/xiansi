using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private static readonly string[] WitnessSetConfigFields =
    [
        "url",
        "method",
        "body",
        "proxy_url",
    ];

    private WitnessKeyStore _witnessKeyStore = null!;
    private ExplicitProxyStore _explicitProxyStore = null!;
    private WitnessConfigStore _witnessConfigStore = null!;
    private string _dataDirId = string.Empty;
    private byte[] _witnessHmacKey = [];
    private bool _eventLogFailing;
    private bool _witnessForgedDetected;
    private long _highestObservedValidEpoch;
    private DateTimeOffset? _lastFullAccessCheckpointAt;
    private bool _dbExistedBeforeStart;
    private bool _anchorExistedBeforeStart;

    private void InitWitnessComponents()
    {
        var configDir = Path.GetDirectoryName(Path.GetFullPath(_settings.ConfigPath))!;
        var witnessConfigPath = Path.Combine(configDir, WitnessConfigStore.DefaultFileName);
        _witnessKeyStore = new WitnessKeyStore(_settings.DataDir, _svc.Dpapi);
        _witnessConfigStore = new WitnessConfigStore(witnessConfigPath, _svc.Dpapi);
        _explicitProxyStore = new ExplicitProxyStore(Path.Combine(configDir, ExplicitProxyStore.DefaultFileName), _svc.Dpapi);
        if (_svc.Reviewer is LlmSemanticReviewer llmReviewer)
        {
            llmReviewer.SetExplicitProxyProvider(ResolveOutboundProxyUrl);
        }
        _dataDirId = WitnessPolicy.ComputeDataDirId(Path.GetFullPath(_settings.DataDir));
        _witnessHmacKey = _witnessKeyStore.LoadOrCreate();
    }

    private string ReviewerConfigFilePath() =>
        _svc.Reviewer is IConfigurableSemanticReviewer cfgRev && !string.IsNullOrWhiteSpace(cfgRev.ConfigPath)
            ? cfgRev.ConfigPath
            : Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_settings.ConfigPath))!, LlmSemanticReviewer.DefaultConfigFileName);

    private static string? ComputeOptionalFileHash(string path) =>
        File.Exists(path) ? Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(path))) : null;

    /// <summary>计算覆盖 guard.json、reviewer.json、witness.json 的综合配置哈希。</summary>
    internal string? ResolveOutboundProxyUrl() =>
        _explicitProxyStore.TryResolveProxyUrl() ?? _witnessConfigStore.TryResolve()?.ProxyUrl;

    /// <summary>计算覆盖 guard.json、reviewer.json、witness.json、可选 proxy.json 与 net_proxy_rules.json 的综合配置哈希。</summary>
    private string AppendProxyToCompositeHash(string baseComposite)
    {
        var proxyHash = _explicitProxyStore.ComputeFileHash();
        var withProxy = proxyHash == null
            ? baseComposite
            : Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(baseComposite + "|proxy=" + proxyHash)));
        var rulesHash = _proxyRulesStore?.ComputeFileHash();
        return rulesHash == null
            ? withProxy
            : Convert.ToHexStringLower(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(withProxy + "|net_proxy_rules=" + rulesHash)));
    }

    internal string ComputeCompositeConfigHash(string guardConfigHash) => AppendProxyToCompositeHash(
        WitnessPolicy.ComputeCompositeConfigHash(
            guardConfigHash,
            ComputeOptionalFileHash(ReviewerConfigFilePath()),
            _witnessConfigStore.ComputeFileHash()));

    private void UpdateCompositeConfigBaseline(SqliteTransaction? tx, string guardConfigHash)
    {
        var reviewerHash = ComputeOptionalFileHash(ReviewerConfigFilePath());
        var witnessHash = _witnessConfigStore.ComputeFileHash();
        var proxyHash = _explicitProxyStore.ComputeFileHash();
        var netProxyRulesHash = _proxyRulesStore?.ComputeFileHash();
        _db.SetMeta("proxy_config_hash", proxyHash ?? "<missing>", tx);
        _db.SetMeta("net_proxy_rules_config_hash", netProxyRulesHash ?? "<missing>", tx);
        var composite = AppendProxyToCompositeHash(WitnessPolicy.ComputeCompositeConfigHash(guardConfigHash, reviewerHash, witnessHash));
        _db.SetMeta("config_hash", composite, tx);
        _db.SetMeta("guard_config_hash", guardConfigHash.ToLowerInvariant(), tx);
        _db.SetMeta("reviewer_config_hash", reviewerHash ?? "<missing>", tx);
        _db.SetMeta("witness_config_hash", witnessHash ?? "<missing>", tx);
        _configHash = composite;
    }

    internal long CurrentWitnessEpoch() =>
        long.TryParse(_db.GetMeta("witness_epoch"), NumberStyles.Integer, CultureInfo.InvariantCulture, out var ep) ? ep : 0;

    internal static string ComputeElevatedParamsHash(string action, ToolArgs? args)
    {
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            w.WriteString("action", action);
            w.WritePropertyName("params");
            w.WriteStartObject();
            if (args != null)
            {
                foreach (var kv in args.Raw
                    .Where(kv => !string.Equals(kv.Key, "action_id", StringComparison.Ordinal))
                    .OrderBy(kv => kv.Key, StringComparer.Ordinal))
                {
                    w.WritePropertyName(kv.Key);
                    WriteCanonicalJsonElement(w, kv.Value);
                }
            }

            w.WriteEndObject();
            w.WriteEndObject();
        }

        return Convert.ToHexStringLower(SHA256.HashData(ms.ToArray()));
    }

    private static void WriteCanonicalJsonElement(Utf8JsonWriter w, JsonElement el)
    {
        switch (el.ValueKind)
        {
            case JsonValueKind.Object:
                w.WriteStartObject();
                foreach (var prop in el.EnumerateObject().OrderBy(p => p.Name, StringComparer.Ordinal))
                {
                    w.WritePropertyName(prop.Name);
                    WriteCanonicalJsonElement(w, prop.Value);
                }

                w.WriteEndObject();
                break;
            case JsonValueKind.Array:
                w.WriteStartArray();
                foreach (var item in el.EnumerateArray())
                {
                    WriteCanonicalJsonElement(w, item);
                }

                w.WriteEndArray();
                break;
            default:
                el.WriteTo(w);
                break;
        }
    }

    private ToolOutcome? CheckElevatedConfirmation(string action, string summary, string? configHash = null, string? actionId = null, string? paramsHash = null)
    {
        var res = _svc.ElevatedConfirmation.Verify(new ElevatedConfirmationRequest(action, summary, configHash, actionId, paramsHash));
        if (res.Allowed)
        {
            return null;
        }

        var body = new JsonObject
        {
            ["ok"] = false,
            ["code"] = res.Reason ?? "elevation_required",
        };
        if (res.ActionId != null)
        {
            body["action_id"] = res.ActionId;
        }

        if (res.ExpiresAt != null)
        {
            body["expires_at"] = res.ExpiresAt.Value.ToString("O");
        }
        return new ToolOutcome(true, body);
    }

    /// <summary>
    /// 修改安全配置或敏感策略（reviewer.set / witness.set / proxy.set / rules.* / settings.set_pre_quarantine / mode.set）前的前置完整性检查：
    /// 1) 若当前已处于完整性锁定态，直接拒绝；
    /// 2) 校验除本次待覆写目标文件之外的其余磁盘配置文件（必含 guard.json、reviewer.json、witness.json、proxy.json）哈希是否与已确认基线一致，
    ///    分项 meta 缺失时回退核验综合 config_hash；不一致则立即锁定并拒绝写入，防止洗白被篡改的配置文件。
    /// </summary>
    private ToolOutcome? EnsureBaselineIntactBeforeConfigWrite(string? targetConfig, out string guardHash)
    {
        guardHash = string.Empty;
        var mode = LoadMode(null);
        if (mode.IntegrityLocked || IsIntegrityLockedFast())
        {
            return ToolOutcome.Denied(ModeMachine.Locked);
        }

        var (_, loadedGuardHash) = GuardConfigFile.Load(_settings.ConfigPath);
        guardHash = loadedGuardHash;
        var known = _db.GetMeta("config_hash");
        var confirmed = _db.GetMeta("baseline_confirmed") == "1";
        if (!confirmed || known == null)
        {
            LockIntegrity("baseline_unconfirmed");
            return ToolOutcome.Denied(ModeMachine.Locked);
        }

        var anySubMetaMissing = false;

        var knownGuard = _db.GetMeta("guard_config_hash");
        if (knownGuard == null)
        {
            anySubMetaMissing = true;
        }
        else if (!string.Equals(guardHash, knownGuard, StringComparison.OrdinalIgnoreCase))
        {
            LockIntegrity("config_hash_mismatch");
            return ToolOutcome.Denied(ModeMachine.Locked);
        }

        if (targetConfig != "reviewer")
        {
            var currentReviewer = ComputeOptionalFileHash(ReviewerConfigFilePath()) ?? "<missing>";
            var knownReviewer = _db.GetMeta("reviewer_config_hash");
            if (knownReviewer == null)
            {
                anySubMetaMissing = true;
            }
            else if (!string.Equals(currentReviewer, knownReviewer, StringComparison.OrdinalIgnoreCase))
            {
                LockIntegrity("config_hash_mismatch");
                return ToolOutcome.Denied(ModeMachine.Locked);
            }
        }

        if (targetConfig != "witness")
        {
            var currentWitness = _witnessConfigStore.ComputeFileHash() ?? "<missing>";
            var knownWitness = _db.GetMeta("witness_config_hash");
            if (knownWitness == null)
            {
                anySubMetaMissing = true;
            }
            else if (!string.Equals(currentWitness, knownWitness, StringComparison.OrdinalIgnoreCase))
            {
                LockIntegrity("config_hash_mismatch");
                return ToolOutcome.Denied(ModeMachine.Locked);
            }
        }

        if (targetConfig != "proxy")
        {
            var currentProxy = _explicitProxyStore.ComputeFileHash() ?? "<missing>";
            var knownProxy = _db.GetMeta("proxy_config_hash");
            if (knownProxy == null)
            {
                anySubMetaMissing = true;
            }
            else if (!string.Equals(currentProxy, knownProxy, StringComparison.OrdinalIgnoreCase))
            {
                LockIntegrity("config_hash_mismatch");
                return ToolOutcome.Denied(ModeMachine.Locked);
            }
        }

        if (targetConfig != "net_proxy_rules")
        {
            var currentNetProxyRules = _proxyRulesStore?.ComputeFileHash() ?? "<missing>";
            var knownNetProxyRules = _db.GetMeta("net_proxy_rules_config_hash");
            if (knownNetProxyRules == null)
            {
                anySubMetaMissing = true;
            }
            else if (!string.Equals(currentNetProxyRules, knownNetProxyRules, StringComparison.OrdinalIgnoreCase))
            {
                LockIntegrity("config_hash_mismatch");
                return ToolOutcome.Denied(ModeMachine.Locked);
            }
        }

        if (anySubMetaMissing || targetConfig == null)
        {
            var composite = ComputeCompositeConfigHash(guardHash);
            if (!string.Equals(composite, known, StringComparison.OrdinalIgnoreCase))
            {
                LockIntegrity("config_hash_mismatch");
                return ToolOutcome.Denied(ModeMachine.Locked);
            }
        }

        return null;
    }

    private string? VerifyEventLogWitnessAtStartup()
    {
        // 渐进扩大扫描窗口（200 → 1000 → 4000），防止同用户刷 201+ 条垃圾日志把合法带 MAC 检查点挤出窗口
        int[] windows = [200, 1000, 4000];
        var expectExistingWitness = CurrentWitnessEpoch() > 0 || _db.GetMeta("witness_ever_written") == "1";
        var (dbSeq, _) = _audit.Head();
        WitnessVerificationResult? eval = null;

        for (var i = 0; i < windows.Length; i++)
        {
            var limit = windows[i];
            var entries = _svc.EventLogWitness.ReadRecent(limit, out var readErr);
            if (readErr != null)
            {
                _eventLogFailing = true;
                return null;
            }

            _eventLogFailing = false;
            var hitWindowCap = entries.Count >= limit;
            var isLastWindow = i == windows.Length - 1;
            var scanTruncated = hitWindowCap && isLastWindow;
            eval = WitnessPolicy.EvaluateWitnessLog(
                entries,
                _witnessHmacKey,
                _dataDirId,
                CurrentWitnessEpoch(),
                dbSeq,
                seq => _audit.HashAt(seq),
                expectExistingWitness: expectExistingWitness,
                scanTruncated: scanTruncated);

            // 找到合法 MAC 锚点，或（无历史见证预期且已读完），或已达最大扫描窗口时结束扫描；
            // 若 expectExistingWitness=true 但当前窗口未找到合法锚点（例如被空白/无效事件挤出 200 窗口），必须继续扩大窗口。
            if (eval.HighestValidEpoch > 0 || eval.HighestValidSeq > 0 || (!hitWindowCap && !expectExistingWitness) || isLastWindow)
            {
                break;
            }
        }

        eval ??= new WitnessVerificationResult(true, null, false, 0, 0, 0);
        if (eval.HighestValidEpoch > _highestObservedValidEpoch)
        {
            _highestObservedValidEpoch = eval.HighestValidEpoch;
        }

        if (eval.ForgedDetected)
        {
            _witnessForgedDetected = true;
            using (var tx = _db.Begin())
            {
                AddAlert(tx, "forged_witness_detected", $"检测到 {eval.ForgedCount} 条 MAC 无效的本机事件日志伪造条目");
                _audit.Append(tx, "forged_witness_detected", "guard", new { count = eval.ForgedCount });
                tx.Commit();
                _audit.FlushAnchor();
            }

            EmitCheckpoint("forged_witness_detected", flushRemoteImmediately: false);
        }

        return eval.Ok ? null : (eval.Reason ?? "witness_mismatch");
    }

    internal void EmitCheckpoint(string eventName, ModeState? modeOverride = null, bool flushRemoteImmediately = true)
    {
        var (seq, headHash) = _audit.Head();
        var mode = modeOverride ?? LoadMode(null);
        var cp = new WitnessCheckpoint(
            seq,
            headHash,
            _configHash,
            mode.Mode.ToString(),
            eventName,
            Now,
            _dataDirId,
            CurrentWitnessEpoch(),
            mode.ExpiresAt);

        var eventMsg = WitnessPolicy.FormatEventMessage(cp, _witnessHmacKey);
        var writeOk = _svc.EventLogWitness.TryWrite(eventMsg, out _);
        _eventLogFailing = !writeOk;
        if (writeOk)
        {
            _db.SetMeta("witness_ever_written", "1");
        }

        if (mode.Mode == PermissionMode.FullAccess && eventName is "mode_changed" or "full_access_hourly")
        {
            _lastFullAccessCheckpointAt = Now;
        }

        if (_witnessConfigStore.GetView().Configured)
        {
            // 网络 I/O 绝不在 _gate 锁内执行：此处仅持久化入队，由锁外路径统一补发
            EnqueueRemoteWitness(cp);
            _ = flushRemoteImmediately;
        }
    }

    private void MaybeEmitAuditIntervalCheckpoint(long seq)
    {
        if (seq > 0 && seq % WitnessPolicy.PeriodicAuditInterval == 0)
        {
            EmitCheckpoint("audit_periodic_50", flushRemoteImmediately: false);
        }
    }

    private void MaybeEmitFullAccessHourlyCheckpoint(ModeState? current = null)
    {
        var m = current ?? LoadMode(null);
        if (m.Mode != PermissionMode.FullAccess || m.EmergencyStopped || m.IntegrityLocked)
        {
            return;
        }

        if (_lastFullAccessCheckpointAt == null || (Now - _lastFullAccessCheckpointAt.Value) >= WitnessPolicy.FullAccessCheckpointInterval)
        {
            EmitCheckpoint("full_access_hourly", m, flushRemoteImmediately: true);
        }
    }

    private void EnqueueRemoteWitness(WitnessCheckpoint cp)
    {
        var text = WitnessPolicy.FormatRemotePayloadText(cp);
        var json = WitnessPolicy.FormatRemotePayloadJson(cp);
        var priority = WitnessPolicy.IsPriorityEvent(cp.Event) ? 1 : 0;
        var nowTs = GuardDb.Ts(Now);
        _db.Exec(
            "INSERT INTO witness_queue(seq,event,payload_text,payload_json,priority,created_at,attempts,next_retry_at,state) VALUES($s,$e,$t,$j,$p,$c,0,$n,'pending')",
            null,
            ("$s", cp.Seq),
            ("$e", cp.Event),
            ("$t", text),
            ("$j", json),
            ("$p", priority),
            ("$c", nowTs),
            ("$n", nowTs));
    }

    /// <summary>尝试发送队列中已到重试时间的机外见证条目，并在连续 24 小时无法送达时产生告警。</summary>
    internal int FlushRemoteWitnessQueue(int maxItems = 20)
    {
        var cfg = _witnessConfigStore.TryResolve();
        if (cfg == null)
        {
            return 0;
        }

        var now = Now;
        var nowTs = GuardDb.Ts(now);
        var due = _db.Query(
            "SELECT id, seq, event, payload_text, payload_json, attempts, created_at FROM witness_queue WHERE state='pending' AND next_retry_at <= $now ORDER BY priority DESC, id ASC LIMIT $lim",
            r => (
                Id: r.GetInt64(0),
                Seq: r.GetInt64(1),
                Event: r.GetString(2),
                PayloadText: r.GetString(3),
                PayloadJson: r.GetString(4),
                Attempts: r.GetInt32(5),
                CreatedAt: r.GetString(6)),
            null,
            ("$now", nowTs),
            ("$lim", maxItems));

        var sent = 0;
        foreach (var item in due)
        {
            var res = _svc.RemoteWitness.Send(
                cfg.Url,
                cfg.Method,
                cfg.Body,
                item.PayloadText,
                item.PayloadJson,
                cfg.ProxyUrl ?? _explicitProxyStore.TryResolveProxyUrl(),
                TimeSpan.FromSeconds(10));

            if (res.Ok)
            {
                _db.Exec("UPDATE witness_queue SET state='sent', last_error=NULL WHERE id=$i", null, ("$i", item.Id));
                _db.SetMeta("witness_remote_last_ok_at", GuardDb.Ts(now));
                _db.SetMeta("witness_remote_last_error", string.Empty);
                _db.SetMeta("witness_remote_first_fail_at", string.Empty);
                _db.SetMeta("witness_remote_24h_alerted", "0");
                sent++;
            }
            else
            {
                var nextAttempts = item.Attempts + 1;
                var nextRetry = now + WitnessPolicy.ComputeRetryDelay(nextAttempts);
                var safeErr = res.Error ?? "send_failed";
                _db.Exec(
                    "UPDATE witness_queue SET attempts=$a, next_retry_at=$n, last_error=$e WHERE id=$i",
                    null,
                    ("$a", nextAttempts),
                    ("$n", GuardDb.Ts(nextRetry)),
                    ("$e", safeErr),
                    ("$i", item.Id));
                _db.SetMeta("witness_remote_last_error", safeErr);
                if (string.IsNullOrEmpty(_db.GetMeta("witness_remote_first_fail_at")))
                {
                    _db.SetMeta("witness_remote_first_fail_at", item.CreatedAt);
                }
            }
        }

        CheckRemoteOutage24hAlert(now);
        return sent;
    }

    private void CheckRemoteOutage24hAlert(DateTimeOffset now)
    {
        var pending = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM witness_queue WHERE state='pending'"), CultureInfo.InvariantCulture);
        if (pending == 0)
        {
            return;
        }

        var firstFailRaw = _db.GetMeta("witness_remote_first_fail_at");
        DateTimeOffset? firstFailAt = null;
        if (!string.IsNullOrEmpty(firstFailRaw))
        {
            firstFailAt = GuardDb.ParseTs(firstFailRaw);
        }
        else if (_db.Scalar("SELECT MIN(created_at) FROM witness_queue WHERE state='pending' AND attempts > 0") is string minCreated)
        {
            firstFailAt = GuardDb.ParseTs(minCreated);
        }

        if (WitnessPolicy.IsRemoteOutageAlertDue(firstFailAt, now) && _db.GetMeta("witness_remote_24h_alerted") != "1")
        {
            using var tx = _db.Begin();
            AddAlert(tx, "remote_witness_unreachable_24h", "机外见证已连续超过 24 小时无法送达");
            _audit.Append(tx, "remote_witness_unreachable_24h", "guard", new { pending_count = pending });
            _db.SetMeta("witness_remote_24h_alerted", "1", tx);
            tx.Commit();
            _audit.FlushAnchor();
        }
    }

    // ------------------------------------------------------------------ 审批管道：witness.get / witness.set / witness.test

    private ToolOutcome ApWitnessGet()
    {
        var view = _witnessConfigStore.GetView();
        var pending = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM witness_queue WHERE state='pending'"), CultureInfo.InvariantCulture);
        var lastOk = _db.GetMeta("witness_remote_last_ok_at");
        var lastErr = _db.GetMeta("witness_remote_last_error");
        return ToolOutcome.Ok(new JsonObject
        {
            ["configured"] = view.Configured,
            ["method"] = view.Method,
            ["body"] = view.Body,
            ["host"] = view.Host,
            ["use_proxy"] = view.UseProxy,
            ["proxy_url"] = view.ProxyDisplay,
            ["last_ok_at"] = string.IsNullOrEmpty(lastOk) ? null : lastOk,
            ["last_error"] = string.IsNullOrEmpty(lastErr) ? null : lastErr,
            ["pending_count"] = pending,
        });
    }

    private ToolOutcome ApWitnessSet(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite("witness", out var guardHash) is { } integrityDeny)
        {
            return integrityDeny;
        }

        if (CheckElevatedConfirmation("witness.set", "修改机外见证配置", actionId: a.OptStr("action_id"), paramsHash: ComputeElevatedParamsHash("witness.set", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var mode = a.OptStr("mode") ?? "set";
        if (mode == "off")
        {
            foreach (var field in WitnessSetConfigFields)
            {
                if (a.Has(field))
                {
                    return ToolOutcome.Denied("invalid_args", $"off mode forbids field: {field}");
                }
            }

            _witnessConfigStore.Clear();
            using (var tx = _db.Begin())
            {
                UpdateCompositeConfigBaseline(tx, guardHash);
                _db.Exec("UPDATE witness_queue SET state='cancelled' WHERE state='pending'", tx);
                _db.SetMeta("witness_remote_first_fail_at", string.Empty, tx);
                _db.SetMeta("witness_remote_24h_alerted", "0", tx);
                _audit.Append(tx, "witness_config_changed", ShellActor, new { action = "off", configured = false });
                tx.Commit();
                _audit.FlushAnchor();
            }

            EmitCheckpoint("witness.set", flushRemoteImmediately: false);
            return ApWitnessGet();
        }

        var url = a.OptStr("url");
        var method = a.OptStr("method");
        var body = a.OptStr("body");
        var proxyUrl = a.OptStr("proxy_url");
        var check = WitnessPolicy.ValidateRemoteConfig(url, method, body, proxyUrl);
        if (!check.Ok)
        {
            return ToolOutcome.Denied("invalid_args", check.Error);
        }

        _witnessConfigStore.Save(check);
        using (var tx = _db.Begin())
        {
            UpdateCompositeConfigBaseline(tx, guardHash);
            _audit.Append(tx, "witness_config_changed", ShellActor, new
            {
                action = "set",
                configured = true,
                method = check.Method,
                body = check.Body,
                host = check.Host,
                use_proxy = check.NormalizedProxyUrl != null,
                proxy_url = check.ProxyDisplay,
            });
            tx.Commit();
            _audit.FlushAnchor();
        }

        _zones = new ZoneMap(RuntimeZones(_config, _settings, _svc.Fs, _svc.Reviewer));
        EmitCheckpoint("witness.set", flushRemoteImmediately: false);
        return ApWitnessGet();
    }

    /// <summary>在 _gate 锁外执行 witness.test 的 HTTP 发送（ADR-032：网络 I/O 不占大锁）。</summary>
    private ToolOutcome ApproveWitnessTestOutsideGate(IReadOnlyDictionary<string, System.Text.Json.JsonElement>? args)
    {
        ResolvedRemoteWitnessConfig? cfg;
        string text;
        string json;
        lock (_gate)
        {
            cfg = _witnessConfigStore.TryResolve();
            if (cfg == null)
            {
                return FinalizeApprovalAudit("witness.test", args, ToolOutcome.Denied("witness_not_configured"));
            }

            var (seq, headHash) = _audit.Head();
            var m = TickMode();
            var cp = new WitnessCheckpoint(seq, headHash, _configHash, m.Mode.ToString(), "witness_test", Now, _dataDirId, CurrentWitnessEpoch(), m.ExpiresAt);
            text = WitnessPolicy.FormatRemotePayloadText(cp);
            json = WitnessPolicy.FormatRemotePayloadJson(cp);
        }

        var res = _svc.RemoteWitness.Send(cfg.Url, cfg.Method, cfg.Body, text, json, cfg.ProxyUrl ?? _explicitProxyStore.TryResolveProxyUrl(), TimeSpan.FromSeconds(10));

        lock (_gate)
        {
            if (res.Ok)
            {
                _db.SetMeta("witness_remote_last_ok_at", GuardDb.Ts(Now));
                _db.SetMeta("witness_remote_last_error", string.Empty);
            }
            else
            {
                _db.SetMeta("witness_remote_last_error", res.Error ?? "send_failed");
            }

            var outcome = ToolOutcome.Ok(new JsonObject
            {
                ["sent"] = res.Ok,
                ["status_code"] = res.StatusCode,
                ["error"] = res.Error,
            });
            return FinalizeApprovalAudit("witness.test", args, outcome);
        }
    }

    private ToolOutcome ApWitnessTest() => ToolOutcome.Denied("internal_error", "witness.test must run outside gate");

    // ------------------------------------------------------------------ 状态与配置摘要视图

    private JsonObject BuildAuditHeadJson()
    {
        var (seq, hash) = _audit.Head();
        return new JsonObject
        {
            ["seq"] = seq,
            ["short_hash"] = seq == 0 ? string.Empty : WitnessPolicy.ShortHash(hash),
        };
    }

    private JsonObject BuildWitnessStatusJson()
    {
        var view = _witnessConfigStore.GetView();
        var pending = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM witness_queue WHERE state='pending'"), CultureInfo.InvariantCulture);
        var lastOk = _db.GetMeta("witness_remote_last_ok_at");
        var lastErr = _db.GetMeta("witness_remote_last_error");
        string remoteState;
        if (!view.Configured)
        {
            remoteState = "not_configured";
        }
        else if (!string.IsNullOrEmpty(lastErr) || pending > 0)
        {
            remoteState = "failing";
        }
        else
        {
            remoteState = "ok";
        }

        return new JsonObject
        {
            ["event_log"] = _eventLogFailing ? "failing" : "ok",
            ["forged_detected"] = _witnessForgedDetected,
            ["remote"] = remoteState,
            ["remote_last_ok_at"] = string.IsNullOrEmpty(lastOk) ? null : lastOk,
            ["pending_count"] = pending,
        };
    }

    private bool IsRemoteWitnessConfigured() => _witnessConfigStore.GetView().Configured;

    private JsonObject BuildConfigSummaryJson(GuardConfigFile cfg)
    {
        var witnessView = _witnessConfigStore.GetView();
        var witnessMode = !witnessView.Configured
            ? "not_configured"
            : $"{witnessView.Method!.ToLowerInvariant()}_{witnessView.Body!.ToLowerInvariant()}";
        var ruleCount = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM auto_rules WHERE enabled=1"), CultureInfo.InvariantCulture);
        return new JsonObject
        {
            ["zones"] = new JsonObject
            {
                ["forbidden"] = new JsonArray([.. cfg.Zones.Forbidden.Select(x => (JsonNode)x)]),
                ["self_paths"] = new JsonArray([.. cfg.Zones.SelfPaths.Select(x => (JsonNode)x)]),
                ["read_only"] = new JsonArray([.. cfg.Zones.ReadOnly.Select(x => (JsonNode)x)]),
                ["managed"] = new JsonArray([.. cfg.Zones.Managed.Select(x => (JsonNode)x)]),
                ["free"] = new JsonArray([.. cfg.Zones.Free.Select(x => (JsonNode)x)]),
                ["user_profile"] = cfg.Zones.UserProfile,
            },
            ["auto_rules_count"] = ruleCount,
            ["reviewer_configured"] = _svc.Reviewer.IsConfigured,
            ["witness_configured"] = witnessView.Configured,
            ["witness_mode"] = witnessMode,
            ["mode"] = LoadMode(null).Mode.ToString(),
        };
    }
}
