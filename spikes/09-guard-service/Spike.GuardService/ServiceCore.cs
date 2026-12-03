using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Windows.Win32;
using Windows.Win32.Foundation;

namespace Spike.GuardService;

internal sealed record ServiceOptions(
    string Mode,
    string ServiceName,
    string DataDir,
    string ResultsDir,
    string PipeName,
    string AllowedUserSid,
    string? ProxyUrl);

internal sealed class PendingActionRecord
{
    public required string ActionId { get; init; }
    public required string Summary { get; init; }
    public required string CreatedAtUtc { get; init; }
    public string Status { get; set; } = "pending";
    public int? ConfirmPid { get; set; }
    public string? ConfirmedBySid { get; set; }
    public bool? ConfirmedElevated { get; set; }
    public uint? ConfirmedIntegrityRid { get; set; }
    public string? ConfirmedIntegrityHex { get; set; }
    public string? ConfirmedAtUtc { get; set; }
}

internal sealed class ServiceCore : IDisposable
{
    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };

    private readonly ServiceOptions _options;
    private readonly Action? _onShutdownRequested;
    private readonly ConcurrentDictionary<string, PendingActionRecord> _actions = new(StringComparer.Ordinal);
    private readonly object _seqLock = new();
    private int _eventSeq;
    private ServiceIdentityReport? _identity;
    private PipeServer? _pipeServer;

    public ServiceCore(ServiceOptions options, Action? onShutdownRequested = null)
    {
        _options = options;
        _onShutdownRequested = onShutdownRequested;
    }

    public string StateDir => Path.Combine(_options.DataDir, "state");
    public string SnapshotsDir => Path.Combine(_options.DataDir, "snapshots");
    public string QuarantineDir => Path.Combine(_options.DataDir, "quarantine");
    public string DpapiBinPath => Path.Combine(StateDir, "dpapi.bin");
    public string DpapiMetaPath => Path.Combine(StateDir, "dpapi-meta.json");
    public string HmacKeyBinPath => Path.Combine(StateDir, "eventlog-hmac.bin");

    public void Start()
    {
        Directory.CreateDirectory(StateDir);
        Directory.CreateDirectory(SnapshotsDir);
        Directory.CreateDirectory(QuarantineDir);
        Directory.CreateDirectory(_options.ResultsDir);

        // S2：服务启动自报身份
        _identity = TokenInspector.InspectCurrentProcess(_options.Mode);
        var identityPath = Path.Combine(_options.ResultsDir, "service-identity.json");
        File.WriteAllText(identityPath, JsonSerializer.Serialize(_identity, PrettyJson), new UTF8Encoding(false));

        // S3：DPAPI 首次加密 + 每次启动解密验证
        RunStartupDpapiCheck();

        // S8：首次生成并 DPAPI 封装事件日志 HMAC-SHA256 密钥
        EnsureEventLogHmacKey();

        // S5：显式 SDDL + FILE_FLAG_FIRST_PIPE_INSTANCE 启动管道服务
        _pipeServer = new PipeServer(_options.PipeName, _identity.UserSid, _options.AllowedUserSid, HandleRequestAsync);
        _pipeServer.Start();
    }

    private void RunStartupDpapiCheck()
    {
        var estimatedBootUtc = DateTimeOffset.UtcNow.AddMilliseconds(-Environment.TickCount64).ToString("yyyy-MM-ddTHH:mm:ssZ");
        var historyPath = Path.Combine(_options.ResultsDir, "dpapi-history.jsonl");
        var copyPath = Path.Combine(_options.ResultsDir, "dpapi-copy.bin");

        string eventKind;
        string expectedSha256;

        if (!File.Exists(DpapiBinPath) || !File.Exists(DpapiMetaPath))
        {
            eventKind = "init_and_verify";
            var secretBytes = Encoding.UTF8.GetBytes("xiansi-spike-dpapi-" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(32)));
            expectedSha256 = Convert.ToHexStringLower(SHA256.HashData(secretBytes));

            if (!DpapiHelper.TryProtect(secretBytes, null, out var cipher, out var protectErr))
            {
                var failRec = new
                {
                    timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
                    pid = Environment.ProcessId,
                    mode = _options.Mode,
                    @event = "init_protect_failed",
                    tickCount64 = Environment.TickCount64,
                    estimatedBootUtc,
                    protectOk = false,
                    decryptOk = false,
                    win32Error = protectErr,
                    hashMatch = false,
                    expectedSha256,
                    actualSha256 = (string?)null,
                };
                File.AppendAllText(historyPath, JsonSerializer.Serialize(failRec) + Environment.NewLine, new UTF8Encoding(false));
                return;
            }

            File.WriteAllBytes(DpapiBinPath, cipher);
            File.WriteAllBytes(copyPath, cipher);
            var meta = new
            {
                createdAtUtc = DateTimeOffset.UtcNow.ToString("O"),
                plaintextSha256 = expectedSha256,
                cipherBytes = cipher.Length,
                copyPath,
            };
            File.WriteAllText(DpapiMetaPath, JsonSerializer.Serialize(meta, PrettyJson), new UTF8Encoding(false));
        }
        else
        {
            eventKind = "startup_verify";
            using var metaDoc = JsonDocument.Parse(File.ReadAllText(DpapiMetaPath, Encoding.UTF8));
            expectedSha256 = metaDoc.RootElement.GetProperty("plaintextSha256").GetString() ?? "";
            if (!File.Exists(copyPath))
            {
                File.Copy(DpapiBinPath, copyPath, overwrite: true);
            }
        }

        var storedCipher = File.ReadAllBytes(DpapiBinPath);
        var decryptOk = DpapiHelper.TryUnprotect(storedCipher, null, out var plain, out var unprotectErr);
        var actualSha = decryptOk ? Convert.ToHexStringLower(SHA256.HashData(plain)) : null;
        var hashMatch = decryptOk && string.Equals(actualSha, expectedSha256, StringComparison.Ordinal);

        var rec = new
        {
            timestampUtc = DateTimeOffset.UtcNow.ToString("O"),
            pid = Environment.ProcessId,
            mode = _options.Mode,
            @event = eventKind,
            tickCount64 = Environment.TickCount64,
            estimatedBootUtc,
            decryptOk,
            win32Error = unprotectErr,
            hashMatch,
            expectedSha256,
            actualSha256 = actualSha,
        };
        File.AppendAllText(historyPath, JsonSerializer.Serialize(rec) + Environment.NewLine, new UTF8Encoding(false));
    }

    private void EnsureEventLogHmacKey()
    {
        if (File.Exists(HmacKeyBinPath))
        {
            return;
        }

        var key = RandomNumberGenerator.GetBytes(32);
        if (DpapiHelper.TryProtect(key, Encoding.UTF8.GetBytes("Xiansi.Guard.Spike.EventLogHmac.v1"), out var cipher, out _))
        {
            File.WriteAllBytes(HmacKeyBinPath, cipher);
        }
    }

    private bool TryLoadEventLogHmacKey(out byte[] key, out int win32Error)
    {
        key = [];
        win32Error = 0;
        if (!File.Exists(HmacKeyBinPath))
        {
            win32Error = 2; // ERROR_FILE_NOT_FOUND
            return false;
        }

        var cipher = File.ReadAllBytes(HmacKeyBinPath);
        return DpapiHelper.TryUnprotect(cipher, Encoding.UTF8.GetBytes("Xiansi.Guard.Spike.EventLogHmac.v1"), out key, out win32Error);
    }

    private async Task<object> HandleRequestAsync(HANDLE hPipe, JsonElement req)
    {
        var action = req.TryGetProperty("action", out var actProp) ? actProp.GetString() ?? "" : "";
        return action switch
        {
            "ping" => new
            {
                ok = true,
                mode = _options.Mode,
                pid = Environment.ProcessId,
                userSid = _identity?.UserSid,
                sessionId = _identity?.SessionId,
                dataDir = _options.DataDir,
                resultsDir = _options.ResultsDir,
                pipeName = _options.PipeName,
                pipeSddl = _pipeServer?.Sddl,
            },
            "s6_rename" => HandleS6Rename(hPipe, req),
            "s6_snapshot" => HandleS6Snapshot(hPipe, req),
            "s6_quarantine" => HandleS6Quarantine(hPipe, req),
            "s6_read_own_while_impersonating" => HandleS6ReadOwn(hPipe),
            "s7_verify_recycle" => HandleS7VerifyRecycle(hPipe, req),
            "s8_write_events" => HandleS8WriteEvents(req),
            "s8_verify_events" => HandleS8VerifyEvents(req),
            "s9_create_action" => HandleS9CreateAction(req),
            "s9_get_action" => HandleS9GetAction(hPipe, req),
            "s9_confirm_action" => HandleS9ConfirmAction(hPipe, req),
            "s10_probe_network" => await HandleS10ProbeNetworkAsync().ConfigureAwait(false),
            "shutdown" => HandleShutdown(),
            _ => new { ok = false, error = $"unknown_action: {action}" },
        };
    }

    private object HandleS6Rename(HANDLE hPipe, JsonElement req)
    {
        var src = req.GetProperty("sourcePath").GetString() ?? "";
        var dst = req.GetProperty("destPath").GetString() ?? "";
        var (ok, err, msg) = FileOps.RenameImpersonated(hPipe, src, dst);
        return new { ok, win32Error = err, error = msg };
    }

    private object HandleS6Snapshot(HANDLE hPipe, JsonElement req)
    {
        var src = req.GetProperty("sourcePath").GetString() ?? "";
        var name = req.GetProperty("snapshotName").GetString() ?? $"snap-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.txt";
        var (ok, path, size, sha, err, msg) = FileOps.SnapshotImpersonated(hPipe, src, SnapshotsDir, name);
        return new { ok, snapshotPath = path, size, sha256 = sha, win32Error = err, error = msg };
    }

    private object HandleS6Quarantine(HANDLE hPipe, JsonElement req)
    {
        var src = req.GetProperty("sourcePath").GetString() ?? "";
        var leaf = req.GetProperty("leafName").GetString() ?? $"c-{DateTimeOffset.UtcNow:yyyyMMddHHmmss}.txt";
        var res = FileOps.QuarantineCrossIdentity(hPipe, src, QuarantineDir, leaf);
        return new
        {
            ok = res.DirectMoveOk || res.FallbackOk,
            directMoveOk = res.DirectMoveOk,
            directNtStatusHex = res.DirectNtStatusHex,
            directWin32Error = res.DirectWin32Error,
            directTargetPath = res.DirectTargetPath,
            fallbackRan = res.FallbackRan,
            fallbackOk = res.FallbackOk,
            fallbackPath = res.FallbackPath,
            fallbackHashMatch = res.FallbackHashMatch,
            sourceSha256 = res.SourceSha256,
            quarantineSha256 = res.QuarantineSha256,
            fallbackNote = res.FallbackNote,
            error = res.Error,
        };
    }

    private object HandleS6ReadOwn(HANDLE hPipe)
    {
        var (opened, err) = FileOps.TryReadOwnFileWhileImpersonating(hPipe, DpapiBinPath);
        return new
        {
            ok = true,
            opened,
            accessDenied = !opened && err == 5,
            win32Error = err,
            targetPath = DpapiBinPath,
        };
    }

    private object HandleS7VerifyRecycle(HANDLE hPipe, JsonElement req)
    {
        var infoPath = req.GetProperty("infoPath").GetString() ?? "";
        var expectedOrig = req.GetProperty("expectedOriginalPath").GetString() ?? "";
        var expectedSize = req.GetProperty("expectedSize").GetInt64();
        var r = FileOps.VerifyRecycleInfoImpersonated(hPipe, infoPath, expectedOrig, expectedSize);
        return new
        {
            ok = r.Ok,
            readOk = r.ReadOk,
            readWin32Error = r.ReadWin32Error,
            parseOk = r.ParseOk,
            parsedVersion = r.ParsedVersion,
            parsedOriginalPath = r.ParsedOriginalPath,
            parsedOriginalSize = r.ParsedOriginalSize,
            pathMatch = r.PathMatch,
            sizeMatch = r.SizeMatch,
            error = r.Error,
        };
    }

    private object HandleS8WriteEvents(JsonElement req)
    {
        var runId = req.GetProperty("runId").GetString() ?? Guid.NewGuid().ToString("N")[..8];
        var count = req.TryGetProperty("count", out var cp) ? Math.Clamp(cp.GetInt32(), 1, 2) : 2;
        if (!TryLoadEventLogHmacKey(out var key, out var keyErr))
        {
            return new { ok = false, win32Error = keyErr, error = $"load_hmac_key_failed: {keyErr}" };
        }

        var written = new List<string>();
        for (var i = 0; i < count; i++)
        {
            int seq;
            lock (_seqLock)
            {
                seq = ++_eventSeq;
            }

            var msg = EventLogHelper.BuildSignedMessage(key, runId, seq, "service", $"guard-witness-{seq}");
            if (!EventLogHelper.TryWriteEvent(EventLogHelper.SourceName, msg, out var err))
            {
                return new { ok = false, writtenCount = written.Count, messages = written, win32Error = err, error = $"ReportEventW failed: {err}" };
            }

            written.Add(msg);
        }

        return new { ok = true, writtenCount = written.Count, messages = written, win32Error = 0 };
    }

    private object HandleS8VerifyEvents(JsonElement req)
    {
        if (!TryLoadEventLogHmacKey(out var key, out var keyErr))
        {
            return new { ok = false, win32Error = keyErr, error = $"load_hmac_key_failed: {keyErr}" };
        }

        var list = new List<object>();
        foreach (var item in req.GetProperty("messages").EnumerateArray())
        {
            var m = item.GetString() ?? "";
            var v = EventLogHelper.VerifyMessage(key, m);
            list.Add(new { message = v.Message, role = v.Role, seq = v.Seq, macValid = v.MacValid, reason = v.Reason });
        }

        return new { ok = true, results = list };
    }

    private object HandleS9CreateAction(JsonElement req)
    {
        var summary = req.TryGetProperty("summary", out var sp) ? sp.GetString() ?? "打开全权限 2 小时" : "打开全权限 2 小时";
        var id = Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(8));
        var rec = new PendingActionRecord
        {
            ActionId = id,
            Summary = summary,
            CreatedAtUtc = DateTimeOffset.UtcNow.ToString("O"),
        };
        _actions[id] = rec;
        return new { ok = true, actionId = rec.ActionId, summary = rec.Summary, status = rec.Status };
    }

    private object HandleS9GetAction(HANDLE hPipe, JsonElement req)
    {
        var id = req.GetProperty("actionId").GetString() ?? "";
        if (!_actions.TryGetValue(id, out var rec))
        {
            return new { ok = false, error = "action_not_found" };
        }

        if (req.TryGetProperty("callerPid", out var pidProp) && pidProp.ValueKind == JsonValueKind.Number)
        {
            // 若调用方已提权，记录其 PID 供客户端反例二（OpenProcess VM_READ）定位
            if (TryInspectPipeCaller(hPipe, out var facts, out _) && facts != null && facts.IsElevated && facts.IntegrityRid >= 0x3000)
            {
                rec.ConfirmPid = pidProp.GetInt32();
            }
        }

        return new
        {
            ok = true,
            actionId = rec.ActionId,
            summary = rec.Summary,
            status = rec.Status,
            confirmPid = rec.ConfirmPid,
            confirmedBySid = rec.ConfirmedBySid,
            confirmedElevated = rec.ConfirmedElevated,
            confirmedIntegrityRid = rec.ConfirmedIntegrityRid,
            confirmedIntegrityHex = rec.ConfirmedIntegrityHex,
            confirmedAtUtc = rec.ConfirmedAtUtc,
        };
    }

    private object HandleS9ConfirmAction(HANDLE hPipe, JsonElement req)
    {
        var id = req.GetProperty("actionId").GetString() ?? "";
        if (!_actions.TryGetValue(id, out var rec))
        {
            return new { ok = false, confirmed = false, error = "action_not_found" };
        }

        if (!TryInspectPipeCaller(hPipe, out var facts, out var tokenErr) || facts == null)
        {
            return new { ok = false, confirmed = false, error = $"inspect_caller_token_failed: {tokenErr}", win32Error = tokenErr };
        }

        var sidOk = string.Equals(facts.UserSid, _options.AllowedUserSid, StringComparison.OrdinalIgnoreCase);
        var elevatedOk = facts.IsElevated;
        var ilOk = facts.IntegrityRid >= 0x3000;

        if (!sidOk || !elevatedOk || !ilOk)
        {
            return new
            {
                ok = false,
                confirmed = false,
                error = "elevation_or_identity_check_failed",
                reason = $"sidOk={sidOk}, elevatedOk={elevatedOk}, ilOk={ilOk}",
                userSid = facts.UserSid,
                expectedUserSid = _options.AllowedUserSid,
                isElevated = facts.IsElevated,
                integrityRid = facts.IntegrityRid,
                integrityHex = facts.IntegrityHex,
                integrityName = facts.IntegrityName,
            };
        }

        rec.Status = "confirmed";
        rec.ConfirmedBySid = facts.UserSid;
        rec.ConfirmedElevated = facts.IsElevated;
        rec.ConfirmedIntegrityRid = facts.IntegrityRid;
        rec.ConfirmedIntegrityHex = facts.IntegrityHex;
        rec.ConfirmedAtUtc = DateTimeOffset.UtcNow.ToString("O");

        return new
        {
            ok = true,
            confirmed = true,
            userSid = facts.UserSid,
            isElevated = facts.IsElevated,
            integrityRid = facts.IntegrityRid,
            integrityHex = facts.IntegrityHex,
            integrityName = facts.IntegrityName,
        };
    }

    private static bool TryInspectPipeCaller(HANDLE hPipe, out CallerTokenFacts? facts, out int win32Error)
    {
        facts = null;
        if (!PInvoke.ImpersonateNamedPipeClient(hPipe))
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }

        try
        {
            return TokenInspector.TryInspectCurrentThreadToken(out facts, out win32Error);
        }
        finally
        {
            PInvoke.RevertToSelf();
        }
    }

    private async Task<object> HandleS10ProbeNetworkAsync()
    {
        var report = await NetworkProbe.ProbeAsync(_options.ProxyUrl, CancellationToken.None).ConfigureAwait(false);
        return new
        {
            ok = true,
            targetUrl = report.TargetUrl,
            defaultProxy = new
            {
                configured = report.DefaultProxy.Configured,
                proxyUrl = report.DefaultProxy.ProxyUrl,
                resolvedProxyUri = report.DefaultProxy.ResolvedProxyUri,
                ok = report.DefaultProxy.Ok,
                statusCode = report.DefaultProxy.StatusCode,
                error = report.DefaultProxy.Error,
            },
            explicitProxy = new
            {
                configured = report.ExplicitProxy.Configured,
                proxyUrl = report.ExplicitProxy.ProxyUrl,
                resolvedProxyUri = report.ExplicitProxy.ResolvedProxyUri,
                ok = report.ExplicitProxy.Ok,
                statusCode = report.ExplicitProxy.StatusCode,
                error = report.ExplicitProxy.Error,
            },
        };
    }

    private object HandleShutdown()
    {
        if (!string.Equals(_options.Mode, "console", StringComparison.OrdinalIgnoreCase))
        {
            return new { ok = false, error = "shutdown_rpc_disabled_in_service_mode" };
        }

        _ = Task.Run(() =>
        {
            Thread.Sleep(50);
            _onShutdownRequested?.Invoke();
        });
        return new { ok = true, message = "console_shutting_down" };
    }

    public void Dispose()
    {
        _pipeServer?.Dispose();
    }
}
