using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Proxy;
using Xiansi.Guard.Proxy;
using Xiansi.Guard.Sandbox;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private ProxyRulesStore _proxyRulesStore = null!;
    private GuardOutboundProxy _outboundProxy = null!;
    private readonly ConcurrentDictionary<long, CancellationTokenSource> _activeSandboxExecutions = new();
    private long _nextSandboxExecId;

    /// <summary>Guard 内置受控出站代理会话宿主（供 M6-1 自由区沙箱与 M6-3 双浏览器复用）。</summary>
    public IProxySessionHost OutboundProxy => _outboundProxy;

    private void InitProxyAndSandboxComponents()
    {
        var configDir = Path.GetDirectoryName(Path.GetFullPath(_settings.ConfigPath))!;
        _proxyRulesStore = new ProxyRulesStore(Path.Combine(configDir, ProxyRulesStore.DefaultFileName));
        _outboundProxy = new GuardOutboundProxy(
            new GuardProxyOptions
            {
                UpstreamProxyProvider = ResolveOutboundProxyUri,
                CustomResolver = _svc.DohResolver,
                UpstreamConnector = _svc.ProxyUpstreamConnector,
                OnUpstreamConnectAttempt = _svc.OnProxyUpstreamConnectAttempt,
                OnAudit = OnOutboundProxyAudit,
            },
            () => _proxyRulesStore.LoadOrDefault());
    }

    private Uri? ResolveOutboundProxyUri()
    {
        var raw = ResolveOutboundProxyUrl();
        return !string.IsNullOrWhiteSpace(raw) && Uri.TryCreate(raw, UriKind.Absolute, out var uri)
            ? uri
            : null;
    }

    private void OnOutboundProxyAudit(ProxyAuditEntry entry)
    {
        if (_disposed)
        {
            return;
        }

        try
        {
            AuditNow("net_proxy", "guard:proxy", new
            {
                run_id = entry.RunId,
                profile = entry.Profile.ToString(),
                method = entry.Method,
                target = entry.RawTarget,
                host = entry.NormalizedHost,
                port = entry.Port,
                decision = entry.Decision,
                status = entry.StatusCode,
                reason = entry.Reason,
                resolved_ip = entry.ResolvedIp,
                sni = entry.SniHost,
                elapsed_ms = entry.ElapsedMs,
                upstream_used = entry.UpstreamUsed,
            });
        }
        catch
        {
        }
    }

    /// <summary>急停或游戏让路时，立即吊销全部活跃代理会话并终止活跃沙箱容器（不等待 _gate，目标 ≤ 200 ms）。</summary>
    internal int RevokeActiveProxyAndSandboxes(string reason)
    {
        var aborted = 0;
        if (_outboundProxy != null)
        {
            aborted = _outboundProxy.RevokeAllSessions(reason);
        }

        foreach (var kv in _activeSandboxExecutions)
        {
            try
            {
                kv.Value.Cancel();
            }
            catch
            {
            }
        }

        KillAllActiveBrowsers(reason);
        StopAllVirtualDesktops(reason);
        return aborted;
    }

    /// <summary>供游戏让路检测联动调用：若用户正在打游戏，立即吊销代理并强断活跃沙箱。</summary>
    public bool EnforceGameYieldIfActive()
    {
        if (!_svc.Game.IsUserGaming())
        {
            return false;
        }

        RevokeActiveProxyAndSandboxes("user_gaming");
        return true;
    }

    // ------------------------------------------------------------------ 审批管道：net_proxy.*（MCP 管道一律拒绝）

    private ToolOutcome ApNetProxyStatus()
    {
        var rules = _proxyRulesStore.LoadOrDefault();
        var upstream = _explicitProxyStore.GetView();
        return ToolOutcome.Ok(new JsonObject
        {
            ["running"] = !_disposed,
            ["listen_port"] = _outboundProxy.ListenPort,
            ["bind_address"] = "127.0.0.1",
            ["active_sessions"] = _outboundProxy.ActiveSessionCount,
            ["upstream_configured"] = upstream.Configured,
            ["upstream_proxy"] = upstream.ProxyDisplay,
            ["platform_allowlist_count"] = rules.PlatformAllowlist.Count,
            ["sandbox_blocklist_count"] = rules.SandboxBlocklist.Count,
            ["allowed_ports"] = new JsonArray([.. rules.AllowedPorts.Select(p => (JsonNode)p)]),
        });
    }

    private ToolOutcome ApNetProxyRulesGet()
    {
        var rules = _proxyRulesStore.LoadOrDefault();
        return ToolOutcome.Ok(new JsonObject
        {
            ["version"] = rules.Version,
            ["platform_allowlist"] = new JsonArray([.. rules.PlatformAllowlist.Select(d => (JsonNode)d)]),
            ["sandbox_blocklist"] = new JsonArray([.. rules.SandboxBlocklist.Select(d => (JsonNode)d)]),
            ["allowed_ports"] = new JsonArray([.. rules.AllowedPorts.Select(p => (JsonNode)p)]),
        });
    }

    private ToolOutcome ApNetProxyRulesSet(ToolArgs a)
    {
        if (EnsureBaselineIntactBeforeConfigWrite("net_proxy_rules", out var guardHash) is { } integrityDeny)
        {
            return integrityDeny;
        }

        if (CheckElevatedConfirmation(
                "net_proxy.rules.set",
                "修改 Guard 出站代理白/黑名单与端口规则",
                actionId: a.OptStr("action_id"),
                paramsHash: ComputeElevatedParamsHash("net_proxy.rules.set", a)) is { } elevDeny)
        {
            return elevDeny;
        }

        var current = _proxyRulesStore.LoadOrDefault();
        var allowlist = a.Has("platform_allowlist") ? a.Arr("platform_allowlist") : current.PlatformAllowlist;
        var blocklist = a.Has("sandbox_blocklist") ? a.Arr("sandbox_blocklist") : current.SandboxBlocklist;

        IReadOnlyList<int> ports = current.AllowedPorts;
        if (a.Has("allowed_ports") && a.Raw.TryGetValue("allowed_ports", out var portsElem) && portsElem.ValueKind == JsonValueKind.Array)
        {
            var parsed = new List<int>();
            foreach (var item in portsElem.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Number && item.TryGetInt32(out var intPort))
                {
                    parsed.Add(intPort);
                }
                else if (item.ValueKind == JsonValueKind.String
                    && int.TryParse(item.GetString(), NumberStyles.None, CultureInfo.InvariantCulture, out var strPort))
                {
                    parsed.Add(strPort);
                }
                else
                {
                    return ToolOutcome.Denied("invalid_args", $"invalid_port:{item.GetRawText()}");
                }
            }

            ports = parsed;
        }

        var check = ProxyPolicy.ValidateRulesConfig(allowlist, blocklist, ports);
        if (!check.Ok || check.Normalized == null)
        {
            return ToolOutcome.Denied("invalid_args", check.Error ?? "invalid_proxy_rules");
        }

        _proxyRulesStore.Save(check.Normalized);
        using (var tx = _db.Begin())
        {
            UpdateCompositeConfigBaseline(tx, guardHash);
            _audit.Append(tx, "net_proxy_rules_changed", ShellActor, new
            {
                platform_allowlist_count = check.Normalized.PlatformAllowlist.Count,
                sandbox_blocklist_count = check.Normalized.SandboxBlocklist.Count,
                allowed_ports = check.Normalized.AllowedPorts,
            });
            tx.Commit();
            _audit.FlushAnchor();
        }

        EmitCheckpoint("net_proxy.rules.set", flushRemoteImmediately: false);
        return ApNetProxyRulesGet();
    }

    // ------------------------------------------------------------------ MCP 工具：run_sandbox（自由区 MXC 沙箱）

    internal ToolOutcome ToolRunSandboxStub() => ToolOutcome.Denied(ActionMatrix.NotImplemented);

    internal ToolOutcome CallRunSandboxTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var command = a.Str("command");
        var uiProfile = string.Equals(a.OptStr("ui_profile"), "strict", StringComparison.Ordinal)
            ? SandboxUiProfile.Strict
            : SandboxUiProfile.Compat;
        var networkMode = string.Equals(a.OptStr("network"), "none", StringComparison.Ordinal)
            ? SandboxNetworkMode.None
            : SandboxNetworkMode.Proxy;
        var timeoutSec = (int)Math.Clamp(a.OptInt("timeout_seconds") ?? 30, 1, 300);

        string workingDir;
        string playgroundRoot;
        List<string> deniedPaths;
        ISandboxRuntime runtime;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var mode = TickMode();
            var block = IsEmergencyStoppedFast() ? ModeMachine.Stopped : ModeMachine.BlockReason(mode);
            if (block != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(block));
            }

            if (AnyTripped() is { } tripped)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("breaker_tripped", tripped));
            }

            var now = Now;
            if (QuotaPolicy.CheckCall(_calls.Count(now), _settings.Limits) == QuotaOutcome.RateLimited)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("rate_limited"));
            }

            _calls.Add(now);

            if (EnforceGameYieldIfActive())
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("user_gaming"));
            }

            if (_svc.SandboxRuntime == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("sandbox_runtime_unavailable"));
            }

            runtime = _svc.SandboxRuntime;
            var rawWorkDir = a.OptStr("working_dir") ?? _config.Zones.Free.FirstOrDefault();
            if (string.IsNullOrWhiteSpace(rawWorkDir))
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("free_zone_not_configured"));
            }

            var wdErr = _norm.Resolve(rawWorkDir, false, out var wdRp);
            if (wdErr != null || wdRp == null || !wdRp.IsDirectory)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(wdErr ?? "working_dir_not_found"));
            }

            var wdZone = _zones.Classify(wdRp.FullPath);
            if (wdZone.IsSelf)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(ActionMatrix.SelfDenied));
            }

            if (wdZone.Zone != Zone.Z3Free)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("sandbox_requires_free_zone"));
            }

            workingDir = wdRp.FullPath;
            playgroundRoot = _config.Zones.Free.FirstOrDefault(r => ZoneMap.IsUnder(workingDir, r)) ?? workingDir;

            var configDir = Path.GetDirectoryName(Path.GetFullPath(_settings.ConfigPath))!;
            deniedPaths = new[]
            {
                Path.GetFullPath(_settings.DataDir),
                configDir,
                _config.SnapshotRoot,
            }
            .Concat(_config.QuarantineRoots)
            .Concat(_config.Zones.SelfPaths)
            .Concat(_config.Zones.Forbidden)
            .Concat(_config.Zones.Managed)
            .Concat(_config.Zones.ReadOnly)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        // Phase 2：在 _gate 锁外执行 MXC Probe 与容器运行，避免阻塞急停与审批管道
        var runId = NewId("sbx");
        var tempBase = _settings.SandboxTempRoot ?? Path.Combine(Path.GetFullPath(_settings.DataDir), "sandbox_tmp");
        var legacyTempTrap = Path.Combine(playgroundRoot, ".xiansi-sandbox-tmp");
        if (HasReparsePointInPath(tempBase) || IsReparsePointEntry(legacyTempTrap))
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("reparse_point_denied", "sandbox temp directory contains reparse point"));
        }

        var runTempDir = Path.Combine(tempBase, runId);
        Directory.CreateDirectory(runTempDir);
        if (HasReparsePointInPath(runTempDir))
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("reparse_point_denied", "sandbox run temp directory contains reparse point"));
        }

        Directory.CreateDirectory(Path.Combine(runTempDir, "Temp"));
        Directory.CreateDirectory(Path.Combine(runTempDir, "LocalAppData"));
        Directory.CreateDirectory(Path.Combine(runTempDir, "AppData"));

        ProxySession? proxySession = null;
        var execId = Interlocked.Increment(ref _nextSandboxExecId);
        using var execCts = new CancellationTokenSource();
        _activeSandboxExecutions[execId] = execCts;

        try
        {
            if (IsEmergencyStoppedFast())
            {
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
            }

            if (EnforceGameYieldIfActive())
            {
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("user_gaming"));
            }

            int? proxyPort = null;
            string? proxyUrl = null;
            if (networkMode == SandboxNetworkMode.Proxy)
            {
                proxySession = _outboundProxy.CreateSession(runId, ProxyClientProfile.Sandbox);
                proxyPort = _outboundProxy.ListenPort;
                proxyUrl = proxySession.BuildProxyUrl(_outboundProxy.ListenPort);
            }

            var env = SandboxEnvironmentBuilder.Build(runTempDir, networkMode, proxyPort, proxyUrl);
            if (!SandboxEnvironmentBuilder.ValidateSanitized(env, networkMode, proxyPort, out var envViolation))
            {
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("sandbox_env_invalid", envViolation));
            }

            var request = new SandboxExecutionRequest
            {
                RunId = runId,
                Command = command,
                WorkingDirectory = workingDir,
                PlaygroundRoot = playgroundRoot,
                RunTempDir = runTempDir,
                ReadonlyPaths = [SandboxEnvironmentBuilder.ResolveDotnetDir()],
                DeniedPaths = deniedPaths,
                UiProfile = uiProfile,
                NetworkMode = networkMode,
                GuardProxyPort = proxyPort,
                ProxyUrlWithAuth = proxyUrl,
                TimeoutMs = (uint)(timeoutSec * 1000),
                Environment = env,
            };

            // 不静默降级：启动前先 Probe，不满足即拒绝并返回结构化错误
            var probe = runtime.Probe(request);
            if (!probe.Succeeded)
            {
                AuditNow("sandbox_probe_failed", "guard:sandbox", new
                {
                    run_id = runId,
                    tier = probe.Tier,
                    error = probe.Error,
                    warnings = probe.Warnings,
                });
                var failBody = new JsonObject
                {
                    ["ok"] = false,
                    ["code"] = "sandbox_probe_failed",
                    ["message"] = probe.Error ?? "MXC probe failed; refusing silent fallback",
                    ["run_id"] = runId,
                    ["tier"] = probe.Tier,
                    ["warnings"] = new JsonArray([.. probe.Warnings.Select(w => (JsonNode)w)]),
                };
                return FinalizeToolAuditOnly(def.Name, args, ctx, new ToolOutcome(true, failBody));
            }

            SandboxExecutionResult result;
            try
            {
                result = runtime.ExecuteAsync(request, execCts.Token).GetAwaiter().GetResult();
            }
            catch (OperationCanceledException)
            {
                result = new SandboxExecutionResult(
                    Succeeded: false,
                    ExitCode: -1,
                    Stdout: string.Empty,
                    Stderr: string.Empty,
                    TimedOut: false,
                    Cancelled: true,
                    ErrorCode: "sandbox_cancelled",
                    ErrorDetail: "sandbox execution cancelled",
                    ResidualAces: runtime.FindResidualAppContainerAces(runTempDir));
            }

            if (result.ResidualAces.Count > 0)
            {
                AddAlert(null, "sandbox_residual_ace", $"{runId}: {string.Join("; ", result.ResidualAces)}");
            }

            AuditNow("sandbox_executed", "guard:sandbox", new
            {
                run_id = runId,
                ui_profile = uiProfile.ToString(),
                network = networkMode.ToString(),
                working_dir = workingDir,
                exit_code = result.ExitCode,
                timed_out = result.TimedOut,
                cancelled = result.Cancelled,
                error_code = result.ErrorCode,
                residual_ace_count = result.ResidualAces.Count,
            });

            if (result.Cancelled)
            {
                var cancelCode = IsEmergencyStoppedFast() ? ModeMachine.Stopped : "sandbox_cancelled";
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(cancelCode, result.ErrorDetail));
            }

            if (!result.Succeeded && result.ErrorCode is not null)
            {
                var errBody = new JsonObject
                {
                    ["ok"] = false,
                    ["code"] = result.ErrorCode,
                    ["message"] = result.ErrorDetail,
                    ["run_id"] = runId,
                    ["exit_code"] = result.ExitCode,
                    ["timed_out"] = result.TimedOut,
                    ["stdout"] = result.Stdout,
                    ["stderr"] = result.Stderr,
                    ["tainted"] = true,
                    ["provenance"] = new JsonObject
                    {
                        ["source"] = "sandbox",
                        ["external"] = true,
                        ["tainted"] = true,
                        ["run_id"] = runId,
                    },
                };
                return FinalizeToolAuditOnly(def.Name, args, ctx, new ToolOutcome(true, errBody));
            }

            var okBody = new JsonObject
            {
                ["run_id"] = runId,
                ["exit_code"] = result.ExitCode,
                ["stdout"] = result.Stdout,
                ["stderr"] = result.Stderr,
                ["timed_out"] = result.TimedOut,
                ["ui_profile"] = uiProfile.ToString().ToLowerInvariant(),
                ["network"] = networkMode.ToString().ToLowerInvariant(),
                ["residual_aces"] = new JsonArray([.. result.ResidualAces.Select(x => (JsonNode)x)]),
                ["tainted"] = true,
                ["provenance"] = new JsonObject
                {
                    ["source"] = "sandbox",
                    ["external"] = true,
                    ["tainted"] = true,
                    ["run_id"] = runId,
                    ["working_dir"] = workingDir,
                },
            };
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(okBody));
        }
        finally
        {
            _activeSandboxExecutions.TryRemove(execId, out _);
            if (proxySession != null)
            {
                _outboundProxy.RevokeSession(runId);
                proxySession.Dispose();
            }

            try
            {
                if (Directory.Exists(runTempDir) && !HasReparsePointInPath(runTempDir))
                {
                    Directory.Delete(runTempDir, recursive: true);
                }
            }
            catch
            {
            }
        }
    }

    internal static bool IsReparsePointEntry(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || (!Directory.Exists(path) && !File.Exists(path)))
        {
            return false;
        }

        try
        {
            var attrs = File.GetAttributes(path);
            if ((attrs & FileAttributes.ReparsePoint) != 0)
            {
                return true;
            }

            if (Directory.Exists(path) && new DirectoryInfo(path).LinkTarget != null)
            {
                return true;
            }

            if (File.Exists(path) && new FileInfo(path).LinkTarget != null)
            {
                return true;
            }
        }
        catch
        {
            return true;
        }

        return false;
    }

    internal static bool HasReparsePointInPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string full;
        try
        {
            full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        }
        catch
        {
            return true;
        }

        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root))
        {
            return false;
        }

        var current = root;
        var rest = full.Length > root.Length ? full[root.Length..] : string.Empty;
        var parts = rest.Split([Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar], StringSplitOptions.RemoveEmptyEntries);
        foreach (var part in parts)
        {
            current = Path.Combine(current, part);
            if (IsReparsePointEntry(current))
            {
                return true;
            }
        }

        return false;
    }

    // ------------------------------------------------------------------ 自由区 20GB 防呆提醒（总方案第 9 节）

    private (long TotalBytes, bool Warned) CheckFreeZoneSizeAlert()
    {
        long total = 0;
        foreach (var root in _config.Zones.Free)
        {
            if (Directory.Exists(root))
            {
                total += ComputeDirectoryBytesSafe(root);
            }
        }

        if (total <= _settings.FreeZoneWarnBytes)
        {
            return (total, false);
        }

        var hasOpenAlert = _db.Scalar("SELECT 1 FROM alerts WHERE kind='free_zone_size_warning' AND acknowledged=0 LIMIT 1") != null;
        if (!hasOpenAlert)
        {
            var gb = total / (1024.0 * 1024.0 * 1024.0);
            var limitGb = _settings.FreeZoneWarnBytes / (1024.0 * 1024.0 * 1024.0);
            using var tx = _db.Begin();
            AddAlert(tx, "free_zone_size_warning", $"自由区总大小已达 {gb:F2} GB（超过提醒阈值 {limitGb:F2} GB），建议清理不再需要的实验文件");
            _audit.Append(tx, "free_zone_size_warning", "guard", new { total_bytes = total, warn_bytes = _settings.FreeZoneWarnBytes });
            tx.Commit();
            _audit.FlushAnchor();
        }

        return (total, true);
    }

    private static long ComputeDirectoryBytesSafe(string root)
    {
        long total = 0;
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            var dir = stack.Pop();
            try
            {
                var info = new DirectoryInfo(dir);
                if ((info.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    continue;
                }

                foreach (var file in info.EnumerateFiles())
                {
                    try
                    {
                        if ((file.Attributes & FileAttributes.ReparsePoint) == 0)
                        {
                            total += file.Length;
                        }
                    }
                    catch
                    {
                    }
                }

                foreach (var sub in info.EnumerateDirectories())
                {
                    if ((sub.Attributes & FileAttributes.ReparsePoint) == 0)
                    {
                        stack.Push(sub.FullName);
                    }
                }
            }
            catch
            {
            }
        }

        return total;
    }
}
