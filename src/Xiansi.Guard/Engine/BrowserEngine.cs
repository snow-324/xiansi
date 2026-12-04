using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Browser;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Browser;
using Xiansi.Guard.Policy.Proxy;
using Xiansi.Guard.Proxy;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private sealed class ManagedBrowserSession
    {
        public required string SessionId { get; init; }
        public required BrowserProfile Profile { get; init; }
        public required ProxySession ProxySession { get; init; }
        public required string UserDataDir { get; init; }
        public required bool IsTemporaryDir { get; init; }
        public CancellationTokenSource SessionCts { get; } = new();
        public string? LastUrl { get; set; }
        public DateTimeOffset? LastScreenshotAt { get; set; }
        public int ScreenshotCount { get; set; }
    }

    private readonly ConcurrentDictionary<string, ManagedBrowserSession> _browserSessions = new(StringComparer.Ordinal);
    private readonly Lock _browserStateLock = new();

    internal int ActiveBrowserSessionCount => _browserSessions.Count;

    /// <summary>急停、游戏让路或 Guard 退出时：强杀全部活跃浏览器 Job Object、吊销对应代理会话并清理探索模式临时目录。</summary>
    internal int KillAllActiveBrowsers(string reason)
    {
        var killed = 0;
        foreach (var kv in _browserSessions.ToArray())
        {
            if (_browserSessions.TryRemove(kv.Key, out var session))
            {
                CloseSessionResources(session);
                killed++;
            }
        }

        try
        {
            _svc.BrowserDriver?.KillAllActive();
        }
        catch
        {
        }

        if (killed > 0 && !_disposed)
        {
            try
            {
                AuditNow("browser_killed", "guard:browser", new { reason, sessions_killed = killed });
            }
            catch
            {
            }
        }

        return killed;
    }

    private void CloseSessionResources(ManagedBrowserSession session)
    {
        try { session.SessionCts.Cancel(); } catch { }
        try { _outboundProxy?.RevokeSession(session.SessionId); } catch { }
        try { session.ProxySession.Dispose(); } catch { }
        try { session.SessionCts.Dispose(); } catch { }

        if (session.IsTemporaryDir && Directory.Exists(session.UserDataDir))
        {
            try
            {
                Directory.Delete(session.UserDataDir, recursive: true);
            }
            catch
            {
            }
        }
    }

    private string ResolvePlatformBrowserProfileDir() =>
        Path.Combine(Path.GetFullPath(_settings.DataDir), "browser_profiles", "platform");

    private string ResolveExploreBrowserTempRoot()
    {
        if (!string.IsNullOrWhiteSpace(_settings.BrowserTempRoot))
        {
            return _settings.BrowserTempRoot;
        }

        var freeRoot = _config.Zones.Free.FirstOrDefault() ?? Path.GetTempPath();
        return Path.Combine(freeRoot, ".xiansi-browser-tmp");
    }

    private string ResolveBrowserScreenshotDir()
    {
        if (!string.IsNullOrWhiteSpace(_settings.BrowserScreenshotDir))
        {
            return _settings.BrowserScreenshotDir;
        }

        var freeRoot = _config.Zones.Free.FirstOrDefault() ?? Path.GetTempPath();
        return Path.Combine(freeRoot, ".xiansi-screenshots");
    }

    internal ToolOutcome ToolBrowserStub() => ToolOutcome.Denied(ActionMatrix.NotImplemented);

    private static BrowserProfile ParseBrowserProfile(string? raw) =>
        string.Equals(raw, "platform", StringComparison.Ordinal)
            ? BrowserProfile.Platform
            : BrowserProfile.Explore;

    private ManagedBrowserSession? AcquireOrCreateBrowserSession(
        BrowserProfile profile,
        string? requestedSessionId,
        ProxyRulesConfig rules,
        out string? errorCode)
    {
        errorCode = null;
        if (!string.IsNullOrWhiteSpace(requestedSessionId))
        {
            if (!_browserSessions.TryGetValue(requestedSessionId, out var existing))
            {
                errorCode = "browser_session_not_found";
                return null;
            }

            if (existing.Profile != profile)
            {
                errorCode = "browser_profile_mismatch";
                return null;
            }

            if (existing.ProxySession.IsRevoked)
            {
                errorCode = "browser_session_revoked";
                return null;
            }

            return existing;
        }

        var sessionId = NewId("brw");
        string userDataDir;
        bool isTemp;
        if (profile == BrowserProfile.Platform)
        {
            userDataDir = ResolvePlatformBrowserProfileDir();
            isTemp = false;
        }
        else
        {
            userDataDir = Path.Combine(ResolveExploreBrowserTempRoot(), $"explore-{sessionId}");
            isTemp = true;
        }

        Directory.CreateDirectory(userDataDir);
        var proxySession = _outboundProxy.CreateSession(sessionId, BrowserPolicy.ToProxyProfile(profile), rules);
        var created = new ManagedBrowserSession
        {
            SessionId = sessionId,
            Profile = profile,
            ProxySession = proxySession,
            UserDataDir = userDataDir,
            IsTemporaryDir = isTemp,
        };
        _browserSessions[sessionId] = created;
        return created;
    }

    internal ToolOutcome CallBrowserNavigateTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var profile = ParseBrowserProfile(a.Str("profile"));
        var rawUrl = a.Str("url");
        var requestedSessionId = a.OptStr("session_id");
        var timeoutSec = (int)Math.Clamp(a.OptInt("timeout_seconds") ?? 30, 1, 120);
        var maxChars = (int)Math.Clamp(a.OptInt("max_chars") ?? BrowserPolicy.DefaultMaxExtractChars, 256, 65_536);

        BrowserUrlDecision urlDecision;
        ManagedBrowserSession session;
        IBrowserDriver driver;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var preDeny = CheckBrowserGateUnderLock();
            if (preDeny != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, preDeny);
            }

            driver = _svc.BrowserDriver!;
            var rules = _proxyRulesStore.LoadOrDefault();
            urlDecision = BrowserPolicy.EvaluateUrl(profile, rawUrl, rules, _settings.AllowLoopbackHttpForBrowserTest);
            if (!urlDecision.Allowed)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(urlDecision.Code));
            }

            var acquired = AcquireOrCreateBrowserSession(profile, requestedSessionId, rules, out var sessErr);
            if (acquired == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(sessErr ?? "browser_session_error"));
            }

            session = acquired;
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        var launchArgs = ChromiumLocator.BuildLaunchArguments(_outboundProxy.ListenPort, session.UserDataDir);
        if (!BrowserPolicy.ValidateLaunchArguments(launchArgs, _outboundProxy.ListenPort, out var argViolation))
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("invalid_launch_args", argViolation));
        }

        var spec = new BrowserLaunchSpec
        {
            SessionId = session.SessionId,
            Profile = profile,
            UserDataDir = session.UserDataDir,
            ProxyPort = _outboundProxy.ListenPort,
            ProxyUsername = session.ProxySession.Username,
            ProxyPassword = session.ProxySession.Password,
            Arguments = launchArgs,
            TimeoutSeconds = timeoutSec,
        };

        BrowserPageResult page;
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

            page = driver.NavigateAndExtractAsync(spec, urlDecision.NormalizedUrl, session.SessionCts.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            var cancelCode = IsEmergencyStoppedFast() ? ModeMachine.Stopped : "browser_cancelled";
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(cancelCode));
        }

        if (!page.Succeeded)
        {
            var errCode = IsEmergencyStoppedFast() ? ModeMachine.Stopped : (page.ErrorCode ?? "browser_navigation_failed");
            AuditNow("browser_navigate_failed", "guard:browser", new
            {
                session_id = session.SessionId,
                profile = profile.ToString().ToLowerInvariant(),
                url = urlDecision.NormalizedUrl,
                code = errCode,
            });
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(errCode, page.ErrorDetail));
        }

        lock (_browserStateLock)
        {
            session.LastUrl = string.IsNullOrWhiteSpace(page.FinalUrl) ? urlDecision.NormalizedUrl : page.FinalUrl;
        }

        var titleTrunc = BrowserPolicy.TruncateText(page.Title, BrowserPolicy.DefaultMaxTitleChars);
        var textTrunc = BrowserPolicy.TruncateText(page.Text, maxChars);
        var source = BrowserPolicy.ProvenanceSource(profile);

        AuditNow("browser_navigate", "guard:browser", new
        {
            tool = def.Name,
            session_id = session.SessionId,
            profile = profile.ToString().ToLowerInvariant(),
            url = session.LastUrl,
            http_status = page.HttpStatus,
            text_chars = textTrunc.Text.Length,
            truncated = textTrunc.Truncated,
        });

        var body = new JsonObject
        {
            ["session_id"] = session.SessionId,
            ["profile"] = profile.ToString().ToLowerInvariant(),
            ["url"] = session.LastUrl,
            ["http_status"] = page.HttpStatus,
            ["title"] = titleTrunc.Text,
            ["text"] = textTrunc.Text,
            ["truncated"] = textTrunc.Truncated,
            ["original_chars"] = textTrunc.OriginalChars,
            ["tainted"] = true,
            ["provenance"] = new JsonObject
            {
                ["source"] = source,
                ["external"] = true,
                ["tainted"] = true,
                ["profile"] = profile.ToString().ToLowerInvariant(),
                ["url"] = session.LastUrl,
                ["session_id"] = session.SessionId,
            },
        };
        return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(body));
    }

    internal ToolOutcome CallBrowserScreenshotTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var profile = ParseBrowserProfile(a.Str("profile"));
        var requestedSessionId = a.OptStr("session_id");
        var rawUrl = a.OptStr("url");
        var width = (int)Math.Clamp(a.OptInt("width") ?? 1280, 320, 1920);
        var height = (int)Math.Clamp(a.OptInt("height") ?? 720, 240, 1080);
        var timeoutSec = (int)Math.Clamp(a.OptInt("timeout_seconds") ?? 30, 1, 120);

        BrowserUrlDecision urlDecision;
        ManagedBrowserSession session;
        IBrowserDriver driver;
        string outputPath;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var preDeny = CheckBrowserGateUnderLock();
            if (preDeny != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, preDeny);
            }

            driver = _svc.BrowserDriver!;
            var rules = _proxyRulesStore.LoadOrDefault();
            var acquired = AcquireOrCreateBrowserSession(profile, requestedSessionId, rules, out var sessErr);
            if (acquired == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(sessErr ?? "browser_session_error"));
            }

            session = acquired;
            var targetUrl = !string.IsNullOrWhiteSpace(rawUrl) ? rawUrl : session.LastUrl;
            urlDecision = BrowserPolicy.EvaluateUrl(profile, targetUrl, rules, _settings.AllowLoopbackHttpForBrowserTest);
            if (!urlDecision.Allowed)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(urlDecision.Code));
            }

            var now = Now;
            lock (_browserStateLock)
            {
                var rate = BrowserPolicy.EvaluateScreenshotRate(now, session.LastScreenshotAt, session.ScreenshotCount, _settings.BrowserScreenshotLimits);
                if (!rate.Allowed)
                {
                    var denyObj = new JsonObject
                    {
                        ["ok"] = false,
                        ["code"] = rate.Code,
                        ["retry_after_ms"] = (long)Math.Ceiling(rate.RetryAfter.TotalMilliseconds),
                        ["session_id"] = session.SessionId,
                    };
                    return FinalizeToolUnderGate(def.Name, args, ctx, new ToolOutcome(true, denyObj));
                }

                session.LastScreenshotAt = now;
                session.ScreenshotCount++;
                var shotDir = ResolveBrowserScreenshotDir();
                Directory.CreateDirectory(shotDir);
                outputPath = Path.Combine(shotDir, $"shot-{session.SessionId}-{session.ScreenshotCount:D3}.png");
            }
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        var launchArgs = ChromiumLocator.BuildLaunchArguments(_outboundProxy.ListenPort, session.UserDataDir);
        if (!BrowserPolicy.ValidateLaunchArguments(launchArgs, _outboundProxy.ListenPort, out var argViolation))
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("invalid_launch_args", argViolation));
        }

        var spec = new BrowserLaunchSpec
        {
            SessionId = session.SessionId,
            Profile = profile,
            UserDataDir = session.UserDataDir,
            ProxyPort = _outboundProxy.ListenPort,
            ProxyUsername = session.ProxySession.Username,
            ProxyPassword = session.ProxySession.Password,
            Arguments = launchArgs,
            TimeoutSeconds = timeoutSec,
        };

        BrowserScreenshotResult shot;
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

            shot = driver.CaptureScreenshotAsync(spec, urlDecision.NormalizedUrl, outputPath, width, height, session.SessionCts.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            var cancelCode = IsEmergencyStoppedFast() ? ModeMachine.Stopped : "browser_cancelled";
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(cancelCode));
        }

        if (!shot.Succeeded)
        {
            var errCode = IsEmergencyStoppedFast() ? ModeMachine.Stopped : (shot.ErrorCode ?? "browser_screenshot_failed");
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(errCode, shot.ErrorDetail));
        }

        var source = BrowserPolicy.ProvenanceSource(profile);
        AuditNow("browser_screenshot", "guard:browser", new
        {
            session_id = session.SessionId,
            profile = profile.ToString().ToLowerInvariant(),
            url = urlDecision.NormalizedUrl,
            file_path = shot.FilePath,
            bytes = shot.Bytes,
            sha256 = shot.Sha256,
        });

        var okBody = new JsonObject
        {
            ["session_id"] = session.SessionId,
            ["profile"] = profile.ToString().ToLowerInvariant(),
            ["url"] = urlDecision.NormalizedUrl,
            ["file_path"] = shot.FilePath,
            ["width"] = shot.Width,
            ["height"] = shot.Height,
            ["bytes"] = shot.Bytes,
            ["sha256"] = shot.Sha256,
            ["tainted"] = true,
            ["provenance"] = new JsonObject
            {
                ["source"] = source,
                ["external"] = true,
                ["tainted"] = true,
                ["profile"] = profile.ToString().ToLowerInvariant(),
                ["url"] = urlDecision.NormalizedUrl,
                ["session_id"] = session.SessionId,
            },
        };
        return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(okBody));
    }

    internal ToolOutcome ToolBrowserClose(ToolArgs a)
    {
        var sessionId = a.OptStr("session_id");
        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            if (!_browserSessions.TryRemove(sessionId, out var session))
            {
                return ToolOutcome.Denied("browser_session_not_found");
            }

            CloseSessionResources(session);
            AuditNow("browser_closed", "guard:browser", new { session_id = sessionId, profile = session.Profile.ToString().ToLowerInvariant() });
            return ToolOutcome.Ok(new JsonObject { ["closed"] = 1, ["session_id"] = sessionId });
        }

        var count = KillAllActiveBrowsers("browser_close");
        return ToolOutcome.Ok(new JsonObject { ["closed"] = count });
    }

    private ToolOutcome? CheckBrowserGateUnderLock()
    {
        var mode = TickMode();
        var block = IsEmergencyStoppedFast() ? ModeMachine.Stopped : ModeMachine.BlockReason(mode);
        if (block != null)
        {
            return ToolOutcome.Denied(block);
        }

        if (AnyTripped() is { } tripped)
        {
            return ToolOutcome.Denied("breaker_tripped", tripped);
        }

        var now = Now;
        if (QuotaPolicy.CheckCall(_calls.Count(now), _settings.Limits) == QuotaOutcome.RateLimited)
        {
            return ToolOutcome.Denied("rate_limited");
        }

        _calls.Add(now);

        if (EnforceGameYieldIfActive())
        {
            return ToolOutcome.Denied("user_gaming");
        }

        if (_svc.BrowserDriver == null)
        {
            return ToolOutcome.Denied("browser_driver_unavailable");
        }

        return null;
    }
}
