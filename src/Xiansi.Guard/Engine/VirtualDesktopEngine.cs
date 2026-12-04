using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.VirtualDesktop;
using Xiansi.Guard.VirtualDesktop;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private const long MaxInlineFrameDataUrlBytes = 2 * 1024 * 1024;

    private sealed class ManagedVdSession
    {
        public required string SessionId { get; init; }
        public required string TargetApp { get; init; }
        public required string ProcessName { get; set; }
        public required string WindowTitle { get; set; }
        public required string WindowFingerprint { get; set; }
        public CancellationTokenSource SessionCts { get; } = new();
        public VirtualDesktopSnapshotState? LatestSnapshot { get; set; }
        public Dictionary<string, VirtualDesktopUiaNode> LatestNodes { get; } = new(StringComparer.Ordinal);
        public string? LastFramePath { get; set; }
        public int LastFrameWidth { get; set; }
        public int LastFrameHeight { get; set; }
        public long LastFrameBytes { get; set; }
        public string? LastFrameSha256 { get; set; }
        public DateTimeOffset? LastFrameAt { get; set; }
        public List<string> RetainedFramePaths { get; } = [];
        public int FrameCount { get; set; }
        public string? LastAction { get; set; }
        public string? LastError { get; set; }
        public DateTimeOffset UpdatedAt { get; set; }
    }

    private readonly ConcurrentDictionary<string, ManagedVdSession> _vdSessions = new(StringComparer.Ordinal);
    private readonly Lock _vdStateLock = new();
    private string? _activeVdSessionId;
    private bool _vdPaused;
    private string? _vdPauseReason;
    private DateTimeOffset? _vdLastStateUpdate;
    private long _vdSnapshotSeq;

    internal int ActiveVirtualDesktopSessionCount => _vdSessions.Count;

    internal bool IsVirtualDesktopPaused
    {
        get
        {
            lock (_vdStateLock)
            {
                return _vdPaused;
            }
        }
    }

    internal ToolOutcome ToolVirtualDesktopStub() => ToolOutcome.Denied(ActionMatrix.NotImplemented);

    /// <summary>急停、游戏让路、控制台强停或 Guard 退出时：立即强杀全部虚拟桌面进程树并销毁隐藏桌面句柄。</summary>
    internal int StopAllVirtualDesktops(string reason)
    {
        var stopped = 0;
        foreach (var kv in _vdSessions.ToArray())
        {
            if (_vdSessions.TryRemove(kv.Key, out var session))
            {
                CloseVdSessionResources(session);
                stopped++;
            }
        }

        lock (_vdStateLock)
        {
            _activeVdSessionId = null;
            _vdLastStateUpdate = Now;
        }

        try
        {
            _svc.VirtualDesktopDriver?.StopAll();
        }
        catch
        {
        }

        if (stopped > 0 && !_disposed)
        {
            try
            {
                AuditNow("vd_stopped", "guard:vd", new { reason, sessions_stopped = stopped });
            }
            catch
            {
            }
        }

        return stopped;
    }

    private void CloseVdSessionResources(ManagedVdSession session)
    {
        try { session.SessionCts.Cancel(); } catch { }
        try { _svc.VirtualDesktopDriver?.CloseSession(session.SessionId); } catch { }
        try { session.SessionCts.Dispose(); } catch { }
    }

    private string ResolveVirtualDesktopFrameDir()
    {
        if (!string.IsNullOrWhiteSpace(_settings.VirtualDesktopFrameDir))
        {
            return _settings.VirtualDesktopFrameDir;
        }

        return Path.Combine(Path.GetFullPath(_settings.DataDir), "vd_frames");
    }

    private string NextSnapshotId() => $"snap_{Interlocked.Increment(ref _vdSnapshotSeq):D6}";

    private static JsonObject VdProvenance(string? sessionId) => new()
    {
        ["source"] = VirtualDesktopPolicy.ProvenanceSource,
        ["external"] = true,
        ["tainted"] = true,
        ["session_id"] = sessionId ?? string.Empty,
    };

    private ManagedVdSession? ResolveVdSession(string? requestedSessionId)
    {
        if (!string.IsNullOrWhiteSpace(requestedSessionId))
        {
            return _vdSessions.TryGetValue(requestedSessionId.Trim(), out var exact) ? exact : null;
        }

        string? activeId;
        lock (_vdStateLock)
        {
            activeId = _activeVdSessionId;
        }

        if (activeId != null && _vdSessions.TryGetValue(activeId, out var active))
        {
            return active;
        }

        return _vdSessions.Values.FirstOrDefault();
    }

    private ToolOutcome? CheckVirtualDesktopGateUnderLock(bool checkPaused = true)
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

        if (checkPaused && IsVirtualDesktopPaused)
        {
            return ToolOutcome.Denied(VirtualDesktopPolicy.CodePaused, "virtual desktop is paused by user");
        }

        if (_svc.VirtualDesktopDriver == null)
        {
            return ToolOutcome.Denied("vd_driver_unavailable");
        }

        return null;
    }

    private bool TryPrepareSafeFrameDir(out string frameDir, out string? errorCode)
    {
        frameDir = ResolveVirtualDesktopFrameDir();
        errorCode = null;
        if (HasReparsePointInPath(frameDir))
        {
            errorCode = "reparse_point_denied";
            return false;
        }

        Directory.CreateDirectory(frameDir);
        if (HasReparsePointInPath(frameDir))
        {
            errorCode = "reparse_point_denied";
            return false;
        }

        return true;
    }

    private void RecordFrameAndEvict(ManagedVdSession session, VdFrameResult frame, DateTimeOffset capturedAt)
    {
        IReadOnlyList<string> toEvict;
        lock (_vdStateLock)
        {
            session.LastFramePath = frame.FilePath;
            session.LastFrameWidth = frame.Width;
            session.LastFrameHeight = frame.Height;
            session.LastFrameBytes = frame.Bytes;
            session.LastFrameSha256 = frame.Sha256;
            session.LastFrameAt = capturedAt;
            session.WindowTitle = VirtualDesktopPolicy.TruncateText(frame.WindowTitle, _settings.VirtualDesktopLimits.MaxWindowTitleLength).Text;
            if (!string.IsNullOrWhiteSpace(frame.WindowFingerprint))
            {
                session.WindowFingerprint = frame.WindowFingerprint;
            }

            session.FrameCount++;
            session.UpdatedAt = capturedAt;
            _vdLastStateUpdate = capturedAt;
            session.RetainedFramePaths.Add(frame.FilePath);
            toEvict = VirtualDesktopPolicy.SelectFramesToEvict(session.RetainedFramePaths, _settings.VirtualDesktopLimits);
            if (toEvict.Count > 0)
            {
                session.RetainedFramePaths.RemoveRange(0, toEvict.Count);
            }
        }

        foreach (var oldPath in toEvict)
        {
            try
            {
                if (!HasReparsePointInPath(oldPath) && File.Exists(oldPath))
                {
                    File.Delete(oldPath);
                }
            }
            catch
            {
            }
        }
    }

    // ------------------------------------------------------------------ MCP 工具：vd_launch / vd_snapshot / vd_uia_tree / vd_uia_action / vd_close

    internal ToolOutcome CallVdLaunchTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var rawAppPath = a.Str("app_path");
        var rawArguments = a.OptStr("arguments");
        var workingDir = a.OptStr("working_dir");
        var timeoutSec = (int)Math.Clamp(a.OptInt("timeout_seconds") ?? 15, 1, 60);

        IVirtualDesktopDriver driver;
        string normalizedAppPath;
        string ipcDir;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var preDeny = CheckVirtualDesktopGateUnderLock(checkPaused: true);
            if (preDeny != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, preDeny);
            }

            var targetDecision = VirtualDesktopPolicy.EvaluateLaunchTarget(rawAppPath, rawArguments);
            if (!targetDecision.Allowed || string.IsNullOrEmpty(targetDecision.NormalizedValue))
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(targetDecision.Code));
            }

            normalizedAppPath = targetDecision.NormalizedValue;
            var zone = _zones.Classify(normalizedAppPath);
            if (zone.IsSelf)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(VirtualDesktopPolicy.CodeTargetForbidden));
            }

            if (!TryPrepareSafeFrameDir(out var frameDir, out var dirErr))
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(dirErr ?? "reparse_point_denied"));
            }

            ipcDir = Path.Combine(frameDir, ".ipc");
            if (HasReparsePointInPath(ipcDir))
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("reparse_point_denied"));
            }

            driver = _svc.VirtualDesktopDriver!;
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        var sessionId = NewId("vd");
        var spec = new VdLaunchSpec(sessionId, normalizedAppPath, rawArguments, workingDir, ipcDir, timeoutSec);
        VdLaunchResult launch;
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

            if (IsVirtualDesktopPaused)
            {
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(VirtualDesktopPolicy.CodePaused));
            }

            launch = driver.LaunchAsync(spec, CancellationToken.None).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(IsEmergencyStoppedFast() ? ModeMachine.Stopped : "vd_cancelled"));
        }

        if (!launch.Succeeded)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(launch.ErrorCode ?? "vd_launch_failed", launch.ErrorDetail));
        }

        var windowCheck = VirtualDesktopPolicy.EvaluateWindowTarget(launch.ProcessName, launch.WindowTitle);
        if (!windowCheck.Allowed)
        {
            try { driver.CloseSession(sessionId); } catch { }
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(windowCheck.Code));
        }

        var now = Now;
        var truncatedTitle = VirtualDesktopPolicy.TruncateText(launch.WindowTitle, _settings.VirtualDesktopLimits.MaxWindowTitleLength).Text;
        var session = new ManagedVdSession
        {
            SessionId = sessionId,
            TargetApp = launch.TargetApp ?? Path.GetFileName(normalizedAppPath),
            ProcessName = launch.ProcessName ?? Path.GetFileNameWithoutExtension(normalizedAppPath),
            WindowTitle = truncatedTitle,
            WindowFingerprint = launch.WindowFingerprint ?? string.Empty,
            UpdatedAt = now,
        };

        _vdSessions[sessionId] = session;
        lock (_vdStateLock)
        {
            _activeVdSessionId = sessionId;
            _vdLastStateUpdate = now;
        }

        AuditNow("vd_launch", "guard:vd", new
        {
            session_id = sessionId,
            target_app = session.TargetApp,
            window_title = session.WindowTitle,
        });

        var body = new JsonObject
        {
            ["session_id"] = sessionId,
            ["target_app"] = session.TargetApp,
            ["window_title"] = session.WindowTitle,
            ["window_fingerprint"] = session.WindowFingerprint,
            ["tainted"] = true,
            ["provenance"] = VdProvenance(sessionId),
        };
        return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(body));
    }

    internal ToolOutcome CallVdSnapshotTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var requestedSessionId = a.OptStr("session_id");
        var maxWidth = a.OptInt("max_width") is { } mw ? (int?)Math.Clamp(mw, 320, 1920) : null;

        ManagedVdSession session;
        IVirtualDesktopDriver driver;
        string outputPath;
        DateTimeOffset now;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var preDeny = CheckVirtualDesktopGateUnderLock(checkPaused: true);
            if (preDeny != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, preDeny);
            }

            var resolved = ResolveVdSession(requestedSessionId);
            if (resolved == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("vd_session_not_found"));
            }

            session = resolved;
            now = Now;
            lock (_vdStateLock)
            {
                var rate = VirtualDesktopPolicy.EvaluateFrameRate(now, session.LastFrameAt, _settings.VirtualDesktopLimits);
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
            }

            if (!TryPrepareSafeFrameDir(out var frameDir, out var dirErr))
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(dirErr ?? "reparse_point_denied"));
            }

            outputPath = Path.Combine(frameDir, $"frame-{session.SessionId}-{session.FrameCount + 1:D4}.png");
            if (HasReparsePointInPath(outputPath))
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("reparse_point_denied"));
            }

            driver = _svc.VirtualDesktopDriver!;
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        VdFrameResult frame;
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

            frame = driver.CaptureFrameAsync(session.SessionId, outputPath, maxWidth, session.SessionCts.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(IsEmergencyStoppedFast() ? ModeMachine.Stopped : "vd_cancelled"));
        }

        if (!frame.Succeeded)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(frame.ErrorCode ?? "vd_capture_failed", frame.ErrorDetail));
        }

        var snapshotId = NextSnapshotId();
        var capturedAt = Now;
        RecordFrameAndEvict(session, frame, capturedAt);

        lock (_vdStateLock)
        {
            // 新快照签发会取代旧的 UIA 快照绑定（需重新读树才能在最新快照上做写动作）
            session.LatestSnapshot = new VirtualDesktopSnapshotState(
                snapshotId,
                string.IsNullOrWhiteSpace(frame.WindowFingerprint) ? session.WindowFingerprint : frame.WindowFingerprint,
                capturedAt,
                new HashSet<string>(StringComparer.Ordinal));
            session.LatestNodes.Clear();
            session.LastError = null;
        }

        AuditNow("vd_snapshot", "guard:vd", new
        {
            session_id = session.SessionId,
            snapshot_id = snapshotId,
            frame_path = frame.FilePath,
            bytes = frame.Bytes,
            sha256 = frame.Sha256,
        });

        var body = new JsonObject
        {
            ["session_id"] = session.SessionId,
            ["snapshot_id"] = snapshotId,
            ["frame_path"] = frame.FilePath,
            ["width"] = frame.Width,
            ["height"] = frame.Height,
            ["bytes"] = frame.Bytes,
            ["sha256"] = frame.Sha256,
            ["window_title"] = session.WindowTitle,
            ["window_fingerprint"] = session.WindowFingerprint,
            ["tainted"] = true,
            ["provenance"] = VdProvenance(session.SessionId),
        };
        return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(body));
    }

    internal ToolOutcome CallVdUiaTreeTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var requestedSessionId = a.OptStr("session_id");

        ManagedVdSession session;
        IVirtualDesktopDriver driver;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var preDeny = CheckVirtualDesktopGateUnderLock(checkPaused: true);
            if (preDeny != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, preDeny);
            }

            var resolved = ResolveVdSession(requestedSessionId);
            if (resolved == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("vd_session_not_found"));
            }

            session = resolved;
            driver = _svc.VirtualDesktopDriver!;
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        VdUiaTreeResult tree;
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

            tree = driver.ReadUiaTreeAsync(session.SessionId, session.SessionCts.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(IsEmergencyStoppedFast() ? ModeMachine.Stopped : "vd_cancelled"));
        }

        if (!tree.Succeeded)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(tree.ErrorCode ?? "vd_uia_tree_failed", tree.ErrorDetail));
        }

        var winCheck = VirtualDesktopPolicy.EvaluateWindowTarget(tree.ProcessName, tree.WindowTitle);
        if (!winCheck.Allowed)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(winCheck.Code));
        }

        var surfaceCheck = VirtualDesktopPolicy.EvaluateUiaSurface(tree.Nodes.Count);
        if (!surfaceCheck.Allowed)
        {
            var fallbackFramePath = EnsureFallbackFrameForUnsupportedSurface(session, driver);
            lock (_vdStateLock)
            {
                session.LastError = VirtualDesktopPolicy.CodeUiaUnsupported;
                session.UpdatedAt = Now;
                _vdLastStateUpdate = session.UpdatedAt;
            }

            var errBody = new JsonObject
            {
                ["ok"] = false,
                ["code"] = VirtualDesktopPolicy.CodeUiaUnsupported,
                ["session_id"] = session.SessionId,
                ["window_title"] = VirtualDesktopPolicy.TruncateText(tree.WindowTitle, _settings.VirtualDesktopLimits.MaxWindowTitleLength).Text,
                ["frame_path"] = fallbackFramePath,
                ["tainted"] = true,
                ["provenance"] = VdProvenance(session.SessionId),
            };
            return FinalizeToolAuditOnly(def.Name, args, ctx, new ToolOutcome(true, errBody));
        }

        var truncated = VirtualDesktopPolicy.TruncateUiaTree(tree.Nodes, _settings.VirtualDesktopLimits);
        var snapshotId = NextSnapshotId();
        var now = Now;
        var elementIds = new HashSet<string>(truncated.Nodes.Select(n => n.ElementId), StringComparer.Ordinal);
        var fp = string.IsNullOrWhiteSpace(tree.WindowFingerprint) ? session.WindowFingerprint : tree.WindowFingerprint;

        lock (_vdStateLock)
        {
            session.WindowTitle = VirtualDesktopPolicy.TruncateText(tree.WindowTitle, _settings.VirtualDesktopLimits.MaxWindowTitleLength).Text;
            session.WindowFingerprint = fp;
            session.LatestSnapshot = new VirtualDesktopSnapshotState(snapshotId, fp, now, elementIds);
            session.LatestNodes.Clear();
            foreach (var n in truncated.Nodes)
            {
                session.LatestNodes[n.ElementId] = n;
            }

            session.LastError = null;
            session.UpdatedAt = now;
            _vdLastStateUpdate = now;
        }

        var elementsArr = new JsonArray();
        foreach (var n in truncated.Nodes)
        {
            elementsArr.Add(new JsonObject
            {
                ["element_id"] = n.ElementId,
                ["control_type"] = n.ControlType,
                ["automation_id"] = n.AutomationId,
                ["name"] = n.Name,
                ["enabled"] = n.Enabled,
                ["patterns"] = new JsonArray([.. n.Patterns.Select(p => (JsonNode)p)]),
            });
        }

        AuditNow("vd_uia_tree", "guard:vd", new
        {
            session_id = session.SessionId,
            snapshot_id = snapshotId,
            node_count = truncated.Nodes.Count,
            truncated = truncated.Truncated,
        });

        var body = new JsonObject
        {
            ["session_id"] = session.SessionId,
            ["snapshot_id"] = snapshotId,
            ["window_title"] = session.WindowTitle,
            ["window_fingerprint"] = session.WindowFingerprint,
            ["elements"] = elementsArr,
            ["truncated"] = truncated.Truncated,
            ["original_count"] = truncated.OriginalCount,
            ["tainted"] = true,
            ["provenance"] = VdProvenance(session.SessionId),
        };
        return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(body));
    }

    internal ToolOutcome CallVdUiaActionTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var snapshotId = a.Str("snapshot_id");
        var elementId = a.Str("element_id");
        var rawAction = a.Str("action");
        var rawValue = a.OptStr("value");
        var requestedSessionId = a.OptStr("session_id");

        ManagedVdSession session;
        IVirtualDesktopDriver driver;
        VirtualDesktopActionKind actionKind;
        string normalizedElementId;

        if (!TryEnterGateOrStopped())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        try
        {
            var preDeny = CheckVirtualDesktopGateUnderLock(checkPaused: true);
            if (preDeny != null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, preDeny);
            }

            var actionCheck = VirtualDesktopPolicy.EvaluateAction(rawAction, rawValue, _settings.VirtualDesktopLimits, out actionKind);
            if (!actionCheck.Allowed)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(actionCheck.Code));
            }

            var resolved = ResolveVdSession(requestedSessionId);
            if (resolved == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("vd_session_not_found"));
            }

            session = resolved;
            driver = _svc.VirtualDesktopDriver!;

            var live = driver.GetWindowState(session.SessionId);
            if (live == null || !live.IsAlive)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("vd_window_closed"));
            }

            var winCheck = VirtualDesktopPolicy.EvaluateWindowTarget(live.ProcessName, live.WindowTitle);
            if (!winCheck.Allowed)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(winCheck.Code));
            }

            VirtualDesktopUiaNode? targetNode;
            lock (_vdStateLock)
            {
                var bindCheck = VirtualDesktopPolicy.EvaluateSnapshotBinding(
                    session.LatestSnapshot,
                    snapshotId,
                    live.WindowFingerprint,
                    elementId,
                    Now,
                    _settings.VirtualDesktopLimits);
                if (!bindCheck.Allowed || string.IsNullOrEmpty(bindCheck.NormalizedValue))
                {
                    return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(bindCheck.Code));
                }

                normalizedElementId = bindCheck.NormalizedValue;
                session.LatestNodes.TryGetValue(normalizedElementId, out targetNode);
            }

            var patternCheck = VirtualDesktopPolicy.EvaluatePatternSupport(actionKind, targetNode?.Patterns);
            if (!patternCheck.Allowed)
            {
                var fallbackFramePath = EnsureFallbackFrameForUnsupportedSurface(session, driver);
                lock (_vdStateLock)
                {
                    session.LastError = VirtualDesktopPolicy.CodeUiaUnsupported;
                    session.UpdatedAt = Now;
                    _vdLastStateUpdate = session.UpdatedAt;
                }

                var errBody = new JsonObject
                {
                    ["ok"] = false,
                    ["code"] = VirtualDesktopPolicy.CodeUiaUnsupported,
                    ["session_id"] = session.SessionId,
                    ["element_id"] = normalizedElementId,
                    ["frame_path"] = fallbackFramePath,
                    ["tainted"] = true,
                    ["provenance"] = VdProvenance(session.SessionId),
                };
                return FinalizeToolUnderGate(def.Name, args, ctx, new ToolOutcome(true, errBody));
            }
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        VdUiaActionResult actRes;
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

            if (IsVirtualDesktopPaused)
            {
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(VirtualDesktopPolicy.CodePaused));
            }

            actRes = driver.ExecuteUiaActionAsync(session.SessionId, normalizedElementId, actionKind, rawValue, session.SessionCts.Token).GetAwaiter().GetResult();
        }
        catch (OperationCanceledException)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(IsEmergencyStoppedFast() ? ModeMachine.Stopped : "vd_cancelled"));
        }

        if (!actRes.Succeeded)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(actRes.ErrorCode ?? "vd_uia_action_failed", actRes.ErrorDetail));
        }

        var now = Now;
        var actionSummary = $"{rawAction.Trim().ToLowerInvariant()}:{normalizedElementId}";
        lock (_vdStateLock)
        {
            session.WindowTitle = VirtualDesktopPolicy.TruncateText(actRes.WindowTitle, _settings.VirtualDesktopLimits.MaxWindowTitleLength).Text;
            if (!string.IsNullOrWhiteSpace(actRes.WindowFingerprint))
            {
                session.WindowFingerprint = actRes.WindowFingerprint;
            }

            session.LastAction = actionSummary;
            session.LastError = null;
            session.UpdatedAt = now;
            _vdLastStateUpdate = now;
        }

        AuditNow("vd_uia_action", "guard:vd", new
        {
            session_id = session.SessionId,
            snapshot_id = snapshotId,
            element_id = normalizedElementId,
            action = rawAction.Trim().ToLowerInvariant(),
            state_before = actRes.StateBefore,
            state_after = actRes.StateAfter,
        });

        var body = new JsonObject
        {
            ["session_id"] = session.SessionId,
            ["snapshot_id"] = snapshotId,
            ["element_id"] = normalizedElementId,
            ["action"] = rawAction.Trim().ToLowerInvariant(),
            ["state_before"] = actRes.StateBefore,
            ["state_after"] = actRes.StateAfter,
            ["readback_value"] = actRes.ReadbackValue,
            ["window_title"] = session.WindowTitle,
            ["tainted"] = true,
            ["provenance"] = VdProvenance(session.SessionId),
        };
        return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Ok(body));
    }

    internal ToolOutcome ToolVdClose(ToolArgs a)
    {
        var sessionId = a.OptStr("session_id");
        if (!string.IsNullOrWhiteSpace(sessionId))
        {
            if (!_vdSessions.TryRemove(sessionId, out var session))
            {
                return ToolOutcome.Denied("vd_session_not_found");
            }

            CloseVdSessionResources(session);
            lock (_vdStateLock)
            {
                if (_activeVdSessionId == sessionId)
                {
                    _activeVdSessionId = _vdSessions.Keys.FirstOrDefault();
                }

                _vdLastStateUpdate = Now;
            }

            AuditNow("vd_closed", "guard:vd", new { session_id = sessionId, target_app = session.TargetApp });
            return ToolOutcome.Ok(new JsonObject
            {
                ["closed"] = 1,
                ["session_id"] = sessionId,
                ["tainted"] = true,
                ["provenance"] = VdProvenance(sessionId),
            });
        }

        var count = StopAllVirtualDesktops("vd_close");
        return ToolOutcome.Ok(new JsonObject
        {
            ["closed"] = count,
            ["tainted"] = true,
            ["provenance"] = VdProvenance(null),
        });
    }

    private string? EnsureFallbackFrameForUnsupportedSurface(ManagedVdSession session, IVirtualDesktopDriver driver)
    {
        if (!TryPrepareSafeFrameDir(out var frameDir, out _))
        {
            return session.LastFramePath;
        }

        var outputPath = Path.Combine(frameDir, $"frame-{session.SessionId}-fallback-{session.FrameCount + 1:D4}.png");
        if (HasReparsePointInPath(outputPath))
        {
            return session.LastFramePath;
        }

        try
        {
            var cap = driver.CaptureFrameAsync(session.SessionId, outputPath, null, session.SessionCts.Token).GetAwaiter().GetResult();
            if (cap.Succeeded)
            {
                RecordFrameAndEvict(session, cap, Now);
                return cap.FilePath;
            }
        }
        catch
        {
        }

        return session.LastFramePath;
    }

    // ------------------------------------------------------------------ 审批管道控制面：vd.status / vd.frame / vd.pause / vd.resume / vd.stop

    private ToolOutcome ApVdStatus()
    {
        var session = ResolveVdSession(null);
        lock (_vdStateLock)
        {
            var updatedAt = session?.UpdatedAt ?? _vdLastStateUpdate ?? Now;
            return ToolOutcome.Ok(new JsonObject
            {
                ["active"] = session != null,
                ["paused"] = _vdPaused,
                ["session_id"] = session?.SessionId,
                ["target_app"] = session?.TargetApp,
                ["window_title"] = session?.WindowTitle ?? string.Empty,
                ["last_snapshot_id"] = session?.LatestSnapshot?.SnapshotId,
                ["frame_count"] = session?.FrameCount ?? 0,
                ["last_action"] = session?.LastAction,
                ["last_error"] = session?.LastError,
                ["pause_reason"] = _vdPauseReason,
                ["updated_at"] = updatedAt.ToString("O"),
            });
        }
    }

    private ToolOutcome ApVdFrame(ToolArgs a)
    {
        var maxWidth = a.OptInt("max_width") is { } mw ? (int?)Math.Clamp(mw, 320, 1920) : null;
        var session = ResolveVdSession(null);
        if (session == null)
        {
            return ToolOutcome.Ok(new JsonObject
            {
                ["active"] = false,
                ["has_frame"] = false,
                ["session_id"] = null,
                ["frame_path"] = null,
                ["image_data_url"] = null,
                ["width"] = 0,
                ["height"] = 0,
                ["bytes"] = 0,
                ["sha256"] = null,
                ["window_title"] = string.Empty,
                ["last_snapshot_id"] = null,
                ["last_error"] = null,
                ["updated_at"] = Now.ToString("O"),
            });
        }

        if (!TryPrepareSafeFrameDir(out var frameDir, out var dirErr))
        {
            return ToolOutcome.Denied(dirErr ?? "reparse_point_denied");
        }

        var now = Now;
        bool shouldCapture;
        lock (_vdStateLock)
        {
            var rate = VirtualDesktopPolicy.EvaluateFrameRate(now, session.LastFrameAt, _settings.VirtualDesktopLimits);
            shouldCapture = rate.Allowed || string.IsNullOrEmpty(session.LastFramePath);
        }

        if (shouldCapture && _svc.VirtualDesktopDriver != null)
        {
            var outputPath = Path.Combine(frameDir, $"pip-{session.SessionId}-{session.FrameCount + 1:D4}.png");
            if (HasReparsePointInPath(outputPath))
            {
                return ToolOutcome.Denied("reparse_point_denied");
            }

            try
            {
                var cap = _svc.VirtualDesktopDriver.CaptureFrameAsync(session.SessionId, outputPath, maxWidth, session.SessionCts.Token).GetAwaiter().GetResult();
                if (cap.Succeeded)
                {
                    RecordFrameAndEvict(session, cap, now);
                }
            }
            catch
            {
            }
        }

        string? framePath;
        int width;
        int height;
        long bytes;
        string? sha256;
        string windowTitle;
        string? lastSnapshotId;
        string? lastError;
        DateTimeOffset updatedAt;

        lock (_vdStateLock)
        {
            framePath = session.LastFramePath;
            width = session.LastFrameWidth;
            height = session.LastFrameHeight;
            bytes = session.LastFrameBytes;
            sha256 = session.LastFrameSha256;
            windowTitle = session.WindowTitle;
            lastSnapshotId = session.LatestSnapshot?.SnapshotId;
            lastError = session.LastError;
            updatedAt = session.UpdatedAt;
        }

        string? dataUrl = null;
        if (!string.IsNullOrEmpty(framePath) && !HasReparsePointInPath(framePath) && File.Exists(framePath))
        {
            var fi = new FileInfo(framePath);
            if (fi.Length is > 0 and <= MaxInlineFrameDataUrlBytes)
            {
                dataUrl = "data:image/png;base64," + Convert.ToBase64String(File.ReadAllBytes(framePath));
            }
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["active"] = true,
            ["has_frame"] = !string.IsNullOrEmpty(framePath),
            ["session_id"] = session.SessionId,
            ["frame_path"] = framePath,
            ["image_data_url"] = dataUrl,
            ["width"] = width,
            ["height"] = height,
            ["bytes"] = bytes,
            ["sha256"] = sha256,
            ["window_title"] = windowTitle,
            ["last_snapshot_id"] = lastSnapshotId,
            ["last_error"] = lastError,
            ["updated_at"] = updatedAt.ToString("O"),
        });
    }

    private ToolOutcome ApVdPause(ToolArgs a)
    {
        var reason = a.OptStr("reason");
        var now = Now;
        lock (_vdStateLock)
        {
            _vdPaused = true;
            _vdPauseReason = reason;
            _vdLastStateUpdate = now;
        }

        AuditNow("vd_paused", ShellActor, new { reason });
        return ToolOutcome.Ok(new JsonObject
        {
            ["active"] = _vdSessions.Count > 0,
            ["paused"] = true,
            ["reason"] = reason,
            ["updated_at"] = now.ToString("O"),
        });
    }

    private ToolOutcome ApVdResume()
    {
        var now = Now;
        lock (_vdStateLock)
        {
            _vdPaused = false;
            _vdPauseReason = null;
            _vdLastStateUpdate = now;
        }

        AuditNow("vd_resumed", ShellActor, new { });
        return ToolOutcome.Ok(new JsonObject
        {
            ["active"] = _vdSessions.Count > 0,
            ["paused"] = false,
            ["updated_at"] = now.ToString("O"),
        });
    }

    private ToolOutcome ApVdStop(ToolArgs a)
    {
        var reason = a.OptStr("reason") ?? "user_stop";
        var stopped = StopAllVirtualDesktops(reason);
        var now = Now;
        lock (_vdStateLock)
        {
            _vdPaused = false;
            _vdPauseReason = null;
            _vdLastStateUpdate = now;
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["active"] = false,
            ["paused"] = false,
            ["stopped"] = stopped,
            ["reason"] = reason,
            ["updated_at"] = now.ToString("O"),
        });
    }
}
