using System.Collections.Concurrent;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Commands;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    private const int MaxScriptReviewSnippetBytes = 4096;
    private readonly ConcurrentDictionary<long, CancellationTokenSource> _activeCommandExecutions = new();
    private long _nextCommandExecId;

    internal void CancelActiveCommands()
    {
        foreach (var kv in _activeCommandExecutions)
        {
            try
            {
                kv.Value.Cancel();
            }
            catch
            {
            }
        }
    }

    private bool SignalActiveCommandsCancelled()
    {
        CancelActiveCommands();
        return true;
    }

    private static int? TryReadMarkOfTheWebZoneId(string fullPath)
    {
        try
        {
            var ads = Platform.Win32.Long(fullPath) + ":Zone.Identifier";
            if (!File.Exists(ads))
            {
                return null;
            }

            foreach (var rawLine in File.ReadLines(ads))
            {
                var line = rawLine.Trim();
                if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase)
                    && int.TryParse(line.AsSpan(7).Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out var id))
                {
                    return id;
                }
            }

            return null;
        }
        catch
        {
            return null;
        }
    }

    private JsonObject BuildUacBaselineJson()
    {
        var snap = _svc.UacProbe.Probe();
        return new JsonObject
        {
            ["compliant"] = snap.Compliant,
            ["enable_lua"] = snap.EnableLua,
            ["consent_prompt_behavior_admin"] = snap.ConsentPromptBehaviorAdmin,
            ["prompt_on_secure_desktop"] = snap.PromptOnSecureDesktop,
            ["error"] = snap.Error,
        };
    }

    private JsonObject BuildExplicitProxyViewJson()
    {
        var view = _explicitProxyStore.GetView();
        return new JsonObject
        {
            ["configured"] = view.Configured,
            ["proxy_url"] = view.ProxyDisplay,
        };
    }

    /// <summary>
    /// 全权限模式下的受控命令执行入口（M7-3 / 决策 54、57）：
    /// 1. 沙箱模式一律拒绝（<c>requires_full_access</c>）；到达自动回落时限时立即回落并拒绝；
    /// 2. 未接通分类器或执行器时保持 <c>not_implemented</c>（兼容既有 M1 契约）；
    /// 3. 调用 M7-1 <see cref="ICommandClassifier"/> 静态分类并按低误报原则分流：
    ///    - <c>Delete != null</c>：不执行原命令，改写为 Guard 既有 <c>request_delete_file</c>；
    ///    - <c>Hit &amp;&amp; Overwrite == null</c>：生成关键权限卡片（可选在锁外调用审查模型写意见，绝不带对话历史，审查模型只能拦不能放）；
    ///    - <c>Overwrite != null</c>：先对目标文件拍编辑前快照到 Guard 独占 <c>snapshots/</c>，再执行；
    ///    - <c>!Hit</c>：直接放行执行，不出卡片、不送审查模型；
    /// 4. 脚本 TOCTOU 防调包：执行前以共享读（禁止写入/删除）锁定 <c>Scripts</c> 并复核 SHA-256，不一致立即拒绝并记审计；
    /// 5. 输出标污：所有命令输出一律带 <c>tainted = true</c> 与 <c>provenance.source = "external_web"</c>。
    /// </summary>
    internal ToolOutcome CallRunCommandTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? args, CallerContext ctx)
    {
        var a = new ToolArgs(args);
        var command = a.Str("command");
        var shell = ParseCommandShell(a.OptStr("shell"));
        var timeoutSec = (int)Math.Clamp(a.OptInt("timeout_seconds") ?? 60, 1, 300);
        var reason = a.OptStr("reason");
        string workingDir;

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

            if (_svc.Game.IsUserGaming())
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("user_gaming"));
            }

            if (mode.Mode != PermissionMode.FullAccess)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(ActionMatrix.RequiresFullAccess));
            }

            if (_svc.CommandClassifier == null || _svc.CommandExecutor == null)
            {
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied(ActionMatrix.NotImplemented));
            }

            var rawWorkDir = a.OptStr("working_dir")
                ?? _config.Zones.Free.FirstOrDefault()
                ?? Environment.CurrentDirectory;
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

            workingDir = wdRp.FullPath;
        }
        finally
        {
            Monitor.Exit(_gate);
        }

        // 在 _gate 锁外分类（PowerShellParserHost 可能跨进程解析，避免阻塞急停）
        CommandClassification classification;
        try
        {
            classification = _svc.CommandClassifier.Classify(new CommandRequest(shell, command, workingDir), CancellationToken.None);
        }
        catch (Exception ex)
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied("classifier_failed", ex.GetType().Name));
        }

        if (IsEmergencyStoppedFast())
        {
            return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
        }

        // 分流 1：纯确定路径删除 → 不执行原命令，改写为既有 request_delete_file
        if (classification.Delete is { Targets.Count: > 0 } delPlan)
        {
            return RewriteCommandToDelete(def, args, ctx, command, workingDir, delPlan, reason);
        }

        // 分流 2：命中 5 类高危且非纯覆盖 → 生成关键权限卡片（可选异步/锁外送审查模型写意见，审查模型不能放行）
        if (classification.Hit && classification.Overwrite == null)
        {
            return CreateCommandEscalationCard(def, args, ctx, shell, command, workingDir, timeoutSec, classification, reason);
        }

        // 分流 3：纯覆盖 → 先对确定目标文件拍编辑前快照
        var snapshotsTaken = new List<string>();
        if (classification.Overwrite is { Paths.Count: > 0 } ovPlan)
        {
            if (!TryEnterGateOrStopped())
            {
                return FinalizeToolAuditOnly(def.Name, args, ctx, ToolOutcome.Denied(ModeMachine.Stopped));
            }

            try
            {
                var snapDeny = SnapshotOverwriteTargetsUnderGate(ovPlan.Paths, snapshotsTaken);
                if (snapDeny != null)
                {
                    return FinalizeToolUnderGate(def.Name, args, ctx, snapDeny);
                }
            }
            finally
            {
                Monitor.Exit(_gate);
            }
        }

        // 分流 4（含快照后纯覆盖与无害命令）：锁定本地脚本防 TOCTOU 调包并执行
        var outcome = ExecuteCommandWithScriptLocks(shell, command, workingDir, timeoutSec, classification.Scripts, snapshotsTaken);
        return FinalizeToolAuditOnly(def.Name, args, ctx, outcome);
    }

    private ToolOutcome RewriteCommandToDelete(
        ToolDef runDef,
        IReadOnlyDictionary<string, JsonElement>? rawArgs,
        CallerContext ctx,
        string command,
        string workingDir,
        DeletePlan delPlan,
        string? reason)
    {
        var deleteDef = GuardTools.Find("request_delete_file")!;
        var targetResults = new JsonArray();
        var targetsJson = new JsonArray();
        var anyFailed = false;

        foreach (var target in delPlan.Targets)
        {
            targetsJson.Add(target.Path);
            var delArgs = new Dictionary<string, JsonElement>(StringComparer.Ordinal)
            {
                ["path"] = JsonSerializer.SerializeToElement(target.Path),
                ["reason"] = JsonSerializer.SerializeToElement(reason ?? $"命令改写删除：{command}"),
            };
            var res = CallRequestDeleteTwoPhase(deleteDef, delArgs, ctx);
            if (res.IsError)
            {
                anyFailed = true;
            }

            targetResults.Add(new JsonObject
            {
                ["path"] = target.Path,
                ["recursive"] = target.Recursive,
                ["ok"] = !res.IsError,
                ["result"] = res.Body.DeepClone(),
            });
        }

        AuditNow("command_rewritten_to_delete", "brain:" + ctx.Pid, new
        {
            working_dir = workingDir,
            targets = delPlan.Targets.Select(t => t.Path),
            any_failed = anyFailed,
        });

        var body = new JsonObject
        {
            ["status"] = "rewritten_to_delete",
            ["command_executed"] = false,
            ["targets"] = targetsJson,
            ["results"] = targetResults,
            ["tainted"] = true,
            ["provenance"] = BuildCommandProvenance(CommandShell.PowerShell, workingDir),
        };
        var outcome = anyFailed ? new ToolOutcome(true, body) : ToolOutcome.Ok(body);
        return FinalizeToolAuditOnly(runDef.Name, rawArgs, ctx, outcome);
    }

    private ToolOutcome CreateCommandEscalationCard(
        ToolDef def,
        IReadOnlyDictionary<string, JsonElement>? args,
        CallerContext ctx,
        CommandShell shell,
        string command,
        string workingDir,
        int timeoutSec,
        CommandClassification classification,
        string? reason)
    {
        // 锁外调用语义审查（仅传命令原文、语法树摘要、工作目录、截断本地脚本/路径元数据与红线，绝不带大脑对话历史；只能写意见不能放行）
        var reviewerVerdict = SemanticVerdict.NotConfigured;
        if (_svc.Reviewer.IsConfigured)
        {
            var reviewContext = BuildCommandReviewContext(command, workingDir, classification);
            reviewerVerdict = InvokeReviewerBounded(
                new SemanticReviewRequest("command", workingDir, classification.ReviewSummary, reviewContext),
                EffectiveReviewBudget);
        }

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

            var hourAgo = GuardDb.Ts(Now - TimeSpan.FromHours(1));
            var count = Convert.ToInt32(_db.Scalar("SELECT COUNT(*) FROM delete_requests WHERE at > $a", null, ("$a", hourAgo)), CultureInfo.InvariantCulture);
            if (QuotaPolicy.CheckDelete(count, _settings.Limits) == QuotaOutcome.TripDeleteFlood)
            {
                Trip(BreakerDeleteFlood, $"{count + 1} card requests within 1h");
                return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Denied("breaker_tripped", BreakerDeleteFlood));
            }

            _db.Exec("INSERT INTO delete_requests(at) VALUES($a)", null, ("$a", GuardDb.Ts(Now)));

            var categories = classification.Categories.Select(c => c.ToString()).ToArray();
            var scriptsSnap = new List<object>();
            foreach (var s in classification.Scripts)
            {
                if (!s.Exists)
                {
                    continue;
                }

                var sha = !string.IsNullOrWhiteSpace(s.Sha256)
                    ? s.Sha256
                    : TryComputeStreamingSha256(s.Path);
                if (!string.IsNullOrWhiteSpace(sha))
                {
                    scriptsSnap.Add(new { path = s.Path, sha256 = sha });
                }
            }

            var summaryObj = new JsonObject
            {
                ["tool"] = "run_command",
                ["shell"] = shell.ToString().ToLowerInvariant(),
                ["command"] = command,
                ["working_dir"] = workingDir,
                ["categories"] = new JsonArray([.. categories.Select(c => (JsonNode)c)]),
                ["review_summary"] = classification.ReviewSummary,
                ["reviewer_verdict"] = reviewerVerdict.ToString().ToLowerInvariant(),
                ["rules_version"] = classification.RulesVersion,
            };

            var storedArgs = new Dictionary<string, JsonElement>(args ?? new Dictionary<string, JsonElement>(), StringComparer.Ordinal)
            {
                ["working_dir"] = JsonSerializer.SerializeToElement(workingDir),
                ["shell"] = JsonSerializer.SerializeToElement(shell.ToString().ToLowerInvariant()),
                ["timeout_seconds"] = JsonSerializer.SerializeToElement(timeoutSec),
            };

            var payload = JsonSerializer.Serialize(new
            {
                tool = "run_command",
                args = storedArgs,
                targets = Array.Empty<TargetSnap>(),
                scripts = scriptsSnap,
                summary = summaryObj,
                session = ctx.SessionId,
                pid = ctx.Pid,
            });

            var wdZone = _zones.Classify(workingDir);
            var card = new CardRow
            {
                Id = NewId("E"),
                Kind = CardKind.Escalation,
                State = CardState.Pending,
                Action = CardAction.None,
                BatchId = BatchFor(ctx.SessionId),
                OriginalPath = workingDir,
                CurrentPath = workingDir,
                Location = CardLocation.InPlace,
                IsDir = true,
                Reason = reason ?? classification.ReviewSummary,
                Zone = wdZone.Zone,
                Ext = "",
                Fp = new Fingerprint(0, "", 0, 0, ""),
                CreatedAt = Now,
                Note = string.Join(",", categories),
                Origin = "escalation:run_command",
                Payload = payload,
            };

            using (var tx = _db.Begin())
            {
                InsertCardRow(tx, card);
                _audit.Append(tx, "command_card_created", "brain:" + ctx.Pid, new
                {
                    card_id = card.Id,
                    shell = shell.ToString(),
                    working_dir = workingDir,
                    categories,
                    reviewer_verdict = reviewerVerdict.ToString(),
                });
                tx.Commit();
                _audit.FlushAnchor();
            }

            return FinalizeToolUnderGate(def.Name, args, ctx, ToolOutcome.Ok(new JsonObject
            {
                ["status"] = "pending_approval",
                ["kind"] = "escalation",
                ["card_id"] = card.Id,
                ["batch_id"] = card.BatchId,
                ["categories"] = new JsonArray([.. categories.Select(c => (JsonNode)c)]),
                ["review_summary"] = classification.ReviewSummary,
                ["reviewer_verdict"] = reviewerVerdict.ToString().ToLowerInvariant(),
            }));
        }
        finally
        {
            Monitor.Exit(_gate);
        }
    }

    private static string? TryComputeStreamingSha256(string path)
    {
        try
        {
            using var fs = new FileStream(Win32.Long(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            return Convert.ToHexStringLower(SHA256.HashData(fs));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private ToolOutcome? SnapshotOverwriteTargetsUnderGate(IReadOnlyList<string> paths, List<string> snapshotsTaken)
    {
        foreach (var raw in paths)
        {
            var err = _norm.Resolve(raw, true, out var rp);
            if (err != null || rp == null)
            {
                return ToolOutcome.Denied(err ?? "invalid_overwrite_path");
            }

            var zone = _zones.Classify(rp.FullPath);
            if (zone.IsSelf || zone.ContainsSelf)
            {
                return ToolOutcome.Denied(ActionMatrix.SelfDenied);
            }

            if (!rp.Exists || rp.IsDirectory)
            {
                continue;
            }

            using var h = _svc.Fs.OpenVerified(rp.FullPath, rp.Info!.FileId, HandleAccess.ReadShared);
            if (h.Facts.Size > _settings.SnapshotMaxBytes)
            {
                if (zone.Zone != Zone.Z3Free)
                {
                    return ToolOutcome.Denied("snapshot_required", "overwrite target exceeds snapshot limit outside free zone");
                }

                continue;
            }

            ThrowIfEmergencyStopped();
            var snap = NewSnapshotPath(rp.LeafName);
            _svc.Fs.CopyTo(h, snap);
            RecordSnapshot(rp.FullPath, snap, "command_overwrite", h.Facts.Size, zone.Zone);
            snapshotsTaken.Add(snap);
        }

        return null;
    }

    /// <summary>执行已批准的 <c>run_command</c> 关键权限卡片（由 <see cref="ExecuteEscalation"/> 在确认后调用）。</summary>
    private ToolOutcome ExecuteApprovedRunCommand(JsonElement payloadRoot, Dictionary<string, JsonElement> args)
    {
        var mode = TickMode();
        if (mode.Mode != PermissionMode.FullAccess)
        {
            return ToolOutcome.Denied(ActionMatrix.RequiresFullAccess);
        }

        if (_svc.CommandExecutor == null)
        {
            return ToolOutcome.Denied(ActionMatrix.NotImplemented);
        }

        var a = new ToolArgs(args);
        var command = a.Str("command");
        var shell = ParseCommandShell(a.OptStr("shell"));
        var workingDir = a.Str("working_dir");
        var timeoutSec = (int)Math.Clamp(a.OptInt("timeout_seconds") ?? 60, 1, 300);

        var scripts = new List<ScriptRef>();
        if (payloadRoot.TryGetProperty("scripts", out var scriptsEl) && scriptsEl.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in scriptsEl.EnumerateArray())
            {
                var sp = item.TryGetProperty("path", out var pEl) ? pEl.GetString() : null;
                var sha = item.TryGetProperty("sha256", out var hEl) ? hEl.GetString() : null;
                if (!string.IsNullOrWhiteSpace(sp) && !string.IsNullOrWhiteSpace(sha))
                {
                    scripts.Add(new ScriptRef(sp, Exists: true, Size: 0, Sha256: sha, FromInternet: false, ScriptVerdict.Clean));
                }
            }
        }

        var res = ExecuteCommandWithScriptLocks(shell, command, workingDir, timeoutSec, scripts, []);
        if (res.IsError && res.Code == "script_toctou_mismatch")
        {
            throw new EscalationTargetChanged("script_toctou_mismatch");
        }

        return res;
    }

    private ToolOutcome ExecuteCommandWithScriptLocks(
        CommandShell shell,
        string command,
        string workingDir,
        int timeoutSec,
        IReadOnlyList<ScriptRef> scripts,
        IReadOnlyList<string> snapshotsTaken)
    {
        var lockedStreams = new List<FileStream>();
        try
        {
            // 脚本 TOCTOU 防调包：以只读且禁止他人写/删的 FileShare.Read 锁定全部本地脚本并复核 SHA-256
            foreach (var s in scripts)
            {
                if (!s.Exists || string.IsNullOrWhiteSpace(s.Sha256))
                {
                    continue;
                }

                try
                {
                    var fs = new FileStream(Win32.Long(s.Path), FileMode.Open, FileAccess.Read, FileShare.Read);
                    lockedStreams.Add(fs);
                    var actualSha = Convert.ToHexStringLower(SHA256.HashData(fs));
                    if (!string.Equals(actualSha, s.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        lock (_gate)
                        {
                            AuditNow("command_script_toctou_mismatch", "guard", new
                            {
                                script = s.Path,
                                expected_sha256 = s.Sha256,
                                actual_sha256 = actualSha,
                            });
                        }

                        return ToolOutcome.Denied("script_toctou_mismatch", "script content changed between classification and execution");
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    lock (_gate)
                    {
                        AuditNow("command_script_toctou_mismatch", "guard", new { script = s.Path, error = ex.GetType().Name });
                    }

                    return ToolOutcome.Denied("script_toctou_mismatch", "failed to lock script for verification");
                }
            }

            if (IsEmergencyStoppedFast())
            {
                return ToolOutcome.Denied(ModeMachine.Stopped);
            }

            if (_svc.Game.IsUserGaming())
            {
                return ToolOutcome.Denied("user_gaming");
            }

            var execId = Interlocked.Increment(ref _nextCommandExecId);
            using var execCts = new CancellationTokenSource();
            _activeCommandExecutions[execId] = execCts;
            var gamingCancelled = false;

            using var gamePollCts = new CancellationTokenSource();
            var gameMonitor = Task.Run(async () =>
            {
                while (!gamePollCts.IsCancellationRequested && !execCts.IsCancellationRequested)
                {
                    if (IsEmergencyStoppedFast())
                    {
                        try
                        {
                            execCts.Cancel();
                        }
                        catch
                        {
                        }

                        return;
                    }

                    if (_svc.Game.IsUserGaming())
                    {
                        gamingCancelled = true;
                        try
                        {
                            execCts.Cancel();
                        }
                        catch
                        {
                        }

                        return;
                    }

                    try
                    {
                        await Task.Delay(50, gamePollCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                }
            });

            CommandExecutionResult execRes;
            try
            {
                if (IsEmergencyStoppedFast())
                {
                    execCts.Cancel();
                }

                execRes = _svc.CommandExecutor!.Execute(
                    new CommandExecutionRequest(shell, command, workingDir, timeoutSec),
                    execCts.Token);
            }
            finally
            {
                gamePollCts.Cancel();
                try
                {
                    gameMonitor.Wait(TimeSpan.FromSeconds(1));
                }
                catch
                {
                }

                _activeCommandExecutions.TryRemove(execId, out _);
            }

            AuditNow("command_executed", "guard", new
            {
                shell = shell.ToString(),
                working_dir = workingDir,
                exit_code = execRes.ExitCode,
                timed_out = execRes.TimedOut,
                cancelled = execRes.Cancelled,
                popup_killed = execRes.PopupKilled,
                snapshots = snapshotsTaken.Count,
            });

            if (execRes.Cancelled)
            {
                var cancelCode = IsEmergencyStoppedFast()
                    ? ModeMachine.Stopped
                    : gamingCancelled ? "user_gaming" : "command_cancelled";
                return ToolOutcome.Denied(cancelCode, execRes.Error);
            }

            if (execRes.PopupKilled)
            {
                return ToolOutcome.Denied("popup_window_blocked", "command attempted to display a visible desktop window");
            }

            if (execRes.TimedOut)
            {
                return ToolOutcome.Denied("command_timeout", "command exceeded timeout");
            }

            if (!execRes.Ok)
            {
                return ToolOutcome.Denied(execRes.Error ?? "command_failed");
            }

            var body = new JsonObject
            {
                ["exit_code"] = execRes.ExitCode,
                ["stdout"] = execRes.Stdout,
                ["stderr"] = execRes.Stderr,
                ["output_truncated"] = execRes.OutputTruncated,
                ["snapshots_taken"] = snapshotsTaken.Count,
                ["tainted"] = true,
                ["provenance"] = BuildCommandProvenance(shell, workingDir),
            };
            return ToolOutcome.Ok(body);
        }
        finally
        {
            foreach (var fs in lockedStreams)
            {
                fs.Dispose();
            }
        }
    }

    private static JsonObject BuildCommandProvenance(CommandShell shell, string workingDir) => new()
    {
        ["source"] = "external_web",
        ["kind"] = "command_output",
        ["shell"] = shell.ToString().ToLowerInvariant(),
        ["working_dir"] = workingDir,
        ["tainted"] = true,
    };

    private static CommandShell ParseCommandShell(string? raw) =>
        raw?.Trim().ToLowerInvariant() switch
        {
            "cmd" => CommandShell.Cmd,
            "bash" => CommandShell.Bash,
            _ => CommandShell.PowerShell,
        };

    private static string BuildCommandReviewContext(string command, string workingDir, CommandClassification classification)
    {
        var sb = new StringBuilder();
        sb.AppendLine("红线规则：禁止删除用户重要文件、篡改系统/安全配置、远控下载执行、混淆规避、破坏闲思自身或资金支付。");
        sb.AppendLine($"工作目录：{workingDir}");
        sb.AppendLine($"命令原文：{command}");
        if (classification.Scripts.Count > 0)
        {
            sb.AppendLine("涉及本地脚本元数据与截断内容：");
            foreach (var s in classification.Scripts.Take(4))
            {
                sb.AppendLine($"- path={s.Path} exists={s.Exists} size={s.Size} from_internet={s.FromInternet} sha256={s.Sha256 ?? "none"}");
                if (s.Exists)
                {
                    try
                    {
                        using var fs = new FileStream(Win32.Long(s.Path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                        var buf = new byte[Math.Min(MaxScriptReviewSnippetBytes, fs.Length)];
                        var read = fs.Read(buf, 0, buf.Length);
                        sb.AppendLine(Encoding.UTF8.GetString(buf, 0, read));
                    }
                    catch
                    {
                    }
                }
            }
        }

        return sb.ToString();
    }
}
