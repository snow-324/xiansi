using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Guard.Bilibili;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Bilibili;
using Xiansi.Guard.Storage;

namespace Xiansi.Guard.Engine;

public sealed partial class GuardEngine
{
    public const string BiliOriginVideoPublish = "bili:video_publish";
    public const string BiliOriginCoin = "bili:coin";

    private BilibiliCircuitBreaker _biliBreaker = null!;
    private IBilibiliReadOnlyProxy _biliReadProxy = null!;
    private bool _ownsBiliReadProxy;
    private IBilibiliPlatformBrowser _biliPlatformBrowser = null!;
    private IVideoQualityGate _biliQualityGate = null!;
    private IOutboundPrivacyFirewall _outboundPrivacy = null!;
    private readonly ConcurrentDictionary<string, PreparedDraftRecord> _preparedBiliDrafts = new(StringComparer.Ordinal);
    private DateTimeOffset? _lastBiliMutatingActionAt;

    internal BilibiliCircuitBreaker BilibiliBreaker => _biliBreaker;

    private void InitBilibiliComponents()
    {
        _biliBreaker = _svc.BilibiliCircuitBreaker ?? new BilibiliCircuitBreaker(_svc.Clock, _settings.BilibiliCooldownDuration);
        if (_svc.BilibiliReadOnlyProxy != null)
        {
            _biliReadProxy = _svc.BilibiliReadOnlyProxy;
            _ownsBiliReadProxy = false;
        }
        else
        {
            _biliReadProxy = new HttpBilibiliReadOnlyProxy(_biliBreaker, clock: _svc.Clock);
            _ownsBiliReadProxy = true;
        }

        var biliProfileDir = Path.Combine(Path.GetFullPath(_settings.DataDir), "browser_profiles", "bilibili_platform");
        _biliPlatformBrowser = _svc.BilibiliPlatformBrowser
            ?? new ChromiumBilibiliPlatformBrowser(biliProfileDir, _biliBreaker, allowLoopbackForTest: _settings.AllowLoopbackHttpForBrowserTest);

        _biliQualityGate = _svc.VideoQualityGate
            ?? new DefaultVideoQualityGate(new ProcessMediaProbeRunner(), new UnconfiguredVideoFrameVlmChecker());

        _outboundPrivacy = _svc.OutboundPrivacyFirewall
            ?? new OutboundPrivacyFirewall(_svc.Reviewer, _settings.OutboundPrivacySensitiveTerms);
    }

    private void DisposeBilibiliComponents()
    {
        try { _biliPlatformBrowser?.KillActive(); } catch { }
        if (_ownsBiliReadProxy && _biliReadProxy is IDisposable d)
        {
            try { d.Dispose(); } catch { }
        }
    }

    internal ToolOutcome ToolBilibiliStub() => ToolOutcome.Denied(ActionMatrix.NotImplemented);

    private BilibiliApprovalMode ResolveBiliApprovalMode(string method)
    {
        BilibiliApprovalMode? configured = null;
        if (_settings.BilibiliApprovalOverrides != null
            && _settings.BilibiliApprovalOverrides.TryGetValue(method, out var ov))
        {
            configured = ov;
        }

        return BilibiliPolicy.ResolveApprovalMode(method, configured);
    }

    /// <summary>两段式执行 B 站工具：持锁校验模式/急停/熔断/间隔 → 锁外执行隐私复核/网络/浏览器/质检 → 重新持锁落审计或建审批卡。</summary>
    private ToolOutcome CallBilibiliToolTwoPhase(ToolDef def, IReadOnlyDictionary<string, JsonElement>? rawArgs, CallerContext ctx)
    {
        var a = new ToolArgs(rawArgs);
        var spec = BilibiliPolicy.FindAction(def.Name);
        if (spec == null)
        {
            return FinalizeEarlyDenial(def.Name, rawArgs, ctx, ToolOutcome.Denied("unknown_tool"));
        }

        CancellationToken stopToken;
        lock (_gate)
        {
            var mode = TickMode();
            var block = IsEmergencyStoppedFast() ? ModeMachine.Stopped : ModeMachine.BlockReason(mode);
            if (block != null)
            {
                return FinalizeToolUnderGate(def.Name, rawArgs, ctx, ToolOutcome.Denied(block));
            }

            if (def.Name != BilibiliPolicy.MethodStatus)
            {
                var cooldown = _biliBreaker.Check();
                if (cooldown.Blocked)
                {
                    return FinalizeToolUnderGate(
                        def.Name,
                        rawArgs,
                        ctx,
                        ToolOutcome.Denied(cooldown.Code, $"Bilibili risk-control cooldown active ({Math.Ceiling(cooldown.Remaining.TotalSeconds)}s remaining)"));
                }
            }

            if (spec.RequiresHumanInterval)
            {
                var interval = BilibiliPolicy.EvaluateHumanInterval(Now, _lastBiliMutatingActionAt, _settings.BilibiliMinHumanInterval);
                if (!interval.Allowed)
                {
                    return FinalizeToolUnderGate(
                        def.Name,
                        rawArgs,
                        ctx,
                        ToolOutcome.Denied(interval.Code, $"human-like interval throttled ({Math.Ceiling(interval.Remaining.TotalSeconds)}s remaining)"));
                }
            }

            stopToken = EmergencyStopToken;
        }

        // 出站双层隐私防火墙（锁外执行，避免 L2 小模型网络调用占用 _gate）
        if (spec.RequiresL1Privacy)
        {
            var outboundText = BuildBilibiliOutboundText(def.Name, a);
            var privacyResult = _outboundPrivacy.CheckOutbound(def.Name, ExtractBiliTarget(def.Name, a), outboundText, spec.RequiresL2Privacy);
            if (!privacyResult.Allowed)
            {
                var denied = ToolOutcome.Denied(privacyResult.Code, privacyResult.Detail);
                denied.Body["privacy_layer"] = privacyResult.Layer;
                denied.Body["matched_rules"] = new JsonArray([.. privacyResult.MatchedRules.Select(r => (JsonNode)r)]);
                lock (_gate)
                {
                    return FinalizeToolUnderGate(def.Name, rawArgs, ctx, denied);
                }
            }
        }

        ToolOutcome outcome;
        try
        {
            outcome = def.Name switch
            {
                BilibiliPolicy.MethodStatus => ExecuteBiliStatus(stopToken),
                BilibiliPolicy.MethodLoginStart => ExecuteBiliLoginStart(stopToken),
                BilibiliPolicy.MethodVideoGet => ExecuteBiliVideoGet(a, stopToken),
                BilibiliPolicy.MethodFeedList => ExecuteBiliFeedList(a, stopToken),
                BilibiliPolicy.MethodLike => ExecuteBiliLike(a, stopToken),
                BilibiliPolicy.MethodFollow => ExecuteBiliFollow(a, stopToken),
                BilibiliPolicy.MethodCommentPost => ExecuteBiliCommentPost(a, stopToken),
                BilibiliPolicy.MethodDynamicPost => ExecuteBiliDynamicPost(a, stopToken),
                BilibiliPolicy.MethodVideoPrepareDraft => ExecuteBiliPrepareDraft(a, stopToken),
                BilibiliPolicy.MethodVideoPublish => ExecuteBiliVideoPublish(a, ctx, stopToken),
                BilibiliPolicy.MethodCoin => ExecuteBiliCoin(a, ctx),
                _ => ToolOutcome.Denied("unknown_tool"),
            };
        }
        catch (OperationCanceledException)
        {
            outcome = ToolOutcome.Denied(IsEmergencyStoppedFast() ? ModeMachine.Stopped : CancellationCode);
        }
        catch (Exception ex)
        {
            outcome = ToolOutcome.Denied("bili_internal_error", ex.Message);
        }

        lock (_gate)
        {
            if (!outcome.IsError && spec.RequiresHumanInterval)
            {
                _lastBiliMutatingActionAt = Now;
            }

            return FinalizeToolUnderGate(def.Name, rawArgs, ctx, outcome);
        }
    }

    private ToolOutcome ExecuteBiliStatus(CancellationToken ct)
    {
        var login = _biliPlatformBrowser.GetLoginStatusAsync(ct).GetAwaiter().GetResult();
        var breaker = _biliBreaker.GetState();
        var isLoggedIn = login.Ok && login.LoggedIn;
        var body = new JsonObject
        {
            ["enabled"] = true,
            ["logged_in"] = isLoggedIn,
            ["login_state"] = isLoggedIn ? "logged_in" : "logged_out",
            ["login_check_ok"] = login.Ok,
            ["mid"] = login.Mid,
            ["uid"] = login.Mid,
            ["username"] = login.Username,
            ["account_name"] = login.Username,
            ["profile_dir"] = login.ProfileDir,
            ["in_cooldown"] = breaker.InCooldown,
            ["cooldown_active"] = breaker.InCooldown,
            ["cooldown_until"] = breaker.CooldownUntil?.ToString("O"),
            ["cooldown_reason"] = breaker.LastReason,
            ["last_risk_reason"] = breaker.LastReason,
            ["last_risk_api_code"] = breaker.LastApiCode,
            ["prepared_drafts_count"] = _preparedBiliDrafts.Count,
            ["publish_approval_mode"] = ResolveBiliApprovalMode(BilibiliPolicy.MethodVideoPublish).ToString().ToLowerInvariant(),
            ["coin_approval_mode"] = ResolveBiliApprovalMode(BilibiliPolicy.MethodCoin).ToString().ToLowerInvariant(),
        };
        if (!login.Ok && login.ErrorCode != null)
        {
            body["login_error_code"] = login.ErrorCode;
            body["login_error_message"] = login.ErrorMessage;
        }

        return ToolOutcome.Ok(body);
    }

    private ToolOutcome ExecuteBiliLoginStart(CancellationToken ct)
    {
        var res = _biliPlatformBrowser.StartQrLoginAsync(ct).GetAwaiter().GetResult();
        if (!res.Ok)
        {
            return ToolOutcome.Denied(res.ErrorCode ?? "bili_login_start_failed", res.ErrorMessage);
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["ok"] = true,
            ["started"] = true,
            ["login_state"] = "logging_in",
            ["login_url"] = res.QrUrl,
            ["message"] = res.SessionHint,
            ["qr_url"] = res.QrUrl,
            ["qr_screenshot_path"] = res.QrScreenshotPath,
            ["session_hint"] = res.SessionHint,
            ["profile_dir"] = _biliPlatformBrowser.ProfileDir,
        });
    }

    private ToolOutcome ExecuteBiliVideoGet(ToolArgs a, CancellationToken ct)
    {
        var bvid = a.Str("bvid");
        var info = _biliReadProxy.GetVideoAsync(bvid, ct).GetAwaiter().GetResult();
        if (!info.Ok)
        {
            return ToolOutcome.Denied(info.ErrorCode ?? "bili_video_get_failed", info.ErrorMessage);
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["tainted"] = true,
            ["provenance"] = "external_platform:bilibili",
            ["bvid"] = info.Bvid,
            ["aid"] = info.Aid,
            ["title"] = info.Title,
            ["description"] = info.Description,
            ["owner_name"] = info.OwnerName,
            ["owner_mid"] = info.OwnerMid,
            ["duration_seconds"] = info.DurationSeconds,
            ["view_count"] = info.ViewCount,
            ["like_count"] = info.LikeCount,
            ["from_cache"] = info.FromCache,
        });
    }

    private ToolOutcome ExecuteBiliFeedList(ToolArgs a, CancellationToken ct)
    {
        var limit = (int)Math.Clamp(a.OptInt("limit") ?? 20, 1, 50);
        var feed = _biliPlatformBrowser.GetFollowingFeedAsync(limit, ct).GetAwaiter().GetResult();
        if (!feed.Ok)
        {
            return ToolOutcome.Denied(feed.ErrorCode ?? "bili_feed_list_failed", feed.ErrorMessage);
        }

        var arr = new JsonArray();
        foreach (var item in feed.Items)
        {
            arr.Add(new JsonObject
            {
                ["dynamic_id"] = item.DynamicId,
                ["author_mid"] = item.AuthorMid,
                ["author_name"] = item.AuthorName,
                ["text"] = item.Text,
                ["bvid"] = item.Bvid,
                ["published_at"] = item.PublishedAtUtc?.ToString("O"),
            });
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["tainted"] = true,
            ["provenance"] = "external_platform:bilibili",
            ["count"] = feed.Items.Count,
            ["items"] = arr,
        });
    }

    private ToolOutcome ExecuteBiliLike(ToolArgs a, CancellationToken ct)
    {
        var bvid = a.Str("bvid");
        var res = _biliPlatformBrowser.LikeVideoAsync(bvid, ct).GetAwaiter().GetResult();
        return res.Ok
            ? ToolOutcome.Ok(new JsonObject { ["bvid"] = bvid, ["target_id"] = res.TargetId, ["resource_url"] = res.ResourceUrl })
            : ToolOutcome.Denied(res.ErrorCode ?? "bili_like_failed", res.ErrorMessage);
    }

    private ToolOutcome ExecuteBiliFollow(ToolArgs a, CancellationToken ct)
    {
        var mid = a.OptInt("mid")!.Value;
        var res = _biliPlatformBrowser.FollowUserAsync(mid, ct).GetAwaiter().GetResult();
        return res.Ok
            ? ToolOutcome.Ok(new JsonObject { ["mid"] = mid, ["target_id"] = res.TargetId, ["resource_url"] = res.ResourceUrl })
            : ToolOutcome.Denied(res.ErrorCode ?? "bili_follow_failed", res.ErrorMessage);
    }

    private ToolOutcome ExecuteBiliCommentPost(ToolArgs a, CancellationToken ct)
    {
        var bvid = a.Str("bvid");
        var content = a.Str("content");
        var res = _biliPlatformBrowser.PostCommentAsync(bvid, content, ct).GetAwaiter().GetResult();
        return res.Ok
            ? ToolOutcome.Ok(new JsonObject { ["bvid"] = bvid, ["comment_id"] = res.TargetId, ["resource_url"] = res.ResourceUrl })
            : ToolOutcome.Denied(res.ErrorCode ?? "bili_comment_failed", res.ErrorMessage);
    }

    private ToolOutcome ExecuteBiliDynamicPost(ToolArgs a, CancellationToken ct)
    {
        var content = a.Str("content");
        var res = _biliPlatformBrowser.PostDynamicAsync(content, ct).GetAwaiter().GetResult();
        return res.Ok
            ? ToolOutcome.Ok(new JsonObject { ["dynamic_id"] = res.TargetId, ["resource_url"] = res.ResourceUrl })
            : ToolOutcome.Denied(res.ErrorCode ?? "bili_dynamic_failed", res.ErrorMessage);
    }

    private ToolOutcome ExecuteBiliPrepareDraft(ToolArgs a, CancellationToken ct)
    {
        var videoPath = a.Str("video_path");
        var title = a.Str("title");
        var description = a.Str("description");
        var tags = a.Arr("tags");
        var coverPath = a.OptStr("cover_path");
        var sampleCount = (int)Math.Clamp(a.OptInt("sample_frames") ?? 4, BilibiliPolicy.MinSampledFrames, BilibiliPolicy.MaxSampledFrames);

        var workId = NewId("bdraft_");
        var evidenceDir = Path.Combine(Path.GetFullPath(_settings.DataDir), "bili_evidence", workId);
        var frameDir = Path.Combine(evidenceDir, "frames");
        var aiScreenshotPath = Path.Combine(evidenceDir, "ai_disclosure.png");

        // 1. 视频投稿强制前置质检（ffprobe + ffmpeg blackdetect + 3-5 帧抽帧 + VLM 检查）
        var quality = _biliQualityGate.EvaluateAsync(videoPath, title, frameDir, sampleCount, ct).GetAwaiter().GetResult();
        if (!quality.Passed)
        {
            var denied = ToolOutcome.Denied(quality.Code, quality.VlmReason ?? $"video quality gate failed: {string.Join(",", quality.Failures)}");
            denied.Body["quality_failures"] = new JsonArray([.. quality.Failures.Select(f => (JsonNode)f)]);
            denied.Body["duration_seconds"] = quality.DurationSeconds;
            denied.Body["width"] = quality.Width;
            denied.Body["height"] = quality.Height;
            denied.Body["has_audio_track"] = quality.HasAudioTrack;
            denied.Body["black_frame_ratio"] = quality.BlackFrameRatio;
            return denied;
        }

        // 2. 平台浏览器上传草稿 + 强制勾选【创作声明】->【该视频使用人工智能合成技术】+ DOM 强断言 + 截图留证
        var uploadReq = new BilibiliDraftUploadRequest(
            VideoPath: videoPath,
            Title: title,
            Description: description,
            Tags: tags,
            CoverPath: coverPath,
            EvidenceScreenshotPath: aiScreenshotPath,
            RequireAiDisclosure: true);

        var upload = _biliPlatformBrowser.UploadDraftWithAiDisclosureAsync(uploadReq, ct).GetAwaiter().GetResult();
        var aiDecision = BilibiliPolicy.EvaluateAiDisclosure(upload.AiDisclosure);
        if (!aiDecision.Passed)
        {
            var denied = ToolOutcome.Denied(aiDecision.Code, upload.ErrorMessage ?? $"AI disclosure assertion failed: {aiDecision.Code}");
            denied.Body["ai_disclosure_found"] = upload.AiDisclosure.CheckboxFound;
            denied.Body["ai_disclosure_checked"] = upload.AiDisclosure.CheckboxChecked;
            denied.Body["ai_disclosure_screenshot_bytes"] = upload.AiDisclosure.ScreenshotBytes;
            return denied;
        }

        if (!upload.Ok || string.IsNullOrWhiteSpace(upload.DraftId))
        {
            return ToolOutcome.Denied(upload.ErrorCode ?? "bili_draft_upload_failed", upload.ErrorMessage);
        }

        var record = new PreparedDraftRecord(
            DraftId: upload.DraftId,
            VideoPath: videoPath,
            Title: title,
            Description: description,
            Tags: tags,
            CoverPath: coverPath,
            DraftUrl: upload.DraftUrl,
            AiDisclosureScreenshotPath: upload.AiDisclosure.ScreenshotPath ?? aiScreenshotPath,
            AiDisclosureScreenshotBytes: upload.AiDisclosure.ScreenshotBytes,
            SampledFramePaths: quality.SampledFramePaths,
            DurationSeconds: quality.DurationSeconds,
            Width: quality.Width,
            Height: quality.Height,
            BlackFrameRatio: quality.BlackFrameRatio,
            PreparedAtUtc: Now);

        _preparedBiliDrafts[record.DraftId] = record;

        return ToolOutcome.Ok(new JsonObject
        {
            ["draft_id"] = record.DraftId,
            ["draft_url"] = record.DraftUrl,
            ["title"] = record.Title,
            ["description"] = record.Description,
            ["tags"] = new JsonArray([.. record.Tags.Select(t => (JsonNode)t)]),
            ["ai_disclosure_verified"] = true,
            ["ai_disclosure_screenshot"] = record.AiDisclosureScreenshotPath,
            ["sampled_frames"] = new JsonArray([.. record.SampledFramePaths.Select(p => (JsonNode)p)]),
            ["quality_report"] = new JsonObject
            {
                ["passed"] = true,
                ["duration_seconds"] = record.DurationSeconds,
                ["width"] = record.Width,
                ["height"] = record.Height,
                ["has_audio_track"] = true,
                ["black_frame_ratio"] = record.BlackFrameRatio,
                ["sampled_frame_count"] = record.SampledFramePaths.Count,
            },
            ["ready_for_publish"] = true,
        });
    }

    private ToolOutcome ExecuteBiliVideoPublish(ToolArgs a, CallerContext ctx, CancellationToken ct)
    {
        var draftId = a.Str("draft_id");
        if (!_preparedBiliDrafts.TryGetValue(draftId, out var draft))
        {
            return ToolOutcome.Denied("bili_draft_not_prepared", "draft must pass prepare_draft quality gate and AI disclosure assertion before publish");
        }

        // 再次核验草稿标题与简介（防二次绕过）
        var draftText = $"{draft.Title}\n{draft.Description}\n{string.Join(" ", draft.Tags)}";
        var privacy = _outboundPrivacy.CheckOutbound(BilibiliPolicy.MethodVideoPublish, draftId, draftText, requireL2: true);
        if (!privacy.Allowed)
        {
            return ToolOutcome.Denied(privacy.Code, privacy.Detail);
        }

        var approvalMode = ResolveBiliApprovalMode(BilibiliPolicy.MethodVideoPublish);
        if (approvalMode == BilibiliApprovalMode.Auto)
        {
            var res = _biliPlatformBrowser.PublishDraftAsync(draftId, ct).GetAwaiter().GetResult();
            return res.Ok
                ? ToolOutcome.Ok(new JsonObject { ["status"] = "published", ["draft_id"] = draftId, ["bvid"] = res.TargetId, ["resource_url"] = res.ResourceUrl })
                : ToolOutcome.Denied(res.ErrorCode ?? "bili_publish_failed", res.ErrorMessage);
        }

        var preview = new JsonObject
        {
            ["draft_id"] = draft.DraftId,
            ["draft_url"] = draft.DraftUrl,
            ["title"] = draft.Title,
            ["description"] = draft.Description,
            ["tags"] = new JsonArray([.. draft.Tags.Select(t => (JsonNode)t)]),
            ["cover_path"] = draft.CoverPath,
            ["ai_disclosure_verified"] = true,
            ["ai_disclosure_screenshot"] = draft.AiDisclosureScreenshotPath,
            ["sampled_frames"] = new JsonArray([.. draft.SampledFramePaths.Select(p => (JsonNode)p)]),
            ["duration_seconds"] = draft.DurationSeconds,
            ["width"] = draft.Width,
            ["height"] = draft.Height,
            ["black_frame_ratio"] = draft.BlackFrameRatio,
        };

        var payload = new JsonObject
        {
            ["method"] = BilibiliPolicy.MethodVideoPublish,
            ["draft_id"] = draft.DraftId,
            ["preview"] = preview.DeepClone(),
        };

        var reason = a.OptStr("reason") ?? $"公开发布 B 站视频投稿：{draft.Title}";
        string cardId;
        lock (_gate)
        {
            cardId = CreateBilibiliApprovalCard(
                origin: BiliOriginVideoPublish,
                targetUri: $"bili://draft/{draft.DraftId}",
                reason: reason,
                payloadJson: payload.ToJsonString(),
                sessionId: ctx.SessionId);
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["status"] = "pending_approval",
            ["approval_mode"] = approvalMode == BilibiliApprovalMode.AlwaysCard ? "always_card" : "card",
            ["card_id"] = cardId,
            ["draft_id"] = draft.DraftId,
            ["preview"] = preview,
        });
    }

    private ToolOutcome ExecuteBiliCoin(ToolArgs a, CallerContext ctx)
    {
        // bili.coin 永远硬锁 always_card，不可在配置中降级为 auto
        var approvalMode = ResolveBiliApprovalMode(BilibiliPolicy.MethodCoin);
        var bvid = a.Str("bvid");
        var count = (int)(a.OptInt("count") ?? 1);
        var alsoLike = a.OptBool("also_like") ?? false;
        var reason = a.OptStr("reason") ?? $"给 B 站视频 {bvid} 投币 {count} 枚";

        var payload = new JsonObject
        {
            ["method"] = BilibiliPolicy.MethodCoin,
            ["bvid"] = bvid,
            ["count"] = count,
            ["also_like"] = alsoLike,
        };

        string cardId;
        lock (_gate)
        {
            cardId = CreateBilibiliApprovalCard(
                origin: BiliOriginCoin,
                targetUri: $"bili://video/{bvid}",
                reason: reason,
                payloadJson: payload.ToJsonString(),
                sessionId: ctx.SessionId);
        }

        return ToolOutcome.Ok(new JsonObject
        {
            ["status"] = "pending_approval",
            ["approval_mode"] = approvalMode == BilibiliApprovalMode.AlwaysCard ? "always_card" : "card",
            ["card_id"] = cardId,
            ["bvid"] = bvid,
            ["count"] = count,
            ["also_like"] = alsoLike,
        });
    }

    private string CreateBilibiliApprovalCard(string origin, string targetUri, string reason, string payloadJson, string sessionId)
    {
        var now = Now;
        var card = new CardRow
        {
            Id = NewId("C"),
            Kind = CardKind.Escalation,
            State = CardState.Pending,
            Action = CardAction.None,
            BatchId = null,
            OriginalPath = targetUri,
            CurrentPath = targetUri,
            Location = CardLocation.InPlace,
            IsDir = false,
            Reason = reason,
            Zone = Zone.Z0Forbidden,
            Ext = "",
            Fp = new Fingerprint(0, "", 0, now.UtcTicks, ""),
            CreatedAt = now,
            Origin = origin,
            Payload = payloadJson,
        };

        using var tx = _db.Begin();
        InsertCardRow(tx, card);
        _audit.Append(tx, "bili_card_created", "guard", new { card_id = card.Id, origin, target = targetUri, session = sessionId });
        tx.Commit();
        _audit.FlushAnchor();
        return card.Id;
    }

    /// <summary>在 _gate 锁外执行已获主人批准的 B 站审批卡片（bili.video.publish / bili.coin）。</summary>
    private ToolOutcome ApproveBilibiliCardOutsideGate(CardRow initialCard, IReadOnlyDictionary<string, JsonElement>? rawArgs)
    {
        CardRow executing;
        string origin;
        string payloadJson;
        CancellationToken stopToken;

        lock (_gate)
        {
            var card = LoadCard(initialCard.Id);
            if (card == null)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied("card_not_found"));
            }

            var step = CardMachine.Next(card.State, card.Location, card.Action, CardEvent.Confirm, card.IsDir, CardKind.Escalation);
            if (step == null)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied("invalid_state", card.State.ToString()));
            }

            if (IsEmergencyStoppedFast())
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(ModeMachine.Stopped));
            }

            var mode = TickMode();
            if (ModeMachine.BlockReason(mode) is { } block)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(block));
            }

            var cooldown = _biliBreaker.Check();
            if (cooldown.Blocked)
            {
                return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Denied(cooldown.Code, "Bilibili risk-control cooldown active"));
            }

            origin = card.Origin;
            payloadJson = card.Payload ?? "{}";
            stopToken = EmergencyStopToken;
            executing = card with { State = CardState.Executing, Action = step.Action };

            using var tx = _db.Begin();
            UpdateCard(tx, executing);
            Decide(tx, executing, CardEvent.Confirm.ToString(), ShellActor, CardState.Executing.ToString());
            _audit.Append(tx, "bili_card_confirm_start", ShellActor, new { card_id = card.Id, origin });
            tx.Commit();
            _audit.FlushAnchor();
        }

        BilibiliActionResult actionResult;
        try
        {
            using var doc = JsonDocument.Parse(payloadJson);
            var root = doc.RootElement;
            if (origin == BiliOriginVideoPublish)
            {
                var draftId = root.GetProperty("draft_id").GetString()!;
                actionResult = _biliPlatformBrowser.PublishDraftAsync(draftId, stopToken).GetAwaiter().GetResult();
            }
            else
            {
                var bvid = root.GetProperty("bvid").GetString()!;
                var count = root.TryGetProperty("count", out var cEl) ? cEl.GetInt32() : 1;
                var alsoLike = root.TryGetProperty("also_like", out var lEl) && lEl.GetBoolean();
                actionResult = _biliPlatformBrowser.CoinVideoAsync(bvid, count, alsoLike, stopToken).GetAwaiter().GetResult();
            }
        }
        catch (OperationCanceledException)
        {
            actionResult = new BilibiliActionResult(false, ErrorCode: IsEmergencyStoppedFast() ? ModeMachine.Stopped : CancellationCode, ErrorMessage: "cancelled");
        }
        catch (Exception ex)
        {
            actionResult = new BilibiliActionResult(false, ErrorCode: "bili_card_exec_error", ErrorMessage: ex.Message);
        }

        lock (_gate)
        {
            var latest = LoadCard(executing.Id) ?? executing;
            var ev = actionResult.Ok ? CardEvent.Succeeded : CardEvent.Failed;
            var next = CardMachine.Next(latest.State, latest.Location, latest.Action, ev, latest.IsDir, CardKind.Escalation)!;
            var resultObj = new JsonObject
            {
                ["ok"] = actionResult.Ok,
                ["target_id"] = actionResult.TargetId,
                ["resource_url"] = actionResult.ResourceUrl,
                ["error_code"] = actionResult.ErrorCode,
                ["error_message"] = actionResult.ErrorMessage,
            };

            var done = latest with
            {
                State = next.State,
                Action = next.Action,
                Result = actionResult.Ok ? resultObj.ToJsonString() : null,
                LastError = actionResult.Ok ? null : (actionResult.ErrorCode ?? "bili_exec_failed"),
            };

            using var tx = _db.Begin();
            UpdateCard(tx, done);
            _audit.Append(tx, "bili_card_confirm_done", ShellActor, new { card_id = done.Id, origin, ok = actionResult.Ok, state = done.State.ToString(), error = done.LastError });
            tx.Commit();
            _audit.FlushAnchor();

            if (!actionResult.Ok)
            {
                var denied = ToolOutcome.Denied(actionResult.ErrorCode ?? "bili_exec_failed", actionResult.ErrorMessage);
                denied.Body["card_id"] = done.Id;
                denied.Body["status"] = done.State.ToString();
                return FinalizeApprovalAudit("cards.confirm", rawArgs, denied);
            }

            var body = done.ToJson();
            body["status"] = done.State.ToString();
            body["result"] = resultObj;
            return FinalizeApprovalAudit("cards.confirm", rawArgs, ToolOutcome.Ok(body));
        }
    }

    // ------------------------------------------------------------------ Shell 侧管理方法（与 Brain 工具名严格隔离）

    private ToolOutcome ApBiliChannelStatus() => ExecuteBiliStatus(CancellationToken.None);

    private ToolOutcome ApBiliChannelLoginStart() => ExecuteBiliLoginStart(CancellationToken.None);

    private ToolOutcome ApBiliChannelResetCooldown()
    {
        _biliBreaker.Reset();
        AuditNow("bili_cooldown_reset", ShellActor, new { reset = true });
        return ToolOutcome.Ok(new JsonObject { ["in_cooldown"] = false });
    }

    private static string BuildBilibiliOutboundText(string method, ToolArgs a) => method switch
    {
        BilibiliPolicy.MethodCommentPost => a.Str("content"),
        BilibiliPolicy.MethodDynamicPost => a.Str("content"),
        BilibiliPolicy.MethodVideoPrepareDraft => string.Join(
            "\n",
            new[]
            {
                a.Str("title"),
                a.Str("description"),
                string.Join(" ", a.Arr("tags")),
                a.OptStr("subtitles") ?? string.Empty,
            }.Where(s => !string.IsNullOrWhiteSpace(s))),
        BilibiliPolicy.MethodVideoPublish => a.OptStr("reason") ?? string.Empty,
        _ => string.Empty,
    };

    private static string ExtractBiliTarget(string method, ToolArgs a) => method switch
    {
        BilibiliPolicy.MethodCommentPost => a.Str("bvid"),
        BilibiliPolicy.MethodDynamicPost => "dynamic",
        BilibiliPolicy.MethodVideoPrepareDraft => a.Str("video_path"),
        BilibiliPolicy.MethodVideoPublish => a.Str("draft_id"),
        _ => method,
    };
}
