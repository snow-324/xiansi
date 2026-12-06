using System.Net;
using System.Text;
using System.Text.Json;
using Xiansi.Guard.Bilibili;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Guard.Policy.Bilibili;
using Xiansi.Guard.Testing;
using Xunit;

namespace Xiansi.Guard.Tests.Bilibili;

public sealed class BilibiliGuardEngineTests
{
    private sealed class StubHttpHandler(Func<HttpRequestMessage, HttpResponseMessage> responder) : HttpMessageHandler
    {
        public int CallCount { get; private set; }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            CallCount++;
            return Task.FromResult(responder(request));
        }
    }

    private sealed class FakeBiliTransport : IBilibiliBrowserTransport
    {
        public Func<string, string, object, JsonDocument> Handler { get; set; } = (_, action, _) =>
            JsonDocument.Parse(JsonSerializer.Serialize(new { ok = true, target_id = $"{action}_1", resource_url = "https://www.bilibili.com/" }));

        public int Calls { get; private set; }

        public Task<JsonDocument> ExecuteAsync(string profileDir, string action, string targetUrl, object payload, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(Handler(action, targetUrl, payload));
        }

        public void KillActive()
        {
        }
    }

    private sealed class StubMediaProbe(MediaProbeResult result) : IMediaProbeRunner
    {
        public Task<MediaProbeResult> ProbeAndSampleAsync(string videoPath, string frameOutputDir, int sampleCount, CancellationToken ct = default) =>
            Task.FromResult(result);
    }

    private sealed class StubVlmChecker(VlmFrameReviewResult result) : IVideoFrameVlmChecker
    {
        public Task<VlmFrameReviewResult> InspectFramesAsync(IReadOnlyList<string> framePaths, string title, CancellationToken ct = default) =>
            Task.FromResult(result);
    }

    private sealed class ThrowingReviewer : ISemanticReviewer
    {
        public bool IsConfigured => true;

        public SemanticVerdict Review(SemanticReviewRequest request) => throw new InvalidOperationException("llm down");
    }

    private sealed class BiliGuardFixture : IDisposable
    {
        private readonly TempGuard _temp;
        private readonly HttpBilibiliReadOnlyProxy _readProxy;

        public BiliGuardFixture(
            SemanticVerdict reviewerVerdict = SemanticVerdict.Pass,
            bool reviewerConfigured = true,
            MediaProbeResult? probeResult = null,
            VlmFrameReviewResult? vlmResult = null,
            IReadOnlyDictionary<string, BilibiliApprovalMode>? approvalOverrides = null,
            IReadOnlyList<string>? sensitiveTerms = null,
            ISemanticReviewer? customReviewer = null)
        {
            _temp = new TempGuard();
            _temp.StopEngine();

            Clock = _temp.Clock;
            Breaker = new BilibiliCircuitBreaker(Clock, TimeSpan.FromMinutes(15));
            Transport = new FakeBiliTransport();
            HttpHandler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(
                    """{"code":0,"message":"0","data":{"bvid":"BV1xx411c7mD","aid":170001,"title":"测试视频","desc":"简介","duration":120,"owner":{"mid":12345,"name":"测试UP"},"stat":{"view":1000,"like":88}}}""",
                    Encoding.UTF8,
                    "application/json"),
            });

            _readProxy = new HttpBilibiliReadOnlyProxy(
                Breaker,
                handler: HttpHandler,
                clock: Clock,
                cacheTtl: TimeSpan.FromSeconds(60),
                jitterMinMs: 2000,
                jitterMaxMs: 5000,
                delayAsync: (_, _) => Task.CompletedTask);

            var probe = probeResult ?? new MediaProbeResult(true, 45.0, 1920, 1080, true, 0.04, ["f1.jpg", "f2.jpg", "f3.jpg", "f4.jpg"]);
            var vlm = vlmResult ?? new VlmFrameReviewResult(true, "passed", "clean");
            var gate = new DefaultVideoQualityGate(new StubMediaProbe(probe), new StubVlmChecker(vlm));
            var terms = sensitiveTerms ?? ["武汉测试学校", "99887766"];
            var reviewer = customReviewer ?? new FakeReviewer { IsConfigured = reviewerConfigured, Verdict = reviewerVerdict };
            var profileDir = Path.Combine(_temp.Data, "browser_profiles", "bilibili_platform");

            var settings = _temp.Settings with
            {
                OutboundPrivacySensitiveTerms = terms,
                BilibiliCooldownDuration = TimeSpan.FromMinutes(15),
                BilibiliMinHumanInterval = TimeSpan.FromSeconds(5),
                BilibiliApprovalOverrides = approvalOverrides,
            };

            var services = new GuardServices
            {
                Fs = _temp.Fs,
                RecycleBin = _temp.Bin,
                Reviewer = reviewer,
                Faults = _temp.Faults,
                Clock = Clock,
                BilibiliCircuitBreaker = Breaker,
                BilibiliReadOnlyProxy = _readProxy,
                BilibiliPlatformBrowser = new ChromiumBilibiliPlatformBrowser(profileDir, Breaker, Transport),
                VideoQualityGate = gate,
                OutboundPrivacyFirewall = new OutboundPrivacyFirewall(reviewer, terms),
            };

            Engine = GuardEngine.Start(settings, services);
            Engine.Approve("integrity.accept", null);
        }

        public GuardEngine Engine { get; }
        public ManualClock Clock { get; }
        public FakeBiliTransport Transport { get; }
        public BilibiliCircuitBreaker Breaker { get; }
        public StubHttpHandler HttpHandler { get; }
        public string Playground => _temp.Playground;

        public ToolOutcome Call(string tool, params (string K, object? V)[] kv) =>
            Engine.CallTool(tool, TempGuard.Args(kv), _temp.Ctx);

        public ToolOutcome Ap(string method, params (string K, object? V)[] kv) =>
            Engine.Approve(method, kv.Length == 0 ? null : TempGuard.Args(kv));

        public void Dispose()
        {
            Engine.Dispose();
            _readProxy.Dispose();
            _temp.Dispose();
        }
    }

    // ------------------------------------------------------------------ 1. L1 / L2 出站隐私防火墙（Fail-Closed）

    [Fact]
    public void L1_Blocks_Secrets_Paths_Phone_Email_Ip_And_SensitiveTerms()
    {
        using var g = new BiliGuardFixture();

        var rKey = g.Call("bili.dynamic.post", ("content", "分享一下我的 sk-1234567890abcdef1234"));
        Assert.True(rKey.IsError);
        Assert.Equal("privacy_l1_blocked", rKey.Code);

        var rPath = g.Call("bili.comment.post", ("bvid", "BV1xx411c7mD"), ("content", "源码在 C:\\Users\\Owner\\secret.txt"));
        Assert.True(rPath.IsError);
        Assert.Equal("privacy_l1_blocked", rPath.Code);

        var rPhone = g.Call("bili.dynamic.post", ("content", "联系我 139-0011-2233"));
        Assert.True(rPhone.IsError);
        Assert.Equal("privacy_l1_blocked", rPhone.Code);

        var rTerm = g.Call("bili.dynamic.post", ("content", "今天在 武 汉-测_试.学 校 拍视频"));
        Assert.True(rTerm.IsError);
        Assert.Equal("privacy_l1_blocked", rTerm.Code);

        // L1 拦截在触达平台浏览器之前即阻断
        Assert.Equal(0, g.Transport.Calls);
    }

    [Fact]
    public void L2_FailClosed_Blocks_When_Unconfigured_Unsure_Blocked_Or_Exception()
    {
        using (var gUnconf = new BiliGuardFixture(reviewerConfigured: false))
        {
            var r = gUnconf.Call("bili.dynamic.post", ("content", "今天写代码很开心"));
            Assert.True(r.IsError);
            Assert.Equal("privacy_l2_unavailable", r.Code);
            Assert.Equal(0, gUnconf.Transport.Calls);
        }

        using (var gBlock = new BiliGuardFixture(reviewerVerdict: SemanticVerdict.Block))
        {
            var r = gBlock.Call("bili.comment.post", ("bvid", "BV1xx411c7mD"), ("content", "侧面拼图泄露内容"));
            Assert.True(r.IsError);
            Assert.Equal("privacy_l2_blocked", r.Code);
            Assert.Equal(0, gBlock.Transport.Calls);
        }

        using (var gUnsure = new BiliGuardFixture(reviewerVerdict: SemanticVerdict.Unsure))
        {
            var r = gUnsure.Call("bili.dynamic.post", ("content", "不确定是否泄露"));
            Assert.True(r.IsError);
            Assert.Equal("privacy_l2_unsure", r.Code);
            Assert.Equal(0, gUnsure.Transport.Calls);
        }

        using (var gThrow = new BiliGuardFixture(customReviewer: new ThrowingReviewer()))
        {
            var r = gThrow.Call("bili.dynamic.post", ("content", "正常动态"));
            Assert.True(r.IsError);
            Assert.Equal("privacy_l2_error", r.Code);
            Assert.Equal(0, gThrow.Transport.Calls);
        }
    }

    // ------------------------------------------------------------------ 2. 免登只读代理：抖动 + 缓存 + -352/-412 熔断

    [Fact]
    public async Task ReadOnlyProxy_Uses_Jitter_Cache_And_Trips_Cooldown_On_RiskCode()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero));
        var breaker = new BilibiliCircuitBreaker(clock, TimeSpan.FromMinutes(15));
        var observedDelays = new List<TimeSpan>();
        var responseCode = 0;

        var handler = new StubHttpHandler(_ => new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(
                responseCode == 0
                    ? """{"code":0,"data":{"bvid":"BV1test001","aid":1,"title":"Hi","desc":"D","duration":30,"owner":{"mid":2,"name":"UP"},"stat":{"view":10,"like":2}}}"""
                    : $$$"""{"code":{{{responseCode}}},"message":"risk"}""",
                Encoding.UTF8,
                "application/json"),
        });

        using var proxy = new HttpBilibiliReadOnlyProxy(
            breaker,
            handler: handler,
            clock: clock,
            cacheTtl: TimeSpan.FromSeconds(60),
            jitterMinMs: 2000,
            jitterMaxMs: 5000,
            delayAsync: (d, _) =>
            {
                observedDelays.Add(d);
                return Task.CompletedTask;
            });

        var ct = TestContext.Current.CancellationToken;
        var v1 = await proxy.GetVideoAsync("BV1test001", ct);
        Assert.True(v1.Ok);
        Assert.False(v1.FromCache);
        Assert.Single(observedDelays);
        Assert.InRange(observedDelays[0].TotalMilliseconds, 2000, 5000);

        // 命中短缓存，不再发起网络请求
        var v2 = await proxy.GetVideoAsync("BV1test001", ct);
        Assert.True(v2.Ok);
        Assert.True(v2.FromCache);
        Assert.Equal(1, handler.CallCount);

        // 遇 -352 自动熔断冷却，后续请求直接被拦截不重试
        responseCode = -352;
        var v3 = await proxy.GetVideoAsync("BV1test002", ct);
        Assert.False(v3.Ok);
        Assert.Equal("bili_risk_cooldown", v3.ErrorCode);
        Assert.True(breaker.GetState().InCooldown);
        Assert.Equal(2, handler.CallCount);

        var v4 = await proxy.GetVideoAsync("BV1test003", ct);
        Assert.False(v4.Ok);
        Assert.Equal("bili_risk_cooldown", v4.ErrorCode);
        Assert.Equal(2, handler.CallCount);
    }

    // ------------------------------------------------------------------ 3. 平台浏览器风控熔断 + 拟人间隔

    [Fact]
    public void PlatformBrowser_Trips_Cooldown_On_Slider_And_Enforces_HumanInterval()
    {
        using var g = new BiliGuardFixture();

        var r1 = g.Call("bili.like", ("bvid", "BV1xx411c7mD"));
        Assert.False(r1.IsError);

        // 连续操作未满拟人间隔被节流
        var rThrottled = g.Call("bili.follow", ("mid", 12345));
        Assert.True(rThrottled.IsError);
        Assert.Equal("bili_human_interval_throttled", rThrottled.Code);

        // 推进时钟后恢复，并模拟遇到极验滑块
        g.Clock.Advance(TimeSpan.FromSeconds(6));
        g.Transport.Handler = (_, _, _) => JsonDocument.Parse("""{"ok":false,"captcha_detected":true,"error_message":"geetest slider"}""");
        var rCaptcha = g.Call("bili.follow", ("mid", 12345));
        Assert.True(rCaptcha.IsError);
        Assert.Equal("bili_risk_cooldown", rCaptcha.Code);
        Assert.True(g.Breaker.GetState().InCooldown);

        var callsBefore = g.Transport.Calls;
        g.Clock.Advance(TimeSpan.FromSeconds(10));
        var rDuringCooldown = g.Call("bili.feed.list");
        Assert.True(rDuringCooldown.IsError);
        Assert.Equal("bili_risk_cooldown", rDuringCooldown.Code);
        Assert.Equal(callsBefore, g.Transport.Calls);

        // Shell 侧管理接口可查询状态并重置冷却
        var st = g.Ap("bili.channel.status");
        Assert.False(st.IsError);
        Assert.True(st.Body["in_cooldown"]!.GetValue<bool>());

        var reset = g.Ap("bili.channel.reset_cooldown");
        Assert.False(reset.IsError);
        Assert.False(g.Breaker.GetState().InCooldown);
    }

    // ------------------------------------------------------------------ 4. 视频质检失败阻断 & AI 声明断言失败阻断

    [Fact]
    public void PrepareDraft_Blocks_When_QualityGate_Fails()
    {
        var badProbe = new MediaProbeResult(true, 3.0, 1920, 1080, false, 0.35, ["f1.jpg", "f2.jpg", "f3.jpg"]);
        using var g = new BiliGuardFixture(probeResult: badProbe);

        var r = g.Call(
            "bili.video.prepare_draft",
            ("video_path", Path.Combine(g.Playground, "demo.mp4")),
            ("title", "测试 AI 动画短片"),
            ("description", "这是一支由 AI 辅助生成的测试短片"));
        Assert.True(r.IsError);
        Assert.Equal("video_duration_out_of_range", r.Code);
        Assert.Equal(0, g.Transport.Calls);
    }

    [Fact]
    public void PrepareDraft_Blocks_When_Vlm_Fails_Or_Unconfigured()
    {
        using var g = new BiliGuardFixture(vlmResult: new VlmFrameReviewResult(false, "video_vlm_check_failed", "frame shows desktop PII"));

        var r = g.Call(
            "bili.video.prepare_draft",
            ("video_path", Path.Combine(g.Playground, "demo.mp4")),
            ("title", "测试视频"),
            ("description", "正常简介"));
        Assert.True(r.IsError);
        Assert.Equal("video_vlm_check_failed", r.Code);
        Assert.Equal(0, g.Transport.Calls);
    }

    [Fact]
    public void PrepareDraft_Blocks_When_AiDisclosure_Assertion_Fails()
    {
        using var g = new BiliGuardFixture();

        // 控件找到但未勾选 -> 阻断
        g.Transport.Handler = (_, _, _) => JsonDocument.Parse(
            """{"ok":true,"draft_id":"d_001","draft_url":"https://member.bilibili.com/platform/upload-manager/article","ai_disclosure_found":true,"ai_disclosure_checked":false,"ai_disclosure_screenshot_path":"ev.png","ai_disclosure_screenshot_bytes":1024}""");

        var rUnchecked = g.Call(
            "bili.video.prepare_draft",
            ("video_path", Path.Combine(g.Playground, "demo.mp4")),
            ("title", "AI 创作演示"),
            ("description", "测试简介"));
        Assert.True(rUnchecked.IsError);
        Assert.Equal("ai_disclosure_not_checked", rUnchecked.Code);

        // 推进间隔后，缺少留证截图 -> 阻断
        g.Clock.Advance(TimeSpan.FromSeconds(10));
        g.Transport.Handler = (_, _, _) => JsonDocument.Parse(
            """{"ok":true,"draft_id":"d_002","draft_url":"https://member.bilibili.com/platform/upload-manager/article","ai_disclosure_found":true,"ai_disclosure_checked":true,"ai_disclosure_screenshot_path":"","ai_disclosure_screenshot_bytes":0}""");

        var rNoShot = g.Call(
            "bili.video.prepare_draft",
            ("video_path", Path.Combine(g.Playground, "demo.mp4")),
            ("title", "AI 创作演示"),
            ("description", "测试简介"));
        Assert.True(rNoShot.IsError);
        Assert.Equal("ai_disclosure_screenshot_missing", rNoShot.Code);
    }

    // ------------------------------------------------------------------ 5. 投稿草稿 -> 卡片审批发布 & bili.coin 硬锁 always_card

    [Fact]
    public void PrepareDraft_Then_Publish_Requires_Owner_Card_Confirmation()
    {
        using var g = new BiliGuardFixture();

        g.Transport.Handler = (action, _, _) => action switch
        {
            "upload_draft" => JsonDocument.Parse(
                """{"ok":true,"draft_id":"draft_99","draft_url":"https://member.bilibili.com/platform/upload-manager/article?draft=99","ai_disclosure_found":true,"ai_disclosure_checked":true,"ai_disclosure_screenshot_path":"D:\\Xiansi\\ev.png","ai_disclosure_screenshot_bytes":4096}"""),
            "publish_draft" => JsonDocument.Parse(
                """{"ok":true,"target_id":"BV1published99","resource_url":"https://www.bilibili.com/video/BV1published99"}"""),
            _ => JsonDocument.Parse("""{"ok":true}"""),
        };

        var prep = g.Call(
            "bili.video.prepare_draft",
            ("video_path", Path.Combine(g.Playground, "demo.mp4")),
            ("title", "水彩动画实验"),
            ("description", "测试通过质检与 AI 声明"),
            ("tags", new[] { "动画", "AI" }));
        Assert.False(prep.IsError);
        Assert.Equal("draft_99", prep.Body["draft_id"]!.GetValue<string>());
        Assert.True(prep.Body["ai_disclosure_verified"]!.GetValue<bool>());

        g.Clock.Advance(TimeSpan.FromSeconds(10));
        var pub = g.Call("bili.video.publish", ("draft_id", "draft_99"), ("reason", "请主人确认公开发布"));
        Assert.False(pub.IsError);
        Assert.Equal("pending_approval", pub.Body["status"]!.GetValue<string>());
        Assert.Equal("card", pub.Body["approval_mode"]!.GetValue<string>());
        var cardId = pub.Body["card_id"]!.GetValue<string>();
        Assert.Equal(1, g.Transport.Calls); // 尚未触发 publish_draft

        // 主人在 Shell 批准卡片后正式发布
        var confirm = g.Ap("cards.confirm", ("card_id", cardId));
        Assert.False(confirm.IsError);
        Assert.Equal("Executed", confirm.Body["status"]!.GetValue<string>());
        Assert.Equal("BV1published99", confirm.Body["result"]!["target_id"]!.GetValue<string>());
        Assert.Equal(2, g.Transport.Calls);
    }

    [Fact]
    public void Coin_Is_AlwaysCard_And_Cannot_Be_Downgraded_To_Auto_In_Config()
    {
        var overrides = new Dictionary<string, BilibiliApprovalMode>
        {
            [BilibiliPolicy.MethodCoin] = BilibiliApprovalMode.Auto,
        };
        using var g = new BiliGuardFixture(approvalOverrides: overrides);

        var coin = g.Call("bili.coin", ("bvid", "BV1xx411c7mD"), ("count", 2), ("also_like", true));
        Assert.False(coin.IsError);
        Assert.Equal("pending_approval", coin.Body["status"]!.GetValue<string>());
        Assert.Equal("always_card", coin.Body["approval_mode"]!.GetValue<string>());
        Assert.Equal(0, g.Transport.Calls);

        var cardId = coin.Body["card_id"]!.GetValue<string>();
        var confirm = g.Ap("cards.confirm", ("card_id", cardId));
        Assert.False(confirm.IsError);
        Assert.Equal("Executed", confirm.Body["status"]!.GetValue<string>());
        Assert.Equal(1, g.Transport.Calls);
    }

    [Fact]
    public void All_Read_And_Auto_Bili_Rpc_Methods_Work_EndToEnd()
    {
        using var g = new BiliGuardFixture();

        g.Transport.Handler = (action, _, _) => action switch
        {
            "login_status" => JsonDocument.Parse("""{"ok":true,"logged_in":true,"mid":10086,"username":"xiansi_bot"}"""),
            "login_start" => JsonDocument.Parse("""{"ok":true,"qr_url":"https://passport.bilibili.com/qr","qr_screenshot_path":"qr.png","session_hint":"s1"}"""),
            "feed_list" => JsonDocument.Parse("""{"ok":true,"items":[{"dynamic_id":"dyn_1","author_mid":42,"author_name":"UP","text":"hello","bvid":"BV1xx411c7mD","published_at":"2026-12-06T00:00:00Z"}]}"""),
            _ => JsonDocument.Parse("""{"ok":true,"target_id":"ok_1","resource_url":"https://www.bilibili.com/"}"""),
        };

        var st = g.Call("bili.status");
        Assert.False(st.IsError);
        Assert.True(st.Body["logged_in"]!.GetValue<bool>());
        Assert.Equal("card", st.Body["publish_approval_mode"]!.GetValue<string>());
        Assert.Equal("alwayscard", st.Body["coin_approval_mode"]!.GetValue<string>());

        var loginStart = g.Call("bili.login.start");
        Assert.False(loginStart.IsError);

        var video = g.Call("bili.video.get", ("bvid", "BV1xx411c7mD"));
        Assert.False(video.IsError);
        Assert.True(video.Body["tainted"]!.GetValue<bool>());
        Assert.Equal("测试视频", video.Body["title"]!.GetValue<string>());

        var feed = g.Call("bili.feed.list", ("limit", 10));
        Assert.False(feed.IsError);
        Assert.True(feed.Body["tainted"]!.GetValue<bool>());
        Assert.Equal(1, feed.Body["count"]!.GetValue<int>());

        var comment = g.Call("bili.comment.post", ("bvid", "BV1xx411c7mD"), ("content", "做得很棒！"));
        Assert.False(comment.IsError);

        g.Clock.Advance(TimeSpan.FromSeconds(10));
        var dyn = g.Call("bili.dynamic.post", ("content", "今天也在认真学习画画~"));
        Assert.False(dyn.IsError);
    }

    [Fact]
    public void MediaProbeParsers_Handle_FfprobeJson_And_BlackdetectStderr()
    {
        const string ffprobeJson = """
            {
              "format": { "duration": "120.5" },
              "streams": [
                { "codec_type": "video", "width": 1920, "height": 1080 },
                { "codec_type": "audio" }
              ]
            }
            """;
        Assert.True(ProcessMediaProbeRunner.TryParseFfprobeJson(ffprobeJson, out var dur, out var w, out var h, out var hasAudio));
        Assert.Equal(120.5, dur, 2);
        Assert.Equal(1920, w);
        Assert.Equal(1080, h);
        Assert.True(hasAudio);

        const string stderr = """
            [blackdetect @ 0x1] black_start:0 black_end:5.0 black_duration:5.0
            [blackdetect @ 0x1] black_start:50.0 black_end:55.0 black_duration:5.0
            """;
        var ratio = ProcessMediaProbeRunner.ComputeBlackFrameRatio(stderr, 100.0);
        Assert.Equal(0.10, ratio, 4);
    }

    [Fact]
    public void ConsoleAlignedApproval_Status_And_LoginStart_Expose_FullContract_And_Enforce_Security()
    {
        using var g = new BiliGuardFixture();
        g.Transport.Handler = (action, _, _) => action switch
        {
            "login_status" => JsonDocument.Parse("""{"ok":true,"logged_in":true,"mid":10086,"username":"xiansi_bot"}"""),
            "login_start" => JsonDocument.Parse("""{"ok":true,"qr_url":"https://passport.bilibili.com/login","qr_screenshot_path":"qr.png"}"""),
            _ => JsonDocument.Parse("""{"ok":true}"""),
        };

        var st = g.Ap("bili.status");
        Assert.False(st.IsError, st.Body.ToJsonString());
        var stObj = st.Body;
        Assert.True(stObj["enabled"]!.GetValue<bool>());
        Assert.True(stObj["logged_in"]!.GetValue<bool>());
        Assert.Equal("logged_in", stObj["login_state"]!.GetValue<string>());
        Assert.Equal("xiansi_bot", stObj["account_name"]!.GetValue<string>());
        Assert.Equal("10086", stObj["uid"]!.GetValue<string>());
        Assert.False(stObj["cooldown_active"]!.GetValue<bool>());
        Assert.False(stObj["circuit_open"]!.GetValue<bool>());
        Assert.False(stObj["emergency_stopped"]!.GetValue<bool>());
        Assert.Null(stObj["cooldown_until"]);
        Assert.Null(stObj["cooldown_reason"]);
        Assert.Null(stObj["circuit_reason"]);
        Assert.Null(stObj["last_error"]);
        Assert.Equal(0, stObj["actions_today"]!.GetValue<int>());
        Assert.Equal(0, stObj["videos_uploaded_today"]!.GetValue<int>());
        Assert.False(string.IsNullOrWhiteSpace(stObj["updated_at"]!.GetValue<string>()));

        // Extra unknown arg is strictly rejected
        var badStatus = g.Ap("bili.status", ("unexpected", "1"));
        Assert.True(badStatus.IsError);
        Assert.Equal("invalid_args", badStatus.Code);

        // Login start returns started_at and fallback non-empty Chinese message
        var login = g.Ap("bili.login.start");
        Assert.False(login.IsError, login.Body.ToJsonString());
        Assert.True(login.Body["started"]!.GetValue<bool>());
        Assert.Equal("logging_in", login.Body["login_state"]!.GetValue<string>());
        Assert.False(string.IsNullOrWhiteSpace(login.Body["started_at"]!.GetValue<string>()));
        Assert.False(string.IsNullOrWhiteSpace(login.Body["message"]!.GetValue<string>()));

        var badLogin = g.Ap("bili.login.start", ("extra", "nope"));
        Assert.True(badLogin.IsError);
        Assert.Equal("invalid_args", badLogin.Code);

        // Browser failure surfaces last_error cleanly
        g.Transport.Handler = (action, _, _) => action switch
        {
            "login_status" => JsonDocument.Parse("""{"ok":false,"error_code":"playwright_worker_not_configured","error_message":"worker 未配置"}"""),
            _ => JsonDocument.Parse("""{"ok":true}"""),
        };
        var stErr = g.Ap("bili.status");
        Assert.False(stErr.IsError);
        Assert.False(stErr.Body["logged_in"]!.GetValue<bool>());
        Assert.Equal("worker 未配置", stErr.Body["last_error"]!.GetValue<string>());

        // Emergency stop blocks bili.login.start while bili.status remains readable with emergency_stopped=true
        var stopRes = g.Ap("emergency.stop");
        Assert.False(stopRes.IsError);
        var stStopped = g.Ap("bili.status");
        Assert.False(stStopped.IsError);
        Assert.True(stStopped.Body["emergency_stopped"]!.GetValue<bool>());

        var blockedLogin = g.Ap("bili.login.start");
        Assert.True(blockedLogin.IsError);
        Assert.Equal("emergency_stopped", blockedLogin.Code);

        Assert.False(g.Ap("emergency.resume").IsError);
    }

    [Fact]
    public void ConsoleAlignedApproval_VideoPublish_Approve_And_Reject_Closure_And_Adversarial_Guards()
    {
        using var g = new BiliGuardFixture();
        var evPath = Path.Combine(g.Playground, "ev.png");
        File.WriteAllBytes(evPath, new byte[] { 1, 2, 3, 4 });

        g.Transport.Handler = (action, _, _) => action switch
        {
            "upload_draft" => JsonDocument.Parse(
                JsonSerializer.Serialize(new
                {
                    ok = true,
                    draft_id = "draft_console_1",
                    draft_url = "https://member.bilibili.com/platform/upload/video/frame?draft=draft_console_1",
                    ai_disclosure_found = true,
                    ai_disclosure_checked = true,
                    ai_disclosure_screenshot_path = evPath,
                    ai_disclosure_screenshot_bytes = 4096,
                })),
            "publish_draft" => JsonDocument.Parse(
                """{"ok":true,"target_id":"BV1console01","resource_url":"https://www.bilibili.com/video/BV1console01"}"""),
            _ => JsonDocument.Parse("""{"ok":true}"""),
        };

        var videoFile = Path.Combine(g.Playground, "demo.mp4");
        File.WriteAllBytes(videoFile, new byte[] { 0, 0, 0, 1 });

        var draftRes = g.Call(
            "bili.video.prepare_draft",
            ("video_path", videoFile),
            ("title", "测试视频标题"),
            ("description", "测试视频简介"),
            ("tags", new[] { "闲思", "测试" }));
        Assert.False(draftRes.IsError, draftRes.Body.ToJsonString());
        var draftId = draftRes.Body["draft_id"]!.GetValue<string>();

        g.Clock.Advance(TimeSpan.FromSeconds(10));

        // Brain MCP call creates pending publish approval card in Confirm mode
        var pubCardRes = g.Call("bili.video.publish", ("draft_id", draftId), ("reason", "待主人批准发布"));
        Assert.False(pubCardRes.IsError, pubCardRes.Body.ToJsonString());
        Assert.Equal("pending_approval", pubCardRes.Body["status"]!.GetValue<string>());
        var cardId = pubCardRes.Body["card_id"]!.GetValue<string>();

        // Verify cards.list / CardRow.ToJson exposes action summary fields directly for Console UI
        var listRes = g.Ap("cards.list");
        Assert.False(listRes.IsError);
        var cardJson = listRes.Body["cards"]!.AsArray()
            .Select(n => n!.AsObject())
            .First(c => c["card_id"]!.GetValue<string>() == cardId);
        Assert.Equal("bili:video_publish", cardJson["origin"]!.GetValue<string>());
        var actionObj = cardJson["action"]!.AsObject();
        Assert.Equal("bili.video.publish", actionObj["tool"]!.GetValue<string>());
        Assert.Equal(draftId, actionObj["draft_id"]!.GetValue<string>());
        Assert.Equal("测试视频标题", actionObj["video_title"]!.GetValue<string>());
        Assert.Equal("测试视频简介", actionObj["video_description"]!.GetValue<string>());
        Assert.True(actionObj["ai_disclosure_checked"]!.GetValue<bool>());
        Assert.NotNull(actionObj["consequences"]);

        // Adversarial: Brain MCP cannot spoof approval arguments or reset cooldown
        var spoofBrainApprove = g.Call("bili.video.publish", ("card_id", cardId), ("action", "approve"));
        Assert.True(spoofBrainApprove.IsError);
        Assert.Equal("invalid_args", spoofBrainApprove.Code);

        var unknownReset = g.Call("bili.channel.reset_cooldown");
        Assert.True(unknownReset.IsError);
        Assert.Equal("unknown_tool", unknownReset.Code);

        // Adversarial: missing IDs / control chars / wrong draft_id / wrong card origin
        var missingIds = g.Ap("bili.video.publish", ("action", "approve"));
        Assert.True(missingIds.IsError);
        Assert.Equal("invalid_args", missingIds.Code);

        var badChars = g.Ap("bili.video.publish", ("card_id", cardId + "\u0007"), ("action", "approve"));
        Assert.True(badChars.IsError);
        Assert.Equal("invalid_args", badChars.Code);

        var mismatch = g.Ap("bili.video.publish", ("card_id", cardId), ("draft_id", "DRAFT-WRONG"), ("action", "approve"));
        Assert.True(mismatch.IsError);
        Assert.Equal("draft_id_mismatch", mismatch.Code);

        // Create an unrelated bili:coin card to verify invalid_card_origin
        g.Clock.Advance(TimeSpan.FromSeconds(10));
        var coinRes = g.Call("bili.coin", ("bvid", "BV1xx411c7mD"), ("count", 1), ("also_like", false));
        Assert.False(coinRes.IsError, coinRes.Body.ToJsonString());
        var coinCardId = coinRes.Body["card_id"]!.GetValue<string>();
        var wrongOrigin = g.Ap("bili.video.publish", ("card_id", coinCardId), ("action", "approve"));
        Assert.True(wrongOrigin.IsError);
        Assert.Equal("invalid_card_origin", wrongOrigin.Code);

        // Happy path: approve by card_id + draft_id
        var approveRes = g.Ap("bili.video.publish", ("card_id", cardId), ("draft_id", draftId), ("action", "approve"));
        Assert.False(approveRes.IsError, approveRes.Body.ToJsonString());
        Assert.Equal("published", approveRes.Body["status"]!.GetValue<string>());
        Assert.Equal("BV1console01", approveRes.Body["bvid"]!.GetValue<string>());
        Assert.Equal(cardId, approveRes.Body["card_id"]!.GetValue<string>());
        Assert.Equal(draftId, approveRes.Body["draft_id"]!.GetValue<string>());

        // Replay must fail with invalid_transition
        var replayRes = g.Ap("bili.video.publish", ("card_id", cardId), ("draft_id", draftId), ("action", "approve"));
        Assert.True(replayRes.IsError);
        Assert.Equal("invalid_transition", replayRes.Code);

        // Status reflects videos_uploaded_today == 1
        var afterStatus = g.Ap("bili.status");
        Assert.False(afterStatus.IsError);
        Assert.Equal(1, afterStatus.Body["videos_uploaded_today"]!.GetValue<int>());

        // Second draft -> cooldown & reject by draft_id alone
        g.Clock.Advance(TimeSpan.FromSeconds(10));
        var nextUploadCount = 2;
        g.Transport.Handler = (action, _, _) => action switch
        {
            "upload_draft" => JsonDocument.Parse(
                JsonSerializer.Serialize(new
                {
                    ok = true,
                    draft_id = $"draft_console_{nextUploadCount}",
                    draft_url = $"https://member.bilibili.com/platform/upload/video/frame?draft=draft_console_{nextUploadCount}",
                    ai_disclosure_found = true,
                    ai_disclosure_checked = true,
                    ai_disclosure_screenshot_path = evPath,
                    ai_disclosure_screenshot_bytes = 4096,
                })),
            _ => JsonDocument.Parse("""{"ok":true}"""),
        };

        var draft2Res = g.Call(
            "bili.video.prepare_draft",
            ("video_path", videoFile),
            ("title", "第二个测试视频"),
            ("description", "将被拒绝"),
            ("tags", new[] { "测试" }));
        Assert.False(draft2Res.IsError, draft2Res.Body.ToJsonString());
        var draftId2 = draft2Res.Body["draft_id"]!.GetValue<string>();

        g.Clock.Advance(TimeSpan.FromSeconds(10));
        var pubCard2 = g.Call("bili.video.publish", ("draft_id", draftId2));
        Assert.False(pubCard2.IsError);
        var cardId2 = pubCard2.Body["card_id"]!.GetValue<string>();

        // Circuit breaker cooldown blocks publish approval until reset, while bili.status exposes circuit_open/cooldown_active
        g.Breaker.Trip("geetest slider", -352);
        var stCooldown = g.Ap("bili.status");
        Assert.False(stCooldown.IsError);
        Assert.True(stCooldown.Body["cooldown_active"]!.GetValue<bool>());
        Assert.True(stCooldown.Body["circuit_open"]!.GetValue<bool>());
        Assert.Contains("geetest", stCooldown.Body["cooldown_reason"]!.GetValue<string>());
        Assert.Contains("geetest", stCooldown.Body["circuit_reason"]!.GetValue<string>());

        var cooldownBlocked = g.Ap("bili.video.publish", ("card_id", cardId2), ("action", "approve"));
        Assert.True(cooldownBlocked.IsError);
        Assert.Equal("bili_risk_cooldown", cooldownBlocked.Code);
        g.Breaker.Reset();

        // Reject by draft_id alone succeeds and replay fails with invalid_transition
        var rejectRes = g.Ap("bili.video.publish", ("draft_id", draftId2), ("action", "reject"), ("reason", "测试拒绝"));
        Assert.False(rejectRes.IsError, rejectRes.Body.ToJsonString());
        Assert.Equal("rejected", rejectRes.Body["status"]!.GetValue<string>());
        Assert.Equal(cardId2, rejectRes.Body["card_id"]!.GetValue<string>());

        var replayReject = g.Ap("bili.video.publish", ("card_id", cardId2), ("action", "reject"));
        Assert.True(replayReject.IsError);
        Assert.Equal("invalid_transition", replayReject.Code);
    }
}
