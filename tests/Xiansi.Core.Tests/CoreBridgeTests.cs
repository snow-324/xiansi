using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Common.Protocol;
using Xiansi.Core.Alarms;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Host;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

public sealed class CoreBridgeTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "bridge-core-" + Guid.NewGuid().ToString("N")[..8]);

    public CoreBridgeTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        ForceDelete(_root);
    }

    private static void ForceDelete(string dir)
    {
        if (!Directory.Exists(dir))
        {
            return;
        }

        try
        {
            foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(dir, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public async Task Paused_mode_executes_user_command_and_counts_spend_while_keeping_autonomous_paused()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 2, 10, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var alarms = new AlarmStore(db, clock, AlarmPolicy.Default);
        var modes = new ModeStore(db, clock);
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);

        var fakeKey = "sk-paused-cost-test-" + Guid.NewGuid().ToString("N");
        var ep = cfgStore.WithProtectedKey(new ModelEndpointConfig
        {
            Id = "tier_main",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "https://mock.local/v1",
            ModelName = "mock-model",
            InputPricePerMillionCny = 1000m,
            OutputPricePerMillionCny = 2000m,
        }, fakeKey);
        cfgStore.Save(new LlmRouterConfig { Endpoints = [ep], MainEndpointId = ep.Id });

        var mockHandler = new FakeOpenAiHandler("""
            {"id":"chatcmpl-1","object":"chat.completion","created":1733133600,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已收到并在暂停状态下完成回答。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":500,"completion_tokens":500,"total_tokens":1000}}
            """);
        var llm = new LlmRouter(cfgStore, budget, handlerFactory: _ => mockHandler);
        using var embedder = new OllamaEmbeddingProvider(timeout: TimeSpan.FromMilliseconds(10));
        var search = new MemorySearchEngine(db, embedder, clock);
        var coreMem = new CoreMemoryGitStore(Path.Combine(_root, "memory"));
        var memory = new MemoryStore(db, clock, search, coreMem);
        var cards = new CardTracker(db, clock);
        var brain = new BrainDecider(llm, memory, coreMem, cards);
        var tools = new FakeTools();
        var power = new FakePower();

        using var runtime = new CoreRuntime(db, clock, alarms, modes, cycles,
            rt => new CycleRunner(cycles, alarms, brain, tools, () => GameVerdict.NotGaming, new NoActiveWork(), clock, abortReason: () => rt.AbortReason),
            () => GameVerdict.NotGaming);

        alarms.Set(TimeSpan.FromMinutes(15), "should_not_fire_while_paused");
        runtime.Start("restart", power);
        await runtime.DrainAsync();

        // 切到暂停模式
        runtime.SetMode(ActivityMode.Paused, "user_pause");
        await runtime.DrainAsync();
        Assert.Equal(ActivityMode.Paused, modes.Get());

        // 暂停状态下发送用户指令：应照常执行并计入花费
        var disp = runtime.SubmitCommand("cmd-paused-1", "帮我总结一下当前状态", "T-DEL-01");
        Assert.Equal(CommandDisposition.Accepted, disp);
        await runtime.DrainAsync();

        var cycle = Assert.Single(cycles.Recent());
        Assert.Equal("UserCommand", cycle.Source);
        Assert.Equal("completed", cycle.Status);
        Assert.Equal("T-DEL-01", cycles.GetTicketId(cycle.CycleId));

        // 确认计入花费
        var snap = budget.GetSnapshot();
        Assert.True(snap.DailySpentCny > 0m, $"expected spend > 0, got {snap.DailySpentCny}");
        Assert.True(cycles.CostForCycle(cycle.CycleId) > 0m);

        // 执行完自动回到暂停，不会自己恢复自主
        Assert.Equal(ActivityMode.Paused, modes.Get());
        Assert.Equal(CoreState.Paused, runtime.Status.State);

        // 推进 6 小时并触发睡眠恢复：自主唤醒依然被暂停
        clock.Advance(TimeSpan.FromHours(6));
        power.Raise();
        await runtime.DrainAsync();
        Assert.Single(cycles.Recent());
    }

    [Fact]
    public async Task CoreHost_receives_ticket_id_emits_next_wake_reason_and_journal_appended()
    {
        var outSw = new StringWriter();
        using var host = new CoreHost(new CoreOptions
        {
            DataDir = _root,
            StartReason = "restart",
            GameProbe = "off",
            TestShortAlarmSeconds = 2,
            StubAlarmMinutes = 0.2,
        }, outSw);

        var stdinText = string.Join('\n',
            Wire.Line(Wire.UserCommand, ("id", "cmd-ticket-1"), ("text", "删掉旧安装包"), ("ticket_id", "T-9988")),
            Wire.Line(Wire.CoreRequest, ("id", "req-j1"), ("method", "journal.list"), ("params", new JsonObject { ["limit"] = 10 }))) + "\n";

        // 先启动并等待用户指令跑完，再发 shutdown
        using var pipeServer = new System.IO.Pipes.AnonymousPipeServerStream(System.IO.Pipes.PipeDirection.Out);
        using var pipeClient = new System.IO.Pipes.AnonymousPipeClientStream(System.IO.Pipes.PipeDirection.In, pipeServer.ClientSafePipeHandle);
        var runTask = host.RunAsync(pipeClient, TestContext.Current.CancellationToken);

        async Task WriteWireAsync(string line)
        {
            var b = Encoding.UTF8.GetBytes(line + "\n");
            await pipeServer.WriteAsync(b);
            await pipeServer.FlushAsync();
        }

        await WriteWireAsync(Wire.Line(Wire.UserCommand, ("id", "cmd-ticket-1"), ("text", "删掉旧安装包"), ("ticket_id", "T-9988")));

        // 等待周期完成
        var deadline = DateTime.UtcNow.AddSeconds(15);
        while (DateTime.UtcNow < deadline && !host.Cycles.Recent().Any(c => c.Status == "completed"))
        {
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }

        var doneCycle = Assert.Single(host.Cycles.Recent(), c => c.Source == "UserCommand");
        Assert.Equal("T-9988", host.Cycles.GetTicketId(doneCycle.CycleId));

        await WriteWireAsync(Wire.Line(Wire.CoreRequest, ("id", "req-j1"), ("method", "journal.list"), ("params", new JsonObject { ["limit"] = 10 })));
        await Task.Delay(200, TestContext.Current.CancellationToken);
        await WriteWireAsync(Wire.Line(Wire.Shutdown));
        Assert.Equal(0, await runTask.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken));

        var lines = outSw.ToString().Split('\n', StringSplitOptions.RemoveEmptyEntries).Select(l => Wire.TryParse(l.TrimEnd('\r'))).Where(o => o != null).Select(o => o!).ToList();

        // 1) core_status 包含 next_wake_reason 与 next_wake_set_at / next_wake_cycle_id
        Assert.Contains(lines, m => Wire.Type(m) == Wire.CoreStatus && !string.IsNullOrWhiteSpace(m["next_wake_reason"]?.GetValue<string>()));
        Assert.Contains(lines, m => Wire.Type(m) == Wire.CoreStatus
            && !string.IsNullOrWhiteSpace(m["next_wake"]?.GetValue<string>())
            && !string.IsNullOrWhiteSpace(m["next_wake_set_at"]?.GetValue<string>())
            && m["next_wake_cycle_id"]?.GetValue<string>() == doneCycle.CycleId);

        // 2) journal_appended 推送了完成的周期
        Assert.Contains(lines, m => Wire.Type(m) == Wire.JournalAppended && m["cycle_id"]?.GetValue<string>() == doneCycle.CycleId);

        // 3) core_response 正确响应了 journal.list，且 alarm_set 含 set_at 与 cycle_id
        var jResp = Assert.Single(lines, m => Wire.Type(m) == Wire.CoreResponse && m["id"]?.GetValue<string>() == "req-j1");
        Assert.True(jResp["ok"]!.GetValue<bool>());
        var cyclesArr = jResp["result"]!["cycles"]!.AsArray();
        Assert.Contains(cyclesArr, c => c!["cycle_id"]!.GetValue<string>() == doneCycle.CycleId
            && c["wake_source"]!.GetValue<string>() == "user_command"
            && c["wake_detail"]!.GetValue<string>() == "删掉旧安装包"
            && c["alarm_set"] != null
            && !string.IsNullOrWhiteSpace(c["alarm_set"]!["set_at"]?.GetValue<string>())
            && c["alarm_set"]!["cycle_id"]?.GetValue<string>() == doneCycle.CycleId);
        _ = stdinText;
    }

    [Fact]
    public async Task CoreRuntime_Start_cancels_stale_recovery_and_superseded_cycle_alarms_and_exposes_status_metadata()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 3, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "runtime-clean.db"));
        var alarms = new AlarmStore(db, clock, AlarmPolicy.Default);
        var modes = new ModeStore(db, clock);
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var llm = new LlmRouter(cfgStore, budget);
        using var embedder = new OllamaEmbeddingProvider(timeout: TimeSpan.FromMilliseconds(10));
        var search = new MemorySearchEngine(db, embedder, clock);
        var coreMem = new CoreMemoryGitStore(Path.Combine(_root, "mem-clean"));
        var memory = new MemoryStore(db, clock, search, coreMem);
        var cards = new CardTracker(db, clock);
        var brain = new BrainDecider(llm, memory, coreMem, cards);
        var tools = new FakeTools();
        var power = new FakePower();

        // 模拟遗留数据库状态：旧周期 C-OLD (12:12)、更晚插入的 recovery:、以及真正最新的周期 C-NEW (13:30)
        var oldAlarm = alarms.Set(TimeSpan.FromMinutes(72), "遗留旧闹钟", cycleId: "C-OLD").Alarm!;
        clock.Advance(TimeSpan.FromMinutes(5));
        var recAlarm = alarms.Set(TimeSpan.FromMinutes(10), "recovery: stale restart", cycleId: null).Alarm!;
        clock.Advance(TimeSpan.FromMinutes(5));
        var newAlarm = alarms.Set(TimeSpan.FromMinutes(150), "最新周期闹钟", cycleId: "C-NEW").Alarm!;

        using var runtime = new CoreRuntime(db, clock, alarms, modes, cycles,
            rt => new CycleRunner(cycles, alarms, brain, tools, () => GameVerdict.NotGaming, new NoActiveWork(), clock, abortReason: () => rt.AbortReason),
            () => GameVerdict.NotGaming);

        runtime.Start("restart", power);
        await runtime.DrainAsync();

        var only = Assert.Single(alarms.Pending());
        Assert.Equal(newAlarm.Id, only.Id);
        Assert.DoesNotContain(alarms.Pending(), a => a.Id == oldAlarm.Id || a.Id == recAlarm.Id);

        var st = runtime.Status;
        Assert.Equal(newAlarm.Due, st.NextWakeAt);
        Assert.Equal(newAlarm.SetAt, st.NextWakeSetAt);
        Assert.Equal("C-NEW", st.NextWakeCycleId);
    }

    [Fact]
    public void CoreRequestHandler_journal_pagination_and_status_filtering_work()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var cycles = new CycleStore(db, clock);
        var alarms = new AlarmStore(db, clock, AlarmPolicy.Default);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var llm = new LlmRouter(cfgStore, budget);
        var handler = new CoreRequestHandler(cycles, budget, llm, cfgStore);

        // 插入 4 个不同状态的周期
        var c1 = cycles.Begin(new CycleRequest(WakeSource.Alarm, ActivityMode.FullAutonomous, false, WakeDetail: "闹钟一"), "full");
        cycles.Step(c1, CycleState.Wake, "wake 1");
        cycles.Event(c1, "TOOL", "#1 guard_status ok=True {\"ok\":true}");
        alarms.Set(TimeSpan.FromMinutes(30), "下次检查", c1);
        cycles.Finish(c1, CycleStatus.Completed, null);

        clock.Advance(TimeSpan.FromMinutes(1));
        var c2 = cycles.Begin(new CycleRequest(WakeSource.UserCommand, ActivityMode.Paused, false, "cmd2", "指令二"), "respond");
        cycles.Pause(c2, "{}", "yielded_to_game");

        clock.Advance(TimeSpan.FromMinutes(1));
        var c3 = cycles.Begin(new CycleRequest(WakeSource.Boot, ActivityMode.FullAutonomous, false), "full");
        cycles.Finish(c3, CycleStatus.Aborted, "emergency_stop");

        clock.Advance(TimeSpan.FromMinutes(1));
        var c4 = cycles.Begin(new CycleRequest(WakeSource.Alarm, ActivityMode.FullAutonomous, false, WakeDetail: "闹钟四"), "full");
        cycles.Finish(c4, CycleStatus.Completed, null);

        // 分页：limit=2，最新在前
        var p1 = handler.Handle("journal.list", new JsonObject { ["limit"] = 2 });
        Assert.True(p1.Ok);
        Assert.True(p1.Result!["has_more"]!.GetValue<bool>());
        var page1 = p1.Result["cycles"]!.AsArray();
        Assert.Equal(2, page1.Count);
        Assert.Equal(c4, page1[0]!["cycle_id"]!.GetValue<string>());
        Assert.Equal(c3, page1[1]!["cycle_id"]!.GetValue<string>());
        Assert.Equal("failed", page1[1]!["status"]!.GetValue<string>());

        var p2 = handler.Handle("journal.list", new JsonObject { ["limit"] = 2, ["before"] = c3 });
        Assert.True(p2.Ok);
        Assert.False(p2.Result!["has_more"]!.GetValue<bool>());
        var page2 = p2.Result["cycles"]!.AsArray();
        Assert.Equal(2, page2.Count);
        Assert.Equal(c2, page2[0]!["cycle_id"]!.GetValue<string>());
        Assert.Equal("yielded", page2[0]!["status"]!.GetValue<string>());
        Assert.Equal(c1, page2[1]!["cycle_id"]!.GetValue<string>());
        Assert.Equal("下次检查", page2[1]!["alarm_set"]!["reason"]!.GetValue<string>());

        // 状态筛选：yielded -> paused_game
        var yielded = handler.Handle("journal.list", new JsonObject { ["status"] = "yielded" });
        Assert.True(yielded.Ok);
        var yArr = yielded.Result!["cycles"]!.AsArray();
        Assert.Single(yArr);
        Assert.Equal(c2, yArr[0]!["cycle_id"]!.GetValue<string>());
    }

    [Fact]
    public void CoreRequestHandler_spend_and_models_encrypt_key_and_never_return_secrets()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var envProbeCount = 0;
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root, envLookup: _ =>
        {
            envProbeCount++;
            return "SHOULD_NEVER_BE_READ";
        });
        var llm = new LlmRouter(cfgStore, budget);
        var handler = new CoreRequestHandler(cycles, budget, llm, cfgStore);

        // spend.set_limits -> 立即生效并落盘 llm.json
        budget.RecordUsage(BudgetController.SourceCore, ModelTier.Main, "m", 1000, 1000, 3m, null);
        var setLim = handler.Handle("spend.set_limits", new JsonObject
        {
            ["limits"] = new JsonObject
            {
                ["daily"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 2m },
                ["monthly"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 60m },
                ["hourly"] = new JsonObject { ["enabled"] = true, ["limit_cny"] = 5m },
            },
        });
        Assert.True(setLim.Ok);
        Assert.True(setLim.Result!["autonomous_paused"]!.GetValue<bool>());
        Assert.Contains("daily", setLim.Result["capped"]!.AsArray().Select(x => x!.GetValue<string>()));

        // spend.grant_override & revoke_override
        var ov = handler.Handle("spend.grant_override", new JsonObject { ["reason"] = "临时整理", ["hours"] = 2 });
        Assert.True(ov.Ok);
        Assert.False(ov.Result!["autonomous_paused"]!.GetValue<bool>());
        Assert.Equal("临时整理", ov.Result["override"]!["reason"]!.GetValue<string>());

        var rev = handler.Handle("spend.revoke_override", new JsonObject());
        Assert.True(rev.Ok);
        Assert.True(rev.Result!["autonomous_paused"]!.GetValue<bool>());
        Assert.Null(rev.Result["override"]);

        // models.set 带明文假 Key：DPAPI 加密落盘，返回绝不含明文或密文
        var secretKey = "sk-never-leak-" + Guid.NewGuid().ToString("N");
        var setRes = handler.Handle("models.set", new JsonObject
        {
            ["tier"] = "main",
            ["config"] = new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = "https://api.example.invalid/v1",
                ["model"] = "test-model",
                ["key"] = new JsonObject { ["action"] = "set", ["value"] = secretKey },
                ["price"] = new JsonObject { ["input_per_mtok_cny"] = 2m, ["output_per_mtok_cny"] = 8m },
                ["use_system_proxy"] = true,
            },
        });
        Assert.True(setRes.Ok);
        var setJson = setRes.Result!.ToJsonString();
        Assert.DoesNotContain(secretKey, setJson, StringComparison.Ordinal);
        Assert.DoesNotContain("encrypted_api_key", setJson, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("stored", setRes.Result["tiers"]!["main"]!["key_status"]!.GetValue<string>());
        Assert.Null(setRes.Result["tiers"]!["main"]!["key_env_var"]);

        // 磁盘上的 llm.json 只有密文，没有明文，但 DPAPI 可正确解出
        var diskText = File.ReadAllText(cfgStore.ConfigPath);
        Assert.DoesNotContain(secretKey, diskText, StringComparison.Ordinal);
        var reloaded = cfgStore.Load();
        Assert.Equal(secretKey, cfgStore.ResolveApiKey(reloaded.ResolveTier(ModelTier.Main)!));

        // models.get 绝不返回 Key 或密文
        var getRes = handler.Handle("models.get", new JsonObject());
        Assert.True(getRes.Ok);
        var getJson = getRes.Result!.ToJsonString();
        Assert.DoesNotContain(secretKey, getJson, StringComparison.Ordinal);
        Assert.DoesNotContain("encrypted_api_key", getJson, StringComparison.OrdinalIgnoreCase);
        Assert.Equal("stored", getRes.Result["tiers"]!["main"]!["key_status"]!.GetValue<string>());

        // models.set env：只保存变量名，绝不自动读取环境变量
        var envRes = handler.Handle("models.set", new JsonObject
        {
            ["tier"] = "triage",
            ["config"] = new JsonObject
            {
                ["protocol"] = "anthropic",
                ["base_url"] = "https://api.anthropic.invalid",
                ["model"] = "haiku-test",
                ["key"] = new JsonObject { ["action"] = "env", ["env_var"] = "CUSTOM_TEST_KEY_VAR" },
                ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 3m },
                ["use_system_proxy"] = false,
            },
        });
        Assert.True(envRes.Ok);
        Assert.Equal(0, envProbeCount);
        Assert.Equal("env", envRes.Result!["tiers"]!["triage"]!["key_status"]!.GetValue<string>());
        Assert.Equal("CUSTOM_TEST_KEY_VAR", envRes.Result["tiers"]!["triage"]!["key_env_var"]!.GetValue<string>());

        // models.set_reviewer 已废除，Core 不再受理
        var revModel = handler.Handle("models.set_reviewer", new JsonObject { ["reviewer"] = "triage" });
        Assert.False(revModel.Ok);
        Assert.Equal("unknown_method", revModel.ErrorCode);

        // config: null 清空档位
        var cleared = handler.Handle("models.set", new JsonObject { ["tier"] = "triage", ["config"] = null });
        Assert.True(cleared.Ok);
        Assert.Null(cleared.Result!["tiers"]!["triage"]);
    }

    [Fact]
    public void CoreRequestHandler_models_set_enforces_base_url_scheme_and_loopback_rules()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 2, 12, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core_url.db"));
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var llm = new LlmRouter(cfgStore, budget);
        var handler = new CoreRequestHandler(cycles, budget, llm, cfgStore);

        static JsonObject MakeModelSet(string baseUrl) => new()
        {
            ["tier"] = "main",
            ["config"] = new JsonObject
            {
                ["protocol"] = "openai_compatible",
                ["base_url"] = baseUrl,
                ["model"] = "test-model",
                ["key"] = new JsonObject { ["action"] = "clear" },
                ["price"] = new JsonObject { ["input_per_mtok_cny"] = 1m, ["output_per_mtok_cny"] = 2m },
                ["use_system_proxy"] = false,
            },
        };

        // 先写入一条合法 https 配置作为基线
        var baseline = handler.Handle("models.set", MakeModelSet("https://initial.example.invalid/v1"));
        Assert.True(baseline.Ok);
        var baselineDisk = File.ReadAllText(cfgStore.ConfigPath);

        // 非回环 http、file:、ftp:、userinfo、fragment 一律拒绝，且原有配置与落盘文件保持不变
        var rejectedUrls = new[]
        {
            "http://api.example.com/v1",
            "http://192.168.1.10:8080/v1",
            "http://0.0.0.0:8080/v1",
            "file:///C:/Windows/win.ini",
            "ftp://example.com/v1",
            "https://user:pass@api.example.invalid/v1",
            "https://api.example.invalid/v1#frag",
        };
        foreach (var badUrl in rejectedUrls)
        {
            var res = handler.Handle("models.set", MakeModelSet(badUrl));
            Assert.False(res.Ok, $"应拒绝非法 base_url: {badUrl}");
            Assert.Equal("invalid_params", res.ErrorCode);
            Assert.Equal("https://initial.example.invalid/v1", llm.CurrentConfig.ResolveTier(ModelTier.Main)!.BaseUrl);
            Assert.Equal(baselineDisk, File.ReadAllText(cfgStore.ConfigPath));
        }

        // https 与本机回环 http（127.0.0.1 / localhost / [::1]）均应接受
        var acceptedUrls = new[]
        {
            "https://api.example.invalid/v1",
            "http://127.0.0.1:11434/v1",
            "http://localhost:11434/v1",
            "http://[::1]:11434/v1",
        };
        foreach (var goodUrl in acceptedUrls)
        {
            var res = handler.Handle("models.set", MakeModelSet(goodUrl));
            Assert.True(res.Ok, $"应接受合法 base_url: {goodUrl}");
            Assert.Equal(goodUrl, llm.CurrentConfig.ResolveTier(ModelTier.Main)!.BaseUrl);
            Assert.Equal(goodUrl, res.Result!["tiers"]!["main"]!["base_url"]!.GetValue<string>());
        }
    }

    private sealed class FakeOpenAiHandler(string responseBody) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responseBody, Encoding.UTF8, "application/json"),
            });
    }
}
