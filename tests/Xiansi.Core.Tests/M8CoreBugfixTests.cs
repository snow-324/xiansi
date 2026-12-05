using System.Globalization;
using System.Net;
using System.Text;
using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Core.Alarms;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Host;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

public sealed class M8CoreBugfixTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "m8-core-fix-" + Guid.NewGuid().ToString("N")[..8]);

    public M8CoreBugfixTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        if (!Directory.Exists(_root))
        {
            return;
        }

        try
        {
            foreach (var f in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
            {
                File.SetAttributes(f, FileAttributes.Normal);
            }

            Directory.Delete(_root, recursive: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    [Fact]
    public void CycleState_maps_all_enum_values_one_to_one_and_journal_list_outputs_reply_phase()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 1, 15, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "phase.db"));
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var llm = new LlmRouter(cfgStore, budget);
        var handler = new CoreRequestHandler(cycles, budget, llm, cfgStore, clock: clock);

        // 所有 CycleState 枚举值一一映射，绝不落入默认 "sleep"（Sleep 自身除外）
        var seenPhases = new HashSet<string>(StringComparer.Ordinal);
        foreach (var state in Enum.GetValues<CycleState>())
        {
            var phaseFromEnum = CycleStore.ToPhase(state);
            var phaseFromStep = CoreRequestHandler.MapPhase(state.ToString().ToUpperInvariant());
            Assert.Equal(phaseFromEnum, phaseFromStep);
            Assert.True(seenPhases.Add(phaseFromEnum), $"CycleState.{state} 产生了重复 phase: {phaseFromEnum}");
            if (state != CycleState.Sleep)
            {
                Assert.NotEqual("sleep", phaseFromEnum);
            }
        }

        Assert.Equal("reply", CycleStore.ToPhase(CycleState.Reply));

        // 写入 CycleState.Reply 时立刻触发 JournalChanged，并在 journal.list 中输出 phase="reply"
        var changedEvents = new List<(string CycleId, bool Completed)>();
        cycles.JournalChanged += (cid, completed) => changedEvents.Add((cid, completed));

        var cycleId = cycles.Begin(new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-1", "你好"), "steward");
        cycles.Step(cycleId, CycleState.Reply, "主人，这是一条完整回复。");

        var ev = Assert.Single(changedEvents);
        Assert.Equal(cycleId, ev.CycleId);
        Assert.False(ev.Completed);

        var res = handler.Handle("journal.list", new JsonObject { ["limit"] = 5 });
        Assert.True(res.Ok);
        var steps = res.Result!["cycles"]![0]!["steps"]!.AsArray();
        var replyStep = Assert.Single(steps);
        Assert.Equal("reply", replyStep!["phase"]!.GetValue<string>());
        Assert.Equal("主人，这是一条完整回复。", replyStep["summary"]!.GetValue<string>());
    }

    [Fact]
    public async Task BrainDecider_snapshot_injects_current_local_time_and_set_alarm_guidance()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 1, 23, 45, TimeSpan.Zero));
        var expectedLocal = clock.GetUtcNow().ToLocalTime();
        var expectedTimeText = expectedLocal.ToString("yyyy-MM-dd HH:mm:ss zzz", CultureInfo.InvariantCulture);
        var expectedWeekday = expectedLocal.DayOfWeek switch
        {
            DayOfWeek.Sunday => "星期日",
            DayOfWeek.Monday => "星期一",
            DayOfWeek.Tuesday => "星期二",
            DayOfWeek.Wednesday => "星期三",
            DayOfWeek.Thursday => "星期四",
            DayOfWeek.Friday => "星期五",
            DayOfWeek.Saturday => "星期六",
            _ => expectedLocal.DayOfWeek.ToString(),
        };

        var capturedBodies = new List<string>();
        var handler = new ScriptedOpenAiHandler(capturedBodies,
            """
            {"id":"chatcmpl-time-1","object":"chat.completion","created":1796520225,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已确认当前时间。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":100,"completion_tokens":20,"total_tokens":120}}
            """);

        using var env = CreateBrainEnv("time.db", clock, handler);
        var outcome = await env.Runner.RunAsync(
            new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-time", "现在几点？"),
            "steward",
            TestContext.Current.CancellationToken);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        var reqJson = Assert.Single(capturedBodies);
        var root = JsonNode.Parse(reqJson)!.AsObject();
        var messages = root["messages"]!.AsArray();
        var systemText = messages[0]!["content"]!.GetValue<string>();
        var userText = messages[1]!["content"]!.GetValue<string>();

        var expectedHeader = $"## 当前快照{Environment.NewLine}- 当前本机时间：{expectedTimeText}（{expectedWeekday}）";
        Assert.Contains(expectedHeader, userText, StringComparison.Ordinal);
        Assert.Contains("当前本机时间", systemText, StringComparison.Ordinal);
        Assert.Contains("delay_minutes", userText, StringComparison.Ordinal);
    }

    [Fact]
    public async Task BrainDecider_set_alarm_summary_contains_raw_chinese_and_reply_triggers_journal_changed()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 2, 0, 0, TimeSpan.Zero));
        const string alarmReason = "主人让我30分钟后提醒喝水";
        const string replyText = "好的主人，我会在30分钟后提醒你喝水！";

        var capturedBodies = new List<string>();
        var handler = new ScriptedOpenAiHandler(capturedBodies,
            """
            {"id":"chatcmpl-alarm-1","object":"chat.completion","created":1796522400,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":null,
               "tool_calls":[{"id":"call_alarm_1","type":"function","function":{"name":"set_alarm","arguments":"{\"delay_minutes\":30,\"reason\":\"主人让我30分钟后提醒喝水\"}"}}]},
               "finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
            """,
            """
            {"id":"chatcmpl-alarm-2","object":"chat.completion","created":1796522405,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"好的主人，我会在30分钟后提醒你喝水！"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":120,"completion_tokens":25,"total_tokens":145}}
            """);

        using var env = CreateBrainEnv("alarm.db", clock, handler);

        var replyTriggeredImmediately = false;
        env.Cycles.JournalChanged += (cid, completed) =>
        {
            if (!completed && env.Cycles.StepsWithDetail(cid).Any(s => s.Step == "REPLY" && s.Detail == replyText))
            {
                replyTriggeredImmediately = true;
            }
        };

        var outcome = await env.Runner.RunAsync(
            new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-alarm", "30分钟后叫我喝水"),
            "steward",
            TestContext.Current.CancellationToken);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        Assert.True(replyTriggeredImmediately, "写入 CycleState.Reply 后应立刻触发 JournalChanged(cycleId, false)");

        // 检查 SET_ALARM_TOOL 日志中保留原始中文、无 Unicode \u 转义
        var alarmToolLog = Assert.Single(env.Cycles.StepsWithDetail(outcome.CycleId), s => s.Step == "SET_ALARM_TOOL");
        Assert.NotNull(alarmToolLog.Detail);
        Assert.Contains(alarmReason, alarmToolLog.Detail, StringComparison.Ordinal);
        Assert.DoesNotContain("\\u", alarmToolLog.Detail, StringComparison.OrdinalIgnoreCase);

        // 检查 journal.list 输出的 steps 中包含 phase="reply" 且摘要为原始中文
        var reqHandler = new CoreRequestHandler(env.Cycles, env.Budget, env.Llm, env.ConfigStore, clock: clock);
        var journalRes = reqHandler.Handle("journal.list", new JsonObject { ["limit"] = 5 });
        Assert.True(journalRes.Ok);
        var steps = journalRes.Result!["cycles"]![0]!["steps"]!.AsArray();

        var replyStep = Assert.Single(steps, s => s!["phase"]!.GetValue<string>() == "reply");
        Assert.Equal(replyText, replyStep!["summary"]!.GetValue<string>());

        var setAlarmToolStep = Assert.Single(steps, s => s!["summary"]!.GetValue<string>().Contains(alarmReason, StringComparison.Ordinal));
        Assert.DoesNotContain("\\u", setAlarmToolStep!["summary"]!.GetValue<string>(), StringComparison.OrdinalIgnoreCase);
    }

    private BrainTestEnv CreateBrainEnv(string dbName, ManualTimeProvider clock, HttpMessageHandler httpHandler)
    {
        var subDir = Path.Combine(_root, Path.GetFileNameWithoutExtension(dbName));
        Directory.CreateDirectory(subDir);
        var db = new CoreDb(Path.Combine(subDir, dbName));
        var alarms = new AlarmStore(db, clock, AlarmPolicy.Default);
        var cycles = new CycleStore(db, clock);
        var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(subDir);

        var ep = cfgStore.WithProtectedKey(new ModelEndpointConfig
        {
            Id = "tier_main",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "https://mock.local/v1",
            ModelName = "mock-model",
            InputPricePerMillionCny = 1m,
            OutputPricePerMillionCny = 2m,
        }, "sk-test-m8-fix-" + Guid.NewGuid().ToString("N"));
        cfgStore.Save(new LlmRouterConfig { Endpoints = [ep], MainEndpointId = ep.Id });

        var llm = new LlmRouter(cfgStore, budget, handlerFactory: _ => httpHandler);
        var embedder = new OllamaEmbeddingProvider(timeout: TimeSpan.FromMilliseconds(10));
        var search = new MemorySearchEngine(db, embedder, clock);
        var coreMem = new CoreMemoryGitStore(Path.Combine(subDir, "memory"));
        var memory = new MemoryStore(db, clock, search, coreMem);
        var cards = new CardTracker(db, clock);
        var brain = new BrainDecider(llm, memory, coreMem, cards);
        var runner = new CycleRunner(cycles, alarms, brain, new FakeTools(), () => GameVerdict.NotGaming, new NoActiveWork(), clock);

        return new BrainTestEnv(db, costStore, embedder, cycles, budget, cfgStore, llm, runner);
    }

    private sealed class BrainTestEnv(
        CoreDb db,
        SqliteCostStore costStore,
        OllamaEmbeddingProvider embedder,
        CycleStore cycles,
        BudgetController budget,
        LlmConfigStore configStore,
        LlmRouter llm,
        CycleRunner runner) : IDisposable
    {
        public CycleStore Cycles { get; } = cycles;
        public BudgetController Budget { get; } = budget;
        public LlmConfigStore ConfigStore { get; } = configStore;
        public LlmRouter Llm { get; } = llm;
        public CycleRunner Runner { get; } = runner;

        public void Dispose()
        {
            embedder.Dispose();
            costStore.Dispose();
            db.Dispose();
        }
    }

    private sealed class ScriptedOpenAiHandler(List<string> capturedBodies, params string[] responses) : HttpMessageHandler
    {
        private int _index;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            if (request.Content != null)
            {
                capturedBodies.Add(await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            }

            var idx = Math.Min(_index, responses.Length - 1);
            _index++;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(responses[idx], Encoding.UTF8, "application/json"),
            };
        }
    }
}
