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

        var alarmSet = journalRes.Result["cycles"]![0]!["alarm_set"]!.AsObject();
        Assert.Equal(outcome.CycleId, alarmSet["cycle_id"]!.GetValue<string>());
        Assert.NotNull(alarmSet["set_at"]?.GetValue<string>());
    }

    [Fact]
    public async Task BrainDecider_logs_live_thought_and_tool_args_and_supersedes_earlier_cycle_alarm()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 3, 5, 0, TimeSpan.Zero));
        var capturedBodies = new List<string>();
        var handler = new ScriptedOpenAiHandler(capturedBodies,
            """
            {"id":"chatcmpl-live-1","object":"chat.completion","created":1796526300,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"我先看下临时目录再设新闹钟。",
               "tool_calls":[
                 {"id":"call_status_1","type":"function","function":{"name":"guard_status","arguments":"{\"path\":\"D:/Xiansi/_spike/logs\",\"content\":\"secret-body-should-not-leak\"}"}},
                 {"id":"call_alarm_new","type":"function","function":{"name":"set_alarm","arguments":"{\"delay_minutes\":90,\"reason\":\"下午继续整理\"}"}}
               ]},
               "finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":100,"completion_tokens":35,"total_tokens":135}}
            """,
            """
            {"id":"chatcmpl-live-2","object":"chat.completion","created":1796526305,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已经帮你看好目录并重设闹钟啦。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":120,"completion_tokens":20,"total_tokens":140}}
            """);

        using var env = CreateBrainEnv("live_alarm.db", clock, handler);

        // 先放两条本应被新周期淘汰的待触发闹钟：一条更早到期的旧周期闹钟，一条 recovery: 闹钟
        var oldCycleAlarm = env.Alarms.Set(TimeSpan.FromMinutes(15), "旧周期遗留闹钟 11:20", cycleId: "C-OLD-1").Alarm!;
        var oldRecoveryAlarm = env.Alarms.Set(TimeSpan.FromMinutes(10), "recovery: restart without alarm", cycleId: null).Alarm!;

        var liveThoughtTriggered = false;
        var liveToolTriggered = false;
        env.Cycles.JournalChanged += (cid, completed) =>
        {
            if (completed)
            {
                return;
            }

            var steps = env.Cycles.StepsWithDetail(cid);
            if (steps.Any(s => s.Step == "THOUGHT" && (s.Detail?.Contains("我先看下临时目录再设新闹钟", StringComparison.Ordinal) ?? false)))
            {
                liveThoughtTriggered = true;
            }

            if (steps.Any(s => s.Step == "TOOL" && (s.Detail?.Contains("[args:path=D:/Xiansi/_spike/logs]") ?? false)))
            {
                liveToolTriggered = true;
            }
        };

        var outcome = await env.Runner.RunAsync(
            new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-live-1", "检查目录并重新定时"),
            "steward",
            TestContext.Current.CancellationToken);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        Assert.True(liveThoughtTriggered, "工具调用前的助手中间想法应实时写入 THOUGHT 并触发 JournalChanged");
        Assert.True(liveToolTriggered, "每次 TOOL 落库应附带安全参数摘要并立刻触发 JournalChanged");

        // NextDue 必须是本次设定的 90 分钟新闹钟，旧周期闹钟和 recovery: 闹钟均已取消
        var active = env.Alarms.NextDue();
        Assert.NotNull(active);
        Assert.Equal(outcome.CycleId, active!.CycleId);
        Assert.Equal("下午继续整理", active.Reason);
        Assert.Equal(clock.GetUtcNow(), active.SetAt);
        Assert.DoesNotContain(env.Alarms.Pending(), a => a.Id == oldCycleAlarm.Id || a.Id == oldRecoveryAlarm.Id);

        // journal.list 正确将 THOUGHT 映为 decide、把 [args:...] 解析为 args_summary 且不泄露 content 正文
        var reqHandler = new CoreRequestHandler(env.Cycles, env.Budget, env.Llm, env.ConfigStore, clock: clock);
        var journalRes = reqHandler.Handle("journal.list", new JsonObject { ["limit"] = 5 });
        Assert.True(journalRes.Ok);
        var cycleJson = journalRes.Result!["cycles"]![0]!.AsObject();
        var stepsArr = cycleJson["steps"]!.AsArray();

        var thoughtStep = Assert.Single(stepsArr, s => s!["phase"]!.GetValue<string>() == "decide"
            && s["summary"]!.GetValue<string>().Contains("我先看下临时目录再设新闹钟", StringComparison.Ordinal));
        Assert.NotNull(thoughtStep);

        var toolStep = Assert.Single(stepsArr, s => s!["tool_call"] != null
            && s["tool_call"]!["tool"]!.GetValue<string>() == "guard_status"
            && !string.IsNullOrEmpty(s["tool_call"]!["args_summary"]?.GetValue<string>()));
        Assert.Equal("path=D:/Xiansi/_spike/logs", toolStep!["tool_call"]!["args_summary"]!.GetValue<string>());
        Assert.DoesNotContain("secret-body-should-not-leak", cycleJson.ToJsonString(), StringComparison.Ordinal);

        // set_alarm 工具返回给大脑的结果里附带真实 set_at_local 与 due_at_local
        var secondReqBody = JsonNode.Parse(capturedBodies[1])!.AsObject();
        var alarmToolMsg = secondReqBody["messages"]!.AsArray()
            .Select(m => m?["content"]?.GetValue<string>())
            .FirstOrDefault(c => c != null && c.Contains("set_at_local", StringComparison.Ordinal));
        Assert.NotNull(alarmToolMsg);
        Assert.Contains("due_at_local", alarmToolMsg, StringComparison.Ordinal);

        var alarmSetJson = cycleJson["alarm_set"]!.AsObject();
        Assert.Equal(outcome.CycleId, alarmSetJson["cycle_id"]!.GetValue<string>());
        Assert.Equal(CoreDb.Ts(clock.GetUtcNow()), alarmSetJson["set_at"]!.GetValue<string>());
    }

    [Fact]
    public async Task BrainDecider_set_alarm_rejects_non_finite_and_oversized_delay_safely()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 6, 3, 20, 0, TimeSpan.Zero));
        var capturedBodies = new List<string>();
        var handler = new ScriptedOpenAiHandler(capturedBodies,
            """
            {"id":"chatcmpl-bad-alarm","object":"chat.completion","created":1796527200,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":null,
               "tool_calls":[{"id":"call_bad_alarm","type":"function","function":{"name":"set_alarm","arguments":"{\"delay_minutes\":99999999,\"reason\":\"超长闹钟\"}"}}]},
               "finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":80,"completion_tokens":20,"total_tokens":100}}
            """,
            """
            {"id":"chatcmpl-bad-alarm-2","object":"chat.completion","created":1796527205,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已使用默认闹钟收尾。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":90,"completion_tokens":15,"total_tokens":105}}
            """);

        using var env = CreateBrainEnv("bad_alarm.db", clock, handler);
        var outcome = await env.Runner.RunAsync(
            new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-bad-alarm", "定个超长闹钟"),
            "steward",
            TestContext.Current.CancellationToken);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        var secondReqBody = JsonNode.Parse(capturedBodies[1])!.AsObject();
        var rejectedToolMsg = secondReqBody["messages"]!.AsArray()
            .Select(m => m?["content"]?.GetValue<string>())
            .FirstOrDefault(c => c != null && c.Contains("alarm_rejected", StringComparison.Ordinal));
        Assert.NotNull(rejectedToolMsg);
        Assert.Contains("TooLong", rejectedToolMsg, StringComparison.Ordinal);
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

        return new BrainTestEnv(db, alarms, costStore, embedder, cycles, budget, cfgStore, llm, runner);
    }

    private sealed class BrainTestEnv(
        CoreDb db,
        AlarmStore alarms,
        SqliteCostStore costStore,
        OllamaEmbeddingProvider embedder,
        CycleStore cycles,
        BudgetController budget,
        LlmConfigStore configStore,
        LlmRouter llm,
        CycleRunner runner) : IDisposable
    {
        public AlarmStore Alarms { get; } = alarms;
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
