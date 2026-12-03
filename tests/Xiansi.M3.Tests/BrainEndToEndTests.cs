using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Common.Games;
using Xiansi.Core.Alarms;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Storage;
using Xiansi.Core.Wake;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;
using Xiansi.Guard.Policy;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.M3.Tests;

internal sealed class FakeRecycleBin : IRecycleBin
{
    public List<string> Recycled { get; } = [];

    public void Recycle(string path)
    {
        Recycled.Add(path);
        if (File.Exists(path))
        {
            File.Delete(path);
        }
    }

    public bool? Contains(string originalPath) => Recycled.Contains(originalPath);
}

internal sealed class DirectGuardInvoker : IToolInvoker
{
    private readonly GuardEngine _guard;
    private readonly CallerContext _caller = new("mcp", "M3TEST", Environment.ProcessId);
    private readonly Dictionary<string, Func<JsonObject?, ToolResult>> _extraTools = new(StringComparer.Ordinal);

    public DirectGuardInvoker(GuardEngine guard) => _guard = guard;

    public List<string> CalledTools { get; } = [];

    public Action<string, int>? OnBeforeCall { get; set; }

    public void RegisterStubTool(string name, Func<JsonObject?, ToolResult> handler) => _extraTools[name] = handler;

    public Task<ToolResult> CallAsync(string name, JsonObject? args, CancellationToken ct)
    {
        CalledTools.Add(name);
        OnBeforeCall?.Invoke(name, CalledTools.Count);

        if (_extraTools.TryGetValue(name, out var custom))
        {
            return Task.FromResult(custom(args));
        }

        Dictionary<string, JsonElement>? dict = null;
        if (args != null)
        {
            dict = new Dictionary<string, JsonElement>(StringComparer.Ordinal);
            foreach (var kv in args)
            {
                if (kv.Value != null)
                {
                    dict[kv.Key] = JsonSerializer.Deserialize<JsonElement>(kv.Value.ToJsonString());
                }
            }
        }

        var outcome = _guard.CallTool(name, dict, _caller);
        return Task.FromResult(new ToolResult(!outcome.IsError, outcome.Body.ToJsonString()));
    }
}

internal sealed class BrainTestRig : IDisposable
{
    public M3Temp Temp { get; }
    public ManualTimeProvider Clock { get; } = new();
    public GuardEngine Guard { get; }
    public DirectGuardInvoker Tools { get; }
    public CoreDb Db { get; }
    public AlarmStore Alarms { get; }
    public ModeStore Modes { get; }
    public CycleStore Cycles { get; }
    public SqliteCostStore CostStore { get; }
    public BudgetController Budget { get; }
    public LlmConfigStore LlmConfigStore { get; }
    public MockLlmHandler MockLlm { get; }
    public LlmRouter Llm { get; }
    public CoreMemoryGitStore CoreMemory { get; }
    public MemorySearchEngine Search { get; }
    public MemoryStore Memory { get; }
    public DreamEngine Dream { get; }
    public CardTracker Cards { get; }
    public BrainDecider Brain { get; }
    public CoreRuntime Runtime { get; }

    public string ForbiddenDir { get; }
    public string ReadOnlyDir { get; }
    public string ManagedDir { get; }
    public string FreeDir { get; }
    public bool Gaming { get; set; }

    public BrainTestRig(
        string tag,
        MockLlmHandler? mockLlm = null,
        LlmRouterConfig? llmConfig = null,
        bool configureLlm = true,
        CycleLimits? limits = null,
        BrainOptions? brainOptions = null,
        ISemanticReviewer? reviewer = null,
        double dreamThreshold = 15.0)
    {
        Temp = new M3Temp(tag);
        ForbiddenDir = Temp.Dir("z0_forbidden");
        ReadOnlyDir = Temp.Dir("z1_readonly");
        ManagedDir = Temp.Dir("z2_managed");
        FreeDir = Temp.Dir("z3_free");

        var guardData = Temp.Dir("guard_data");
        var guardCfgPath = Temp.File("guard_cfg\\guard.json");
        var guardCfg = new GuardConfigFile
        {
            Zones = new GuardConfigFile.ZoneSection
            {
                Forbidden = [ForbiddenDir],
                SelfPaths = [guardData],
                ReadOnly = [ReadOnlyDir],
                Managed = [ManagedDir],
                Free = [FreeDir],
            },
            QuarantineRoots = [Path.Combine(guardData, "quarantine")],
            SnapshotRoot = Path.Combine(guardData, "snapshots"),
        };
        File.WriteAllText(guardCfgPath, guardCfg.ToJson());

        Guard = GuardEngine.Start(
            new GuardSettings { DataDir = guardData, ConfigPath = guardCfgPath },
            new GuardServices
            {
                Fs = new Win32FileSystem(),
                RecycleBin = new FakeRecycleBin(),
                Reviewer = reviewer ?? new UnconfiguredReviewer(),
                Clock = Clock,
            });
        Guard.Approve("integrity.accept", null);
        Tools = new DirectGuardInvoker(Guard);

        var coreDir = Temp.Dir("core_data");
        Db = new CoreDb(Path.Combine(coreDir, "core.db"));
        Alarms = new AlarmStore(Db, Clock, AlarmPolicy.Default);
        Modes = new ModeStore(Db, Clock);
        Cycles = new CycleStore(Db, Clock);
        CostStore = new SqliteCostStore(Db.Connection, Db.SyncLock);
        Budget = new BudgetController(CostStore, Clock, llmConfig?.Budget);
        LlmConfigStore = LlmConfigStore.ForCoreDataDir(coreDir, envLookup: MockLlmHandler.FakeEnv());
        if (configureLlm)
        {
            LlmConfigStore.Save(llmConfig ?? MockLlmHandler.SingleEndpointConfig());
        }

        MockLlm = mockLlm ?? new MockLlmHandler();
        var z0Ledger = new SqliteZ0DisclosureLedger(Db, Clock);
        Llm = new LlmRouter(LlmConfigStore, Budget, new PrivacyFilter(llmConfig?.Privacy, [guardData, coreDir], z0Ledger), _ => MockLlm);
        CoreMemory = new CoreMemoryGitStore(Path.Combine(coreDir, "memory"));
        Search = new MemorySearchEngine(Db, embedder: null, Clock);
        Memory = new MemoryStore(Db, Clock, Search, CoreMemory);
        Dream = new DreamEngine(Memory, CoreMemory, Llm, dreamThreshold);
        Cards = new CardTracker(Db, Clock);
        Brain = new BrainDecider(Llm, Memory, CoreMemory, Cards, Dream, brainOptions);

        Func<GameVerdict> gameProbe = () => Gaming
            ? new GameVerdict(true, GameSignal.GameList, @"D:\game\demo.exe", "test")
            : GameVerdict.NotGaming;

        Runtime = new CoreRuntime(
            Db,
            Clock,
            Alarms,
            Modes,
            Cycles,
            rt => new CycleRunner(Cycles, Alarms, Brain, Tools, gameProbe, new NoActiveWork(), Clock, limits, () => rt.AbortReason),
            gameProbe,
            autonomousGate: _ => Budget.CheckAutonomousGate());
        Budget.PolicyChanged += () => Runtime.NotifyBudgetPolicyChanged();
    }

    public void Dispose()
    {
        Runtime.Dispose();
        CostStore.Dispose();
        Db.Dispose();
        Guard.Dispose();
        Temp.Dispose();
    }
}

public sealed class BrainEndToEndTests
{
    [Fact]
    public async Task Acceptance_Wake_Decide_With_Tool_Calls_SetAlarm_And_Sleep_End_To_End()
    {
        var mock = new MockLlmHandler();
        using var rig = new BrainTestRig("e2e-full", mock);

        // 准备托管区文件、活跃项目、历史记忆
        var samplePath = Path.Combine(rig.ManagedDir, "notes.txt");
        File.WriteAllText(samplePath, "待整理的项目备忘");
        await rig.Memory.UpsertProjectAsync("P1", "下载整理", "按周归档旧文件", MemoryProvenance.UserSaid, "active", "已开始", ct: TestContext.Current.CancellationToken);
        await rig.Memory.AddFactAsync("桌面状态", "桌面目前有 3 个临时文件", 0.9, MemoryProvenance.LocalObservation, false, ct: TestContext.Current.CancellationToken);

        mock.Enqueue(
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("tc_1", "list_dir", new JsonObject { ["path"] = rig.ManagedDir }),
            ]),
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("tc_2", "read_text", new JsonObject { ["path"] = samplePath }),
                new MockToolCall("tc_3", "set_alarm", new JsonObject { ["delay_minutes"] = 45, ["reason"] = "45分钟后复查整理结果" }),
            ]),
            new MockLlmStep(Text: "已完成目录检查与文档读取，并定了 45 分钟后的闹钟。"));

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "首次唤醒");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        var cycle = Assert.Single(rig.Cycles.Recent(10));
        Assert.Equal("completed", cycle.Status);
        Assert.Equal("Sleep", cycle.State);
        Assert.Contains("list_dir", rig.Tools.CalledTools);
        Assert.Contains("read_text", rig.Tools.CalledTools);

        // 模型设定的 45 分钟闹钟生效
        var nextAlarm = Assert.Single(rig.Alarms.Pending());
        Assert.Equal("45分钟后复查整理结果", nextAlarm.Reason);
        Assert.Equal(rig.Clock.GetUtcNow() + TimeSpan.FromMinutes(45), nextAlarm.Due);

        // 验证交给模型的上下文包含核心记忆、活跃项目、快照与账本
        var firstReqBody = rig.MockLlm.CapturedRequests[0].RawBody;
        Assert.Contains("核心记忆", firstReqBody);
        Assert.Contains("下载整理", firstReqBody);
        Assert.Contains("花费账本", firstReqBody);
        Assert.Contains("Sandbox", firstReqBody);

        // 情节日志完整保存
        var ep = Assert.Single(rig.Memory.RecentEpisodes(5));
        Assert.Equal(cycle.CycleId, ep.CycleId);
        Assert.False(ep.Tainted);
    }

    [Fact]
    public async Task When_model_forgets_to_set_alarm_rule_engine_sets_fallback_alarm_with_reason()
    {
        var mock = new MockLlmHandler([
            new MockLlmStep(Text: "我检查完了，直接睡觉（忘了定闹钟）。"),
        ]);
        using var rig = new BrainTestRig("e2e-noalarm", mock);

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        var cycle = Assert.Single(rig.Cycles.Recent(10));
        Assert.Equal("completed", cycle.Status);
        var alarm = Assert.Single(rig.Alarms.Pending());
        Assert.Contains("fallback:", alarm.Reason);
        Assert.Equal(rig.Clock.GetUtcNow() + TimeSpan.FromMinutes(60), alarm.Due);
    }

    [Fact]
    public async Task Single_cycle_tool_call_limit_stops_at_20_and_still_sets_alarm()
    {
        var mock = new MockLlmHandler();
        using var rig = new BrainTestRig("e2e-limit20", mock);

        // 构造一个持续返回工具调用的脚本（每轮 5 次，超过 20 次上限）
        for (var i = 0; i < 6; i++)
        {
            mock.Enqueue(new MockLlmStep(ToolCalls:
            [
                new MockToolCall($"c{i}_1", "stat", new JsonObject { ["path"] = rig.FreeDir }),
                new MockToolCall($"c{i}_2", "stat", new JsonObject { ["path"] = rig.FreeDir }),
                new MockToolCall($"c{i}_3", "stat", new JsonObject { ["path"] = rig.FreeDir }),
                new MockToolCall($"c{i}_4", "stat", new JsonObject { ["path"] = rig.FreeDir }),
                new MockToolCall($"c{i}_5", "stat", new JsonObject { ["path"] = rig.FreeDir }),
            ]));
        }

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        var cycle = Assert.Single(rig.Cycles.Recent(10));
        Assert.Equal("completed", cycle.Status);
        Assert.Equal("tool_call_limit", cycle.Note);
        Assert.Equal(20, cycle.ToolCalls);
        Assert.Equal(20, rig.Tools.CalledTools.Count);
        Assert.Single(rig.Alarms.Pending());
    }

    [Fact]
    public async Task Single_cycle_time_limit_stops_at_15_minutes_and_still_sets_alarm()
    {
        var mock = new MockLlmHandler();
        using var rig = new BrainTestRig("e2e-limit15m", mock);

        rig.Tools.OnBeforeCall = (_, _) => rig.Clock.SetNow(rig.Clock.GetUtcNow() + TimeSpan.FromMinutes(5));
        for (var i = 0; i < 5; i++)
        {
            mock.Enqueue(new MockLlmStep(ToolCalls:
            [
                new MockToolCall($"t{i}", "stat", new JsonObject { ["path"] = rig.FreeDir }),
            ]));
        }

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        var cycle = Assert.Single(rig.Cycles.Recent(10));
        Assert.Equal("completed", cycle.Status);
        Assert.Equal("time_limit", cycle.Note);
        Assert.True(cycle.ToolCalls < 5);
        Assert.Single(rig.Alarms.Pending());
    }

    [Fact]
    public async Task Non_blocking_delete_and_escalation_cards_are_tracked_and_checked_on_next_cycle()
    {
        var mock = new MockLlmHandler();
        using var rig = new BrainTestRig("e2e-cards", mock);

        var z2File = Path.Combine(rig.ManagedDir, "old.tmp");
        File.WriteAllText(z2File, "old cache");
        var z0File = Path.Combine(rig.ForbiddenDir, "secret_note.txt");
        File.WriteAllText(z0File, "这是用户批准后才可读的 Z0 内容");

        // 周期 1：申请删除 Z2 文件 + 越权读 Z0 文件（均不阻塞，返回卡片号）
        mock.Enqueue(
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("del_1", "request_delete_file", new JsonObject { ["path"] = z2File, ["reason"] = "测试过期临时文件" }),
                new MockToolCall("esc_1", "read_text", new JsonObject { ["path"] = z0File, ["reason"] = "需要主人批准后核对内容" }),
                new MockToolCall("al_1", "set_alarm", new JsonObject { ["delay_minutes"] = 15, ["reason"] = "复查待确认卡片" }),
            ]),
            new MockLlmStep(Text: "已生成删除卡片与越权卡片，不阻塞等待。"));

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        var tracked = rig.Cards.PendingCards();
        Assert.Equal(2, tracked.Count);
        var escCard = tracked.Single(c => c.Kind == "escalation");

        // 主人在审批管道批准越权卡片
        var approveArgs = new Dictionary<string, JsonElement>
        {
            ["card_id"] = JsonSerializer.SerializeToElement(escCard.CardId),
        };
        var apRes = rig.Guard.Approve("cards.confirm", approveArgs);
        Assert.False(apRes.IsError, apRes.Body.ToJsonString());

        // 周期 2：自动复查待确认卡片（调用 card_status）
        mock.Enqueue(
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("al_2", "set_alarm", new JsonObject { ["delay_minutes"] = 60, ["reason"] = "常规复查" }),
            ]),
            new MockLlmStep(Text: "已检查卡片状态。"));

        rig.Clock.Advance(TimeSpan.FromMinutes(15));
        await rig.Runtime.DrainAsync();

        Assert.Contains("card_status", rig.Tools.CalledTools);
        var updatedEsc = rig.Cards.AllCards().Single(c => c.CardId == escCard.CardId);
        Assert.Equal("Executed", updatedEsc.Status);
    }

    [Fact]
    public async Task User_command_during_gaming_produces_light_reply_with_zero_tool_calls()
    {
        var mock = new MockLlmHandler([
            new MockLlmStep(Text: "好嘞，等你打完游戏我再帮你整理下载目录！"),
        ]);
        using var rig = new BrainTestRig("e2e-gaming-light", mock);
        rig.Gaming = true;

        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        Assert.Equal(CommandDisposition.Accepted, rig.Runtime.SubmitCommand("cmd1", "一会帮我看看下载目录"));
        await rig.Runtime.DrainAsync();

        var cycle = Assert.Single(rig.Cycles.Recent(10));
        Assert.True(cycle.LightOnly);
        Assert.Equal("completed", cycle.Status);
        Assert.Equal(0, cycle.ToolCalls);
        Assert.Empty(rig.Tools.CalledTools);
        Assert.Contains("打完游戏", rig.Brain.LastReply);
    }

    [Fact]
    public async Task Unconfigured_or_failing_llm_degrades_cleanly_to_rule_engine()
    {
        // 情况 A：未配置模型 → 规则引擎
        using (var unconfigured = new BrainTestRig("e2e-unconf", configureLlm: false))
        {
            unconfigured.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
            unconfigured.Runtime.Start("restart");
            await unconfigured.Runtime.DrainAsync();
            unconfigured.Clock.Advance(TimeSpan.FromMinutes(10));
            await unconfigured.Runtime.DrainAsync();

            var c = Assert.Single(unconfigured.Cycles.Recent(10));
            Assert.Equal("completed", c.Status);
            Assert.True(unconfigured.Brain.LastCycleUsedFallback);
            Assert.Empty(unconfigured.MockLlm.CapturedRequests);
            Assert.Contains("rule_engine:", Assert.Single(unconfigured.Alarms.Pending()).Reason);
        }

        // 情况 B：模型返回 HTTP 500 → 降级为规则引擎，周期不崩溃且定好默认闹钟
        var failingMock = new MockLlmHandler([
            new MockLlmStep(StatusCode: HttpStatusCode.InternalServerError, ErrorBody: "{\"error\":\"upstream_down\"}"),
        ]);
        using (var failed = new BrainTestRig("e2e-fail", failingMock))
        {
            failed.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
            failed.Runtime.Start("restart");
            await failed.Runtime.DrainAsync();
            failed.Clock.Advance(TimeSpan.FromMinutes(10));
            await failed.Runtime.DrainAsync();

            var c = Assert.Single(failed.Cycles.Recent(10));
            Assert.Equal("completed", c.Status);
            Assert.True(failed.Brain.LastCycleUsedFallback);
            Assert.Contains("rule_engine:", Assert.Single(failed.Alarms.Pending()).Reason);
        }
    }

    [Fact]
    public async Task Unregistered_tool_calls_are_denied_and_rejected_alarm_can_be_corrected_by_model()
    {
        var mock = new MockLlmHandler([
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("bad1", "format_c_drive", new JsonObject()),
                new MockToolCall("bad_alarm", "set_alarm", new JsonObject { ["delay_minutes"] = 2, ["reason"] = "too short" }),
            ]),
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("good_alarm", "set_alarm", new JsonObject { ["delay_minutes"] = 30, ["reason"] = "修正为 30 分钟后复查" }),
            ]),
            new MockLlmStep(Text: "已修正闹钟并结束本周期。"),
        ]);
        using var rig = new BrainTestRig("e2e-deny-tool", mock);

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        Assert.DoesNotContain("format_c_drive", rig.Tools.CalledTools);
        var alarm = Assert.Single(rig.Alarms.Pending());
        Assert.Equal("修正为 30 分钟后复查", alarm.Reason);
        Assert.Equal(rig.Clock.GetUtcNow() + TimeSpan.FromMinutes(30), alarm.Due);
    }
}
