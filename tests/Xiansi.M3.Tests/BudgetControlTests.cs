using System.Text.Json.Nodes;
using Xiansi.Core.Wake;
using Xiansi.Llm;

namespace Xiansi.M3.Tests;

public sealed class BudgetControlTests
{
    [Fact]
    public async Task Acceptance_Daily_limit_pauses_autonomous_wake_while_user_commands_still_run_and_count()
    {
        // 单价 1,000,000 元 / 1M tokens → 1 token = 1 元，方便精确控费
        var cfg = MockLlmHandler.SingleEndpointConfig(
            inputPricePerMillion: 1_000_000m,
            outputPricePerMillion: 0m,
            budget: new BudgetConfig { DailyLimitCny = 8m, DailyEnabled = true, HourlySpikeEnabled = false, MonthlyEnabled = true });

        var mock = new MockLlmHandler([
            // 周期 1 花费 ¥9（超出日上限 ¥8）
            new MockLlmStep(
                ToolCalls: [new MockToolCall("a1", "set_alarm", new JsonObject { ["delay_minutes"] = 10, ["reason"] = "下次检查" })],
                InputTokens: 9,
                OutputTokens: 0),
            new MockLlmStep(Text: "周期 1 完成", InputTokens: 0, OutputTokens: 0),
            // 后续用户指令花费 ¥2
            new MockLlmStep(Text: "收到主人指令，已处理。", InputTokens: 2, OutputTokens: 0),
        ]);

        using var rig = new BrainTestRig("budget-daily", mock, cfg);
        var alerts = new List<BudgetAlert>();
        rig.Budget.BudgetExceeded += a => alerts.Add(a);

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "wake1");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();

        // 周期 1 运行并花掉 ¥9
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();
        Assert.Single(rig.Cycles.Recent(10));
        Assert.NotEmpty(alerts);
        Assert.Contains("daily_limit", alerts[0].BreachedThresholds);

        // 下一个闹钟到期：自主唤醒被暂停，不会开启第 2 个自主周期
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();
        Assert.Single(rig.Cycles.Recent(10));
        Assert.True(rig.Runtime.IsBudgetPaused);
        Assert.Contains("daily_limit", rig.Runtime.BudgetPauseReason);

        // 但用户指令照常执行，且同样计入花费（总计 ¥9 + ¥2 = ¥11）
        Assert.Equal(CommandDisposition.Accepted, rig.Runtime.SubmitCommand("u1", "查一下状态"));
        await rig.Runtime.DrainAsync();
        Assert.Equal(2, rig.Cycles.Recent(10).Count);
        Assert.Equal("UserCommand", rig.Cycles.Recent(10)[0].Source);
        Assert.Equal(11m, rig.Budget.GetSnapshot().DailySpentCny);
    }

    [Fact]
    public async Task Hourly_spike_and_monthly_limit_pause_autonomous_wakes_and_live_edit_disable_and_override_take_effect_immediately()
    {
        var cfg = MockLlmHandler.SingleEndpointConfig(
            inputPricePerMillion: 1_000_000m,
            outputPricePerMillion: 0m,
            budget: new BudgetConfig { HourlySpikeLimitCny = 5m, HourlySpikeEnabled = true, DailyLimitCny = 8m, DailyEnabled = true, MonthlyLimitCny = 60m, MonthlyEnabled = true });

        var mock = new MockLlmHandler(dynamicResponder: _ => new MockLlmStep(Text: "ok", InputTokens: 1, OutputTokens: 0));
        using var rig = new BrainTestRig("budget-controls", mock, cfg);
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();

        // 1) 1 小时飙升熔断（¥5）
        rig.Budget.RecordUsage(BudgetController.SourceCore, ModelTier.Main, "mock", 5, 0, 5m, "C0");
        Assert.True(rig.Budget.GetSnapshot().AutonomousPaused);
        Assert.Contains("hourly_spike", rig.Budget.GetSnapshot().BreachedThresholds);

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "a1");
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();
        Assert.Empty(rig.Cycles.Recent(10));
        Assert.True(rig.Runtime.IsBudgetPaused);

        // 2) 临时放行：立即恢复并运行刚才暂停的自主唤醒
        rig.Budget.GrantTemporaryOverride("临时放行测试", duration: TimeSpan.FromHours(1), extraCny: 3m);
        await rig.Runtime.DrainAsync();
        Assert.Single(rig.Cycles.Recent(10));
        Assert.False(rig.Runtime.IsBudgetPaused);

        // 撤销临时放行 → 再次触及熔断
        rig.Budget.RevokeTemporaryOverride();
        Assert.True(rig.Budget.GetSnapshot().AutonomousPaused);

        // 3) 运行中调高阈值：立即生效
        rig.Budget.UpdateConfig(rig.Budget.Config with { HourlySpikeLimitCny = 10m });
        Assert.False(rig.Budget.GetSnapshot().AutonomousPaused);

        // 4) 月上限触发（跨天累计超过 ¥60）
        rig.Budget.RecordUsage(BudgetController.SourceCore, ModelTier.Main, "mock", 55, 0, 55m, "C_month");
        Assert.True(rig.Budget.GetSnapshot().AutonomousPaused);
        Assert.Contains("monthly_limit", rig.Budget.GetSnapshot().BreachedThresholds);

        // 5) 单独关闭月上限和日上限和小时熔断 → 立即放行
        rig.Budget.UpdateConfig(rig.Budget.Config with { MonthlyEnabled = false, DailyEnabled = false, HourlySpikeEnabled = false });
        Assert.False(rig.Budget.GetSnapshot().AutonomousPaused);
    }

    [Fact]
    public void Guard_review_cost_from_guard_status_is_synced_idempotently_into_core_ledger()
    {
        using var temp = new M3Temp("budget-guard-sync");
        var clock = new Xiansi.M2.Testing.ManualTimeProvider();
        using var store = new SqliteCostStore(temp.File("cost.db"));
        var budget = new BudgetController(store, clock, new BudgetConfig { DailyLimitCny = 8m, HourlySpikeLimitCny = 5m, MonthlyLimitCny = 60m });

        var statusJson = new JsonObject
        {
            ["ok"] = true,
            ["mode"] = "Sandbox",
            ["reviewer_configured"] = true,
            ["reviewer_calls"] = 2,
            ["reviewer_cost_cny"] = 5.5m,
            ["reviewer_recent_costs"] = new JsonArray(
                new JsonObject { ["id"] = "R1", ["at_utc"] = clock.GetUtcNow().ToString("O"), ["model"] = "triage", ["input_tokens"] = 100, ["output_tokens"] = 20, ["cost_cny"] = 2.5m },
                new JsonObject { ["id"] = "R2", ["at_utc"] = clock.GetUtcNow().ToString("O"), ["model"] = "triage", ["input_tokens"] = 120, ["output_tokens"] = 30, ["cost_cny"] = 3.0m }),
        };

        // 同步两次必须幂等，不重复记账
        budget.SyncGuardReviewCost(statusJson);
        budget.SyncGuardReviewCost(statusJson);

        var snap = budget.GetSnapshot();
        Assert.Equal(5.5m, snap.GuardReviewCostCny);
        Assert.Equal(5.5m, snap.HourlySpentCny);
        Assert.Equal(5.5m, snap.DailySpentCny);
        // Guard 审查费用本身就触发了 1 小时 ¥5 飙升熔断
        Assert.True(snap.AutonomousPaused);
        Assert.Contains("hourly_spike", snap.BreachedThresholds);
    }
}
