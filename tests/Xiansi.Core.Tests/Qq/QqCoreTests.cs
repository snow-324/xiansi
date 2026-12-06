#pragma warning disable xUnit1051
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Modes;
using Xiansi.Core.Qq;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests.Qq;

/// <summary>
/// M9-QQ-1 Core 侧测试：
/// 1. 私聊合批三种结束条件（安静够时长 / 到达最长等待 / 条数到上限）；
/// 2. 离线补读批次处理；
/// 3. 不调用发送工具时周期正常结束；
/// 4. 游戏期间主人私聊照常唤醒（轻回复），其他来源不唤醒；
/// 5. 游标持久化，重启后不重复处理、不漏处理。
/// </summary>
public sealed class QqCoreTests : IDisposable
{
    private readonly Rig _rig = new(tools: 0);

    public void Dispose() => _rig.Dispose();

    private static QqInboxItem MakeItem(long seq, string text, string sessionKey = "private:10001", string trust = "owner", bool offline = false) =>
        new(seq, sessionKey, $"mid-{seq}", trust == "owner" ? 10001 : 20001, trust == "owner" ? "主人" : "路人",
            trust, Tainted: trust != "owner", text, offline, Wake: true, "2026-12-06T08:00:00Z");

    [Fact]
    public void PrivateDebouncer_flushes_on_quiet_window_max_wait_and_max_messages()
    {
        var clock = new ManualTimeProvider();
        var batches = new List<QqPrivateBatch>();
        using var debouncer = new PrivateDebouncer(clock, batches.Add, new PrivateDebouncerOptions
        {
            QuietWindow = TimeSpan.FromSeconds(5),
            MaxWait = TimeSpan.FromSeconds(30),
            MaxMessages = 25,
        });

        // 1. 安静 5 秒合批
        debouncer.Enqueue(MakeItem(1, "在吗"));
        clock.Advance(TimeSpan.FromSeconds(3));
        Assert.Empty(batches);
        debouncer.Enqueue(MakeItem(2, "帮我看个东西"));
        clock.Advance(TimeSpan.FromSeconds(4));
        Assert.Empty(batches);
        clock.Advance(TimeSpan.FromSeconds(1));
        Assert.Single(batches);
        Assert.Equal("quiet_window", batches[0].FlushReason);
        Assert.Equal(2, batches[0].Items.Count);
        Assert.Equal("seq:1-2", batches[0].BatchId);

        // 2. 持续每 3 秒发一条，到达 30 秒最长等待强制合批
        batches.Clear();
        for (var i = 1; i <= 10; i++)
        {
            debouncer.Enqueue(MakeItem(10 + i, $"连续消息 {i}"));
            clock.Advance(TimeSpan.FromSeconds(3));
        }

        Assert.Single(batches);
        Assert.Equal("max_wait", batches[0].FlushReason);
        Assert.Equal(10, batches[0].Items.Count);

        // 3. 攒满 25 条立即合批
        batches.Clear();
        for (var i = 1; i <= 25; i++)
        {
            debouncer.Enqueue(MakeItem(100 + i, $"刷条数 {i}"));
        }

        Assert.Single(batches);
        Assert.Equal("max_messages", batches[0].FlushReason);
        Assert.Equal(25, batches[0].Items.Count);
    }

    [Fact]
    public async Task Offline_catchup_batch_has_sleep_prompt_and_no_send_tool_completes_normally()
    {
        await _rig.StartAsync();

        var fakeClient = new FakeInboxClient();
        fakeClient.EnqueueResponse(new QqInboxWaitResponse(
        [
            MakeItem(1, "昨晚发的 1", offline: true),
            MakeItem(2, "昨晚发的 2", offline: true),
        ], NextSeq: 2));

        using var poller = new QqInboxPoller(_rig.Db, fakeClient, _rig.Runtime, _rig.Clock);
        var fetched = await poller.PollOnceAsync();
        Assert.Equal(2, fetched);
        await _rig.Runtime.DrainAsync();

        // 离线批次直接触发周期，提示词包含「这些是你睡着时收到的」，且不调用发送工具周期正常结束
        Assert.Single(_rig.Decider.Contexts);
        var ctx = _rig.Decider.Contexts[0];
        Assert.Equal(WakeSource.ChannelMessage, ctx.Request.Source);
        Assert.Contains("这些是你睡着时收到的", ctx.Request.CommandText);

        var cycles = _rig.AllCycles();
        Assert.Single(cycles);
        Assert.Equal("completed", cycles[0].Status);
        Assert.Equal(0, cycles[0].ToolCalls);
    }

    [Fact]
    public async Task Gaming_wakes_owner_private_light_reply_but_ignores_non_owner()
    {
        await _rig.StartAsync();
        _rig.Game.Gaming = true;

        var fakeClient = new FakeInboxClient();
        fakeClient.EnqueueResponse(new QqInboxWaitResponse(
        [
            MakeItem(1, "群消息", sessionKey: "group:30001", trust: "social"),
            MakeItem(2, "陌生人私聊", sessionKey: "private:20001", trust: "social"),
            MakeItem(3, "主人私聊问候", sessionKey: "private:10001", trust: "owner"),
        ], NextSeq: 3));

        using var poller = new QqInboxPoller(_rig.Db, fakeClient, _rig.Runtime, _rig.Clock);
        await poller.PollOnceAsync();
        await _rig.AdvanceAsync(TimeSpan.FromSeconds(5));

        // 只有主人私聊唤醒了周期，且标记为 LightOnly=true
        Assert.Single(_rig.Decider.Contexts);
        var ctx = _rig.Decider.Contexts[0];
        Assert.Equal(WakeSource.ChannelMessage, ctx.Request.Source);
        Assert.True(ctx.Request.LightOnly);
        Assert.Contains("主人私聊问候", ctx.Request.CommandText);
        Assert.DoesNotContain("群消息", ctx.Request.CommandText);
        Assert.DoesNotContain("陌生人私聊", ctx.Request.CommandText);
    }

    [Fact]
    public async Task Cursor_persists_across_restart_without_duplicate_or_loss()
    {
        await _rig.StartAsync();
        var fakeClient = new FakeInboxClient();
        fakeClient.EnqueueResponse(new QqInboxWaitResponse([MakeItem(1, "第一条"), MakeItem(2, "第二条")], NextSeq: 2));

        using (var poller1 = new QqInboxPoller(_rig.Db, fakeClient, _rig.Runtime, _rig.Clock))
        {
            await poller1.PollOnceAsync();
            Assert.Equal(2, poller1.LastSeq);
            await _rig.AdvanceAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Single(_rig.Decider.Contexts);

        // 模拟重启：重新打开 core.db 与 CoreRuntime，新的 QqInboxPoller 应从 seq=2 继续拉取
        _rig.Crash();
        await _rig.StartAsync();

        var fakeClient2 = new FakeInboxClient();
        fakeClient2.EnqueueResponse(new QqInboxWaitResponse([MakeItem(3, "重启后的第三条")], NextSeq: 3));

        using (var poller2 = new QqInboxPoller(_rig.Db, fakeClient2, _rig.Runtime, _rig.Clock))
        {
            Assert.Equal(2, poller2.LastSeq);
            await poller2.PollOnceAsync();
            Assert.Equal(2, fakeClient2.RequestedAfterSeqs[0]);
            Assert.Equal(3, poller2.LastSeq);
            await _rig.AdvanceAsync(TimeSpan.FromSeconds(5));
        }

        Assert.Equal(2, _rig.Decider.Contexts.Count);
        Assert.Contains("重启后的第三条", _rig.Decider.Contexts[1].Request.CommandText);
    }

    [Fact]
    public void BrainToolCatalog_registers_qq_tools()
    {
        Assert.Contains("qq_recent_messages", BrainToolCatalog.GuardToolNames);
        Assert.Contains("qq_send_private", BrainToolCatalog.GuardToolNames);
        Assert.Contains("qq_send_group", BrainToolCatalog.GuardToolNames);
        Assert.Contains("qq_recent_messages", BrainToolCatalog.QqReadToolNames);
        var names = BrainToolCatalog.BuildTools().Select(t => t.Name).ToHashSet(StringComparer.Ordinal);
        Assert.Contains("qq_recent_messages", names);
        Assert.Contains("qq_send_private", names);
        Assert.Contains("qq_send_group", names);
    }

    private sealed class FakeInboxClient : IQqInboxClient
    {
        private readonly Queue<QqInboxWaitResponse> _responses = new();
        public List<long> RequestedAfterSeqs { get; } = [];

        public void EnqueueResponse(QqInboxWaitResponse r) => _responses.Enqueue(r);

        public Task<QqInboxWaitResponse?> WaitAsync(long afterSeq, int timeoutMs, CancellationToken ct)
        {
            RequestedAfterSeqs.Add(afterSeq);
            return Task.FromResult<QqInboxWaitResponse?>(_responses.Count > 0 ? _responses.Dequeue() : new QqInboxWaitResponse([], afterSeq));
        }
    }
}
