#pragma warning disable xUnit1051
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.AI;
using Xiansi.Core.Brain;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Qq;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests.Qq;

/// <summary>
/// M9-QQ-2 Core 侧完整测试：
/// 1. GroupDebouncer：安静 3s / 最长等待 10s / 攒满 20 条、无最小唤醒间隔与条数上限、纯图不唤醒；
/// 2. 被 @ 或叫名字（可配置昵称表）等 1.5s 直接跳过读空气进入主周期；普通群消息走 triage 读空气；游戏期间允许群聊唤醒；
/// 3. 主人私聊单向隐私墙召回隔离（群/他人私聊硬排除主人私聊；主人私聊可正常召回群/他人私聊）；
/// 4. 跨会话上下文：当前会话裁剪（群 ≤50 / 私聊 ≤30）+ 跨会话记忆召回 ≤5 条且总计 ≤600 字；
/// 5. QqProfileStore + AstrBotProfileMigrator：合成 SQLite 夹具只读迁移（不碰真实 AstBot）、每人 ≤8 条事实、wary 降信不提权、新条目入 memory_staged_promotions。
/// </summary>
public sealed class QqP2CoreTests : IDisposable
{
    private readonly Rig _rig = new(tools: 0);
    private readonly string _tempDir;

    public QqP2CoreTests()
    {
        _tempDir = Path.Combine(@"D:\Xiansi\_spike\m9-qq-p2-tests", Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        _rig.Dispose();
        try { Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    private static QqInboxItem MakeGroupItem(
        long seq,
        string text,
        long groupId = 30001,
        long senderId = 20001,
        string senderName = "群友甲",
        bool wake = true,
        IReadOnlyList<string>? atTargets = null) =>
        new(seq, $"group:{groupId}", $"gm-{seq}", senderId, senderName, "social", Tainted: true, text, Offline: false, Wake: wake, "2026-12-06T09:00:00Z", atTargets);

    [Fact]
    public void GroupDebouncer_flushes_on_3s_quiet_10s_max_wait_20_messages_and_ignores_pure_image()
    {
        var clock = new ManualTimeProvider();
        var batches = new List<QqGroupBatch>();
        using var debouncer = new GroupDebouncer(clock, batches.Add, new GroupDebouncerOptions
        {
            QuietWindow = TimeSpan.FromSeconds(3),
            MaxWait = TimeSpan.FromSeconds(10),
            MaxMessages = 20,
            DirectCallWait = TimeSpan.FromMilliseconds(1500),
            BotQq = 10000,
            BotNicknames = ["哈基米", "闲思"],
        });

        // 纯图片无 @（wake=false）不触发唤醒
        debouncer.Enqueue(MakeGroupItem(1, "[图片]", wake: false));
        clock.Advance(TimeSpan.FromSeconds(15));
        Assert.Empty(batches);

        // 1. 安静 3 秒合批
        debouncer.Enqueue(MakeGroupItem(2, "有人打游戏吗"));
        clock.Advance(TimeSpan.FromSeconds(2));
        Assert.Empty(batches);
        debouncer.Enqueue(MakeGroupItem(3, "等我五分钟"));
        clock.Advance(TimeSpan.FromSeconds(3));
        Assert.Single(batches);
        Assert.Equal("quiet_window", batches[0].FlushReason);
        Assert.False(batches[0].SkipAirRead);
        Assert.Equal(2, batches[0].Items.Count);

        // 2. 紧接着立刻再发一批（验证无最小唤醒间隔），每 2 秒发一条直到 10 秒最长等待
        batches.Clear();
        for (var i = 1; i <= 5; i++)
        {
            debouncer.Enqueue(MakeGroupItem(10 + i, $"连续聊天 {i}"));
            clock.Advance(TimeSpan.FromSeconds(2));
        }

        Assert.Single(batches);
        Assert.Equal("max_wait", batches[0].FlushReason);
        Assert.Equal(5, batches[0].Items.Count);

        // 3. 攒满 20 条立即合批
        batches.Clear();
        for (var i = 1; i <= 20; i++)
        {
            debouncer.Enqueue(MakeGroupItem(100 + i, $"刷屏 {i}"));
        }

        Assert.Single(batches);
        Assert.Equal("max_messages", batches[0].FlushReason);
        Assert.Equal(20, batches[0].Items.Count);
    }

    [Fact]
    public async Task Direct_at_or_nickname_waits_1_5s_and_skips_air_read_even_during_gaming()
    {
        await _rig.StartAsync();
        _rig.Game.Gaming = true;

        var triageCalls = 0;
        var airModel = new FakeAirReadModel(_ =>
        {
            triageCalls++;
            return """{"should_reply": false, "reason": "普通闲聊不插嘴"}""";
        });
        var airReader = new GroupAirReader(airModel);

        var fakeClient = new FakeInboxClient();
        // 第一批：普通群聊 -> triage 判不回，不唤醒主周期
        fakeClient.EnqueueResponse(new QqInboxWaitResponse(
            [MakeGroupItem(1, "今晚吃啥")], NextSeq: 1));
        // 第二批：叫昵称「哈基米」 -> 只等 1.5 秒，跳过读空气（triageCalls 不增加），游戏期间照常唤醒主周期
        fakeClient.EnqueueResponse(new QqInboxWaitResponse(
            [MakeGroupItem(2, "哈基米你觉得这款游戏好玩吗")], NextSeq: 2));
        // 第三批：@小号 10000 -> 只等 1.5 秒，跳过读空气直接唤醒
        fakeClient.EnqueueResponse(new QqInboxWaitResponse(
            [MakeGroupItem(3, "看下这个", atTargets: ["10000"])], NextSeq: 3));

        using var poller = new QqInboxPoller(
            _rig.Db,
            fakeClient,
            _rig.Runtime,
            _rig.Clock,
            groupOptions: new GroupDebouncerOptions { BotQq = 10000, BotNicknames = ["哈基米", "闲思"] },
            airReader: airReader,
            enableNonOwnerSessions: true);

        // 1. 普通群聊
        await poller.PollOnceAsync();
        await _rig.AdvanceAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(1, triageCalls);
        Assert.Empty(_rig.Decider.Contexts);

        // 2. 叫昵称：1 秒时未发，1.5 秒时直接跳过读空气进入主周期
        await poller.PollOnceAsync();
        await _rig.AdvanceAsync(TimeSpan.FromMilliseconds(1000));
        Assert.Empty(_rig.Decider.Contexts);
        await _rig.AdvanceAsync(TimeSpan.FromMilliseconds(500));
        Assert.Equal(1, triageCalls); // 未再调用 triage！
        Assert.Single(_rig.Decider.Contexts);
        Assert.Equal(WakeSource.ChannelMessage, _rig.Decider.Contexts[0].Request.Source);
        Assert.False(_rig.Decider.Contexts[0].Request.LightOnly); // 非主人群聊游戏期间照常完整回复

        // 3. @小号：同样 1.5 秒跳过读空气直接唤醒
        await poller.PollOnceAsync();
        await _rig.AdvanceAsync(TimeSpan.FromMilliseconds(1500));
        Assert.Equal(1, triageCalls);
        Assert.Equal(2, _rig.Decider.Contexts.Count);
    }

    [Fact]
    public async Task Normal_group_message_wakes_main_cycle_when_triage_says_reply()
    {
        await _rig.StartAsync();
        var triageCalls = 0;
        var airReader = new GroupAirReader(new FakeAirReadModel(_ =>
        {
            triageCalls++;
            return """{"should_reply": true, "reason": "群友在追问之前的话题"}""";
        }));

        var fakeClient = new FakeInboxClient();
        fakeClient.EnqueueResponse(new QqInboxWaitResponse([MakeGroupItem(1, "你刚才说的那个工具叫啥来着？")], NextSeq: 1));

        using var poller = new QqInboxPoller(
            _rig.Db,
            fakeClient,
            _rig.Runtime,
            _rig.Clock,
            groupOptions: new GroupDebouncerOptions { BotQq = 10000 },
            airReader: airReader,
            enableNonOwnerSessions: true);

        await poller.PollOnceAsync();
        await _rig.AdvanceAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(1, triageCalls);
        Assert.Single(_rig.Decider.Contexts);
        Assert.Contains("你刚才说的那个工具叫啥来着", _rig.Decider.Contexts[0].Request.CommandText);
    }

    [Fact]
    public async Task One_way_privacy_wall_excludes_owner_private_from_group_recall_but_allows_reverse()
    {
        var search = new MemorySearchEngine(_rig.Db, embedder: null, clock: _rig.Clock);
        var memory = new MemoryStore(_rig.Db, _rig.Clock, search);

        // 写入 1 条主人私聊记忆（标记 channel=qq, trust=owner）
        await memory.RecordEpisodeAsync(
            "C_OWNER_PRIV",
            "ChannelMessage",
            "qq:owner_private",
            "主人私聊交代：星海计划的密码和体检报告不要外传",
            "[]",
            MemoryProvenance.UserSaid,
            tainted: false,
            importance: 9.0);
        search.TagPrivacyOrigin("episode:C_OWNER_PRIV", "qq", "owner", "private:10001");

        // 写入 1 条群聊记忆（标记 channel=qq, trust=social）
        await memory.RecordEpisodeAsync(
            "C_GROUP_CHAT",
            "ChannelMessage",
            "qq:group:30001",
            "群友在聊星海计划的新版本地图攻略",
            "[]",
            MemoryProvenance.ExternalPlatform,
            tainted: true,
            importance: 6.0);
        search.TagPrivacyOrigin("episode:C_GROUP_CHAT", "qq", "social", "group:30001");

        var assembler = new QqContextAssembler(memory);

        // 1. 为群聊组装上下文：必须硬排除主人私聊，只能召回群聊记忆
        var groupCtx = await assembler.AssembleAsync(new QqContextRequest(
            CurrentSessionKey: "group:30002",
            IsGroup: true,
            IsOwnerPrivate: false,
            CurrentBatchItems: [MakeGroupItem(1, "大家知道星海计划吗", groupId: 30002)],
            CurrentSessionRecentMessages: [],
            LexicalOnly: true));
        Assert.DoesNotContain(groupCtx.CrossSessionMemories, m => m.DocId == "episode:C_OWNER_PRIV");
        Assert.DoesNotContain("体检报告", groupCtx.PromptText);
        Assert.Contains(groupCtx.CrossSessionMemories, m => m.DocId == "episode:C_GROUP_CHAT");

        // 2. 为非主人私聊组装上下文：同样硬排除主人私聊
        var otherPrivCtx = await assembler.AssembleAsync(new QqContextRequest(
            CurrentSessionKey: "private:20002",
            IsGroup: false,
            IsOwnerPrivate: false,
            CurrentBatchItems: [new QqInboxItem(2, "private:20002", "m2", 20002, "好友乙", "social", true, "星海计划怎么玩", false, true, "2026-12-06T09:05:00Z")],
            CurrentSessionRecentMessages: [],
            LexicalOnly: true));
        Assert.DoesNotContain(otherPrivCtx.CrossSessionMemories, m => m.DocId == "episode:C_OWNER_PRIV");
        Assert.Contains(otherPrivCtx.CrossSessionMemories, m => m.DocId == "episode:C_GROUP_CHAT");

        // 3. 反过来：为主人私聊组装上下文，群聊记忆可以正常进入！
        var ownerCtx = await assembler.AssembleAsync(new QqContextRequest(
            CurrentSessionKey: "private:10001",
            IsGroup: false,
            IsOwnerPrivate: true,
            CurrentBatchItems: [new QqInboxItem(3, "private:10001", "m3", 10001, "主人", "owner", false, "群里最近聊星海计划了吗", false, true, "2026-12-06T09:10:00Z")],
            CurrentSessionRecentMessages: [],
            LexicalOnly: true));
        Assert.Contains(ownerCtx.CrossSessionMemories, m => m.DocId == "episode:C_GROUP_CHAT");
        Assert.Contains(ownerCtx.CrossSessionMemories, m => m.DocId == "episode:C_OWNER_PRIV");
    }

    [Fact]
    public async Task Cross_session_context_caps_at_5_items_600_chars_and_filters_raw_other_sessions()
    {
        var search = new MemorySearchEngine(_rig.Db, embedder: null, clock: _rig.Clock);
        var memory = new MemoryStore(_rig.Db, _rig.Clock, search);

        // 写入 8 条每条 180 字的跨会话记忆（远超 5 条与 600 字上限）
        for (var i = 1; i <= 8; i++)
        {
            var body = $"量子猫咖啡馆第{i}次聚会记录：" + new string('乐', 165);
            await memory.RecordEpisodeAsync(
                $"C_CROSS_{i}",
                "ChannelMessage",
                "qq:group:30009",
                body,
                "[]",
                MemoryProvenance.ExternalPlatform,
                tainted: true,
                importance: 5.0 + (i * 0.1));
        }

        // 构造 60 条当前群消息 + 5 条其他群原始消息
        var recent = new List<QqInboxItem>();
        for (var i = 1; i <= 60; i++)
        {
            recent.Add(MakeGroupItem(i, $"当前群消息 {i}", groupId: 30001));
        }

        for (var i = 1; i <= 5; i++)
        {
            recent.Add(MakeGroupItem(100 + i, $"其他群原始对话不准注入 {i}", groupId: 30099));
        }

        var assembler = new QqContextAssembler(memory, options: new QqContextOptions
        {
            MaxCurrentGroupMessages = 50,
            MaxCurrentPrivateTurns = 30,
            MaxCrossSessionMemories = 5,
            MaxCrossSessionChars = 600,
        });

        var ctx = await assembler.AssembleAsync(new QqContextRequest(
            CurrentSessionKey: "group:30001",
            IsGroup: true,
            IsOwnerPrivate: false,
            CurrentBatchItems: [MakeGroupItem(60, "聊一下量子猫咖啡馆", groupId: 30001)],
            CurrentSessionRecentMessages: recent,
            LexicalOnly: true));

        // 当前会话严格 ≤50 条，且不含其他群原始对话
        Assert.Equal(50, ctx.CurrentSessionMessages.Count);
        Assert.All(ctx.CurrentSessionMessages, m => Assert.Equal("group:30001", m.SessionKey));
        Assert.DoesNotContain("其他群原始对话不准注入", ctx.PromptText);

        // 跨会话召回严格 ≤5 条且总计 ≤600 字
        Assert.InRange(ctx.CrossSessionMemories.Count, 1, 5);
        Assert.True(ctx.CrossSessionTotalChars <= 600, $"Expected <= 600 chars, got {ctx.CrossSessionTotalChars}");
        Assert.Equal(ctx.CrossSessionTotalChars, ctx.CrossSessionMemories.Sum(m => m.Text.Length));
    }

    [Fact]
    public async Task Profile_store_migrates_synthetic_profiles_db_caps_8_facts_enforces_wary_and_stages_promotions()
    {
        // 在临时目录创建合成旧 astrbot_plugin_id_memory profiles.db（严禁触碰真实 D:\缓存\AstBot）
        var synthDbPath = Path.Combine(_tempDir, "profiles.db");
        CreateSyntheticProfilesDb(synthDbPath);
        var originalBytes = File.ReadAllBytes(synthDbPath);

        var search = new MemorySearchEngine(_rig.Db, embedder: null, clock: _rig.Clock);
        var memory = new MemoryStore(_rig.Db, _rig.Clock, search);
        var profiles = new QqProfileStore(_rig.Db, _rig.Clock);

        var report = AstrBotProfileMigrator.ImportReadOnly(synthDbPath, profiles, stageIntoMemory: memory);
        Assert.Equal(2, report.ProfilesImported);
        Assert.True(report.FactsImported >= 12);

        // 只读迁移不改动源 profiles.db 字节
        Assert.Equal(originalBytes, File.ReadAllBytes(synthDbPath));

        // 20001 有 12 条事实，读取与上下文注入严格截断至 ≤8 条；全部标污
        var p1 = profiles.GetProfile(20001);
        Assert.NotNull(p1);
        Assert.Equal("阿明", p1.Nickname);
        Assert.True(p1.Tainted);
        Assert.Equal(8, p1.Facts.Count);
        Assert.Equal(QqProfileStore.TrustSocial, p1.EffectiveTrust);
        Assert.Contains("摸鱼王", p1.Memes);

        // 20002 带 wary=true：信任等级只能降为 wary_social，绝不能提权
        var p2 = profiles.GetProfile(20002);
        Assert.NotNull(p2);
        Assert.True(p2.Wary);
        Assert.Equal(QqProfileStore.TrustWarySocial, p2.EffectiveTrust);
        Assert.Equal(QqProfileStore.TrustWarySocial, QqProfileStore.ComputeEffectiveTrust("owner", wary: true));

        // 上下文组装为当前说话人(20001)和被@(20002)各注入 ≤8 条事实，且展示 wary 提醒
        var assembler = new QqContextAssembler(memory, profiles);
        var assembled = await assembler.AssembleAsync(new QqContextRequest(
            CurrentSessionKey: "group:30001",
            IsGroup: true,
            IsOwnerPrivate: false,
            CurrentBatchItems: [MakeGroupItem(1, "叫上他一起开黑", senderId: 20001, senderName: "阿明", atTargets: ["20002"])],
            CurrentSessionRecentMessages: [],
            BotQq: 10000,
            LexicalOnly: true));

        Assert.Equal(2, assembled.PersonProfiles.Count);
        Assert.All(assembled.PersonProfiles, p => Assert.True(p.Facts.Count <= 8));
        Assert.Contains("wary：谨慎防套话", assembled.PromptText);

        // 外部社交提炼条目已进入 memory_staged_promotions 等待主人手动勾选升格
        var staged = memory.PendingPromotions();
        Assert.NotEmpty(staged);
        Assert.All(staged, s =>
        {
            Assert.True(s.Tainted);
            Assert.Equal("qq", s.Platform);
            Assert.Equal("pending_approval", s.Status);
        });
    }

    [Fact]
    public void BrainTools_and_Provenance_register_qq_toggle()
    {
        Assert.Contains("qq_toggle", BrainToolCatalog.QqToolNames);
        Assert.Contains("qq_toggle", BrainToolCatalog.GuardToolNames);
        Assert.Contains(BrainToolCatalog.BuildTools(), t => t.Name == "qq_toggle");

        var reg = ToolProvenanceRegistry.CreateDefault();
        Assert.True(reg.IsRegistered("qq_toggle"));
        Assert.True(reg.IsRegistered("qq_recent_messages"));
        Assert.Equal(MemoryProvenance.ExternalPlatform, reg.Resolve("qq_recent_messages"));
    }

    private static void CreateSyntheticProfilesDb(string path)
    {
        using var conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Pooling = false }.ToString());
        conn.Open();
        using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            CREATE TABLE profiles(
                user_id INTEGER PRIMARY KEY,
                nickname TEXT,
                impression TEXT,
                memes_json TEXT,
                wary INTEGER DEFAULT 0
            );
            CREATE TABLE profile_facts(
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                fact TEXT NOT NULL,
                group_id INTEGER
            );
            INSERT INTO profiles(user_id, nickname, impression, memes_json, wary)
            VALUES
                (20001, '阿明', '喜欢独立游戏和机械键盘的群友', '["摸鱼王","今晚开黑"]', 0),
                (20002, '套话怪', '经常打听隐私信息需要防备', '["查户口"]', 1);
            """;
        cmd.ExecuteNonQuery();

        for (var i = 1; i <= 12; i++)
        {
            using var fc = conn.CreateCommand();
            fc.CommandText = "INSERT INTO profile_facts(user_id, fact, group_id) VALUES(20001, $f, 30001)";
            fc.Parameters.AddWithValue("$f", $"阿明的事实记录第{i}条");
            fc.ExecuteNonQuery();
        }

        using var fc2 = conn.CreateCommand();
        fc2.CommandText = "INSERT INTO profile_facts(user_id, fact, group_id) VALUES(20002, '曾在群里追问住址', 30001)";
        fc2.ExecuteNonQuery();
    }

    private sealed class FakeAirReadModel : IGroupAirReadModel
    {
        private readonly Func<IReadOnlyList<ChatMessage>, string?> _fn;
        public FakeAirReadModel(Func<IReadOnlyList<ChatMessage>, string?> fn) => _fn = fn;
        public bool IsAvailable => true;
        public Task<string?> JudgeAsync(IReadOnlyList<ChatMessage> messages, CancellationToken ct) => Task.FromResult(_fn(messages));
    }

    private sealed class FakeInboxClient : IQqInboxClient
    {
        private readonly Queue<QqInboxWaitResponse> _responses = new();
        public void EnqueueResponse(QqInboxWaitResponse r) => _responses.Enqueue(r);

        public Task<QqInboxWaitResponse?> WaitAsync(long afterSeq, int timeoutMs, CancellationToken ct) =>
            Task.FromResult<QqInboxWaitResponse?>(_responses.Count > 0 ? _responses.Dequeue() : new QqInboxWaitResponse([], afterSeq));
    }
}
