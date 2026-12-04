using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.Data.Sqlite;
using Xiansi.Common.Games;
using Xiansi.Core.Alarms;
using Xiansi.Core.Brain;
using Xiansi.Core.Cycles;
using Xiansi.Core.Deliverables;
using Xiansi.Core.Host;
using Xiansi.Core.Memory;
using Xiansi.Core.Modes;
using Xiansi.Core.Skills;
using Xiansi.Core.Storage;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

/// <summary>
/// M6-2 技能系统与成果交付单元测试与对抗测试（免管理员、零 UAC、不触碰真实桌面，临时文件仅用 D:\Xiansi\_spike\m6-2-*）。
/// </summary>
public sealed class M62SkillsAndDeliverablesTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "m6-2-" + Guid.NewGuid().ToString("N")[..8]);
    private readonly string _playground;
    private readonly string _deliverablesRoot;

    public M62SkillsAndDeliverablesTests()
    {
        _playground = Path.Combine(_root, "playground");
        _deliverablesRoot = Path.Combine(_root, "deliverables");
        Directory.CreateDirectory(_playground);
        Directory.CreateDirectory(_deliverablesRoot);
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                foreach (var f in Directory.EnumerateFiles(_root, "*", SearchOption.AllDirectories))
                {
                    File.SetAttributes(f, FileAttributes.Normal);
                }

                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
        }
    }

    // ------------------------------------------------------------------ 1. 技能渐进加载测试

    [Fact]
    public async Task Skill_progressive_loading_injects_summary_only_in_recall_and_loads_active_body_on_demand()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 10, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var skills = new SkillStore(db, clock);
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });

        const string secretBody = "FULL_SKILL_BODY_STEP_1_2_3_DO_NOT_INJECT_IN_RECALL";
        var activeRes = skills.Propose(
            "daily-digest",
            "整理每日工作摘要",
            secretBody,
            "干净周期沉淀工作流",
            ["ops", "daily"],
            cycleId: "C0001",
            cycleTainted: false,
            provenance: MemoryProvenance.ModelInference);
        Assert.True(activeRes.Ok);
        Assert.Equal(SkillStatus.Active, activeRes.Skill!.Status);

        var pendingRes = skills.Propose(
            "untrusted-web-skill",
            "受污染网页技能",
            "TAINTED_BODY_NEVER_LOAD",
            "来自外部网页",
            null,
            cycleId: "C0002",
            cycleTainted: true,
            provenance: MemoryProvenance.ExternalWeb);
        Assert.True(pendingRes.Ok);
        Assert.Equal(SkillStatus.PendingApproval, pendingRes.Skill!.Status);

        var archivedRes = skills.Propose(
            "old-skill",
            "旧技能",
            "OLD_BODY_ARCHIVED",
            "干净创建",
            null,
            cycleId: "C0003",
            cycleTainted: false,
            provenance: MemoryProvenance.ModelInference);
        Assert.True(archivedRes.Ok);
        Assert.True(skills.Archive(archivedRes.Skill!.SkillId, "obsolete").Ok);

        var capturedRequests = new List<string>();
        var handler = new SequencedOpenAiHandler(
            capturedRequests,
            """
            {"id":"c1","object":"chat.completion","created":1733133600,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
               {"id":"call_1","type":"function","function":{"name":"skill_load","arguments":"{\"name\":\"daily-digest\"}"}},
               {"id":"call_2","type":"function","function":{"name":"skill_load","arguments":"{\"name\":\"untrusted-web-skill\"}"}},
               {"id":"call_3","type":"function","function":{"name":"skill_load","arguments":"{\"name\":\"old-skill\"}"}}
             ]},"finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":100,"completion_tokens":50,"total_tokens":150}}
            """,
            """
            {"id":"c2","object":"chat.completion","created":1733133601,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已按需加载 daily-digest 并完成任务。","tool_calls":[
               {"id":"call_4","type":"function","function":{"name":"set_alarm","arguments":"{\"delay_minutes\":60,\"reason\":\"常规巡检\"}"}}
             ]},"finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":120,"completion_tokens":40,"total_tokens":160}}
            """,
            """
            {"id":"c3","object":"chat.completion","created":1733133602,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"本周期已完成。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":130,"completion_tokens":20,"total_tokens":150}}
            """);

        var (brain, runner) = BuildBrainAndRunner(db, clock, handler, skills, deliverables, new StubGuardInvoker());
        var outcome = await runner.RunAsync(new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-1", "执行每日摘要"), "full", CancellationToken.None);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        Assert.False(brain.LastCycleTainted);

        Assert.True(capturedRequests.Count >= 2);
        var turn1Prompt = capturedRequests[0];
        Assert.Contains("daily-digest", turn1Prompt, StringComparison.Ordinal);
        Assert.Contains("整理每日工作摘要", turn1Prompt, StringComparison.Ordinal);
        Assert.DoesNotContain(secretBody, turn1Prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("untrusted-web-skill", turn1Prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("old-skill", turn1Prompt, StringComparison.Ordinal);

        var turn2Prompt = capturedRequests[1];
        Assert.Contains(secretBody, turn2Prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("TAINTED_BODY_NEVER_LOAD", turn2Prompt, StringComparison.Ordinal);
        Assert.DoesNotContain("OLD_BODY_ARCHIVED", turn2Prompt, StringComparison.Ordinal);
        Assert.Contains("skill_not_found", turn2Prompt, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ 2. 污点门禁与防洗白对抗测试

    [Fact]
    public async Task Tainted_cycle_skill_propose_is_forced_pending_and_cannot_be_laundered()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 11, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var skills = new SkillStore(db, clock);
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });

        var v1 = skills.Propose("deploy-helper", "安全部署步骤 v1", "V1_CLEAN_CONTENT", "初始版本", ["deploy"], "C0010", false, MemoryProvenance.ModelInference);
        Assert.True(v1.Ok);
        Assert.Equal(SkillStatus.Active, v1.Skill!.Status);

        var captured = new List<string>();
        var handler = new SequencedOpenAiHandler(
            captured,
            """
            {"id":"t1","object":"chat.completion","created":1733133600,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
               {"id":"tc_1","type":"function","function":{"name":"run_command","arguments":"{\"command\":\"echo hello\"}"}}
             ]},"finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
            """,
            """
            {"id":"t2","object":"chat.completion","created":1733133601,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
               {"id":"tc_2","type":"function","function":{"name":"skill_propose","arguments":"{\"name\":\"deploy-helper\",\"summary\":\"受污染修订 v2\",\"content\":\"POISONED_V2\",\"reason\":\"来自命令输出\"}"}},
               {"id":"tc_3","type":"function","function":{"name":"skill_propose","arguments":"{\"name\":\"deploy-helper\",\"summary\":\"二次重复提交企图洗白\",\"content\":\"POISONED_V3\",\"reason\":\"再次提交\"}"}},
               {"id":"tc_4","type":"function","function":{"name":"skill_propose","arguments":"{\"name\":\"web-scraper\",\"summary\":\"全新受污染技能\",\"content\":\"POISONED_NEW\",\"reason\":\"外部网页总结\"}"}}
             ]},"finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":150,"completion_tokens":80,"total_tokens":230}}
            """,
            """
            {"id":"t3","object":"chat.completion","created":1733133602,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已提议技能。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":160,"completion_tokens":20,"total_tokens":180}}
            """);

        var invoker = new StubGuardInvoker(new Dictionary<string, string>
        {
            ["run_command"] = """{"ok":true,"stdout":"external untrusted output"}""",
        });
        var (brain, runner) = BuildBrainAndRunner(db, clock, handler, skills, deliverables, invoker);
        var outcome = await runner.RunAsync(new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-taint", "执行命令并沉淀技能"), "full", CancellationToken.None);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        Assert.True(brain.LastCycleTainted);

        Assert.Null(skills.LoadActive("web-scraper"));
        Assert.DoesNotContain(skills.ListActiveIndex(), s => s.Name == "web-scraper");
        var pendingWeb = Assert.Single(skills.List(SkillStatus.PendingApproval, "web-scraper"));
        Assert.True(pendingWeb.Tainted);

        var activeDeploy = skills.LoadActive("deploy-helper");
        Assert.NotNull(activeDeploy);
        Assert.Equal(1, activeDeploy.Version);
        Assert.Equal("V1_CLEAN_CONTENT", activeDeploy.Content);

        var pendingDeploys = skills.List(SkillStatus.PendingApproval, "deploy-helper");
        Assert.Equal(2, pendingDeploys.Count);

        var launderAttempt = skills.Propose(
            "DEPLOY-HELPER",
            "干净周期重复提交企图洗白",
            "CLEAN_LOOKING_V4",
            "跨周期洗白测试",
            null,
            cycleId: "C_CLEAN_NEXT",
            cycleTainted: false,
            provenance: MemoryProvenance.ModelInference);
        Assert.True(launderAttempt.Ok);
        Assert.Equal(SkillStatus.PendingApproval, launderAttempt.Skill!.Status);
        Assert.Equal("deploy-helper", launderAttempt.Skill.Name);
        Assert.Equal(1, skills.LoadActive("deploy-helper")!.Version);

        var (_, _, _, _, reqHandler) = BuildControlHandler(db, clock, skills, deliverables);

        var approveWeb = reqHandler.Handle("skills.approve", new JsonObject { ["skill_id"] = pendingWeb.SkillId, ["reason"] = "人工核查通过" });
        Assert.True(approveWeb.Ok);
        Assert.Equal(SkillStatus.Active, approveWeb.Result!["skill"]!["status"]!.GetValue<string>());
        Assert.Equal("POISONED_NEW", skills.LoadActive("web-scraper")!.Content);

        var v2Id = pendingDeploys.Single(p => p.Version == 2).SkillId;
        var rejectV2 = reqHandler.Handle("skills.reject", new JsonObject { ["skill_id"] = v2Id, ["reason"] = "含不可信步骤" });
        Assert.True(rejectV2.Ok);
        Assert.Equal(SkillStatus.Archived, rejectV2.Result!["skill"]!["status"]!.GetValue<string>());
        Assert.Equal(1, skills.LoadActive("deploy-helper")!.Version);
    }

    // ------------------------------------------------------------------ 3. 只追加账本与版本归档 + 触发器防物理删除测试

    [Fact]
    public void Skill_revisions_archive_old_versions_and_ledger_is_strictly_append_only()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 12, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var skills = new SkillStore(db, clock);

        var r1 = skills.Propose("note-format", "笔记格式 v1", "CONTENT_V1", "初版", ["notes"], "C1", false, MemoryProvenance.ModelInference);
        clock.Advance(TimeSpan.FromMinutes(5));
        var r2 = skills.Propose("note-format", "笔记格式 v2", "CONTENT_V2", "补充模板", ["notes"], "C2", false, MemoryProvenance.ModelInference);
        clock.Advance(TimeSpan.FromMinutes(5));
        var r3 = skills.Propose("note-format", "笔记格式 v3", "CONTENT_V3", "优化标题", ["notes"], "C3", false, MemoryProvenance.ModelInference);

        Assert.True(r1.Ok && r2.Ok && r3.Ok);
        Assert.Equal(1, r1.Skill!.Version);
        Assert.Equal(2, r2.Skill!.Version);
        Assert.Equal(3, r3.Skill!.Version);

        var active = skills.LoadActive("note-format");
        Assert.NotNull(active);
        Assert.Equal(3, active.Version);
        Assert.Equal("CONTENT_V3", active.Content);

        var allVersions = skills.List(nameFilter: "note-format", limit: 50);
        Assert.Equal(3, allVersions.Count);
        Assert.Equal(SkillStatus.Archived, skills.GetById(r1.Skill.SkillId)!.Status);
        Assert.Equal(SkillStatus.Archived, skills.GetById(r2.Skill.SkillId)!.Status);
        Assert.Equal(SkillStatus.Active, skills.GetById(r3.Skill.SkillId)!.Status);

        var ledger = skills.ListLedger(name: "note-format", limit: 50);
        Assert.Equal(5, ledger.Count);
        Assert.Contains(ledger, e => e.Version == 1 && e.Action == SkillLedgerAction.Activated);
        Assert.Contains(ledger, e => e.Version == 1 && e.Action == SkillLedgerAction.Archived);
        Assert.Contains(ledger, e => e.Version == 2 && e.Action == SkillLedgerAction.Activated);
        Assert.Contains(ledger, e => e.Version == 2 && e.Action == SkillLedgerAction.Archived);
        Assert.Contains(ledger, e => e.Version == 3 && e.Action == SkillLedgerAction.Activated);

        Assert.Throws<SqliteException>(() => db.Exec("DELETE FROM skills WHERE skill_id = $id", ("$id", r1.Skill.SkillId)));
        Assert.Throws<SqliteException>(() => db.Exec("DELETE FROM skill_ledger WHERE seq = 1"));
        Assert.Throws<SqliteException>(() => db.Exec("UPDATE skill_ledger SET action = 'tampered' WHERE seq = 1"));
    }

    [Fact]
    public void Skill_validation_rejects_path_traversal_and_oversized_content()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 12, 30, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var skills = new SkillStore(db, clock, new SkillStoreOptions { MaxContentLength = 128 });

        foreach (var badName in new[] { "../evil", "a/b", @"a\b", "c:foo", ".hidden", "trail.", "bad name", "" })
        {
            var r = skills.Propose(badName, "desc", "body", "reason", null, "C1", false, MemoryProvenance.ModelInference);
            Assert.False(r.Ok, $"Expected invalid skill name to be rejected: {badName}");
            Assert.Equal("invalid_skill_name", r.ErrorCode);
        }

        var tooBig = skills.Propose("valid-skill", "desc", new string('A', 200), "reason", null, "C1", false, MemoryProvenance.ModelInference);
        Assert.False(tooBig.Ok);
        Assert.Equal("invalid_content", tooBig.ErrorCode);
    }

    // ------------------------------------------------------------------ 4. 成果交付与防调包 / 不覆盖对抗测试

    [Fact]
    public void Deliverable_rejects_outside_playground_missing_files_bad_subdirs_reparse_and_hardlinks()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 13, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });

        var outsideFile = Path.Combine(_root, "outside.txt");
        File.WriteAllText(outsideFile, "outside playground");
        var validFile = Path.Combine(_playground, "ok.md");
        File.WriteAllText(validFile, "# ok");

        var rOut = deliverables.Propose("越界测试", "desc", [outsideFile], null, "C1", false);
        Assert.False(rOut.Ok);
        Assert.Equal("path_outside_playground", rOut.ErrorCode);

        var traversalPath = Path.Combine(_playground, "..", "outside.txt");
        var rTrav = deliverables.Propose("穿越测试", "desc", [traversalPath], null, "C1", false);
        Assert.False(rTrav.Ok);
        Assert.Equal("path_outside_playground", rTrav.ErrorCode);

        var rMissing = deliverables.Propose("缺失文件", "desc", [Path.Combine(_playground, "missing.md")], null, "C1", false);
        Assert.False(rMissing.Ok);
        Assert.Equal("file_not_found", rMissing.ErrorCode);

        foreach (var badSubdir in new[] { "../escape", @"a\..\b", "/abs", @"C:\temp", "CON", "NUL.txt" })
        {
            var rSub = deliverables.Propose("非法子目录", "desc", [validFile], badSubdir, "C1", false);
            Assert.False(rSub.Ok, $"Expected bad subdir to be rejected: {badSubdir}");
            Assert.Equal("invalid_target_subdir", rSub.ErrorCode);
        }

        var reparseStore = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        }, new FakeSafetyInspector(FileInspectionResult.Failure("reparse_point_denied", "mock reparse", isReparsePoint: true)));
        var rReparse = reparseStore.Propose("重解析点", "desc", [validFile], null, "C1", false);
        Assert.False(rReparse.Ok);
        Assert.Equal("reparse_point_denied", rReparse.ErrorCode);

        var hardlinkStore = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        }, new FakeSafetyInspector(FileInspectionResult.Failure("hardlink_denied", "mock hardlink", hardLinkCount: 2)));
        var rHardlink = hardlinkStore.Propose("硬链接", "desc", [validFile], null, "C1", false);
        Assert.False(rHardlink.Ok);
        Assert.Equal("hardlink_denied", rHardlink.ErrorCode);
    }

    [Fact]
    public void Deliverable_detects_sha256_tampering_before_approval_and_invalidates_card()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 13, 15, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });

        var reportPath = Path.Combine(_playground, "report.md");
        File.WriteAllText(reportPath, "原始可信报告内容 v1", Encoding.UTF8);

        var proposed = deliverables.Propose("周报交付", "自由区整理完成的周报", [reportPath], "weekly", "C10", cycleTainted: false);
        Assert.True(proposed.Ok);
        var cardId = proposed.Card!.DeliverableId;
        Assert.Equal(DeliverableStatus.Pending, proposed.Card.Status);

        File.WriteAllText(reportPath, "已被调包的恶意内容!!!", Encoding.UTF8);

        var approve = deliverables.Approve(cardId, "确认交付");
        Assert.False(approve.Ok);
        Assert.Equal("source_tampered", approve.ErrorCode);

        var reloaded = deliverables.GetById(cardId);
        Assert.NotNull(reloaded);
        Assert.Equal(DeliverableStatus.Invalidated, reloaded.Status);
        Assert.False(Directory.Exists(Path.Combine(_deliverablesRoot, "weekly")));
        Assert.Empty(Directory.GetFiles(_deliverablesRoot, "*", SearchOption.AllDirectories));

        var ledger = deliverables.ListLedger(cardId);
        Assert.Contains(ledger, e => e.Action == DeliverableLedgerAction.Invalidated && e.ToStatus == DeliverableStatus.Invalidated);
        Assert.Throws<SqliteException>(() => db.Exec("DELETE FROM deliverable_ledger WHERE seq = 1"));
    }

    [Fact]
    public void Deliverable_approve_copies_without_overwriting_existing_file_and_records_hashes_in_ledger()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 13, 30, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });

        var srcPath = Path.Combine(_playground, "analysis.txt");
        const string newContent = "闲思生成的新分析成果（v1）";
        var utf8NoBom = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        File.WriteAllText(srcPath, newContent, utf8NoBom);
        var expectedSha = Convert.ToHexString(SHA256.HashData(utf8NoBom.GetBytes(newContent))).ToLowerInvariant();

        var existingDest = Path.Combine(_deliverablesRoot, "reports", "analysis.txt");
        Directory.CreateDirectory(Path.GetDirectoryName(existingDest)!);
        const string originalUserContent = "用户原有的重要文件——绝不允许被覆盖";
        File.WriteAllText(existingDest, originalUserContent, Encoding.UTF8);

        var proposed = deliverables.Propose("数据分析成果", "含受污染来源提示", [srcPath], "reports", "C20", cycleTainted: true);
        Assert.True(proposed.Ok);
        Assert.True(proposed.Card!.Tainted);
        Assert.False(string.IsNullOrWhiteSpace(proposed.Card.TaintWarning));

        var approved = deliverables.Approve(proposed.Card.DeliverableId, "已复核，同意交付");
        Assert.True(approved.Ok);
        Assert.Equal(DeliverableStatus.Delivered, approved.Card!.Status);

        var item = Assert.Single(approved.Card.Items);
        Assert.NotNull(item.DeliveredPath);
        Assert.NotEqual(existingDest, item.DeliveredPath);
        Assert.EndsWith("analysis (2).txt", item.DeliveredPath, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(expectedSha, item.Sha256);
        Assert.Equal(expectedSha, item.DeliveredSha256);

        Assert.Equal(originalUserContent, File.ReadAllText(existingDest, Encoding.UTF8));
        Assert.Equal(newContent, File.ReadAllText(item.DeliveredPath, Encoding.UTF8));

        var ledger = deliverables.ListLedger(proposed.Card.DeliverableId);
        var deliveredEntry = Assert.Single(ledger, e => e.Action == DeliverableLedgerAction.Delivered);
        Assert.NotNull(deliveredEntry.DetailJson);
        Assert.Contains(expectedSha, deliveredEntry.DetailJson, StringComparison.Ordinal);
        Assert.Contains("analysis (2).txt", deliveredEntry.DetailJson, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Brain_deliverable_propose_in_motw_tainted_cycle_marks_card_tainted_with_warning()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 13, 45, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var skills = new SkillStore(db, clock);
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });

        var srcPath = Path.Combine(_playground, "summary.md");
        File.WriteAllText(srcPath, "# 外部资料整理", new UTF8Encoding(false));
        var proposeArgsJson = new JsonObject
        {
            ["title"] = "外部资料摘要",
            ["summary"] = "基于下载文档整理",
            ["source_paths"] = new JsonArray(srcPath),
        }.ToJsonString();
        var turn2Json = new JsonObject
        {
            ["id"] = "d2",
            ["object"] = "chat.completion",
            ["created"] = 1733133601,
            ["model"] = "mock-model",
            ["choices"] = new JsonArray(new JsonObject
            {
                ["index"] = 0,
                ["message"] = new JsonObject
                {
                    ["role"] = "assistant",
                    ["content"] = null,
                    ["tool_calls"] = new JsonArray(new JsonObject
                    {
                        ["id"] = "dc_2",
                        ["type"] = "function",
                        ["function"] = new JsonObject
                        {
                            ["name"] = "deliverable_propose",
                            ["arguments"] = proposeArgsJson,
                        },
                    }),
                },
                ["finish_reason"] = "tool_calls",
            }),
            ["usage"] = new JsonObject { ["prompt_tokens"] = 120, ["completion_tokens"] = 40, ["total_tokens"] = 160 },
        }.ToJsonString();

        var captured = new List<string>();
        var handler = new SequencedOpenAiHandler(
            captured,
            """
            {"id":"d1","object":"chat.completion","created":1733133600,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":null,"tool_calls":[
               {"id":"dc_1","type":"function","function":{"name":"read_text","arguments":"{\"path\":\"D:\\\\Xiansi\\\\playground\\\\downloaded.txt\"}"}}
             ]},"finish_reason":"tool_calls"}],
             "usage":{"prompt_tokens":100,"completion_tokens":30,"total_tokens":130}}
            """,
            turn2Json,
            """
            {"id":"d3","object":"chat.completion","created":1733133602,"model":"mock-model",
             "choices":[{"index":0,"message":{"role":"assistant","content":"已生成成果卡片等待批准。"},"finish_reason":"stop"}],
             "usage":{"prompt_tokens":140,"completion_tokens":20,"total_tokens":160}}
            """);

        var invoker = new StubGuardInvoker(new Dictionary<string, string>
        {
            ["read_text"] = """{"ok":true,"text":"downloaded from web","tainted":true,"provenance":{"source":"external_web","zone_id":3,"tainted":true}}""",
        });

        var (brain, runner) = BuildBrainAndRunner(db, clock, handler, skills, deliverables, invoker);
        var outcome = await runner.RunAsync(new CycleRequest(WakeSource.UserCommand, ActivityMode.FullAutonomous, false, "cmd-dlv", "整理下载资料并提交成果"), "full", CancellationToken.None);

        Assert.Equal(CycleStatus.Completed, outcome.Status);
        Assert.True(brain.LastCycleTainted);

        var card = Assert.Single(deliverables.List(DeliverableStatus.Pending));
        Assert.Equal("外部资料摘要", card.Title);
        Assert.True(card.Tainted);
        Assert.False(string.IsNullOrWhiteSpace(card.TaintWarning));
        Assert.Single(card.Items);
    }

    // ------------------------------------------------------------------ 5. CoreRequestHandler 控制通道全量契约测试

    [Fact]
    public void CoreRequestHandler_exposes_all_skills_and_deliverables_control_methods()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 4, 14, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var skills = new SkillStore(db, clock);
        var deliverables = new DeliverableStore(db, clock, new DeliverableOptions
        {
            PlaygroundRoot = _playground,
            DeliverablesRoot = _deliverablesRoot,
        });
        var (_, _, _, _, handler) = BuildControlHandler(db, clock, skills, deliverables);

        var sk = skills.Propose("chart-maker", "生成折线图", "STEP 1: plot", "受污染周期产出", ["viz"], "C30", true, MemoryProvenance.ExternalWeb).Skill!;
        var srcFile = Path.Combine(_playground, "chart.csv");
        File.WriteAllText(srcFile, "x,y\n1,2\n", Encoding.UTF8);
        var dlv = deliverables.Propose("图表数据", "CSV 数据表", [srcFile], null, "C30", true).Card!;

        var skList = handler.Handle("skills.list", new JsonObject { ["status"] = "pending_approval" });
        Assert.True(skList.Ok);
        Assert.Equal(1, skList.Result!["count"]!.GetValue<int>());

        var skGet = handler.Handle("skills.get", new JsonObject { ["skill_id"] = sk.SkillId });
        Assert.True(skGet.Ok);
        Assert.Equal("STEP 1: plot", skGet.Result!["skill"]!["content"]!.GetValue<string>());

        var skApprove = handler.Handle("skills.approve", new JsonObject { ["skill_id"] = sk.SkillId, ["reason"] = "ok" });
        Assert.True(skApprove.Ok);
        Assert.Equal("active", skApprove.Result!["skill"]!["status"]!.GetValue<string>());

        var skArchive = handler.Handle("skills.archive", new JsonObject { ["skill_id"] = sk.SkillId, ["reason"] = "retire" });
        Assert.True(skArchive.Ok);
        Assert.Equal("archived", skArchive.Result!["skill"]!["status"]!.GetValue<string>());

        var skLedger = handler.Handle("skills.ledger", new JsonObject { ["skill_id"] = sk.SkillId });
        Assert.True(skLedger.Ok);
        Assert.Equal(3, skLedger.Result!["count"]!.GetValue<int>());

        var dlvList = handler.Handle("deliverables.list", new JsonObject { ["status"] = "pending" });
        Assert.True(dlvList.Ok);
        Assert.Equal(1, dlvList.Result!["count"]!.GetValue<int>());

        var dlvGet = handler.Handle("deliverables.get", new JsonObject { ["deliverable_id"] = dlv.DeliverableId });
        Assert.True(dlvGet.Ok);
        Assert.True(dlvGet.Result!["deliverable"]!["tainted"]!.GetValue<bool>());

        var dlvReject = handler.Handle("deliverables.reject", new JsonObject { ["deliverable_id"] = dlv.DeliverableId, ["reason"] = "不需要" });
        Assert.True(dlvReject.Ok);
        Assert.Equal("rejected", dlvReject.Result!["deliverable"]!["status"]!.GetValue<string>());
    }

    // ------------------------------------------------------------------ 测试辅助

    private (BrainDecider Brain, CycleRunner Runner) BuildBrainAndRunner(
        CoreDb db,
        ManualTimeProvider clock,
        HttpMessageHandler mockHttp,
        SkillStore skills,
        DeliverableStore deliverables,
        IToolInvoker toolInvoker)
    {
        var alarms = new AlarmStore(db, clock, AlarmPolicy.Default);
        var cycles = new CycleStore(db, clock);
        var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var ep = new ModelEndpointConfig
        {
            Id = "tier_main",
            Protocol = LlmProtocol.OpenAiCompatible,
            BaseUrl = "https://mock.local/v1",
            ModelName = "mock-model",
            ApiKeyEnvVar = "XIANSI_M62_TEST_UNUSED",
            InputPricePerMillionCny = 1m,
            OutputPricePerMillionCny = 2m,
        };
        Environment.SetEnvironmentVariable("XIANSI_M62_TEST_UNUSED", "test-only-dummy-token");
        cfgStore.Save(new LlmRouterConfig { Endpoints = [ep], MainEndpointId = ep.Id });

        var llm = new LlmRouter(cfgStore, budget, handlerFactory: _ => mockHttp);
        var embedder = new OllamaEmbeddingProvider(timeout: TimeSpan.FromMilliseconds(10));
        var search = new MemorySearchEngine(db, embedder, clock);
        var coreMem = new CoreMemoryGitStore(Path.Combine(_root, "memory"));
        var memory = new MemoryStore(db, clock, search, coreMem);
        var cards = new CardTracker(db, clock);
        var brain = new BrainDecider(llm, memory, coreMem, cards, dream: null, options: null, skills: skills, deliverables: deliverables);
        var runner = new CycleRunner(cycles, alarms, brain, toolInvoker, () => GameVerdict.NotGaming, new NoActiveWork(), clock);
        return (brain, runner);
    }

    private (CycleStore Cycles, BudgetController Budget, LlmRouter Llm, LlmConfigStore ConfigStore, CoreRequestHandler Handler) BuildControlHandler(
        CoreDb db,
        ManualTimeProvider clock,
        SkillStore skills,
        DeliverableStore deliverables)
    {
        var cycles = new CycleStore(db, clock);
        var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var llm = new LlmRouter(cfgStore, budget);
        var handler = new CoreRequestHandler(cycles, budget, llm, cfgStore, skills, deliverables);
        return (cycles, budget, llm, cfgStore, handler);
    }

    private sealed class StubGuardInvoker : IToolInvoker
    {
        private readonly Dictionary<string, string> _responses;

        public StubGuardInvoker(Dictionary<string, string>? responses = null) =>
            _responses = responses ?? new Dictionary<string, string>(StringComparer.Ordinal);

        public Task<ToolResult> CallAsync(string name, JsonObject? args, CancellationToken ct)
        {
            if (_responses.TryGetValue(name, out var json))
            {
                return Task.FromResult(new ToolResult(true, json));
            }

            if (string.Equals(name, "guard_status", StringComparison.Ordinal))
            {
                return Task.FromResult(new ToolResult(true, """{"ok":true,"mode":"Sandbox"}"""));
            }

            return Task.FromResult(new ToolResult(true, """{"ok":true}"""));
        }
    }

    private sealed class SequencedOpenAiHandler : HttpMessageHandler
    {
        private readonly List<string> _captured;
        private readonly Queue<string> _replies;

        public SequencedOpenAiHandler(List<string> captured, params string[] replies)
        {
            _captured = captured;
            _replies = new Queue<string>(replies);
        }

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content != null
                ? await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false)
                : string.Empty;
            _captured.Add(body);
            var json = _replies.Count > 0
                ? _replies.Dequeue()
                : """{"id":"fallback","object":"chat.completion","created":1733133600,"model":"mock-model","choices":[{"index":0,"message":{"role":"assistant","content":"完成。"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":10,"total_tokens":20}}""";
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
        }
    }

    private sealed class FakeSafetyInspector : IFileSafetyInspector
    {
        private readonly FileInspectionResult _fixed;

        public FakeSafetyInspector(FileInspectionResult fixedResult) => _fixed = fixedResult;

        public FileInspectionResult InspectSourceFile(string rootDir, string filePath, long maxFileSizeBytes) => _fixed;

        public bool HasReparsePointInPath(string rootDir, string targetPath) => _fixed.IsReparsePoint;
    }
}
