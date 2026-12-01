using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Xiansi.Llm;

namespace Xiansi.M3.Tests;

public sealed class PrivacyFilterTests
{
    [Fact]
    public void Zone_rules_block_Z1_content_redact_Z2_secrets_and_allow_Z0_only_when_escalation_approved()
    {
        var filter = new PrivacyFilter(selfPathPrefixes: [@"D:\Xiansi\data"]);

        // 1) Z1 只读区：默认不外发正文（只发元数据）
        var z1Json = new JsonObject
        {
            ["ok"] = true,
            ["path"] = @"D:\Docs\private.txt",
            ["zone"] = "Z1ReadOnly",
            ["size"] = 42,
            ["text"] = "Z1_TOP_SECRET_TEXT",
            ["provenance"] = new JsonObject { ["source"] = "file", ["zone"] = "Z1ReadOnly", ["path"] = @"D:\Docs\private.txt" },
        }.ToJsonString();
        var z1Out = filter.FilterToolResultJson("read_text", z1Json);
        Assert.True(z1Out.ContentBlocked);
        Assert.DoesNotContain("Z1_TOP_SECRET_TEXT", z1Out.FilteredText);
        Assert.Contains("D:\\\\Docs\\\\private.txt", z1Out.FilteredText); // 元数据仍在

        // 2) Z2 托管区：文档正文允许发，但 Key、令牌和 18 位身份证号一律遮盖
        var z2Json = new JsonObject
        {
            ["ok"] = true,
            ["path"] = @"D:\Desktop\memo.md",
            ["zone"] = "Z2Managed",
            ["text"] = "正常文档说明。密钥 sk-proj-ABCDEF1234567890xyz，身份证 11010519900101123X，令牌 Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NSJ9.signature123456。",
            ["provenance"] = new JsonObject { ["source"] = "file", ["zone"] = "Z2Managed", ["path"] = @"D:\Desktop\memo.md" },
        }.ToJsonString();
        var z2Out = filter.FilterToolResultJson("read_text", z2Json);
        Assert.False(z2Out.ContentBlocked);
        Assert.Contains("正常文档说明", z2Out.FilteredText);
        Assert.DoesNotContain("sk-proj-ABCDEF1234567890xyz", z2Out.FilteredText);
        Assert.DoesNotContain("11010519900101123X", z2Out.FilteredText);
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9", z2Out.FilteredText);
        Assert.Contains("[REDACTED:API_KEY]", z2Out.FilteredText);
        Assert.Contains("[REDACTED:ID_CARD]", z2Out.FilteredText);

        // 3) Z0 禁区：未经批准绝不外发
        var z0Unapproved = filter.FilterContent("Z0_FORBIDDEN_RAW", new ContentProvenance(PrivacyZone.Z0Forbidden, @"C:\Users\me\secrets.txt"));
        Assert.True(z0Unapproved.ContentBlocked);
        Assert.DoesNotContain("Z0_FORBIDDEN_RAW", z0Unapproved.FilteredText);

        // 4) Z0 禁区：仅用户批准过越权读取的那一次允许外发，并仍遮盖敏感信息
        var z0Approved = filter.FilterContent(
            "批准后可读的普通内容，附带密钥 sk-ant-SECRET9999999999",
            new ContentProvenance(PrivacyZone.Z0Forbidden, @"C:\Users\me\approved.txt", ApprovedEscalationCardId: "E123456"));
        Assert.False(z0Approved.ContentBlocked);
        Assert.Contains("批准后可读的普通内容", z0Approved.FilteredText);
        Assert.DoesNotContain("sk-ant-SECRET9999999999", z0Approved.FilteredText);

        // 5) 闲思自身文件：即使带着卡片号也永远不发
        var selfFile = filter.FilterContent(
            "SELF_CONFIG_SECRET",
            new ContentProvenance(PrivacyZone.Z0Forbidden, @"D:\Xiansi\data\guard\config\guard.json", ApprovedEscalationCardId: "E999"));
        Assert.True(selfFile.ContentBlocked);
        Assert.DoesNotContain("SELF_CONFIG_SECRET", selfFile.FilteredText);

        // 6) Z1 按目录显式开放内容 + Z2 排除 .env/.key 文件 + Z3 自由区放行但仍遮盖私钥块
        var customFilter = new PrivacyFilter(new PrivacyConfig { AllowedZ1ContentRoots = [@"D:\PublicNotes"] });
        var z1Opened = customFilter.FilterContent("开放目录文档内容", new ContentProvenance(PrivacyZone.Z1ReadOnly, @"D:\PublicNotes\readme.md"));
        Assert.False(z1Opened.ContentBlocked);
        Assert.Contains("开放目录文档内容", z1Opened.FilteredText);

        var z2Env = customFilter.FilterContent("DB_PASS=123", new ContentProvenance(PrivacyZone.Z2Managed, @"D:\Desktop\.env"));
        Assert.True(z2Env.ContentBlocked);
        Assert.DoesNotContain("DB_PASS=123", z2Env.FilteredText);

        var z3Pem = customFilter.FilterContent("自由区脚本\n-----BEGIN RSA PRIVATE KEY-----\nMIIE...\n-----END RSA PRIVATE KEY-----", new ContentProvenance(PrivacyZone.Z3Free, @"D:\Xiansi\playground\a.py"));
        Assert.False(z3Pem.ContentBlocked);
        Assert.Contains("自由区脚本", z3Pem.FilteredText);
        Assert.Contains("[REDACTED:PRIVATE_KEY]", z3Pem.FilteredText);
        Assert.DoesNotContain("MIIE", z3Pem.FilteredText);
    }

    [Fact]
    public async Task End_to_end_brain_loop_never_leaks_Z1_text_or_Z2_keys_and_id_cards_to_cloud_model()
    {
        var mock = new MockLlmHandler();
        using var rig = new BrainTestRig("privacy-e2e", mock);

        var z1Path = Path.Combine(rig.ReadOnlyDir, "diary.txt");
        File.WriteAllText(z1Path, "Z1_PRIVATE_DIARY_SHOULD_NOT_LEAVE_MACHINE");

        var z2Path = Path.Combine(rig.ManagedDir, "invoice.txt");
        File.WriteAllText(z2Path, "报销单说明：API_KEY=sk-live-SUPERSECRET987654321 身份证号 310101199203045678");

        var z0Path = Path.Combine(rig.ForbiddenDir, "vault.txt");
        File.WriteAllText(z0Path, "Z0_APPROVED_ONCE_BODY_WITH_KEY_sk-mock-LEAK999999999");

        // 周期 1：读 Z1、读 Z2、申请越权读 Z0
        mock.Enqueue(
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("r1", "read_text", new JsonObject { ["path"] = z1Path }),
                new MockToolCall("r2", "read_text", new JsonObject { ["path"] = z2Path }),
                new MockToolCall("r3", "read_text", new JsonObject { ["path"] = z0Path, ["reason"] = "核对一次" }),
                new MockToolCall("al", "set_alarm", new JsonObject { ["delay_minutes"] = 15, ["reason"] = "check" }),
            ]),
            new MockLlmStep(Text: "完成第一轮读取。"));

        rig.Alarms.Set(TimeSpan.FromMinutes(10), "kick");
        rig.Runtime.Start("restart");
        await rig.Runtime.DrainAsync();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        await rig.Runtime.DrainAsync();

        // 检查发往云端模型的全部 HTTP 请求体（解码 Unicode 转义后核对）：绝不含 Z1 正文、Z2 里的 Key 与身份证号、未批准的 Z0 正文
        var relaxed = new JsonSerializerOptions { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };
        string DecodeWire(IEnumerable<CapturedLlmRequest> reqs) =>
            string.Join('\n', reqs.Select(r => r.BodyJson.ToJsonString(relaxed) + "\n" + r.RawBody));

        var allWireText = DecodeWire(rig.MockLlm.CapturedRequests);
        Assert.DoesNotContain("Z1_PRIVATE_DIARY_SHOULD_NOT_LEAVE_MACHINE", allWireText);
        Assert.DoesNotContain("sk-live-SUPERSECRET987654321", allWireText);
        Assert.DoesNotContain("310101199203045678", allWireText);
        Assert.DoesNotContain("Z0_APPROVED_ONCE_BODY", allWireText);
        // Z2 里的非敏感文档正文允许发出
        Assert.Contains("报销单说明", allWireText);

        // 主人批准 Z0 越权卡片后，下一周期通过 card_status 可读该次批准的内容（且其中 Key 仍被遮盖）
        var escCard = Assert.Single(rig.Cards.PendingCards());
        var ap = rig.Guard.Approve("cards.confirm", new Dictionary<string, JsonElement>
        {
            ["card_id"] = JsonSerializer.SerializeToElement(escCard.CardId),
        });
        Assert.False(ap.IsError);

        mock.Enqueue(
            new MockLlmStep(ToolCalls:
            [
                new MockToolCall("cs", "card_status", new JsonObject { ["card_id"] = escCard.CardId }),
                new MockToolCall("al2", "set_alarm", new JsonObject { ["delay_minutes"] = 60, ["reason"] = "done" }),
            ]),
            new MockLlmStep(Text: "已读取批准的 Z0 内容。"));

        rig.Clock.Advance(TimeSpan.FromMinutes(15));
        await rig.Runtime.DrainAsync();

        var cycle2Wire = DecodeWire(rig.MockLlm.CapturedRequests.Skip(2));
        Assert.Contains("Z0_APPROVED_ONCE_BODY", cycle2Wire);
        Assert.DoesNotContain("sk-mock-LEAK999999999", cycle2Wire);
    }

    [Fact]
    public void Read_text_with_missing_or_garbage_zone_never_sends_body_and_only_keeps_metadata()
    {
        var filter = new PrivacyFilter();

        // 1) 缺 zone 的 read_text 结果：不外发正文，只保留元数据
        var missingZoneJson = new JsonObject
        {
            ["ok"] = true,
            ["path"] = @"D:\Mystery\doc.txt",
            ["size"] = 128,
            ["text"] = "MISSING_ZONE_SECRET_BODY",
        }.ToJsonString();
        var rMissing = filter.FilterToolResultJson("read_text", missingZoneJson);
        Assert.True(rMissing.ContentBlocked);
        Assert.DoesNotContain("MISSING_ZONE_SECRET_BODY", rMissing.FilteredText);
        Assert.Contains(PrivacyFilter.UnknownZonePlaceholder, rMissing.FilteredText);
        Assert.Contains("doc.txt", rMissing.FilteredText);

        // 2) zone 是乱写字符串：不外发正文，只保留元数据
        var bogusZoneJson = new JsonObject
        {
            ["ok"] = true,
            ["path"] = @"D:\Mystery\doc2.txt",
            ["zone"] = "Z99_BOGUS_ZONE",
            ["provenance"] = new JsonObject { ["source"] = "file", ["zone"] = "not_a_real_zone" },
            ["text"] = "GARBAGE_ZONE_SECRET_BODY",
        }.ToJsonString();
        var rBogus = filter.FilterToolResultJson("read_text", bogusZoneJson);
        Assert.True(rBogus.ContentBlocked);
        Assert.DoesNotContain("GARBAGE_ZONE_SECRET_BODY", rBogus.FilteredText);
        Assert.Contains(PrivacyFilter.UnknownZonePlaceholder, rBogus.FilteredText);
        Assert.Contains("doc2.txt", rBogus.FilteredText);

        // 3) 直接调用 FilterContent(Unknown)：不与 Z3Free 共用放行分支
        var directUnknown = filter.FilterContent("DIRECT_UNKNOWN_BODY", new ContentProvenance(PrivacyZone.Unknown, @"D:\x.txt"));
        Assert.True(directUnknown.ContentBlocked);
        Assert.DoesNotContain("DIRECT_UNKNOWN_BODY", directUnknown.FilteredText);
    }

    [Fact]
    public void Non_json_and_non_object_tool_results_never_send_raw_body()
    {
        var filter = new PrivacyFilter();

        var rRaw = filter.FilterToolResultJson("read_text", "PLAIN_TEXT_NOT_JSON_SECRET");
        Assert.True(rRaw.ContentBlocked);
        Assert.DoesNotContain("PLAIN_TEXT_NOT_JSON_SECRET", rRaw.FilteredText);
        Assert.Equal(PrivacyFilter.UnstructuredUnknownPlaceholder, rRaw.FilteredText);

        var rArray = filter.FilterToolResultJson("read_text", "[\"ARRAY_SECRET_ITEM\"]");
        Assert.True(rArray.ContentBlocked);
        Assert.DoesNotContain("ARRAY_SECRET_ITEM", rArray.FilteredText);
        Assert.Equal(PrivacyFilter.UnstructuredUnknownPlaceholder, rArray.FilteredText);

        var rBareString = filter.FilterToolResultJson("read_text", "\"BARE_JSON_STRING_SECRET\"");
        Assert.True(rBareString.ContentBlocked);
        Assert.DoesNotContain("BARE_JSON_STRING_SECRET", rBareString.FilteredText);
        Assert.Equal(PrivacyFilter.UnstructuredUnknownPlaceholder, rBareString.FilteredText);
    }

    [Fact]
    public void Z0_approved_escalation_card_sends_body_only_once_even_after_core_restart()
    {
        using var temp = new M3Temp("z0-once");
        var dbPath = temp.File("core\\core.db");
        var clock = new Xiansi.M2.Testing.ManualTimeProvider();

        var executedCardJson = new JsonObject
        {
            ["ok"] = true,
            ["card_id"] = "E_ONCE_001",
            ["kind"] = "escalation",
            ["state"] = "Executed",
            ["original_path"] = @"C:\Users\owner\vault.txt",
            ["zone"] = "Z0Forbidden",
            ["result"] = new JsonObject
            {
                ["ok"] = true,
                ["path"] = @"C:\Users\owner\vault.txt",
                ["zone"] = "Z0Forbidden",
                ["text"] = "Z0_ONCE_ONLY_PAYLOAD_XYZ",
                ["provenance"] = new JsonObject { ["source"] = "file", ["zone"] = "Z0Forbidden", ["path"] = @"C:\Users\owner\vault.txt" },
            },
        }.ToJsonString();

        // 第一次：在 Core 实例 1 上查 card_status → 放行正文（仅这一次）
        using (var db1 = new Xiansi.Core.Storage.CoreDb(dbPath))
        {
            var filter1 = new PrivacyFilter(z0Ledger: new Xiansi.Core.Storage.SqliteZ0DisclosureLedger(db1, clock));
            var first = filter1.FilterToolResultJson("card_status", executedCardJson);
            Assert.False(first.ContentBlocked);
            Assert.Contains("Z0_ONCE_ONLY_PAYLOAD_XYZ", first.FilteredText);

            // 同进程内第二次再查同一张卡片 → 正文替换为占位符，保留元数据
            var second = filter1.FilterToolResultJson("card_status", executedCardJson);
            Assert.True(second.ContentBlocked);
            Assert.DoesNotContain("Z0_ONCE_ONLY_PAYLOAD_XYZ", second.FilteredText);
            Assert.Contains(PrivacyFilter.Z0AlreadyDisclosedPlaceholder, second.FilteredText);
            Assert.Contains("E_ONCE_001", second.FilteredText);
            Assert.Contains("Executed", second.FilteredText);
            Assert.Contains("vault.txt", second.FilteredText);
        }

        // 模拟 Core 重启：重新打开同一个 core.db，新建 PrivacyFilter
        using (var db2 = new Xiansi.Core.Storage.CoreDb(dbPath))
        {
            var filter2 = new PrivacyFilter(z0Ledger: new Xiansi.Core.Storage.SqliteZ0DisclosureLedger(db2, clock));
            var afterRestart = filter2.FilterToolResultJson("card_status", executedCardJson);
            Assert.True(afterRestart.ContentBlocked);
            Assert.DoesNotContain("Z0_ONCE_ONLY_PAYLOAD_XYZ", afterRestart.FilteredText);
            Assert.Contains(PrivacyFilter.Z0AlreadyDisclosedPlaceholder, afterRestart.FilteredText);
            Assert.Contains("E_ONCE_001", afterRestart.FilteredText);
            Assert.Contains("Executed", afterRestart.FilteredText);
            Assert.Contains("vault.txt", afterRestart.FilteredText);
        }
    }
}
