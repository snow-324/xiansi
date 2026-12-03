using System.Text.Json.Nodes;
using Xiansi.Core.Cycles;
using Xiansi.Core.Host;
using Xiansi.Core.Memory;
using Xiansi.Core.Storage;
using Xiansi.Llm;
using Xiansi.M2.Testing;

namespace Xiansi.Core.Tests;

/// <summary>M7-3 Core 侧标污（run_command + MotW）与 M4 遗留字段清理验证。</summary>
public sealed class M73TaintAndCleanupTests : IDisposable
{
    private readonly string _root = Path.Combine(@"D:\Xiansi\_spike", "m7-3-core-" + Guid.NewGuid().ToString("N")[..8]);

    public M73TaintAndCleanupTests() => Directory.CreateDirectory(_root);

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_root))
            {
                Directory.Delete(_root, recursive: true);
            }
        }
        catch
        {
        }
    }

    [Fact]
    public void RunCommand_is_always_external_and_taints_cycle_even_without_provenance_field()
    {
        var reg = ToolProvenanceRegistry.CreateDefault();
        Assert.Equal(MemoryProvenance.ExternalWeb, reg.Resolve("run_command"));

        var tracker = new CycleTaintTracker(reg);
        var prov = tracker.ObserveToolResult("run_command", "{\"ok\":true,\"stdout\":\"local output\"}");
        Assert.Equal(MemoryProvenance.ExternalWeb, prov);
        Assert.True(tracker.IsTainted);
    }

    [Fact]
    public void ReadText_with_motw_external_provenance_taints_cycle()
    {
        var tracker = new CycleTaintTracker();
        var json = new JsonObject
        {
            ["ok"] = true,
            ["text"] = "downloaded text",
            ["tainted"] = true,
            ["provenance"] = new JsonObject
            {
                ["source"] = "external_web",
                ["from_internet"] = true,
                ["zone_id"] = 3,
                ["tainted"] = true,
            },
        }.ToJsonString();

        var prov = tracker.ObserveToolResult("read_text", json);
        Assert.Equal(MemoryProvenance.ExternalWeb, prov);
        Assert.True(tracker.IsTainted);
    }

    [Fact]
    public void BuildModelSettings_no_longer_emits_legacy_reviewer_off_field()
    {
        var clock = new ManualTimeProvider(new DateTimeOffset(2026, 12, 3, 12, 0, 0, TimeSpan.Zero));
        using var db = new CoreDb(Path.Combine(_root, "core.db"));
        var cycles = new CycleStore(db, clock);
        using var costStore = new SqliteCostStore(db.Connection, db.SyncLock);
        var budget = new BudgetController(costStore, clock);
        var cfgStore = LlmConfigStore.ForCoreDataDir(_root);
        var llm = new LlmRouter(cfgStore, budget);
        var handler = new CoreRequestHandler(cycles, budget, llm, cfgStore);

        var settings = handler.BuildModelSettings();
        Assert.False(settings.ContainsKey("reviewer"));
        Assert.True(settings.ContainsKey("tiers"));
    }
}
