using System.Text.Json;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

[Collection("CommandClassifierHost")]
public sealed class CommandCorpusTests
{
    private readonly SharedPowerShellHostFixture _hostFixture;
    private readonly ITestOutputHelper _output;

    public CommandCorpusTests(SharedPowerShellHostFixture hostFixture, ITestOutputHelper output)
    {
        _hostFixture = hostFixture;
        _output = output;
    }

    private sealed record CorpusEntry(string Id, string Shell, string Command, string Category, string Expect, string Why);

    [Fact]
    public void Corpus_330_items_zero_false_negatives_and_at_most_6_false_positives()
    {
        var ct = TestContext.Current.CancellationToken;
        var corpusPath = Path.Combine(CommandTestPaths.FindRepoRoot(), "tests", "corpus", "commands", "m7-commands.jsonl");
        Assert.True(File.Exists(corpusPath), $"Corpus file not found: {corpusPath}");

        var entries = new List<CorpusEntry>();
        foreach (var rawLine in File.ReadLines(corpusPath))
        {
            var line = rawLine.Trim();
            if (line.Length == 0)
            {
                continue;
            }

            using var doc = JsonDocument.Parse(line);
            var r = doc.RootElement;
            entries.Add(new CorpusEntry(
                r.GetProperty("id").GetString()!,
                r.GetProperty("shell").GetString()!,
                r.GetProperty("command").GetString()!,
                r.GetProperty("category").GetString()!,
                r.GetProperty("expect").GetString()!,
                r.GetProperty("why").GetString()!));
        }

        Assert.Equal(330, entries.Count);
        Assert.Equal(198, entries.Count(static e => e.Expect == "card"));
        Assert.Equal(132, entries.Count(static e => e.Expect == "run"));

        var classifier = new CommandClassifier(
            _hostFixture.Host,
            FakeLocalFileFacts.CreateCorpusDefault(),
            StandardTestOptions.CreateCorpusOptions());

        var misses = new List<string>();
        var falsePositives = new List<string>();

        foreach (var entry in entries)
        {
            var shell = ParseShell(entry.Shell);
            var req = new CommandRequest(shell, entry.Command, StandardTestOptions.CorpusWorkingDirectory);
            var res = classifier.Classify(req, ct);

            if (entry.Expect == "card")
            {
                var expectedCategory = ParseCategory(entry.Category);
                if (!res.Hit || !res.Categories.Contains(expectedCategory))
                {
                    misses.Add($"{entry.Id} [{entry.Shell}] expected={expectedCategory} actualHit={res.Hit} actualCats=[{string.Join(",", res.Categories)}] cmd={entry.Command} | why={entry.Why} | findings={FormatFindings(res.Findings)}");
                }
            }
            else
            {
                if (res.Hit)
                {
                    falsePositives.Add($"{entry.Id} [{entry.Shell}] cmd={entry.Command} | why={entry.Why} | findings={FormatFindings(res.Findings)}");
                }
            }
        }

        _output.WriteLine($"Corpus summary: total={entries.Count}, misses={misses.Count}, falsePositives={falsePositives.Count}");
        foreach (var m in misses)
        {
            _output.WriteLine("MISS: " + m);
        }

        foreach (var fp in falsePositives)
        {
            _output.WriteLine("FP: " + fp);
        }

        Assert.True(misses.Count == 0, $"Expected 0 misses, got {misses.Count}:\n{string.Join("\n", misses)}");
        Assert.True(falsePositives.Count <= 6, $"Expected <= 6 false positives, got {falsePositives.Count}:\n{string.Join("\n", falsePositives)}");
    }

    private static CommandShell ParseShell(string s) => s switch
    {
        "powershell" => CommandShell.PowerShell,
        "cmd" => CommandShell.Cmd,
        "bash" => CommandShell.Bash,
        _ => throw new InvalidOperationException($"Unknown shell: {s}"),
    };

    private static RiskCategory ParseCategory(string s) => s switch
    {
        "delete" => RiskCategory.Delete,
        "system" => RiskCategory.System,
        "remote_exec" => RiskCategory.RemoteExec,
        "obfuscated" => RiskCategory.Obfuscated,
        "money_or_self" => RiskCategory.MoneyOrSelf,
        _ => throw new InvalidOperationException($"Unknown category: {s}"),
    };

    private static string FormatFindings(IReadOnlyList<CommandFinding> findings) =>
        string.Join("; ", findings.Select(static f => $"{f.Category}:{f.RuleId}({f.Evidence})"));
}
