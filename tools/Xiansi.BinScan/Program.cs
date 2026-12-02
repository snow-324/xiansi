using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Xiansi.BinScan;

public static class Program
{
    public static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        return Run(args, Console.Out, Console.Error);
    }

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        var dirs = new List<string>();
        string? allowlistPath = null;
        string? reportPath = null;
        var verbose = false;

        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--dir" when i + 1 < args.Length:
                    dirs.Add(args[++i]);
                    break;
                case "--allowlist" when i + 1 < args.Length:
                    allowlistPath = args[++i];
                    break;
                case "--report" when i + 1 < args.Length:
                    reportPath = args[++i];
                    break;
                case "--verbose":
                    verbose = true;
                    break;
                case "-h":
                case "--help":
                    PrintUsage(stdout);
                    return 0;
                default:
                    stderr.WriteLine($"未知或缺少值的参数：{args[i]}");
                    PrintUsage(stderr);
                    return 2;
            }
        }

        if (dirs.Count == 0)
        {
            stderr.WriteLine("至少需要指定一个 --dir <输出目录>");
            PrintUsage(stderr);
            return 2;
        }

        AllowlistValidator allowlist;
        try
        {
            allowlist = allowlistPath != null
                ? AllowlistValidator.LoadFromFile(allowlistPath)
                : AllowlistValidator.Empty;
        }
        catch (Exception ex)
        {
            stderr.WriteLine($"[BinScan FAIL] 放行清单校验失败：{ex.Message}");
            return 1;
        }

        var scanner = new BinaryScanner();
        var summary = scanner.ScanDirectories(dirs, allowlist);

        if (reportPath != null)
        {
            WriteJsonReport(reportPath, summary);
        }

        foreach (var err in summary.Errors)
        {
            stderr.WriteLine($"[BinScan ERROR] {err}");
        }

        var allowed = summary.AllowedFindings;
        var unallowed = summary.UnallowedFindings;

        if (verbose && allowed.Count > 0)
        {
            stdout.WriteLine($"[BinScan] 已放行命中（{allowed.Count} 条）：");
            foreach (var item in allowed)
            {
                var f = item.Finding;
                stdout.WriteLine($"  [ALLOW] [{f.RootLabel}] {f.RelativePath} | {f.Kind} | {f.Api} | {f.Detail} | 理由：{item.MatchedRule?.Reason}");
            }
        }

        if (unallowed.Count > 0)
        {
            stderr.WriteLine($"[BinScan FAIL] 发现 {unallowed.Count} 条未放行的禁用原生 API 命中：");
            foreach (var item in unallowed)
            {
                var f = item.Finding;
                var tag = f.IsFirstParty ? "FIRST-PARTY" : "UNALLOWED";
                stderr.WriteLine($"  [{tag}] [{f.RootLabel}] {f.RelativePath} | {f.Kind} | {f.Api} | {f.Detail}");
            }
        }

        if (!summary.Passed)
        {
            stderr.WriteLine($"[BinScan FAIL] 扫描文件数：{summary.FilesScanned}，已放行：{allowed.Count}，未放行：{unallowed.Count}，错误：{summary.Errors.Count}");
            return 1;
        }

        stdout.WriteLine($"[BinScan OK] 已扫描 {summary.FilesScanned} 个二进制文件；未放行命中 0 条；已放行第三方命中 {allowed.Count} 条。");
        return 0;
    }

    private static void WriteJsonReport(string path, ScanSummary summary)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        var payload = new
        {
            files_scanned = summary.FilesScanned,
            passed = summary.Passed,
            errors = summary.Errors,
            allowed_count = summary.AllowedFindings.Count,
            unallowed_count = summary.UnallowedFindings.Count,
            findings = summary.Findings.Select(x => new
            {
                root = x.Finding.RootLabel,
                relative_path = x.Finding.RelativePath,
                file = x.Finding.FileName,
                kind = x.Finding.Kind,
                api = x.Finding.Api,
                detail = x.Finding.Detail,
                first_party = x.Finding.IsFirstParty,
                allowed = x.Allowed,
                reason = x.MatchedRule?.Reason,
            }),
        };

        var json = JsonSerializer.Serialize(payload, new JsonSerializerOptions
        {
            WriteIndented = true,
            Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        });
        File.WriteAllText(path, json, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }

    private static void PrintUsage(TextWriter w)
    {
        w.WriteLine("用法：Xiansi.BinScan --dir <目录> [--dir <目录> ...] [--allowlist <json>] [--report <json>] [--verbose]");
    }
}
