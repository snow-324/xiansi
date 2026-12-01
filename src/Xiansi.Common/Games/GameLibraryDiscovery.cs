using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace Xiansi.Common.Games;

/// <summary>
/// 游戏库发现（ADR-007）：Steam 读 <c>HKCU\Software\Valve\Steam\SteamPath</c>（只读）和 libraryfolders.vdf；
/// Epic 读 <c>C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests\*.item</c> 的 InstallLocation。路径可注入，测试用临时目录。
/// </summary>
public static partial class GameLibraryDiscovery
{
    public static IReadOnlyList<string> Discover(string? steamPath = null, string? epicManifestDir = null)
    {
        var dirs = new List<string>();
        steamPath ??= Registry.GetValue(@"HKEY_CURRENT_USER\Software\Valve\Steam", "SteamPath", null) as string;
        if (!string.IsNullOrEmpty(steamPath))
        {
            var libs = new List<string> { steamPath };
            var vdf = Path.Combine(steamPath, "steamapps", "libraryfolders.vdf");
            if (File.Exists(vdf))
            {
                libs.AddRange(LibraryPath().Matches(File.ReadAllText(vdf)).Select(m => m.Groups[1].Value.Replace(@"\\", @"\")));
            }

            dirs.AddRange(libs.Distinct(StringComparer.OrdinalIgnoreCase).Select(l => Path.Combine(l, "steamapps", "common")).Where(Directory.Exists).Select(Path.GetFullPath));
        }

        epicManifestDir ??= @"C:\ProgramData\Epic\EpicGamesLauncher\Data\Manifests";
        if (Directory.Exists(epicManifestDir))
        {
            foreach (var f in Directory.EnumerateFiles(epicManifestDir, "*.item"))
            {
                try
                {
                    using var doc = JsonDocument.Parse(File.ReadAllText(f));
                    if (doc.RootElement.TryGetProperty("InstallLocation", out var loc) && loc.GetString() is { Length: > 0 } s)
                    {
                        dirs.Add(Path.GetFullPath(s));
                    }
                }
                catch (Exception ex) when (ex is JsonException or IOException or ArgumentException)
                {
                    // 损坏的清单跳过
                }
            }
        }

        return dirs;
    }

    [GeneratedRegex("\"path\"\\s+\"([^\"]+)\"")]
    private static partial Regex LibraryPath();
}
