namespace Xiansi.Guard.Policy.Commands;

/// <summary>
/// Windows PowerShell 5.1（-NoProfile）完整内置别名表。
/// 命令执行一律带 -NoProfile，因此只按此内置表解析别名。
/// 注意：sc -> Set-Content（服务控制是 sc.exe），curl/wget -> Invoke-WebRequest（真实工具是 curl.exe/wget.exe）。
/// </summary>
public static class PowerShellBuiltInAliases
{
    public static IReadOnlyDictionary<string, string> All { get; } = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
    {
        ["%"] = "ForEach-Object",
        ["?"] = "Where-Object",
        ["ac"] = "Add-Content",
        ["asnp"] = "Add-PSSnapIn",
        ["cat"] = "Get-Content",
        ["cd"] = "Set-Location",
        ["CFS"] = "ConvertFrom-String",
        ["chdir"] = "Set-Location",
        ["clc"] = "Clear-Content",
        ["clear"] = "Clear-Host",
        ["clhy"] = "Clear-History",
        ["cli"] = "Clear-Item",
        ["clp"] = "Clear-ItemProperty",
        ["cls"] = "Clear-Host",
        ["clv"] = "Clear-Variable",
        ["cnsn"] = "Connect-PSSession",
        ["compare"] = "Compare-Object",
        ["copy"] = "Copy-Item",
        ["cp"] = "Copy-Item",
        ["cpi"] = "Copy-Item",
        ["cpp"] = "Copy-ItemProperty",
        ["curl"] = "Invoke-WebRequest",
        ["cvpa"] = "Convert-Path",
        ["dbp"] = "Disable-PSBreakpoint",
        ["del"] = "Remove-Item",
        ["diff"] = "Compare-Object",
        ["dir"] = "Get-ChildItem",
        ["dnsn"] = "Disconnect-PSSession",
        ["ebp"] = "Enable-PSBreakpoint",
        ["echo"] = "Write-Output",
        ["epal"] = "Export-Alias",
        ["epcsv"] = "Export-Csv",
        ["epsn"] = "Export-PSSession",
        ["erase"] = "Remove-Item",
        ["etsn"] = "Enter-PSSession",
        ["exsn"] = "Exit-PSSession",
        ["fc"] = "Format-Custom",
        ["fhx"] = "Format-Hex",
        ["fl"] = "Format-List",
        ["foreach"] = "ForEach-Object",
        ["ft"] = "Format-Table",
        ["fw"] = "Format-Wide",
        ["gal"] = "Get-Alias",
        ["gbp"] = "Get-PSBreakpoint",
        ["gc"] = "Get-Content",
        ["gci"] = "Get-ChildItem",
        ["gcm"] = "Get-Command",
        ["gcs"] = "Get-PSCallStack",
        ["gdr"] = "Get-PSDrive",
        ["ghy"] = "Get-History",
        ["gi"] = "Get-Item",
        ["gjb"] = "Get-Job",
        ["gl"] = "Get-Location",
        ["gm"] = "Get-Member",
        ["gmo"] = "Get-Module",
        ["gp"] = "Get-ItemProperty",
        ["gps"] = "Get-Process",
        ["gpv"] = "Get-ItemPropertyValue",
        ["group"] = "Group-Object",
        ["gsn"] = "Get-PSSession",
        ["gsnp"] = "Get-PSSnapIn",
        ["gsv"] = "Get-Service",
        ["gu"] = "Get-Unique",
        ["gv"] = "Get-Variable",
        ["gwmi"] = "Get-WmiObject",
        ["h"] = "Get-History",
        ["history"] = "Get-History",
        ["icm"] = "Invoke-Command",
        ["iex"] = "Invoke-Expression",
        ["ihy"] = "Invoke-History",
        ["ii"] = "Invoke-Item",
        ["ipal"] = "Import-Alias",
        ["ipcsv"] = "Import-Csv",
        ["ipmo"] = "Import-Module",
        ["ipsn"] = "Import-PSSession",
        ["irm"] = "Invoke-RestMethod",
        ["ise"] = "powershell_ise.exe",
        ["iwmi"] = "Invoke-WMIMethod",
        ["iwr"] = "Invoke-WebRequest",
        ["kill"] = "Stop-Process",
        ["lp"] = "Out-Printer",
        ["ls"] = "Get-ChildItem",
        ["man"] = "help",
        ["md"] = "mkdir",
        ["measure"] = "Measure-Object",
        ["mi"] = "Move-Item",
        ["mount"] = "New-PSDrive",
        ["move"] = "Move-Item",
        ["mp"] = "Move-ItemProperty",
        ["mv"] = "Move-Item",
        ["nal"] = "New-Alias",
        ["ndr"] = "New-PSDrive",
        ["ni"] = "New-Item",
        ["nmo"] = "New-Module",
        ["npssc"] = "New-PSSessionConfigurationFile",
        ["nsn"] = "New-PSSession",
        ["nv"] = "New-Variable",
        ["ogv"] = "Out-GridView",
        ["oh"] = "Out-Host",
        ["popd"] = "Pop-Location",
        ["ps"] = "Get-Process",
        ["pushd"] = "Push-Location",
        ["pwd"] = "Get-Location",
        ["r"] = "Invoke-History",
        ["rbp"] = "Remove-PSBreakpoint",
        ["rcjb"] = "Receive-Job",
        ["rcsn"] = "Receive-PSSession",
        ["rd"] = "Remove-Item",
        ["rdr"] = "Remove-PSDrive",
        ["ren"] = "Rename-Item",
        ["ri"] = "Remove-Item",
        ["rjb"] = "Remove-Job",
        ["rm"] = "Remove-Item",
        ["rmdir"] = "Remove-Item",
        ["rmo"] = "Remove-Module",
        ["rni"] = "Rename-Item",
        ["rnp"] = "Rename-ItemProperty",
        ["rp"] = "Remove-ItemProperty",
        ["rsn"] = "Remove-PSSession",
        ["rsnp"] = "Remove-PSSnapin",
        ["rujb"] = "Resume-Job",
        ["rv"] = "Remove-Variable",
        ["rvpa"] = "Resolve-Path",
        ["rwmi"] = "Remove-WMIObject",
        ["sajb"] = "Start-Job",
        ["sal"] = "Set-Alias",
        ["saps"] = "Start-Process",
        ["sasv"] = "Start-Service",
        ["sbp"] = "Set-PSBreakpoint",
        ["sc"] = "Set-Content",
        ["select"] = "Select-Object",
        ["set"] = "Set-Variable",
        ["shcm"] = "Show-Command",
        ["si"] = "Set-Item",
        ["sl"] = "Set-Location",
        ["sleep"] = "Start-Sleep",
        ["sls"] = "Select-String",
        ["sort"] = "Sort-Object",
        ["sp"] = "Set-ItemProperty",
        ["spjb"] = "Stop-Job",
        ["spps"] = "Stop-Process",
        ["spsv"] = "Stop-Service",
        ["start"] = "Start-Process",
        ["sujb"] = "Suspend-Job",
        ["sv"] = "Set-Variable",
        ["swmi"] = "Set-WMIInstance",
        ["tee"] = "Tee-Object",
        ["trcm"] = "Trace-Command",
        ["type"] = "Get-Content",
        ["wget"] = "Invoke-WebRequest",
        ["where"] = "Where-Object",
        ["wjb"] = "Wait-Job",
        ["write"] = "Write-Output",
    };

    /// <summary>
    /// 去掉模块限定（如 Microsoft.PowerShell.Management\Remove-Item）并解析 5.1 内置别名。
    /// 带路径分隔符且不是模块限定（如 C:\Windows\System32\sc.exe 或 .\foo.ps1）或显式带扩展名（如 sc.exe、curl.exe）的不走别名表。
    /// </summary>
    public static string Resolve(string commandName)
    {
        var trimmed = commandName.Trim();
        var slashIdx = trimmed.LastIndexOf('/');
        var backIdx = trimmed.LastIndexOf('\\');
        var sepIdx = Math.Max(slashIdx, backIdx);
        if (sepIdx >= 0)
        {
            var prefix = trimmed[..sepIdx];
            var leaf = trimmed[(sepIdx + 1)..];
            if (IsModulePrefix(prefix))
            {
                return ResolveLeaf(leaf);
            }

            return leaf;
        }

        return ResolveLeaf(trimmed);
    }

    private static string ResolveLeaf(string leaf)
    {
        if (All.TryGetValue(leaf, out var target))
        {
            return target;
        }

        return leaf;
    }

    private static bool IsModulePrefix(string prefix)
    {
        if (prefix.Length == 0 || prefix.Contains(':', StringComparison.Ordinal) || prefix.StartsWith('.'))
        {
            return false;
        }

        return !prefix.Contains('/', StringComparison.Ordinal) && !prefix.Contains('\\', StringComparison.Ordinal);
    }
}
