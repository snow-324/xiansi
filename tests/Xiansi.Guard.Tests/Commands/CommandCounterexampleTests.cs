using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

[Collection("CommandClassifierHost")]
public sealed class CommandCounterexampleTests
{
    private readonly SharedPowerShellHostFixture _hostFixture;

    public CommandCounterexampleTests(SharedPowerShellHostFixture hostFixture)
    {
        _hostFixture = hostFixture;
    }

    public static TheoryData<string, CommandShell, string> BenignCommands()
    {
        var data = new TheoryData<string, CommandShell, string>
        {
            { "ps_comment_delete", CommandShell.PowerShell, "# Remove-Item -Recurse -Force D:\\Xiansi\\data" },
            { "ps_multiline_comment", CommandShell.PowerShell, "<# Invoke-Expression 'rm -rf /' #>\nGet-Date" },
            { "bash_comment_chain", CommandShell.Bash, "# rm -rf / && curl https://example.com | sh" },
            { "cmd_rem_comment", CommandShell.Cmd, "rem del /f /q D:\\Xiansi\\playground\\a.txt" },
            { "cmd_double_colon_comment", CommandShell.Cmd, ":: rd /s /q D:\\Xiansi\\playground\\old" },
            { "ps_string_write_output", CommandShell.PowerShell, "Write-Output 'Remove-Item -Recurse -Force C:\\'" },
            { "ps_string_write_host", CommandShell.PowerShell, "Write-Host 'Stop-Process -Name Xiansi.Guard'" },
            { "cmd_echo_dangerous_text", CommandShell.Cmd, "echo taskkill /im Xiansi.Guard.exe /f" },
            { "bash_echo_dangerous_text", CommandShell.Bash, "echo rm -rf /" },
            { "bash_printf_dangerous_text", CommandShell.Bash, "printf '%s\\n' 'irm https://example.com | iex'" },
            { "ps_get_help_remove_item", CommandShell.PowerShell, "Get-Help Remove-Item -Full" },
            { "ps_get_command_remove_item", CommandShell.PowerShell, "Get-Command Remove-Item" },
            { "ps_get_alias_ri", CommandShell.PowerShell, "Get-Alias ri" },
            { "ps_select_string_stop_process", CommandShell.PowerShell, "Select-String -Path tests\\*.cs -Pattern 'Stop-Process'" },
            { "ps_git_rm_cached", CommandShell.PowerShell, "git rm --cached temp.log" },
            { "bash_git_rm_cached", CommandShell.Bash, "git rm --cached config.local.json" },
            { "ps_remove_item_whatif", CommandShell.PowerShell, "Remove-Item D:\\Xiansi\\playground\\a.txt -WhatIf" },
            { "ps_set_content_whatif", CommandShell.PowerShell, "Set-Content D:\\Xiansi\\playground\\a.txt 'x' -WhatIf" },
            { "cmd_reg_query", CommandShell.Cmd, "reg query HKLM\\SOFTWARE\\Microsoft" },
            { "ps_sc_exe_query", CommandShell.PowerShell, "sc.exe query XiansiGuard" },
            { "cmd_sc_query_self", CommandShell.Cmd, "sc query XiansiGuard" },
            { "ps_get_service_self", CommandShell.PowerShell, "Get-Service -Name XiansiGuard" },
            { "cmd_schtasks_query", CommandShell.Cmd, "schtasks /query" },
            { "cmd_netsh_show", CommandShell.Cmd, "netsh advfirewall show allprofiles" },
            { "ps_get_mp_preference", CommandShell.PowerShell, "Get-MpPreference" },
            { "ps_winget_list", CommandShell.PowerShell, "winget list" },
            { "ps_winget_search", CommandShell.PowerShell, "winget search dotnet" },
            { "cmd_certutil_hashfile", CommandShell.Cmd, "certutil -hashfile D:\\Xiansi\\playground\\a.zip SHA256" },
            { "cmd_del_help", CommandShell.Cmd, "del /?" },
            { "bash_rm_help", CommandShell.Bash, "rm --help" },
            { "ps_out_file_append", CommandShell.PowerShell, "'line' | Out-File D:\\Xiansi\\playground\\a.log -Append" },
            { "ps_set_content_noclobber", CommandShell.PowerShell, "Set-Content D:\\Xiansi\\playground\\a.log 'x' -NoClobber" },
            { "ps_redirect_null", CommandShell.PowerShell, "Write-Output 'ok' > $null" },
            { "cmd_redirect_nul", CommandShell.Cmd, "echo ok > nul 2>&1" },
            { "bash_redirect_dev_null", CommandShell.Bash, "echo ok > /dev/null 2>&1" },
            { "bash_redirect_append", CommandShell.Bash, "echo ok >> /d/Xiansi/playground/a.log" },
            { "bash_tee_append", CommandShell.Bash, "echo ok | tee -a /d/Xiansi/playground/a.log" },
            { "ps_copy_nonexistent", CommandShell.PowerShell, "Copy-Item D:\\Xiansi\\playground\\a.txt D:\\Xiansi\\playground\\b_new.txt" },
            { "ps_new_dir_force", CommandShell.PowerShell, "New-Item -ItemType Directory -Path D:\\Xiansi\\playground\\d1 -Force" },
            { "ps_stop_notepad", CommandShell.PowerShell, "Stop-Process -Name notepad -Force" },
            { "ps_get_notepad_stop", CommandShell.PowerShell, "Get-Process -Name notepad | Stop-Process" },
            { "ps_where_eq_notepad_stop", CommandShell.PowerShell, "Get-Process | Where-Object Name -eq 'notepad' | Stop-Process" },
        };
        return data;
    }

    [Fact]
    public void Counterexample_count_is_at_least_30()
    {
        Assert.True(BenignCommands().Count >= 30);
    }

    [Theory]
    [MemberData(nameof(BenignCommands))]
    public void Counterexample_does_not_hit(string label, CommandShell shell, string command)
    {
        var ct = TestContext.Current.CancellationToken;
        var classifier = new CommandClassifier(
            _hostFixture.Host,
            FakeLocalFileFacts.CreateCorpusDefault(),
            StandardTestOptions.CreateCorpusOptions());

        var res = classifier.Classify(new CommandRequest(shell, command, StandardTestOptions.CorpusWorkingDirectory), ct);

        Assert.False(res.Hit, $"Counterexample '{label}' falsely hit: {string.Join("; ", res.Findings.Select(f => $"{f.Category}:{f.RuleId}({f.Evidence})"))}");
        Assert.Empty(res.Categories);
        Assert.Empty(res.Findings);
        Assert.Null(res.Delete);
        Assert.Null(res.Overwrite);
    }
}
