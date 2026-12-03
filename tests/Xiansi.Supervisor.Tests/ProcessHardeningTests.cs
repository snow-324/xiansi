using Xiansi.Common.Processes;

namespace Xiansi.Supervisor.Tests;

public sealed class ProcessHardeningTests
{
    [Fact]
    public void ApplyStartupBaseline_succeeds_and_is_idempotent_under_non_admin()
    {
        var first = ProcessHardening.ApplyStartupBaseline(
            ProcessHardeningProfile.BackgroundService,
            new ProcessHardeningOptions { IgnoreEnvironmentVariable = true });

        Assert.False(first.Disabled);
        if (OperatingSystem.IsWindows())
        {
            Assert.True(first.Succeeded, "Expected startup hardening baseline to succeed: " + first.Summary);
            Assert.True(first.DefaultDllDirectoriesLocked);
        }
        else
        {
            Assert.Contains("non_windows_platform", first.Warnings);
        }

        var second = ProcessHardening.ApplyStartupBaseline(
            ProcessHardeningProfile.BackgroundService,
            new ProcessHardeningOptions { IgnoreEnvironmentVariable = true });

        Assert.Equal(first.Succeeded, second.Succeeded);
        Assert.True(second.AlreadyApplied);
        Assert.Equal(first.DefaultDllDirectoriesLocked, second.DefaultDllDirectoriesLocked);
    }

    [Fact]
    public void Explicit_disabled_option_skips_mitigations_cleanly()
    {
        var report = ProcessHardening.ApplyStartupBaseline(
            ProcessHardeningProfile.DesktopUi,
            new ProcessHardeningOptions { Disabled = true });

        Assert.True(report.Disabled);
        Assert.True(report.Succeeded);
        Assert.False(report.DefaultDllDirectoriesLocked);
        Assert.False(report.StrictHandleCheckApplied);
        Assert.False(report.ImageLoadPolicyApplied);
        Assert.False(report.ExtensionPointDisableApplied);
        Assert.False(report.FontDisableApplied);
        Assert.Contains("disabled", report.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("0", true)]
    [InlineData("false", true)]
    [InlineData("OFF", true)]
    [InlineData("disabled", true)]
    [InlineData("no", true)]
    [InlineData("1", false)]
    [InlineData("true", false)]
    [InlineData("", false)]
    public void IsDisabledByEnvironment_parses_disable_values(string value, bool expected)
    {
        Assert.Equal(expected, ProcessHardening.IsDisabledByEnvironment(value));
    }

    [Fact]
    public void ProcessHardening_source_does_not_reference_forbidden_input_apis()
    {
        var repoRoot = InstallScriptsTests.FindRepoRoot();
        var srcPath = Path.Combine(repoRoot, "src", "Xiansi.Common", "Processes", "ProcessHardening.cs");
        var content = File.ReadAllText(srcPath);

        string[] forbidden =
        [
            "SendInput",
            "SetCursorPos",
            "SetForegroundWindow",
            "SwitchDesktop",
            "SetWindowsHookEx",
            "ProcessDynamicCodePolicy",
            "ProcessSignaturePolicy",
        ];

        foreach (var api in forbidden)
        {
            Assert.DoesNotContain(api, content, StringComparison.Ordinal);
        }
    }
}
