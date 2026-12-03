using Microsoft.Win32;

namespace Xiansi.Guard.Platform;

/// <summary>
/// UAC 基线只读检查结果（ADR-036 S1）：
/// 达标要求：EnableLUA == 1、ConsentPromptBehaviorAdmin == 2（始终通知）、PromptOnSecureDesktop == 1（安全桌面）。
/// Guard 绝不修改注册表，仅只读核查并在 status 中暴露供控制台高亮提示。
/// </summary>
public sealed record UacBaselineSnapshot(
    bool Compliant,
    int? EnableLua,
    int? ConsentPromptBehaviorAdmin,
    int? PromptOnSecureDesktop,
    string? Error = null);

public interface IUacBaselineProbe
{
    UacBaselineSnapshot Probe();
}

public sealed class WindowsUacBaselineProbe : IUacBaselineProbe
{
    private const string PoliciesSystemKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";

    public UacBaselineSnapshot Probe()
    {
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(PoliciesSystemKey, writable: false);
            if (key == null)
            {
                return new UacBaselineSnapshot(false, null, null, null, "registry_key_missing");
            }

            var enableLua = ReadInt(key, "EnableLUA");
            var consent = ReadInt(key, "ConsentPromptBehaviorAdmin");
            var secureDesktop = ReadInt(key, "PromptOnSecureDesktop");
            var compliant = enableLua == 1 && consent == 2 && secureDesktop == 1;
            return new UacBaselineSnapshot(compliant, enableLua, consent, secureDesktop, null);
        }
        catch (Exception ex)
        {
            return new UacBaselineSnapshot(false, null, null, null, ex.GetType().Name);
        }
    }

    private static int? ReadInt(RegistryKey key, string valueName) =>
        key.GetValue(valueName) switch
        {
            int i => i,
            long l => (int)l,
            _ => null,
        };
}
