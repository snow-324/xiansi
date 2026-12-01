using Microsoft.Win32;

namespace Xiansi.Supervisor.Autostart;

/// <summary>Run 项的存取。抽象成接口：测试里用替身（或临时注册表键），<b>真实写入 HKCU Run 之前必须先征得用户同意</b>。</summary>
public interface IRunKeyStore
{
    string? Get(string name);

    void Set(string name, string command);

    bool Remove(string name);
}

/// <summary>
/// 真实注册表实现。默认键是 <c>HKCU\Software\Microsoft\Windows\CurrentVersion\Run</c>（开机自启）；
/// 测试把 <paramref name="subKeyPath"/> 指到 <c>HKCU\Software\Xiansi\_test\…</c> 这样的临时键，验证真实的注册表读写代码，而不碰真实的 Run 键。
/// </summary>
public sealed class RegistryRunKeyStore : IRunKeyStore
{
    public const string RealRunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";

    private readonly string _subKey;

    public RegistryRunKeyStore(string subKeyPath = RealRunKey) => _subKey = subKeyPath;

    public string? Get(string name)
    {
        using var k = Registry.CurrentUser.OpenSubKey(_subKey);
        return k?.GetValue(name) as string;
    }

    public void Set(string name, string command)
    {
        using var k = Registry.CurrentUser.CreateSubKey(_subKey, writable: true);
        k.SetValue(name, command, RegistryValueKind.String);
    }

    public bool Remove(string name)
    {
        using var k = Registry.CurrentUser.OpenSubKey(_subKey, writable: true);
        if (k?.GetValue(name) == null)
        {
            return false;
        }

        k.DeleteValue(name, throwOnMissingValue: false);
        return true;
    }
}

public sealed record AutostartResult(bool Changed, string Message);

/// <summary>开机自启的安装与卸载（HKCU Run 项）。只写一个值，不要管理员权限，不碰任何其他启动项。</summary>
public sealed class AutostartInstaller
{
    public const string ValueName = "Xiansi";

    private readonly IRunKeyStore _store;

    public AutostartInstaller(IRunKeyStore store) => _store = store;

    /// <summary>登录后运行的命令：Supervisor 的完整路径（带引号）加参数 <c>run --start-reason boot</c>。</summary>
    public static string BuildCommand(string supervisorExe, string? dataRoot = null) =>
        $"\"{Path.GetFullPath(supervisorExe)}\" run --start-reason boot" + (dataRoot == null ? string.Empty : $" --data-root \"{Path.GetFullPath(dataRoot)}\"");

    public AutostartResult Install(string supervisorExe, string? dataRoot = null)
    {
        if (!File.Exists(supervisorExe))
        {
            return new AutostartResult(false, "supervisor exe not found: " + supervisorExe);
        }

        var cmd = BuildCommand(supervisorExe, dataRoot);
        if (_store.Get(ValueName) == cmd)
        {
            return new AutostartResult(false, "already installed");
        }

        _store.Set(ValueName, cmd);
        return new AutostartResult(true, "installed: " + cmd);
    }

    public AutostartResult Uninstall() =>
        _store.Remove(ValueName) ? new AutostartResult(true, "removed") : new AutostartResult(false, "not installed");

    public string? Current() => _store.Get(ValueName);
}
