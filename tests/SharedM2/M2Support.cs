using System.Diagnostics;

namespace Xiansi.M2.Testing;

/// <summary>M2 测试的临时目录：一律在 D:\Xiansi\_spike\m2-tests\ 下，测试结束自己删除。绝不触碰真实的桌面、下载目录。</summary>
public sealed class M2Temp : IDisposable
{
    public const string BaseRoot = @"D:\Xiansi\_spike\m2-tests";

    public M2Temp(string prefix = "t")
    {
        Root = Path.Combine(BaseRoot, prefix + "-" + Guid.NewGuid().ToString("N")[..10]);
        Directory.CreateDirectory(Root);
    }

    public string Root { get; }

    public string Dir(string name)
    {
        var d = Path.Combine(Root, name);
        Directory.CreateDirectory(d);
        return d;
    }

    public string Path_(string name) => Path.Combine(Root, name);

    public void Dispose()
    {
        for (var i = 0; i < 10; i++)
        {
            try
            {
                if (Directory.Exists(Root))
                {
                    Directory.Delete(Root, recursive: true);
                }

                return;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                Thread.Sleep(200);
            }
        }
    }
}

public static class M2Paths
{
    /// <summary>仓库根目录（从测试程序集位置向上找 Xiansi.sln）。</summary>
    public static string RepoRoot { get; } = FindRoot();

    public static string BuildConfig { get; } = new DirectoryInfo(AppContext.BaseDirectory.TrimEnd('\\')).Parent!.Name;

    /// <summary>另一个项目的输出 exe（同一个构建配置）。</summary>
    public static string Exe(string project, string? exeName = null, string subDir = "src")
    {
        var tfm = "net10.0-windows";
        return Path.Combine(RepoRoot, subDir, project, "bin", BuildConfig, tfm, (exeName ?? project) + ".exe");
    }

    public static string TestHostExe => Exe("Xiansi.M2.TestHost", subDir: "tests");

    private static string FindRoot()
    {
        var d = new DirectoryInfo(AppContext.BaseDirectory);
        while (d != null && !File.Exists(Path.Combine(d.FullName, "Xiansi.sln")))
        {
            d = d.Parent;
        }

        return d?.FullName ?? throw new InvalidOperationException("Xiansi.sln not found above " + AppContext.BaseDirectory);
    }
}

/// <summary>起一个辅助进程（测试里扮演冒充者、受害者）。</summary>
public sealed class HelperProcess : IDisposable
{
    private readonly Process _p;

    private HelperProcess(Process p) => _p = p;

    public int Pid => _p.Id;

    public bool HasExited => _p.HasExited;

    public static HelperProcess Start(string exe, params string[] args)
    {
        var psi = new ProcessStartInfo(exe) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        return new HelperProcess(Process.Start(psi)!);
    }

    public string? ReadLine(TimeSpan timeout)
    {
        var t = _p.StandardOutput.ReadLineAsync();
        return t.Wait(timeout) ? t.Result : null;
    }

    public void WriteLine(string line)
    {
        _p.StandardInput.WriteLine(line);
        _p.StandardInput.Flush();
    }

    public string ReadStdErrToEnd() => _p.StandardError.ReadToEnd();

    public int ExitCode => _p.ExitCode;

    public void CloseStdin() => _p.StandardInput.Close();

    public void Kill() => _p.Kill(entireProcessTree: true);

    public bool WaitForExit(int ms) => _p.WaitForExit(ms);

    public void Dispose()
    {
        try
        {
            if (!_p.HasExited)
            {
                _p.Kill(entireProcessTree: true);
            }
        }
        catch (InvalidOperationException)
        {
            // 已经退出
        }

        _p.Dispose();
    }
}
