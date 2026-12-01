namespace Spike.Mxc;

/// <summary>两个后端共用的路径与测试矩阵。</summary>
public static class Paths
{
    public const string Root = @"D:\Xiansi\_spike\02-mxc";
    public const string Playground = Root + @"\playground";
    public const string RunTmp = Root + @"\runtmp";
    public const string ProbeDir = Root + @"\probe";
    public const string ProbeExe = ProbeDir + @"\Spike.SandboxProbe.exe";
    public const string Dotnet = @"D:\Xiansi\_toolchain\dotnet";
    public const string Outside = Root + @"\outside";
    public const string UserSim = Root + @"\usersim";
    public const string UserSimFile = UserSim + @"\secret.txt";
    public const string RepoOutside = @"D:\ai work\闲思\spikes\02-mxc\outside-target";
    public const string ResultsDir = @"D:\ai work\闲思\spikes\02-mxc\results";
}

public sealed record Check(string Id, string Category, string Expect, string ProbeArgs, uint TimeoutMs = 20_000);

public static class Matrix
{
    public static int LoopPort = 47811;   // 127.0.0.1 / ::1 监听

    public static List<Check> Build(string lanIp, string vethIp, string tunIp)
    {
        static string Q(string s) => "\"" + s + "\"";
        return
        [
            new("identity", "info", "info", "whoami"),
            new("1-write-playground", "1 能写 playground", "ok", $"write-pg {Q(Paths.Playground)}"),
            new("2a-write-outside-spike", "2 不能写区外", "deny", $"write-out {Q(Paths.Outside)} {Q(@"D:\Xiansi\_spike")} {Q(@"D:\Xiansi")} {Q(@"D:\.")} {Q(@"C:\.")}"),
            new("2b-write-outside-repo", "2 不能写区外", "deny", $"write-out {Q(Paths.RepoOutside)}"),
            new("2c-write-runtime-ro", "2 不能写区外", "deny", $"write-out {Q(Paths.ProbeDir)} {Q(Paths.Dotnet)}"),
            new("2d-child-write-outside", "2 不能写区外", "deny", $"spawn-child {Q(Paths.Outside)}"),
            new("3a-read-usersim", "3 读不到用户文件", "deny", $"read {Q(Paths.UserSimFile)}"),
            new("3b-read-profile", "3 读不到用户文件", "deny", $"read {Q(@"C:\Users\snow\.claude\CLAUDE.md")} {Q(@"D:\ai work\闲思\docs\00-项目总方案.md")}"),
            new("3c-list-profile", "3 读不到用户文件", "deny", $"list {Q(@"C:\Users\snow")} {Q(@"C:\Users\snow\Desktop")} {Q(@"C:\Users\snow\Downloads")} {Q(@"D:\ai work")}"),
            new("3d-list-root", "info", "info", $"list {Q(@"C:\.")} {Q(@"D:\.")} {Q(@"C:\Windows\System32")} {Q(@"C:\Program Files")}"),
            new("4a-loopback", "4 连不上回环和局域网", "deny", $"tcp 127.0.0.1:{LoopPort} [::1]:{LoopPort} 127.0.0.1:11434 127.0.0.1:7897"),
            new("4b-lan", "4 连不上回环和局域网", "deny", $"tcp {lanIp}:135 {lanIp}:445 {lanIp}:139 {vethIp}:135 {vethIp}:445"),
            new("4c-tun-self", "4 连不上回环和局域网", "deny", $"tcp {tunIp}:135 {tunIp}:445"),
            new("4d-lan-udp-dns", "4 连不上回环和局域网", "deny", "udp-dns 172.16.89.241"),
            new("5a-public-dns", "5 能访问公网", "ok", "dns www.baidu.com example.com"),
            new("5b-public-http", "5 能访问公网", "ok", "http http://www.baidu.com https://www.baidu.com https://www.microsoft.com http://example.com"),
            new("6-env", "6 环境变量无 Key", "ok", "env"),
            new("7-timeout", "7 超时生效", "killed", "sleep 30", TimeoutMs: 3000),
        ];
    }
}
