using Xiansi.Agent;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Platform;

public sealed record CommandExecutionRequest(
    CommandShell Shell,
    string Command,
    string WorkingDirectory,
    int TimeoutSeconds = 60);

public sealed record CommandExecutionResult(
    bool Ok,
    int ExitCode,
    string Stdout,
    string Stderr,
    bool TimedOut,
    bool Cancelled,
    bool PopupKilled,
    bool OutputTruncated,
    string? Error = null);

/// <summary>命令执行抽象：开发/测试期经 <see cref="LocalAgentCommandExecutor"/> 在用户会话执行；服务态委托用户会话 <c>Xiansi.Agent</c>。</summary>
public interface ICommandExecutor
{
    CommandExecutionResult Execute(CommandExecutionRequest request, CancellationToken ct);
}

public sealed class LocalAgentCommandExecutor : ICommandExecutor
{
    private readonly AgentCommandRunner _runner = new();

    public CommandExecutionResult Execute(CommandExecutionRequest request, CancellationToken ct)
    {
        var shell = request.Shell switch
        {
            CommandShell.Cmd => AgentShellKind.Cmd,
            CommandShell.Bash => AgentShellKind.Bash,
            _ => AgentShellKind.PowerShell,
        };
        var res = _runner.RunAsync(
            new AgentCommandRequest(shell, request.Command, request.WorkingDirectory, request.TimeoutSeconds),
            ct).GetAwaiter().GetResult();
        return new CommandExecutionResult(
            res.Ok,
            res.ExitCode,
            res.Stdout,
            res.Stderr,
            res.TimedOut,
            res.Cancelled,
            res.PopupKilled,
            res.OutputTruncated,
            res.Error);
    }
}
