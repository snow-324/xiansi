using System.IO.Pipes;
using System.Text.Json.Nodes;
using Xiansi.Guard.Engine;
using Xiansi.Guard.Platform;

namespace Xiansi.Guard.Channels;

public sealed partial class GuardChannels
{
    private NamedPipeServerStream CreateServerPipe(string name, bool first)
    {
        if (!string.IsNullOrWhiteSpace(_o.ServiceSid) && !string.IsNullOrWhiteSpace(_o.AllowedUserSid))
        {
            return ServicePipeFactory.CreateHardenedServer(name, first, _o.ServiceSid, _o.AllowedUserSid);
        }

        return PeerInspector.CreateServer(name, first);
    }

    /// <summary>
    /// 独立提权确认通道（ADR-036 第 5 节、S9 实证）：
    /// 仅受理 <c>confirm.get_action</c> 与 <c>confirm.submit</c>；
    /// 提交确认时经 <see cref="Win32PipeTokenInspector"/> 校验 High IL + TokenElevation + UserSid。
    /// </summary>
    private async Task HandleConfirm(NamedPipeServerStream pipe)
    {
        var frame = await ApprovalFraming.ReadAsync(pipe, _o.MaxApprovalFrame, _cts.Token).ConfigureAwait(false);
        if (frame == null)
        {
            return;
        }

        var (id, method, args, error) = ApprovalFraming.Parse(frame);
        if (error != null || method == null)
        {
            return;
        }

        ToolOutcome outcome;
        if (method == "confirm.get_action")
        {
            outcome = await Task.Run(() => _engine.Approve("confirm.get_action", args)).ConfigureAwait(false);
        }
        else if (method == "confirm.submit"
                 && args != null
                 && args.TryGetValue("action_id", out var aidEl)
                 && aidEl.ValueKind == System.Text.Json.JsonValueKind.String
                 && aidEl.GetString() is { Length: > 0 and <= 64 } actionId)
        {
            var inspector = _o.ConfirmTokenInspectorFactory != null
                ? _o.ConfirmTokenInspectorFactory(pipe)
                : new Win32PipeTokenInspector(pipe.SafePipeHandle);
            outcome = await Task.Run(() => _engine.ApproveConfirmSubmit(actionId, inspector)).ConfigureAwait(false);
        }
        else
        {
            outcome = ToolOutcome.Denied("unknown_method");
        }

        var reply = new JsonObject { ["id"] = id, ["result"] = outcome.Body };
        await ApprovalFraming.WriteAsync(pipe, reply, _cts.Token).ConfigureAwait(false);
    }
}
