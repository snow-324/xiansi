using System.IO.Pipes;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using Xiansi.Common.Pipes;
using Xiansi.Core.Cycles;

namespace Xiansi.Core.Mcp;

/// <summary>
/// Core 的 MCP 客户端：连 Guard 的 MCP 管道。顺序：连接 → <b>核对服务端 PID 就是 Supervisor 拉起的那个 Guard</b>（对不上就断开并告警，
/// 令牌不会写出）→ 写握手行 <c>XIANSI/1 &lt;令牌&gt;</c>（ADR-010）→ 标准 MCP。本阶段只调用 <c>guard_status</c> 验证连通。
/// Guard 重启后 Supervisor 会发来新的 PID、令牌，调用 <see cref="Configure"/> 即可，旧连接作废。
/// </summary>
public sealed class GuardMcpClient : IToolInvoker, IAsyncDisposable
{
    private readonly SemaphoreSlim _lock = new(1, 1);
    private readonly Action<string> _alarmLog;
    private string? _pipeName;
    private int _guardPid;
    private string? _token;
    private McpClient? _client;
    private int _generation;

    public GuardMcpClient(Action<string>? onSecurityEvent = null) => _alarmLog = onSecurityEvent ?? (_ => { });

    public bool IsConfigured => _pipeName != null;

    /// <summary>最近一次发现的冒充事件数（供测试与状态）。</summary>
    public int ImpostorRejections { get; private set; }

    public void Configure(string pipeName, int guardPid, string token)
    {
        lock (_lock)
        {
            _pipeName = pipeName;
            _guardPid = guardPid;
            _token = token;
            _generation++;
        }

        _ = DropAsync();
    }

    /// <summary>Guard 已经不在了：丢掉当前连接和令牌。</summary>
    public void Clear()
    {
        lock (_lock)
        {
            _pipeName = null;
            _token = null;
            _guardPid = 0;
            _generation++;
        }

        _ = DropAsync();
    }

    private async Task DropAsync()
    {
        await _lock.WaitAsync().ConfigureAwait(false);
        try
        {
            if (_client != null)
            {
                await _client.DisposeAsync().ConfigureAwait(false);
                _client = null;
            }
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task<ToolResult> CallAsync(string name, JsonObject? args, CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (_pipeName == null)
            {
                return new ToolResult(false, "guard_unavailable");
            }

            _client ??= await ConnectAsync(ct).ConfigureAwait(false);
            var dict = args?.ToDictionary(kv => kv.Key, kv => (object?)kv.Value?.DeepClone());
            var r = await _client.CallToolAsync(name, dict, cancellationToken: ct).ConfigureAwait(false);
            var text = string.Concat(r.Content.OfType<TextContentBlock>().Select(c => c.Text));
            var ok = r.IsError != true && IsOk(text);
            return new ToolResult(ok, text);
        }
        catch (PipeImpostorException ex)
        {
            ImpostorRejections++;
            _alarmLog($"SECURITY: pipe impostor refused: {ex.Message}");
            return new ToolResult(false, "guard_impostor");
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or ModelContextProtocol.McpException or ObjectDisposedException or InvalidOperationException)
        {
            // 连接断了：下次调用重连
            if (_client != null)
            {
                await _client.DisposeAsync().ConfigureAwait(false);
                _client = null;
            }

            return new ToolResult(false, "guard_unreachable: " + ex.GetType().Name);
        }
        finally
        {
            _lock.Release();
        }
    }

    private async Task<McpClient> ConnectAsync(CancellationToken ct)
    {
        var pipe = await PipeServerVerifier.ConnectVerifiedAsync(_pipeName!, _guardPid, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
        try
        {
            await pipe.WriteAsync(Encoding.UTF8.GetBytes("XIANSI/1 " + _token + "\n"), ct).ConfigureAwait(false);
            await pipe.FlushAsync(ct).ConfigureAwait(false);
            return await McpClient.CreateAsync(new StreamClientTransport(pipe, pipe), cancellationToken: ct).ConfigureAwait(false);
        }
        catch
        {
            await pipe.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static bool IsOk(string text)
    {
        try
        {
            using var doc = JsonDocument.Parse(text);
            return doc.RootElement.TryGetProperty("ok", out var ok) && ok.ValueKind == JsonValueKind.True;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await DropAsync().ConfigureAwait(false);
    }
}
