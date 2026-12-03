using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Security;
using Windows.Win32.Storage.FileSystem;

namespace Spike.GuardService;

internal sealed unsafe class PipeServer : IDisposable
{
    private const uint PIPE_ACCESS_DUPLEX = 0x00000003;
    private const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
    private const uint PIPE_TYPE_BYTE = 0x00000000;
    private const uint PIPE_READMODE_BYTE = 0x00000000;
    private const uint PIPE_WAIT = 0x00000000;
    private const uint PIPE_REJECT_REMOTE_CLIENTS = 0x00000008;
    private const int ERROR_PIPE_CONNECTED = 535;
    private const uint FILE_READ_ATTRIBUTES = 0x0080;

    private const int WorkerCount = 4;

    private readonly string _pipeName;
    private readonly string _pipeFullPath;
    private readonly string _sddl;
    private readonly Func<HANDLE, JsonElement, Task<object>> _handler;
    private readonly CancellationTokenSource _cts = new();
    private readonly List<Thread> _threads = [];
    private readonly List<HANDLE> _initialHandles = [];
    private bool _disposed;

    public PipeServer(string pipeName, string serverSid, string allowedUserSid, Func<HANDLE, JsonElement, Task<object>> handler)
    {
        _pipeName = pipeName;
        _pipeFullPath = $@"\\.\pipe\{pipeName}";
        _handler = handler;
        _sddl = BuildSddl(serverSid, allowedUserSid);
    }

    public string Sddl => _sddl;

    public static string BuildSddl(string serverSid, string allowedUserSid)
    {
        // Owner = 服务 SID；
        // DACL（Protected）：拒绝 NETWORK(NU) 与 ANONYMOUS(AN)；服务 SID 完全控制(FA)；
        // 目标用户 SID 仅 0x00120183 = FILE_READ_DATA|FILE_WRITE_DATA|FILE_READ_ATTRIBUTES|FILE_WRITE_ATTRIBUTES|READ_CONTROL|SYNCHRONIZE，
        // 明确不含 FILE_CREATE_PIPE_INSTANCE(0x0004) 与 WRITE_DAC(0x00040000)；
        // SACL：Medium IL + NO_WRITE_UP，允许 Medium IL 客户端和 High IL 提权确认窗口连接，阻断 Low IL/AppContainer。
        if (string.Equals(serverSid, allowedUserSid, StringComparison.OrdinalIgnoreCase))
        {
            return $"O:{serverSid}D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;{serverSid})S:(ML;;NW;;;ME)";
        }

        return $"O:{serverSid}D:P(D;;FA;;;NU)(D;;FA;;;AN)(A;;FA;;;{serverSid})(A;;0x00120183;;;{allowedUserSid})S:(ML;;NW;;;ME)";
    }

    public void Start()
    {
        // 实例 0 必须同步创建并带 FILE_FLAG_FIRST_PIPE_INSTANCE，确保管道名未被抢注且安全描述符由首实例锁死
        var first = CreatePipeInstance(isFirst: true);
        _initialHandles.Add(first);
        for (var i = 1; i < WorkerCount; i++)
        {
            _initialHandles.Add(CreatePipeInstance(isFirst: false));
        }

        for (var i = 0; i < WorkerCount; i++)
        {
            var handle = _initialHandles[i];
            var idx = i;
            var t = new Thread(() => WorkerLoop(handle, idx))
            {
                IsBackground = true,
                Name = $"PipeWorker-{idx}",
            };
            _threads.Add(t);
            t.Start();
        }
    }

    private HANDLE CreatePipeInstance(bool isFirst)
    {
        PSECURITY_DESCRIPTOR pSd = default;
        fixed (char* pSddl = _sddl)
        {
            if (!PInvoke.ConvertStringSecurityDescriptorToSecurityDescriptor(
                new PCWSTR(pSddl),
                PInvoke.SDDL_REVISION_1,
                &pSd,
                null))
            {
                var err = Marshal.GetLastPInvokeError();
                throw new InvalidOperationException($"ConvertStringSecurityDescriptorToSecurityDescriptor failed (err={err}) for SDDL: {_sddl}");
            }
        }

        try
        {
            var sa = new SECURITY_ATTRIBUTES
            {
                nLength = (uint)sizeof(SECURITY_ATTRIBUTES),
                lpSecurityDescriptor = pSd.Value,
                bInheritHandle = false,
            };

            var openMode = PIPE_ACCESS_DUPLEX | (isFirst ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0u);
            var pipeMode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;

            HANDLE hPipe;
            fixed (char* pName = _pipeFullPath)
            {
                hPipe = PInvoke.CreateNamedPipe(
                    new PCWSTR(pName),
                    (FILE_FLAGS_AND_ATTRIBUTES)openMode,
                    (Windows.Win32.System.Pipes.NAMED_PIPE_MODE)pipeMode,
                    WorkerCount,
                    65536,
                    65536,
                    5000,
                    &sa);
            }

            if (hPipe.IsNull || hPipe.Value == (void*)(-1))
            {
                var err = Marshal.GetLastPInvokeError();
                throw new InvalidOperationException($"CreateNamedPipeW({_pipeFullPath}, first={isFirst}) failed: win32={err}");
            }

            return hPipe;
        }
        finally
        {
            if (pSd.Value != null)
            {
                PInvoke.LocalFree(new HLOCAL(pSd.Value));
            }
        }
    }

    private void WorkerLoop(HANDLE hPipe, int workerIndex)
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var connected = PInvoke.ConnectNamedPipe(hPipe, null);
                if (!connected)
                {
                    var err = Marshal.GetLastPInvokeError();
                    if (err != ERROR_PIPE_CONNECTED)
                    {
                        if (_cts.IsCancellationRequested)
                        {
                            break;
                        }

                        Thread.Sleep(50);
                        continue;
                    }
                }

                if (_cts.IsCancellationRequested)
                {
                    PInvoke.DisconnectNamedPipe(hPipe);
                    break;
                }

                try
                {
                    HandleSingleClient(hPipe);
                }
                catch
                {
                    // 单次请求异常不影响服务端继续监听
                }
                finally
                {
                    PInvoke.FlushFileBuffers(hPipe);
                    PInvoke.DisconnectNamedPipe(hPipe);
                }
            }
        }
        finally
        {
            PInvoke.CloseHandle(hPipe);
        }
    }

    private void HandleSingleClient(HANDLE hPipe)
    {
        // ownsHandle: false，由 WorkerLoop 在退出时统一 CloseHandle
        using var safeHandle = new SafeFileHandle((nint)hPipe.Value, ownsHandle: false);
        using var stream = new FileStream(safeHandle, FileAccess.ReadWrite, bufferSize: 4096, isAsync: false);
        using var reader = new StreamReader(stream, new UTF8Encoding(false), detectEncodingFromByteOrderMarks: false, bufferSize: 4096, leaveOpen: true);
        using var writer = new StreamWriter(stream, new UTF8Encoding(false), bufferSize: 4096, leaveOpen: true) { AutoFlush = true };

        var line = reader.ReadLine();
        if (string.IsNullOrWhiteSpace(line))
        {
            return;
        }

        object responseObj;
        try
        {
            using var doc = JsonDocument.Parse(line);
            responseObj = _handler(hPipe, doc.RootElement).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            responseObj = new
            {
                ok = false,
                error = $"{ex.GetType().Name}: {ex.Message}",
            };
        }

        var json = JsonSerializer.Serialize(responseObj);
        writer.WriteLine(json);
    }

    public void Stop()
    {
        if (_cts.IsCancellationRequested)
        {
            return;
        }

        _cts.Cancel();

        // 唤醒可能阻塞在 ConnectNamedPipe 的工作线程
        for (var i = 0; i < WorkerCount + 1; i++)
        {
            fixed (char* pName = _pipeFullPath)
            {
                var h = PInvoke.CreateFile(
                    new PCWSTR(pName),
                    FILE_READ_ATTRIBUTES,
                    FILE_SHARE_MODE.FILE_SHARE_NONE,
                    null,
                    FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                    0,
                    HANDLE.Null);
                if (!h.IsNull && h.Value != (void*)(-1))
                {
                    PInvoke.CloseHandle(h);
                }
            }
        }

        foreach (var t in _threads)
        {
            t.Join(TimeSpan.FromSeconds(3));
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Stop();
        _cts.Dispose();
    }
}
