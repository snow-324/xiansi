using System.Diagnostics;

namespace Spike.VirtualDesktopQ10;

/// <summary>
/// 全程每 200ms 轮询是否存在 consent.exe，确保零 UAC 弹窗。
/// </summary>
public sealed class UacMonitor : IAsyncDisposable
{
    private readonly int _intervalMs;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _gate = new();
    private readonly List<string> _hits = new();
    private readonly Task _loopTask;
    private int _totalPolls;

    public UacMonitor(int intervalMs = 200)
    {
        _intervalMs = intervalMs;
        _loopTask = Task.Run(PollLoopAsync);
    }

    public int HitCount
    {
        get
        {
            lock (_gate)
            {
                return _hits.Count;
            }
        }
    }

    private async Task PollLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            Interlocked.Increment(ref _totalPolls);
            try
            {
                var procs = Process.GetProcessesByName("consent");
                foreach (var p in procs)
                {
                    try
                    {
                        var entry = $"{DateTime.UtcNow:O} consent.exe pid={p.Id}";
                        lock (_gate)
                        {
                            _hits.Add(entry);
                        }
                    }
                    finally
                    {
                        p.Dispose();
                    }
                }
            }
            catch
            {
                // 忽略瞬时进程枚举竞争
            }

            try
            {
                await Task.Delay(_intervalMs, _cts.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
        }
    }

    public async Task<UacMonitorReport> StopAndReportAsync()
    {
        _cts.Cancel();
        try
        {
            await _loopTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }

        lock (_gate)
        {
            return new UacMonitorReport(
                UacDetected: _hits.Count > 0,
                PollIntervalMs: _intervalMs,
                TotalPolls: _totalPolls,
                Hits: _hits.ToArray());
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            await _loopTask.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
        }
        _cts.Dispose();
    }
}
