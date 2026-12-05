using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Xiansi.Guard.Policy.Bilibili;

namespace Xiansi.Guard.Bilibili;

/// <summary>视频媒体探针（ffprobe + ffmpeg blackdetect + 等距抽帧）接口。</summary>
public interface IMediaProbeRunner
{
    Task<MediaProbeResult> ProbeAndSampleAsync(string videoPath, string frameOutputDir, int sampleCount, CancellationToken ct = default);
}

/// <summary>抽帧 VLM 视觉质检与隐私审查接口（Fail-Closed）。</summary>
public interface IVideoFrameVlmChecker
{
    Task<VlmFrameReviewResult> InspectFramesAsync(IReadOnlyList<string> framePaths, string title, CancellationToken ct = default);
}

/// <summary>视频投稿前置质检门控接口。</summary>
public interface IVideoQualityGate
{
    Task<VideoQualityReport> EvaluateAsync(string videoPath, string title, string frameOutputDir, int sampleCount = 4, CancellationToken ct = default);
}

/// <summary>默认 Fail-Closed VLM 检查器：未接入 VLM 时直接阻断，防止跳过画面崩坏与视觉隐私复核。</summary>
public sealed class UnconfiguredVideoFrameVlmChecker : IVideoFrameVlmChecker
{
    public Task<VlmFrameReviewResult> InspectFramesAsync(IReadOnlyList<string> framePaths, string title, CancellationToken ct = default) =>
        Task.FromResult(new VlmFrameReviewResult(false, "vlm_not_configured", "VLM frame checker is not configured (fail-closed)"));
}

/// <summary>
/// 基于 ffprobe / ffmpeg 的媒体探针实现：
/// 1. ffprobe 读取时长、分辨率与音轨信息；
/// 2. ffmpeg blackdetect 计算黑帧占比；
/// 3. 等距抽取 3-5 帧落盘供 VLM 检查。
/// </summary>
public sealed partial class ProcessMediaProbeRunner : IMediaProbeRunner
{
    private readonly string _ffprobePath;
    private readonly string _ffmpegPath;
    private readonly TimeSpan _commandTimeout;

    public ProcessMediaProbeRunner(
        string ffprobePath = "ffprobe",
        string ffmpegPath = "ffmpeg",
        TimeSpan? commandTimeout = null)
    {
        _ffprobePath = ffprobePath;
        _ffmpegPath = ffmpegPath;
        _commandTimeout = commandTimeout ?? TimeSpan.FromSeconds(60);
    }

    public async Task<MediaProbeResult> ProbeAndSampleAsync(string videoPath, string frameOutputDir, int sampleCount, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(videoPath) || !File.Exists(videoPath))
        {
            return new MediaProbeResult(false, 0, 0, 0, false, 1.0, [], "video_file_not_found", "video file does not exist");
        }

        var clampedSamples = Math.Clamp(sampleCount, BilibiliPolicy.MinSampledFrames, BilibiliPolicy.MaxSampledFrames);

        // 1. ffprobe JSON metadata
        var (probeOk, probeOut, probeErr) = await RunToolAsync(
            _ffprobePath,
            ["-v", "error", "-print_format", "json", "-show_format", "-show_streams", videoPath],
            ct).ConfigureAwait(false);
        if (!probeOk)
        {
            return new MediaProbeResult(false, 0, 0, 0, false, 1.0, [], "ffprobe_failed", probeErr);
        }

        if (!TryParseFfprobeJson(probeOut, out var duration, out var width, out var height, out var hasAudio))
        {
            return new MediaProbeResult(false, 0, 0, 0, false, 1.0, [], "ffprobe_parse_failed", "unable to parse ffprobe metadata");
        }

        // 2. ffmpeg blackdetect
        var (blackOk, _, blackErr) = await RunToolAsync(
            _ffmpegPath,
            ["-hide_banner", "-i", videoPath, "-vf", "blackdetect=d=0.1:pix_th=0.10", "-an", "-f", "null", "-"],
            ct).ConfigureAwait(false);
        if (!blackOk)
        {
            return new MediaProbeResult(false, duration, width, height, hasAudio, 1.0, [], "ffmpeg_blackdetect_failed", blackErr);
        }

        var blackRatio = ComputeBlackFrameRatio(blackErr, duration);

        // 3. Equidistant frame extraction (3-5 frames)
        Directory.CreateDirectory(frameOutputDir);
        var frames = new List<string>(clampedSamples);
        for (var i = 0; i < clampedSamples; i++)
        {
            var timestamp = duration > 0 ? duration * (i + 1) / (clampedSamples + 1) : 0;
            var framePath = Path.Combine(frameOutputDir, $"frame_{i + 1:D2}.jpg");
            var (frameOk, _, frameErr) = await RunToolAsync(
                _ffmpegPath,
                [
                    "-hide_banner", "-y",
                    "-ss", timestamp.ToString("0.###", CultureInfo.InvariantCulture),
                    "-i", videoPath,
                    "-frames:v", "1",
                    "-q:v", "4",
                    framePath,
                ],
                ct).ConfigureAwait(false);
            if (!frameOk || !File.Exists(framePath))
            {
                return new MediaProbeResult(false, duration, width, height, hasAudio, blackRatio, frames, "ffmpeg_frame_extract_failed", frameErr);
            }

            frames.Add(framePath);
        }

        return new MediaProbeResult(true, duration, width, height, hasAudio, blackRatio, frames);
    }

    internal static bool TryParseFfprobeJson(string json, out double durationSeconds, out int width, out int height, out bool hasAudio)
    {
        durationSeconds = 0;
        width = 0;
        height = 0;
        hasAudio = false;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;
            if (root.TryGetProperty("format", out var fmt)
                && fmt.TryGetProperty("duration", out var durEl)
                && durEl.ValueKind == JsonValueKind.String
                && double.TryParse(durEl.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var parsedDur))
            {
                durationSeconds = parsedDur;
            }

            if (root.TryGetProperty("streams", out var streams) && streams.ValueKind == JsonValueKind.Array)
            {
                foreach (var s in streams.EnumerateArray())
                {
                    var codecType = s.TryGetProperty("codec_type", out var ctEl) ? ctEl.GetString() : null;
                    if (string.Equals(codecType, "video", StringComparison.OrdinalIgnoreCase) && width == 0)
                    {
                        if (s.TryGetProperty("width", out var wEl) && wEl.TryGetInt32(out var w))
                        {
                            width = w;
                        }

                        if (s.TryGetProperty("height", out var hEl) && hEl.TryGetInt32(out var h))
                        {
                            height = h;
                        }
                    }
                    else if (string.Equals(codecType, "audio", StringComparison.OrdinalIgnoreCase))
                    {
                        hasAudio = true;
                    }
                }
            }

            return durationSeconds > 0 && width > 0 && height > 0;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    internal static double ComputeBlackFrameRatio(string ffmpegStderr, double durationSeconds)
    {
        if (durationSeconds <= 0)
        {
            return 1.0;
        }

        double totalBlack = 0;
        foreach (Match m in BlackDurationRegex().Matches(ffmpegStderr))
        {
            if (double.TryParse(m.Groups[1].Value, NumberStyles.Float, CultureInfo.InvariantCulture, out var seg) && seg > 0)
            {
                totalBlack += seg;
            }
        }

        return Math.Clamp(totalBlack / durationSeconds, 0.0, 1.0);
    }

    private async Task<(bool Ok, string Stdout, string Stderr)> RunToolAsync(string exe, IReadOnlyList<string> args, CancellationToken ct)
    {
        var psi = new ProcessStartInfo
        {
            FileName = exe,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        };
        foreach (var a in args)
        {
            psi.ArgumentList.Add(a);
        }

        Process? proc = null;
        try
        {
            proc = Process.Start(psi);
            if (proc == null)
            {
                return (false, string.Empty, "process_start_failed");
            }

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(_commandTimeout);

            var outTask = proc.StandardOutput.ReadToEndAsync(timeoutCts.Token);
            var errTask = proc.StandardError.ReadToEndAsync(timeoutCts.Token);
            await proc.WaitForExitAsync(timeoutCts.Token).ConfigureAwait(false);
            var stdout = await outTask.ConfigureAwait(false);
            var stderr = await errTask.ConfigureAwait(false);
            return (proc.ExitCode == 0, stdout, stderr);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            try { if (proc is { HasExited: false }) proc.Kill(entireProcessTree: true); } catch { }
            return (false, string.Empty, "media_probe_timeout");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return (false, string.Empty, ex.Message);
        }
        finally
        {
            try { proc?.Dispose(); } catch { }
        }
    }

    [GeneratedRegex(@"black_duration:([0-9]+(?:\.[0-9]+)?)", RegexOptions.CultureInvariant)]
    private static partial Regex BlackDurationRegex();
}

/// <summary>视频投稿前置质检门控实现：串联 ffprobe/ffmpeg 探针、VLM 抽帧复核与 BilibiliPolicy.EvaluateVideoQuality。</summary>
public sealed class DefaultVideoQualityGate : IVideoQualityGate
{
    private readonly IMediaProbeRunner _probe;
    private readonly IVideoFrameVlmChecker _vlm;

    public DefaultVideoQualityGate(IMediaProbeRunner probe, IVideoFrameVlmChecker vlm)
    {
        _probe = probe ?? throw new ArgumentNullException(nameof(probe));
        _vlm = vlm ?? throw new ArgumentNullException(nameof(vlm));
    }

    public async Task<VideoQualityReport> EvaluateAsync(
        string videoPath,
        string title,
        string frameOutputDir,
        int sampleCount = 4,
        CancellationToken ct = default)
    {
        var probe = await _probe.ProbeAndSampleAsync(videoPath, frameOutputDir, sampleCount, ct).ConfigureAwait(false);
        if (!probe.Ok)
        {
            return new VideoQualityReport(
                Passed: false,
                Code: probe.ErrorCode ?? "media_probe_failed",
                Failures: [probe.ErrorCode ?? "media_probe_failed"],
                DurationSeconds: probe.DurationSeconds,
                Width: probe.Width,
                Height: probe.Height,
                HasAudioTrack: probe.HasAudioTrack,
                BlackFrameRatio: probe.BlackFrameRatio,
                SampledFramePaths: probe.SampledFramePaths,
                VlmReason: probe.ErrorMessage);
        }

        VlmFrameReviewResult vlm;
        try
        {
            vlm = await _vlm.InspectFramesAsync(probe.SampledFramePaths, title, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            vlm = new VlmFrameReviewResult(false, "video_vlm_check_failed", ex.Message);
        }

        var metrics = new VideoQualityMetrics(
            DurationSeconds: probe.DurationSeconds,
            Width: probe.Width,
            Height: probe.Height,
            HasAudioTrack: probe.HasAudioTrack,
            BlackFrameRatio: probe.BlackFrameRatio,
            SampledFrameCount: probe.SampledFramePaths.Count,
            VlmPassed: vlm.Passed);

        var decision = BilibiliPolicy.EvaluateVideoQuality(metrics);
        return new VideoQualityReport(
            Passed: decision.Passed,
            Code: decision.Code,
            Failures: decision.Failures,
            DurationSeconds: probe.DurationSeconds,
            Width: probe.Width,
            Height: probe.Height,
            HasAudioTrack: probe.HasAudioTrack,
            BlackFrameRatio: probe.BlackFrameRatio,
            SampledFramePaths: probe.SampledFramePaths,
            VlmReason: vlm.Reason);
    }
}
