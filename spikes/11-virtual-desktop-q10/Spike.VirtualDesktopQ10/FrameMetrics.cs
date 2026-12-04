using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Spike.VirtualDesktopQ10;

internal static class FrameMetrics
{
    public static FrameCaptureMetric CaptureViaPrintWindow(IntPtr hwnd, string label, string outputPath)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            if (!NativeWin32.GetWindowRect(hwnd, out var rc) || rc.Width <= 0 || rc.Height <= 0)
            {
                return Failed(label, "PrintWindow", outputPath, sw.ElapsedMilliseconds,
                    $"GetWindowRect failed or empty (w={rc.Width}, h={rc.Height}, err={Marshal.GetLastWin32Error()})");
            }

            using var bmp = new Bitmap(rc.Width, rc.Height, PixelFormat.Format32bppArgb);
            bool ok;
            int lastErr = 0;
            using (var g = Graphics.FromImage(bmp))
            {
                var hdc = g.GetHdc();
                try
                {
                    ok = NativeWin32.PrintWindow(hwnd, hdc, NativeWin32.PW_RENDERFULLCONTENT);
                    if (!ok)
                    {
                        lastErr = Marshal.GetLastWin32Error();
                    }
                }
                finally
                {
                    g.ReleaseHdc(hdc);
                }
            }

            sw.Stop();
            if (!ok)
            {
                return Failed(label, "PrintWindow", outputPath, sw.ElapsedMilliseconds,
                    $"PrintWindow returned false (win32={lastErr})");
            }

            return SaveAndAnalyze(bmp, label, "PrintWindow", outputPath, sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Failed(label, "PrintWindow", outputPath, sw.ElapsedMilliseconds, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    public static FrameCaptureMetric CaptureViaBitBltWindowDc(IntPtr hwnd, string label, string outputPath)
    {
        var sw = Stopwatch.StartNew();
        IntPtr srcDc = IntPtr.Zero;
        IntPtr memDc = IntPtr.Zero;
        IntPtr hBitmap = IntPtr.Zero;
        IntPtr oldObj = IntPtr.Zero;
        try
        {
            if (!NativeWin32.GetWindowRect(hwnd, out var rc) || rc.Width <= 0 || rc.Height <= 0)
            {
                return Failed(label, "BitBlt_WindowDC", outputPath, sw.ElapsedMilliseconds,
                    $"GetWindowRect failed or empty (w={rc.Width}, h={rc.Height})");
            }

            srcDc = NativeWin32.GetWindowDC(hwnd);
            if (srcDc == IntPtr.Zero)
            {
                return Failed(label, "BitBlt_WindowDC", outputPath, sw.ElapsedMilliseconds,
                    $"GetWindowDC returned null (win32={Marshal.GetLastWin32Error()})");
            }

            memDc = NativeWin32.CreateCompatibleDC(srcDc);
            hBitmap = NativeWin32.CreateCompatibleBitmap(srcDc, rc.Width, rc.Height);
            oldObj = NativeWin32.SelectObject(memDc, hBitmap);

            var ok = NativeWin32.BitBlt(memDc, 0, 0, rc.Width, rc.Height, srcDc, 0, 0, NativeWin32.SRCCOPY);
            var lastErr = ok ? 0 : Marshal.GetLastWin32Error();
            sw.Stop();

            if (!ok)
            {
                return Failed(label, "BitBlt_WindowDC", outputPath, sw.ElapsedMilliseconds,
                    $"BitBlt returned false (win32={lastErr})");
            }

            using var bmp = Image.FromHbitmap(hBitmap);
            return SaveAndAnalyze(bmp, label, "BitBlt_WindowDC", outputPath, sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Failed(label, "BitBlt_WindowDC", outputPath, sw.ElapsedMilliseconds, $"{ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            if (oldObj != IntPtr.Zero && memDc != IntPtr.Zero) NativeWin32.SelectObject(memDc, oldObj);
            if (hBitmap != IntPtr.Zero) NativeWin32.DeleteObject(hBitmap);
            if (memDc != IntPtr.Zero) NativeWin32.DeleteDC(memDc);
            if (srcDc != IntPtr.Zero) NativeWin32.ReleaseDC(hwnd, srcDc);
        }
    }

    public static FrameCaptureMetric CaptureViaBitBltDesktopDc(IntPtr hwnd, string label, string outputPath)
    {
        var sw = Stopwatch.StartNew();
        IntPtr srcDc = IntPtr.Zero;
        IntPtr memDc = IntPtr.Zero;
        IntPtr hBitmap = IntPtr.Zero;
        IntPtr oldObj = IntPtr.Zero;
        try
        {
            if (!NativeWin32.GetWindowRect(hwnd, out var rc) || rc.Width <= 0 || rc.Height <= 0)
            {
                return Failed(label, "BitBlt_DesktopDC", outputPath, sw.ElapsedMilliseconds,
                    $"GetWindowRect failed or empty (w={rc.Width}, h={rc.Height})");
            }

            srcDc = NativeWin32.GetDC(IntPtr.Zero);
            if (srcDc == IntPtr.Zero)
            {
                return Failed(label, "BitBlt_DesktopDC", outputPath, sw.ElapsedMilliseconds,
                    $"GetDC(0) returned null (win32={Marshal.GetLastWin32Error()})");
            }

            memDc = NativeWin32.CreateCompatibleDC(srcDc);
            hBitmap = NativeWin32.CreateCompatibleBitmap(srcDc, rc.Width, rc.Height);
            oldObj = NativeWin32.SelectObject(memDc, hBitmap);

            var ok = NativeWin32.BitBlt(memDc, 0, 0, rc.Width, rc.Height, srcDc, rc.Left, rc.Top, NativeWin32.SRCCOPY);
            var lastErr = ok ? 0 : Marshal.GetLastWin32Error();
            sw.Stop();

            if (!ok)
            {
                return Failed(label, "BitBlt_DesktopDC", outputPath, sw.ElapsedMilliseconds,
                    $"BitBlt(DesktopDC) returned false (win32={lastErr})");
            }

            using var bmp = Image.FromHbitmap(hBitmap);
            return SaveAndAnalyze(bmp, label, "BitBlt_DesktopDC", outputPath, sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Failed(label, "BitBlt_DesktopDC", outputPath, sw.ElapsedMilliseconds, $"{ex.GetType().Name}: {ex.Message}");
        }
        finally
        {
            if (oldObj != IntPtr.Zero && memDc != IntPtr.Zero) NativeWin32.SelectObject(memDc, oldObj);
            if (hBitmap != IntPtr.Zero) NativeWin32.DeleteObject(hBitmap);
            if (memDc != IntPtr.Zero) NativeWin32.DeleteDC(memDc);
            if (srcDc != IntPtr.Zero) NativeWin32.ReleaseDC(IntPtr.Zero, srcDc);
        }
    }

    public static FrameCaptureMetric CropAndAnalyze(string sourcePngPath, Rectangle region, string label, string outputPath)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            if (!File.Exists(sourcePngPath))
            {
                return Failed(label, "Crop_PrintWindow", outputPath, sw.ElapsedMilliseconds, "source PNG not found");
            }

            using var src = new Bitmap(sourcePngPath);
            var bounded = Rectangle.Intersect(new Rectangle(0, 0, src.Width, src.Height), region);
            if (bounded.Width <= 0 || bounded.Height <= 0)
            {
                return Failed(label, "Crop_PrintWindow", outputPath, sw.ElapsedMilliseconds, "crop region out of bounds");
            }

            using var cropped = src.Clone(bounded, PixelFormat.Format32bppArgb);
            sw.Stop();
            return SaveAndAnalyze(cropped, label, "Crop_PrintWindow", outputPath, sw.ElapsedMilliseconds);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return Failed(label, "Crop_PrintWindow", outputPath, sw.ElapsedMilliseconds, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    private static FrameCaptureMetric SaveAndAnalyze(Bitmap rawBmp, string label, string method, string outputPath, long elapsedMs)
    {
        var dir = Path.GetDirectoryName(outputPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        using var bmp = rawBmp.PixelFormat == PixelFormat.Format32bppArgb
            ? (Bitmap)rawBmp.Clone()
            : rawBmp.Clone(new Rectangle(0, 0, rawBmp.Width, rawBmp.Height), PixelFormat.Format32bppArgb);

        bmp.Save(outputPath, ImageFormat.Png);

        var rect = new Rectangle(0, 0, bmp.Width, bmp.Height);
        var data = bmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format32bppArgb);
        byte[] buffer;
        try
        {
            var byteCount = Math.Abs(data.Stride) * bmp.Height;
            buffer = new byte[byteCount];
            Marshal.Copy(data.Scan0, buffer, 0, byteCount);
        }
        finally
        {
            bmp.UnlockBits(data);
        }

        var totalPixels = bmp.Width * bmp.Height;
        var nonBlack = 0;
        var colorCounts = new Dictionary<int, int>();
        var stride = Math.Abs(data.Stride);

        for (var y = 0; y < bmp.Height; y++)
        {
            var rowOffset = y * stride;
            for (var x = 0; x < bmp.Width; x++)
            {
                var idx = rowOffset + x * 4;
                var b = buffer[idx];
                var g = buffer[idx + 1];
                var r = buffer[idx + 2];

                if (r + g + b > 15)
                {
                    nonBlack++;
                }

                var rgb = (r << 16) | (g << 8) | b;
                colorCounts[rgb] = colorCounts.TryGetValue(rgb, out var c) ? c + 1 : 1;
            }
        }

        var maxColorCount = 0;
        foreach (var kv in colorCounts)
        {
            if (kv.Value > maxColorCount)
            {
                maxColorCount = kv.Value;
            }
        }

        var nonBlackRatio = totalPixels > 0 ? Math.Round((double)nonBlack / totalPixels, 4) : 0.0;
        var nonDominantRatio = totalPixels > 0 ? Math.Round(1.0 - ((double)maxColorCount / totalPixels), 4) : 0.0;
        var sha256 = Convert.ToHexString(SHA256.HashData(buffer)).ToLowerInvariant();

        return new FrameCaptureMetric(
            Label: label,
            Method: method,
            FilePath: outputPath,
            Succeeded: true,
            Width: bmp.Width,
            Height: bmp.Height,
            NonBlackPixelRatio: nonBlackRatio,
            NonDominantColorRatio: nonDominantRatio,
            Sha256: sha256,
            ElapsedMs: elapsedMs,
            Error: null);
    }

    internal static FrameCaptureMetric Failed(string label, string method, string outputPath, long elapsedMs, string error) =>
        new(
            Label: label,
            Method: method,
            FilePath: outputPath,
            Succeeded: false,
            Width: 0,
            Height: 0,
            NonBlackPixelRatio: 0.0,
            NonDominantColorRatio: 0.0,
            Sha256: null,
            ElapsedMs: elapsedMs,
            Error: error);
}
