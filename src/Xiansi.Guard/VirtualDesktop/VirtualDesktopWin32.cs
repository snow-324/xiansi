using System.Buffers.Binary;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Xiansi.Guard.VirtualDesktop;

/// <summary>
/// 虚拟桌面运行时所需的安全 Win32 P/Invoke 与纯托管 PNG 编码器。
/// 严格不包含任何输入注入、切桌面、切线程桌面或抢焦点 API。
/// </summary>
internal static class VirtualDesktopWin32
{
    internal const uint DesktopAllAccess = 0x000F01FFu;
    internal const uint StartfUseShowWindow = 0x00000001u;
    internal const short SwShowNoActivate = 4;
    internal const uint PwRenderFullContent = 0x00000002u;
    internal const uint WaitObject0 = 0x00000000u;
    internal const uint DibRgbColors = 0;

    internal delegate bool EnumWindowsProc(nint hWnd, nint lParam);

    [StructLayout(LayoutKind.Sequential)]
    internal struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;

        public int Width => Right - Left;
        public int Height => Bottom - Top;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    internal struct StartupInfoW
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public uint dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public nint lpReserved2;
        public nint hStdInput;
        public nint hStdOutput;
        public nint hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct ProcessInformation
    {
        public nint hProcess;
        public nint hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BitmapInfoHeader
    {
        public uint biSize;
        public int biWidth;
        public int biHeight;
        public ushort biPlanes;
        public ushort biBitCount;
        public uint biCompression;
        public uint biSizeImage;
        public int biXPelsPerMeter;
        public int biYPelsPerMeter;
        public uint biClrUsed;
        public uint biClrImportant;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct BitmapInfo
    {
        public BitmapInfoHeader bmiHeader;
        public uint bmiColors;
    }

    [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    internal static extern nint CreateDesktopW(
        string lpszDesktop,
        nint lpszDevice,
        nint pDevmode,
        uint dwFlags,
        uint dwDesiredAccess,
        nint lpsa);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseDesktop(nint hDesktop);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool EnumDesktopWindows(
        nint hDesktop,
        EnumWindowsProc lpfn,
        nint lParam);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool GetWindowRect(nint hWnd, out Rect lpRect);

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern uint GetWindowThreadProcessId(nint hWnd, out uint lpdwProcessId);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    internal static extern int GetWindowTextW(nint hWnd, StringBuilder lpString, int nMaxCount);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    internal static extern int GetWindowTextLengthW(nint hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool IsWindowVisible(nint hWnd);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool IsWindow(nint hWnd);

    [DllImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool PrintWindow(nint hwnd, nint hdcBlt, uint nFlags);

    [DllImport("user32.dll", SetLastError = true)]
    internal static extern nint GetDC(nint hWnd);

    [DllImport("user32.dll")]
    internal static extern int ReleaseDC(nint hWnd, nint hDC);

    [DllImport("gdi32.dll", SetLastError = true)]
    internal static extern nint CreateCompatibleDC(nint hdc);

    [DllImport("gdi32.dll", SetLastError = true)]
    internal static extern nint CreateDIBSection(
        nint hdc,
        ref BitmapInfo pbmi,
        uint iUsage,
        out nint ppvBits,
        nint hSection,
        uint dwOffset);

    [DllImport("gdi32.dll", SetLastError = true)]
    internal static extern nint SelectObject(nint hdc, nint hgdiobj);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DeleteObject(nint hObject);

    [DllImport("gdi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool DeleteDC(nint hdc);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CreateProcessW(
        string? lpApplicationName,
        StringBuilder lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandles,
        uint dwCreationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool TerminateProcess(nint hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    internal static extern uint WaitForSingleObject(nint hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static extern bool CloseHandle(nint hObject);

    internal static string ReadWindowTitle(nint hWnd)
    {
        if (hWnd == 0)
        {
            return string.Empty;
        }

        var len = GetWindowTextLengthW(hWnd);
        if (len <= 0)
        {
            return string.Empty;
        }

        var sb = new StringBuilder(len + 1);
        _ = GetWindowTextW(hWnd, sb, sb.Capacity);
        return sb.ToString();
    }

    internal static List<nint> EnumerateDesktopWindowsForPid(nint hDesktop, int pid)
    {
        var matches = new List<nint>();
        EnumWindowsProc callback = (hWnd, lParam) =>
        {
            _ = lParam;
            _ = GetWindowThreadProcessId(hWnd, out var winPid);
            if ((int)winPid == pid && IsWindowVisible(hWnd)
                && GetWindowRect(hWnd, out var rc)
                && rc.Width > 20 && rc.Height > 20)
            {
                matches.Add(hWnd);
            }

            return true;
        };

        _ = EnumDesktopWindows(hDesktop, callback, 0);
        GC.KeepAlive(callback);
        return matches;
    }

    /// <summary>
    /// 通过 PrintWindow(PW_RENDERFULLCONTENT) 离屏抓取窗口位图并编码为标准 PNG（零 System.Drawing 依赖）。
    /// </summary>
    internal static (bool Ok, int Width, int Height, long Bytes, string Sha256, string? Error) CaptureWindowToPng(
        nint hwnd,
        string outputPath,
        int? maxWidth)
    {
        if (hwnd == 0 || !IsWindow(hwnd))
        {
            return (false, 0, 0, 0, string.Empty, "window_not_found");
        }

        if (!GetWindowRect(hwnd, out var rc) || rc.Width <= 0 || rc.Height <= 0)
        {
            return (false, 0, 0, 0, string.Empty, "window_rect_empty");
        }

        var srcW = rc.Width;
        var srcH = rc.Height;
        nint screenDc = 0;
        nint memDc = 0;
        nint hDib = 0;
        nint oldObj = 0;

        try
        {
            screenDc = GetDC(0);
            if (screenDc == 0)
            {
                return (false, 0, 0, 0, string.Empty, "get_dc_failed");
            }

            memDc = CreateCompatibleDC(screenDc);
            if (memDc == 0)
            {
                return (false, 0, 0, 0, string.Empty, "create_dc_failed");
            }

            var bmi = new BitmapInfo
            {
                bmiHeader = new BitmapInfoHeader
                {
                    biSize = (uint)Marshal.SizeOf<BitmapInfoHeader>(),
                    biWidth = srcW,
                    biHeight = -srcH, // top-down DIB
                    biPlanes = 1,
                    biBitCount = 32,
                    biCompression = 0, // BI_RGB
                },
            };

            hDib = CreateDIBSection(screenDc, ref bmi, DibRgbColors, out var bitsPtr, 0, 0);
            if (hDib == 0 || bitsPtr == 0)
            {
                return (false, 0, 0, 0, string.Empty, "create_dib_failed");
            }

            oldObj = SelectObject(memDc, hDib);
            if (!PrintWindow(hwnd, memDc, PwRenderFullContent))
            {
                return (false, 0, 0, 0, string.Empty, $"print_window_failed:{Marshal.GetLastWin32Error()}");
            }

            var bgra = new byte[srcW * srcH * 4];
            Marshal.Copy(bitsPtr, bgra, 0, bgra.Length);

            var outW = srcW;
            var outH = srcH;
            byte[] pixels = bgra;
            if (maxWidth.HasValue && maxWidth.Value >= 320 && srcW > maxWidth.Value)
            {
                outW = maxWidth.Value;
                outH = Math.Max(1, (int)Math.Round((double)srcH * outW / srcW));
                pixels = DownscaleBgraNearest(bgra, srcW, srcH, outW, outH);
            }

            var pngBytes = EncodePngFromBgra(pixels, outW, outH);
            var dir = Path.GetDirectoryName(outputPath);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(dir);
            }

            File.WriteAllBytes(outputPath, pngBytes);
            var sha = Convert.ToHexStringLower(SHA256.HashData(pngBytes));
            return (true, outW, outH, pngBytes.Length, sha, null);
        }
        finally
        {
            if (oldObj != 0 && memDc != 0)
            {
                _ = SelectObject(memDc, oldObj);
            }

            if (hDib != 0)
            {
                _ = DeleteObject(hDib);
            }

            if (memDc != 0)
            {
                _ = DeleteDC(memDc);
            }

            if (screenDc != 0)
            {
                _ = ReleaseDC(0, screenDc);
            }
        }
    }

    private static byte[] DownscaleBgraNearest(byte[] src, int srcW, int srcH, int dstW, int dstH)
    {
        var dst = new byte[dstW * dstH * 4];
        for (var y = 0; y < dstH; y++)
        {
            var sy = (int)((long)y * srcH / dstH);
            var srcRow = sy * srcW * 4;
            var dstRow = y * dstW * 4;
            for (var x = 0; x < dstW; x++)
            {
                var sx = (int)((long)x * srcW / dstW);
                var si = srcRow + sx * 4;
                var di = dstRow + x * 4;
                dst[di] = src[si];
                dst[di + 1] = src[si + 1];
                dst[di + 2] = src[si + 2];
                dst[di + 3] = 255;
            }
        }

        return dst;
    }

    internal static byte[] EncodePngFromBgra(byte[] bgra, int width, int height)
    {
        using var ms = new MemoryStream();
        // PNG signature
        ms.Write([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);

        // IHDR: 8-bit truecolor (RGB, type 2)
        var ihdr = new byte[13];
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(0, 4), width);
        BinaryPrimitives.WriteInt32BigEndian(ihdr.AsSpan(4, 4), height);
        ihdr[8] = 8; // bit depth
        ihdr[9] = 2; // color type: RGB
        ihdr[10] = 0;
        ihdr[11] = 0;
        ihdr[12] = 0;
        WritePngChunk(ms, "IHDR"u8, ihdr);

        // IDAT: zlib-compressed scanlines (filter 0 + R,G,B)
        using var idatMs = new MemoryStream();
        using (var zlib = new ZLibStream(idatMs, CompressionLevel.Fastest, leaveOpen: true))
        {
            var scanline = new byte[1 + width * 3];
            scanline[0] = 0;
            for (var y = 0; y < height; y++)
            {
                var rowBase = y * width * 4;
                var outIdx = 1;
                for (var x = 0; x < width; x++)
                {
                    var p = rowBase + x * 4;
                    scanline[outIdx++] = bgra[p + 2]; // R
                    scanline[outIdx++] = bgra[p + 1]; // G
                    scanline[outIdx++] = bgra[p];     // B
                }

                zlib.Write(scanline, 0, scanline.Length);
            }
        }

        WritePngChunk(ms, "IDAT"u8, idatMs.ToArray());
        WritePngChunk(ms, "IEND"u8, []);
        return ms.ToArray();
    }

    private static void WritePngChunk(Stream s, ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        Span<byte> lenBuf = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(lenBuf, data.Length);
        s.Write(lenBuf);
        s.Write(type);
        s.Write(data);

        var crc = ComputeCrc32(type, data);
        Span<byte> crcBuf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(crcBuf, crc);
        s.Write(crcBuf);
    }

    private static readonly uint[] CrcTable = BuildCrcTable();

    private static uint[] BuildCrcTable()
    {
        var t = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            var c = n;
            for (var k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? 0xEDB88320u ^ (c >> 1) : c >> 1;
            }

            t[n] = c;
        }

        return t;
    }

    private static uint ComputeCrc32(ReadOnlySpan<byte> type, ReadOnlySpan<byte> data)
    {
        var c = 0xFFFFFFFFu;
        foreach (var b in type)
        {
            c = CrcTable[(c ^ b) & 0xFF] ^ (c >> 8);
        }

        foreach (var b in data)
        {
            c = CrcTable[(c ^ b) & 0xFF] ^ (c >> 8);
        }

        return c ^ 0xFFFFFFFFu;
    }
}
