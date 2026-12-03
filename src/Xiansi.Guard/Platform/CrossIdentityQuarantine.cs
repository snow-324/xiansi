using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using Windows.Win32;
using Windows.Win32.Foundation;
using Windows.Win32.Storage.FileSystem;

namespace Xiansi.Guard.Platform;

/// <summary>模拟调用方身份作用域：在 <c>finally</c> 中立即 <c>RevertToSelf</c>（ADR-036 第 4 节）。</summary>
public interface IImpersonationScope : IDisposable
{
}

public interface IPipeImpersonator
{
    IImpersonationScope Impersonate();
}

/// <summary>开发/测试（console 模式）无操作模拟作用域。</summary>
public sealed class NoOpPipeImpersonator : IPipeImpersonator
{
    private sealed class EmptyScope : IImpersonationScope
    {
        public void Dispose()
        {
        }
    }

    private static readonly EmptyScope Shared = new();

    public IImpersonationScope Impersonate() => Shared;
}

/// <summary>真实服务态命名管道模拟作用域：调用 <c>ImpersonateNamedPipeClient</c>，并在 <c>Dispose</c> 中严格 <c>RevertToSelf</c>。</summary>
public sealed unsafe class Win32PipeImpersonator(SafeHandle pipeHandle) : IPipeImpersonator
{
    private sealed class Scope : IImpersonationScope
    {
        private int _reverted;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _reverted, 1) == 0)
            {
                PInvoke.RevertToSelf();
            }
        }
    }

    public IImpersonationScope Impersonate()
    {
        var addedRef = false;
        try
        {
            pipeHandle.DangerousAddRef(ref addedRef);
            var h = new HANDLE((void*)pipeHandle.DangerousGetHandle());
            if (!PInvoke.ImpersonateNamedPipeClient(h))
            {
                throw new GuardIoException(IoCodes.AccessDenied, Marshal.GetLastPInvokeError(), "ImpersonateNamedPipeClient");
            }

            return new Scope();
        }
        finally
        {
            if (addedRef)
            {
                pipeHandle.DangerousRelease();
            }
        }
    }
}

public sealed record CrossIdentityQuarantineResult(
    bool Ok,
    bool UsedDirectMove,
    bool UsedCrossVolumeFallback,
    string? QuarantinePath,
    string? Sha256,
    RecycleReceipt? FallbackRecycleReceipt,
    bool RecycleInfoMismatch,
    string? ErrorCode = null,
    string? Detail = null);

/// <summary>
/// 跨身份隔离区搬运与回收站复核（ADR-036 第 4 节、S6.3a / S7 实证）：
/// 1. 主路径（同卷零拷贝原子搬运）：模拟用户态以 <c>DELETE|SYNCHRONIZE + FILE_FLAG_OPEN_REPARSE_POINT</c> 打开源文件句柄
///    → 立即 <c>RevertToSelf</c> → 服务态打开 <c>quarantine\</c> 目录句柄 → <c>NtSetInformationFile(FileRenameInformation=10)</c>
///    以 <c>RootDirectory</c> 原子移入隔离区；
/// 2. 跨卷退路：模拟用户读源文件并计算 SHA-256 → 恢复服务态写入隔离区并核对 SHA-256 → 委托用户会话 <see cref="IRecycleBin"/>
///    移入回收站，并独立复核 <c>$I</c> 元数据中的原路径与字节大小（不一致时报错并标记 <c>RecycleInfoMismatch</c>）。
/// </summary>
public interface ICrossIdentityQuarantine
{
    CrossIdentityQuarantineResult MoveToQuarantine(
        string sourcePath,
        string quarantineDir,
        string leafName,
        IPipeImpersonator impersonator,
        IRecycleBin recycleBin,
        bool forceCrossVolumeFallback = false);
}

public sealed class Win32CrossIdentityQuarantine : ICrossIdentityQuarantine
{
    private const uint FILE_ADD_FILE = 0x0002;
    private const uint FILE_TRAVERSE = 0x0020;

    public CrossIdentityQuarantineResult MoveToQuarantine(
        string sourcePath,
        string quarantineDir,
        string leafName,
        IPipeImpersonator impersonator,
        IRecycleBin recycleBin,
        bool forceCrossVolumeFallback = false)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(sourcePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(quarantineDir);
        ArgumentException.ThrowIfNullOrWhiteSpace(leafName);

        var safeLeaf = Path.GetFileName(leafName);
        var targetPath = Path.Combine(quarantineDir, safeLeaf);

        // 主路径：S6.3a 同卷跨身份零拷贝原子搬运
        if (!forceCrossVolumeFallback)
        {
            SafeFileHandle? srcHandle = null;
            int openErr;
            using (impersonator.Impersonate())
            {
                srcHandle = Win32.Open(
                    sourcePath,
                    Win32.DELETE | Win32.SYNCHRONIZE,
                    FILE_SHARE_MODE.FILE_SHARE_READ,
                    FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                    out openErr);
            }

            if (srcHandle == null)
            {
                return new CrossIdentityQuarantineResult(false, false, false, null, null, null, false, IoCodes.Failed, $"open source failed: win32={openErr}");
            }

            using (srcHandle)
            {
                var facts = Win32.Facts(srcHandle);
                if (facts.IsReparsePoint)
                {
                    return new CrossIdentityQuarantineResult(false, false, false, null, null, null, false, IoCodes.Race, "source is reparse point");
                }

                Directory.CreateDirectory(quarantineDir);
                using var dirHandle = Win32.Open(
                    quarantineDir,
                    FILE_TRAVERSE | FILE_ADD_FILE | Win32.SYNCHRONIZE,
                    FILE_SHARE_MODE.FILE_SHARE_READ | FILE_SHARE_MODE.FILE_SHARE_WRITE | FILE_SHARE_MODE.FILE_SHARE_DELETE,
                    FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                    out var dirErr,
                    directory: true);
                if (dirHandle == null)
                {
                    return new CrossIdentityQuarantineResult(false, false, false, null, null, null, false, IoCodes.Failed, $"open quarantine dir failed: win32={dirErr}");
                }

                var renameErr = Win32.RenameRelative(srcHandle, dirHandle, safeLeaf, replace: false);
                if (renameErr == 0)
                {
                    return new CrossIdentityQuarantineResult(true, true, false, targetPath, null, null, false);
                }

                if (renameErr != Win32.ERROR_NOT_SAME_DEVICE)
                {
                    return new CrossIdentityQuarantineResult(false, false, false, null, null, null, false, IoCodes.Failed, $"RenameRelative failed: win32={renameErr}");
                }
            }
        }

        // 跨卷退路：模拟读 → 服务写 → 核对 SHA-256 → 委托用户会话送回收站并复核 $I
        byte[] sourceBytes;
        long expectedSize;
        string sourceSha;
        using (impersonator.Impersonate())
        {
            using var hRead = Win32.Open(
                sourcePath,
                Win32.GENERIC_READ | Win32.FILE_READ_ATTRIBUTES | Win32.SYNCHRONIZE,
                FILE_SHARE_MODE.FILE_SHARE_READ,
                FILE_CREATION_DISPOSITION.OPEN_EXISTING,
                out var readErr);
            if (hRead == null)
            {
                return new CrossIdentityQuarantineResult(false, false, true, null, null, null, false, IoCodes.Failed, $"fallback read open failed: win32={readErr}");
            }

            var f = Win32.Facts(hRead);
            if (f.IsReparsePoint)
            {
                return new CrossIdentityQuarantineResult(false, false, true, null, null, null, false, IoCodes.Race, "source is reparse point");
            }

            expectedSize = f.Size;
            sourceBytes = File.ReadAllBytes(Win32.Long(sourcePath));
            sourceSha = Convert.ToHexStringLower(SHA256.HashData(sourceBytes));
        }

        Directory.CreateDirectory(quarantineDir);
        File.WriteAllBytes(Win32.Long(targetPath), sourceBytes);
        var writtenSha = Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(Win32.Long(targetPath))));
        if (!string.Equals(sourceSha, writtenSha, StringComparison.Ordinal))
        {
            return new CrossIdentityQuarantineResult(false, false, true, targetPath, writtenSha, null, false, IoCodes.Failed, "quarantine_sha256_mismatch");
        }

        var receipt = recycleBin.RecycleVerified(sourcePath);
        if (receipt == null)
        {
            return new CrossIdentityQuarantineResult(false, false, true, targetPath, writtenSha, null, true, IoCodes.RecycleUnverified, "recycle_receipt_missing");
        }

        // 独立复核 $I（若提供了真实的 $I 路径则模拟用户解析并比对原路径与字节大小；否则校验凭据元数据）
        var infoOk = VerifyRecycleReceipt(receipt, sourcePath, expectedSize, impersonator);
        if (!infoOk)
        {
            return new CrossIdentityQuarantineResult(false, false, true, targetPath, writtenSha, receipt, true, IoCodes.RecycleUnverified, "recycle_info_mismatch");
        }

        return new CrossIdentityQuarantineResult(true, false, true, targetPath, writtenSha, receipt, false);
    }

    public static bool VerifyRecycleReceipt(RecycleReceipt receipt, string expectedOriginalPath, long expectedSize, IPipeImpersonator impersonator)
    {
        var normExpected = Path.GetFullPath(expectedOriginalPath);
        if (!string.IsNullOrWhiteSpace(receipt.InfoFilePath))
        {
            RecycleInfoHeader? header;
            using (impersonator.Impersonate())
            {
                if (!RecycleBinInfoParser.TryParseFile(receipt.InfoFilePath, out header) || header == null)
                {
                    return false;
                }
            }

            var pathMatch = string.Equals(Path.GetFullPath(header.OriginalPath), normExpected, StringComparison.OrdinalIgnoreCase);
            var sizeMatch = header.OriginalSize == expectedSize;
            return pathMatch && sizeMatch;
        }

        return string.Equals(Path.GetFullPath(receipt.OriginalPath), normExpected, StringComparison.OrdinalIgnoreCase)
            && (receipt.OriginalSize == 0 || receipt.OriginalSize == expectedSize);
    }
}
