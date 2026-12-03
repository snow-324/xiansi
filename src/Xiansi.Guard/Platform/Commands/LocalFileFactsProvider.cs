using System.Security.Cryptography;
using System.Text;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Platform.Commands;

/// <summary>
/// 本地文件信息的只读真实实现（不使用任何 P/Invoke）：
/// 读文件大小、前 1 MB 内容、SHA-256 及 NTFS :Zone.Identifier 备用数据流。
/// </summary>
public sealed class LocalFileFactsProvider : ILocalFileFacts
{
    public const int MaxHeadBytes = 1_048_576;

    private readonly Func<string, string?> _finalPathResolver;

    public LocalFileFactsProvider(Func<string, string?>? finalPathResolver = null)
    {
        _finalPathResolver = finalPathResolver ?? (static _ => null);
    }

    public LocalPathFacts Probe(string fullPath, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return new LocalPathFacts(LocalPathKind.Missing, null, 0, null, null, false, ReadOnlyMemory<byte>.Empty);
        }

        try
        {
            if (Directory.Exists(fullPath))
            {
                return new LocalPathFacts(
                    LocalPathKind.Directory,
                    ResolveFinalPathSafe(fullPath),
                    0,
                    null,
                    null,
                    false,
                    ReadOnlyMemory<byte>.Empty);
            }

            if (!File.Exists(fullPath))
            {
                return new LocalPathFacts(LocalPathKind.Missing, null, 0, null, null, false, ReadOnlyMemory<byte>.Empty);
            }

            long size;
            byte[] head;
            string? sha256 = null;

            using (var fs = new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                size = fs.Length;
                var toRead = (int)Math.Min(size, MaxHeadBytes);
                head = new byte[toRead];
                var offset = 0;
                while (offset < toRead)
                {
                    ct.ThrowIfCancellationRequested();
                    var read = fs.Read(head, offset, toRead - offset);
                    if (read == 0)
                    {
                        break;
                    }

                    offset += read;
                }

                if (offset != toRead)
                {
                    Array.Resize(ref head, offset);
                }

                if (size <= MaxHeadBytes)
                {
                    sha256 = Convert.ToHexStringLower(SHA256.HashData(head));
                }
            }

            var (zoneId, zoneUnreadable) = ReadZoneIdentifier(fullPath);
            return new LocalPathFacts(
                LocalPathKind.File,
                ResolveFinalPathSafe(fullPath),
                size,
                sha256,
                zoneId,
                zoneUnreadable,
                head);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return new LocalPathFacts(
                LocalPathKind.Unreadable,
                ResolveFinalPathSafe(fullPath),
                0,
                null,
                null,
                false,
                ReadOnlyMemory<byte>.Empty);
        }
    }

    private string? ResolveFinalPathSafe(string fullPath)
    {
        try
        {
            return _finalPathResolver(fullPath);
        }
        catch
        {
            return null;
        }
    }

    internal static (int? ZoneId, bool ZoneUnreadable) ReadZoneIdentifier(string filePath)
    {
        var adsPath = filePath + ":Zone.Identifier";
        try
        {
            using var fs = new FileStream(adsPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var reader = new StreamReader(fs, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
            var text = reader.ReadToEnd();
            return ParseZoneIdentifierText(text);
        }
        catch (FileNotFoundException)
        {
            return (null, false);
        }
        catch (DirectoryNotFoundException)
        {
            return (null, false);
        }
        catch
        {
            return (null, true);
        }
    }

    internal static (int? ZoneId, bool ZoneUnreadable) ParseZoneIdentifierText(string text)
    {
        var lines = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
        foreach (var rawLine in lines)
        {
            var line = rawLine.Trim();
            if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase))
            {
                var valStr = line[7..].Trim();
                if (int.TryParse(valStr, out var zoneId))
                {
                    return (zoneId, false);
                }

                return (null, true);
            }
        }

        return (null, true);
    }
}
