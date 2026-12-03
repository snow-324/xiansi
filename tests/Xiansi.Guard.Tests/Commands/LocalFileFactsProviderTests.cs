using System.Security.Cryptography;
using System.Text;
using Xiansi.Guard.Platform.Commands;
using Xiansi.Guard.Policy.Commands;

namespace Xiansi.Guard.Tests.Commands;

public sealed class LocalFileFactsProviderTests
{
    private readonly ITestOutputHelper _output;

    public LocalFileFactsProviderTests(ITestOutputHelper output)
    {
        _output = output;
    }

    [Fact]
    public void Probes_regular_file_directory_missing_large_file_and_final_path()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = CommandTestPaths.CreateSpikeTempDir("filefacts");
        try
        {
            var provider = new LocalFileFactsProvider(p => @"\\?\" + p);

            // 1. 不存在路径与空路径
            var missing = provider.Probe(Path.Combine(dir, "nope.txt"), ct);
            Assert.Equal(LocalPathKind.Missing, missing.Kind);
            Assert.Null(missing.FinalPath);
            Assert.Null(missing.Sha256);

            var blank = provider.Probe("   ", ct);
            Assert.Equal(LocalPathKind.Missing, blank.Kind);

            // 2. 目录
            var subDir = Path.Combine(dir, "sub");
            Directory.CreateDirectory(subDir);
            var dirFacts = provider.Probe(subDir, ct);
            Assert.Equal(LocalPathKind.Directory, dirFacts.Kind);
            Assert.Equal(@"\\?\" + subDir, dirFacts.FinalPath);

            // 3. 普通文件与 SHA-256
            var smallFile = Path.Combine(dir, "hello.txt");
            var contentBytes = Encoding.UTF8.GetBytes("hello xiansi");
            File.WriteAllBytes(smallFile, contentBytes);
            var expectedSha = Convert.ToHexStringLower(SHA256.HashData(contentBytes));

            var fileFacts = provider.Probe(smallFile, ct);
            Assert.Equal(LocalPathKind.File, fileFacts.Kind);
            Assert.Equal(contentBytes.Length, fileFacts.Size);
            Assert.Equal(expectedSha, fileFacts.Sha256);
            Assert.Equal(contentBytes, fileFacts.Head.ToArray());
            Assert.Null(fileFacts.ZoneId);
            Assert.False(fileFacts.ZoneUnreadable);

            // 4. 超过 1 MB 的文件（截断 Head 到 1 MB，Sha256 为 null）
            var bigFile = Path.Combine(dir, "big.bin");
            var bigBytes = new byte[LocalFileFactsProvider.MaxHeadBytes + 128];
            bigBytes[0] = 0x4D;
            bigBytes[1] = 0x5A;
            File.WriteAllBytes(bigFile, bigBytes);

            var bigFacts = provider.Probe(bigFile, ct);
            Assert.Equal(LocalPathKind.File, bigFacts.Kind);
            Assert.Equal(bigBytes.Length, bigFacts.Size);
            Assert.Null(bigFacts.Sha256);
            Assert.Equal(LocalFileFactsProvider.MaxHeadBytes, bigFacts.Head.Length);

            // 5. FinalPath 委托抛异常时不中断探测
            var throwingResolver = new LocalFileFactsProvider(_ => throw new InvalidOperationException("boom"));
            var safeFacts = throwingResolver.Probe(smallFile, ct);
            Assert.Equal(LocalPathKind.File, safeFacts.Kind);
            Assert.Null(safeFacts.FinalPath);
        }
        finally
        {
            CommandTestPaths.DeleteDirSafe(dir);
        }
    }

    [Fact]
    public void Probes_zone_identifier_alternate_data_stream()
    {
        var ct = TestContext.Current.CancellationToken;
        var dir = CommandTestPaths.CreateSpikeTempDir("ads");
        try
        {
            var provider = new LocalFileFactsProvider();
            var target = Path.Combine(dir, "downloaded.ps1");
            File.WriteAllText(target, "Write-Output 'hi'\n", Encoding.UTF8);

            var adsPath = target + ":Zone.Identifier";
            try
            {
                File.WriteAllText(adsPath, "[ZoneTransfer]\r\nZoneId=3\r\n", Encoding.UTF8);
            }
            catch (Exception ex)
            {
                _output.WriteLine($"Skipping ADS write assertion because filesystem rejected ADS: {ex.Message}");
                return;
            }

            var facts = provider.Probe(target, ct);
            Assert.Equal(LocalPathKind.File, facts.Kind);
            Assert.Equal(3, facts.ZoneId);
            Assert.False(facts.ZoneUnreadable);

            // 写入无法解析的 Zone.Identifier（应按 ZoneUnreadable = true 失败即关闭）
            File.WriteAllText(adsPath, "[ZoneTransfer]\r\nZoneId=not_a_number\r\n", Encoding.UTF8);
            var badFacts = provider.Probe(target, ct);
            Assert.Null(badFacts.ZoneId);
            Assert.True(badFacts.ZoneUnreadable);

            File.WriteAllText(adsPath, "[ZoneTransfer]\r\nReferrerUrl=https://example.com\r\n", Encoding.UTF8);
            var noZoneIdFacts = provider.Probe(target, ct);
            Assert.Null(noZoneIdFacts.ZoneId);
            Assert.True(noZoneIdFacts.ZoneUnreadable);
        }
        finally
        {
            CommandTestPaths.DeleteDirSafe(dir);
        }
    }
}
