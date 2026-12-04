using System.Buffers.Binary;
using System.Text;

namespace Xiansi.Guard.Proxy;

public sealed record ClientHelloInspectionResult(
    bool IsValid,
    string Reason,
    string? ExtractedSni,
    byte[] RawBytes);

/// <summary>
/// 无 MITM TLS ClientHello SNI 一致性校验器。
/// 按 TLS Record 长度字段循环读满完整首个 TLS Record 及续包（上限 16 KB、超时 5 秒，兼容 ML-KEM 后量子多包分片）。
/// </summary>
public static class TlsClientHelloInspector
{
    public static async Task<ClientHelloInspectionResult> ReadAndInspectAsync(
        Stream clientStream,
        string expectedNormalizedHost,
        int maxRecordBytes,
        TimeSpan timeout,
        CancellationToken ct)
    {
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeoutCts.CancelAfter(timeout);
        var token = timeoutCts.Token;

        try
        {
            var header = new byte[5];
            if (!await TryReadExactAsync(clientStream, header, token).ConfigureAwait(false))
            {
                return new ClientHelloInspectionResult(false, "eof_before_tls_header", null, []);
            }

            if (header[0] != 0x16 || header[1] != 0x03)
            {
                return new ClientHelloInspectionResult(false, "non_tls_on_connect", null, []);
            }

            var recordLength = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3, 2));
            if (recordLength == 0 || recordLength > maxRecordBytes)
            {
                return new ClientHelloInspectionResult(false, $"invalid_tls_record_length:{recordLength}", null, []);
            }

            var firstRecord = new byte[5 + recordLength];
            Buffer.BlockCopy(header, 0, firstRecord, 0, 5);
            if (!await TryReadExactAsync(clientStream, firstRecord.AsMemory(5, recordLength), token).ConfigureAwait(false))
            {
                return new ClientHelloInspectionResult(false, "eof_during_tls_record", null, []);
            }

            using var rawAll = new MemoryStream(firstRecord.Length);
            rawAll.Write(firstRecord);

            using var handshakeBuf = new MemoryStream(recordLength);
            handshakeBuf.Write(firstRecord, 5, recordLength);

            if (recordLength < 4 || firstRecord[5] != 0x01)
            {
                return new ClientHelloInspectionResult(false, "not_tls_client_hello", null, []);
            }

            int declaredHandshakeLen = (firstRecord[6] << 16) | (firstRecord[7] << 8) | firstRecord[8];
            int neededHandshakeTotal = 4 + declaredHandshakeLen;
            if (neededHandshakeTotal > maxRecordBytes)
            {
                return new ClientHelloInspectionResult(false, $"client_hello_too_large:{neededHandshakeTotal}", null, []);
            }

            while (handshakeBuf.Length < neededHandshakeTotal)
            {
                if (!await TryReadExactAsync(clientStream, header, token).ConfigureAwait(false))
                {
                    return new ClientHelloInspectionResult(false, "eof_during_fragmented_client_hello", null, []);
                }

                if (header[0] != 0x16 || header[1] != 0x03)
                {
                    return new ClientHelloInspectionResult(false, "non_handshake_continuation_record", null, []);
                }

                var nextLen = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3, 2));
                if (nextLen == 0 || handshakeBuf.Length + nextLen > maxRecordBytes)
                {
                    return new ClientHelloInspectionResult(false, "continuation_record_exceeds_limit", null, []);
                }

                var payload = new byte[nextLen];
                if (!await TryReadExactAsync(clientStream, payload, token).ConfigureAwait(false))
                {
                    return new ClientHelloInspectionResult(false, "eof_during_continuation_record", null, []);
                }

                rawAll.Write(header);
                rawAll.Write(payload);
                handshakeBuf.Write(payload);
            }

            var hsBytes = handshakeBuf.ToArray();
            if (!TryExtractSni(hsBytes, out var sni, out var parseError))
            {
                return new ClientHelloInspectionResult(false, parseError, null, []);
            }

            var normalizedSni = sni!.Trim().TrimEnd('.').ToLowerInvariant();
            if (!string.Equals(normalizedSni, expectedNormalizedHost, StringComparison.Ordinal))
            {
                return new ClientHelloInspectionResult(
                    false,
                    $"sni_mismatch:expected={expectedNormalizedHost},actual={normalizedSni}",
                    normalizedSni,
                    []);
            }

            return new ClientHelloInspectionResult(true, "ok", normalizedSni, rawAll.ToArray());
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new ClientHelloInspectionResult(false, "tls_client_hello_timeout", null, []);
        }
    }

    public static bool TryExtractSni(ReadOnlySpan<byte> handshakeMsg, out string? sni, out string error)
    {
        sni = null;
        error = string.Empty;

        if (handshakeMsg.Length < 4 || handshakeMsg[0] != 0x01)
        {
            error = "not_tls_client_hello";
            return false;
        }

        int hsLen = (handshakeMsg[1] << 16) | (handshakeMsg[2] << 8) | handshakeMsg[3];
        if (4 + hsLen > handshakeMsg.Length)
        {
            error = "truncated_client_hello";
            return false;
        }

        var body = handshakeMsg.Slice(4, hsLen);
        int pos = 0;

        if (pos + 34 > body.Length) { error = "truncated_client_hello_fixed"; return false; }
        pos += 34;

        if (pos + 1 > body.Length) { error = "truncated_session_id"; return false; }
        int sessionIdLen = body[pos++];
        if (pos + sessionIdLen > body.Length) { error = "truncated_session_id_body"; return false; }
        pos += sessionIdLen;

        if (pos + 2 > body.Length) { error = "truncated_cipher_suites"; return false; }
        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
        pos += 2;
        if (pos + cipherSuitesLen > body.Length) { error = "truncated_cipher_suites_body"; return false; }
        pos += cipherSuitesLen;

        if (pos + 1 > body.Length) { error = "truncated_compression"; return false; }
        int compLen = body[pos++];
        if (pos + compLen > body.Length) { error = "truncated_compression_body"; return false; }
        pos += compLen;

        if (pos == body.Length) { error = "missing_sni"; return false; }
        if (pos + 2 > body.Length) { error = "truncated_extensions_len"; return false; }
        int extTotalLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
        pos += 2;
        if (pos + extTotalLen > body.Length) { error = "truncated_extensions_body"; return false; }

        int extEnd = pos + extTotalLen;
        while (pos + 4 <= extEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(body.Slice(pos + 2, 2));
            pos += 4;
            if (pos + extLen > extEnd) { error = "truncated_extension_entry"; return false; }

            if (extType == 0x0000)
            {
                var extData = body.Slice(pos, extLen);
                if (extData.Length < 2) { error = "malformed_sni_extension"; return false; }
                int listLen = BinaryPrimitives.ReadUInt16BigEndian(extData[0..2]);
                int p = 2;
                if (2 + listLen > extData.Length) { error = "malformed_sni_list"; return false; }

                while (p + 3 <= 2 + listLen)
                {
                    byte nameType = extData[p++];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(extData.Slice(p, 2));
                    p += 2;
                    if (p + nameLen > 2 + listLen) { error = "malformed_sni_name"; return false; }
                    if (nameType == 0x00 && nameLen > 0)
                    {
                        sni = Encoding.ASCII.GetString(extData.Slice(p, nameLen));
                        return true;
                    }

                    p += nameLen;
                }
            }

            pos += extLen;
        }

        error = "missing_sni";
        return false;
    }

    private static async Task<bool> TryReadExactAsync(Stream stream, Memory<byte> buffer, CancellationToken ct)
    {
        int totalRead = 0;
        while (totalRead < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer[totalRead..], ct).ConfigureAwait(false);
            if (n <= 0)
            {
                return false;
            }

            totalRead += n;
        }

        return true;
    }
}
