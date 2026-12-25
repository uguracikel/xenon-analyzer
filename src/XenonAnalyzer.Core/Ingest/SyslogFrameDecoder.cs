using System.Text;

namespace XenonAnalyzer.Core.Ingest;

/// <summary>
/// TCP üzerinden gelen syslog akışını mesajlara böler (RFC 6587).
/// Her mesaj için çerçeveleme biçimi ayrı ayrı algılanır:
/// <list type="bullet">
/// <item><b>Octet-counting:</b> "UZUNLUK BOŞLUK MESAJ" (FortiGate "reliable" modu)</item>
/// <item><b>Non-transparent:</b> mesaj LF, CRLF veya NUL ile biter</item>
/// </list>
/// Thread-safe değildir; her TCP bağlantısı kendi örneğini kullanır.
/// </summary>
public sealed class SyslogFrameDecoder
{
    private const int MaxLengthDigits = 7;

    private readonly int _maxMessageBytes;
    private byte[] _buffer;
    private int _count;

    public SyslogFrameDecoder(int maxMessageBytes = 64 * 1024)
    {
        _maxMessageBytes = maxMessageBytes;
        _buffer = new byte[Math.Max(4096, Math.Min(maxMessageBytes * 2, 1 << 20))];
    }

    /// <summary>Çok uzun olduğu için atılan mesaj sayısı.</summary>
    public long OversizedDropped { get; private set; }

    /// <summary>Yeni gelen baytları ekler ve tamamlanan mesajları döndürür.</summary>
    public List<string> Feed(ReadOnlySpan<byte> data)
    {
        EnsureCapacity(_count + data.Length);
        data.CopyTo(_buffer.AsSpan(_count));
        _count += data.Length;

        var messages = new List<string>();
        var pos = 0;

        while (pos < _count)
        {
            var span = _buffer.AsSpan(pos, _count - pos);

            // baştaki ayraçları atla
            if (span[0] is (byte)'\n' or (byte)'\r' or 0 or (byte)' ')
            {
                pos++;
                continue;
            }

            if (span[0] is >= (byte)'1' and <= (byte)'9')
            {
                var r = TryOctetCounted(span, out var msg, out var consumed);
                if (r == FrameResult.NeedMore) break;
                if (r == FrameResult.Ok)
                {
                    if (msg is not null) messages.Add(msg);
                    pos += consumed;
                    continue;
                }
                // FrameResult.NotOctetCounted -> LF ile ayrılmış kabul et
            }

            var end = span.IndexOfAny((byte)'\n', (byte)0);
            if (end < 0)
            {
                if (span.Length > _maxMessageBytes)
                {
                    // ayraçsız çok uzun veri: at
                    OversizedDropped++;
                    pos = _count;
                }
                break;
            }

            var line = span[..end];
            if (line.Length > 0 && line[^1] == (byte)'\r') line = line[..^1];
            if (line.Length > _maxMessageBytes)
            {
                OversizedDropped++;
            }
            else if (line.Length > 0)
            {
                messages.Add(Encoding.UTF8.GetString(line));
            }
            pos += end + 1;
        }

        // işlenen kısmı tampondan çıkar
        if (pos > 0)
        {
            Buffer.BlockCopy(_buffer, pos, _buffer, 0, _count - pos);
            _count -= pos;
        }

        return messages;
    }

    /// <summary>Bağlantı kapanırken tamponda kalan (ayraçsız) son mesajı döndürür.</summary>
    public string? Flush()
    {
        if (_count == 0) return null;
        var span = _buffer.AsSpan(0, _count).TrimEnd("\r\n\0 "u8);
        _count = 0;
        return span.Length > 0 && span.Length <= _maxMessageBytes ? Encoding.UTF8.GetString(span) : null;
    }

    private enum FrameResult { Ok, NeedMore, NotOctetCounted }

    private FrameResult TryOctetCounted(ReadOnlySpan<byte> span, out string? message, out int consumed)
    {
        message = null;
        consumed = 0;

        var i = 0;
        var length = 0;
        while (i < span.Length && i < MaxLengthDigits && span[i] is >= (byte)'0' and <= (byte)'9')
        {
            length = length * 10 + (span[i] - '0');
            i++;
        }

        if (i == span.Length) return FrameResult.NeedMore;      // uzunluk henüz bitmedi
        if (span[i] != (byte)' ') return FrameResult.NotOctetCounted;
        if (length <= 0) return FrameResult.NotOctetCounted;

        if (length > _maxMessageBytes)
        {
            // Çok uzun çerçeve: tamamı geldiyse at, gelmediyse bekle
            if (span.Length < i + 1 + length) return FrameResult.NeedMore;
            OversizedDropped++;
            consumed = i + 1 + length;
            return FrameResult.Ok;
        }

        var total = i + 1 + length;
        if (span.Length < total) return FrameResult.NeedMore;

        var payload = span.Slice(i + 1, length).TrimEnd("\r\n\0"u8);
        message = payload.Length > 0 ? Encoding.UTF8.GetString(payload) : null;
        consumed = total;
        return FrameResult.Ok;
    }

    private void EnsureCapacity(int needed)
    {
        if (needed <= _buffer.Length) return;
        var size = _buffer.Length;
        while (size < needed) size *= 2;
        Array.Resize(ref _buffer, size);
    }
}
