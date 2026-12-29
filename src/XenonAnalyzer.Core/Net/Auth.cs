using System.Security.Cryptography;
using System.Text;

namespace XenonAnalyzer.Core.Net;

/// <summary>RFC 6238 TOTP (Google Authenticator, Microsoft Authenticator vb. ile uyumlu): SHA-1, 6 hane, 30 sn.</summary>
public static class Totp
{
    private const string Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static string NewSecret() => Base32(RandomNumberGenerator.GetBytes(20));

    public static string Uri(string secret, string user, string issuer = "Xenon Analyzer")
        => $"otpauth://totp/{System.Uri.EscapeDataString(issuer)}:{System.Uri.EscapeDataString(user)}?secret={secret}&issuer={System.Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits=6&period=30";

    /// <summary>Kod doğruysa kullanılan zaman adımını döndürür (±1 adım saat kayması toleransı).</summary>
    public static long? Verify(string secret, string? code, DateTimeOffset now)
    {
        code = new string((code ?? "").Where(char.IsDigit).ToArray());
        if (code.Length != 6) return null;
        var key = FromBase32(secret);
        var step = now.ToUnixTimeSeconds() / 30;
        for (var d = -1; d <= 1; d++)
        {
            var expected = Compute(key, step + d);
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(expected), Encoding.ASCII.GetBytes(code))) return step + d;
        }
        return null;
    }

    public static string Compute(byte[] key, long step)
    {
        Span<byte> msg = stackalloc byte[8];
        for (var i = 7; i >= 0; i--) { msg[i] = (byte)(step & 0xFF); step >>= 8; }
        var hash = HMACSHA1.HashData(key, msg);
        var off = hash[^1] & 0x0F;
        var bin = ((hash[off] & 0x7F) << 24) | (hash[off + 1] << 16) | (hash[off + 2] << 8) | hash[off + 3];
        return (bin % 1_000_000).ToString("D6", System.Globalization.CultureInfo.InvariantCulture);
    }

    public static string Base32(byte[] data)
    {
        var sb = new StringBuilder();
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b; bits += 8;
            while (bits >= 5) { sb.Append(Alphabet[(buffer >> (bits - 5)) & 31]); bits -= 5; }
        }
        if (bits > 0) sb.Append(Alphabet[(buffer << (5 - bits)) & 31]);
        return sb.ToString();
    }

    public static byte[] FromBase32(string s)
    {
        var bytes = new List<byte>();
        int buffer = 0, bits = 0;
        foreach (var c in s.ToUpperInvariant().Where(ch => ch != '=' && ch != ' '))
        {
            var v = Alphabet.IndexOf(c);
            if (v < 0) throw new FormatException("Geçersiz anahtar.");
            buffer = (buffer << 5) | v; bits += 5;
            if (bits >= 8) { bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF)); bits -= 8; }
        }
        return [.. bytes];
    }
}

/// <summary>Asgari LDAPv3 istemcisi: Bind, Search (memberOf), Unbind. BER kodlama elle yapılır.</summary>
public sealed class LdapConnection
{
    private readonly Stream _s;
    private int _id;

    public LdapConnection(Stream s) => _s = s;

    public async Task<int> BindAsync(string dn, string password, CancellationToken ct)
    {
        var op = Ber.Tlv(0x60, [.. Ber.Int(3), .. Ber.Str(0x04, dn), .. Ber.Str(0x80, password)]);
        await SendAsync(op, ct).ConfigureAwait(false);
        var (tag, body) = await ReadAsync(ct).ConfigureAwait(false);
        if (tag != 0x61) throw new InvalidDataException("Beklenmeyen LDAP yanıtı.");
        return ResultCode(body);
    }

    public async Task<List<string>> SearchMemberOfAsync(string baseDn, string attr, string user, CancellationToken ct)
    {
        if (!System.Text.RegularExpressions.Regex.IsMatch(attr, @"^[A-Za-z][A-Za-z0-9\-]{0,40}$")) throw new InvalidDataException("Geçersiz öznitelik.");
        var filter = Ber.Tlv(0xA3, [.. Ber.Str(0x04, attr), .. Ber.Str(0x04, user)]);
        var op = Ber.Tlv(0x63, [
            .. Ber.Str(0x04, baseDn), .. Ber.Tlv(0x0A, [2]), .. Ber.Tlv(0x0A, [0]), .. Ber.Int(5), .. Ber.Int(10), .. Ber.Tlv(0x01, [0]),
            .. filter, .. Ber.Tlv(0x30, Ber.Str(0x04, "memberOf")),
        ]);
        await SendAsync(op, ct).ConfigureAwait(false);
        var groups = new List<string>();
        while (true)
        {
            var (tag, body) = await ReadAsync(ct).ConfigureAwait(false);
            if (tag == 0x65) break;               // SearchResultDone
            if (tag != 0x64) continue;            // referanslar vb.
            var p = 0;
            Ber.ReadElement(body, ref p, out _);  // objectName
            var attrsEnd = Ber.Enter(body, ref p, 0x30);
            while (p < attrsEnd)
            {
                var aEnd = Ber.Enter(body, ref p, 0x30);
                var type = Encoding.UTF8.GetString(Ber.ReadElement(body, ref p, out _));
                var setEnd = Ber.Enter(body, ref p, 0x31);
                while (p < setEnd)
                {
                    var v = Encoding.UTF8.GetString(Ber.ReadElement(body, ref p, out _));
                    if (type.Equals("memberOf", StringComparison.OrdinalIgnoreCase)) groups.Add(v);
                }
                p = aEnd;
            }
        }
        return groups;
    }

    public async Task UnbindAsync(CancellationToken ct)
    {
        try { await SendAsync([0x42, 0x00], ct).ConfigureAwait(false); } catch (IOException) { }
    }

    private async Task SendAsync(byte[] op, CancellationToken ct)
    {
        var msg = Ber.Tlv(0x30, [.. Ber.Int(++_id), .. op]);
        await _s.WriteAsync(msg, ct).ConfigureAwait(false);
        await _s.FlushAsync(ct).ConfigureAwait(false);
    }

    private async Task<(byte Tag, byte[] Body)> ReadAsync(CancellationToken ct)
    {
        var hdr = new byte[2];
        await _s.ReadExactlyAsync(hdr, ct).ConfigureAwait(false);
        if (hdr[0] != 0x30) throw new InvalidDataException("Geçersiz LDAP mesajı.");
        int len = hdr[1];
        if ((len & 0x80) != 0)
        {
            var n = len & 0x7F;
            if (n is 0 or > 4) throw new InvalidDataException("Geçersiz uzunluk.");
            var lb = new byte[n];
            await _s.ReadExactlyAsync(lb, ct).ConfigureAwait(false);
            len = 0;
            foreach (var b in lb) len = (len << 8) | b;
        }
        if (len is < 0 or > 4 * 1024 * 1024) throw new InvalidDataException("LDAP mesajı çok büyük.");
        var body = new byte[len];
        await _s.ReadExactlyAsync(body, ct).ConfigureAwait(false);
        var p = 0;
        Ber.ReadElement(body, ref p, out _);   // messageID
        var tag = body[p];
        var opBody = Ber.ReadElement(body, ref p, out _);
        return (tag, opBody);
    }

    private static int ResultCode(byte[] body)
    {
        var p = 0;
        var code = Ber.ReadElement(body, ref p, out var tag);
        if (tag != 0x0A) throw new InvalidDataException("Sonuç kodu bekleniyordu.");
        var v = 0;
        foreach (var b in code) v = (v << 8) | b;
        return v;
    }
}

public static class Ber
{
    public static byte[] Tlv(byte tag, byte[] value)
    {
        var len = value.Length;
        byte[] lb = len < 0x80 ? [(byte)len] : len < 0x100 ? [0x81, (byte)len] : len < 0x10000 ? [0x82, (byte)(len >> 8), (byte)len] : [0x83, (byte)(len >> 16), (byte)(len >> 8), (byte)len];
        return [tag, .. lb, .. value];
    }

    public static byte[] Str(byte tag, string s) => Tlv(tag, Encoding.UTF8.GetBytes(s));

    public static byte[] Int(int v)
    {
        var bytes = new List<byte>();
        do { bytes.Insert(0, (byte)(v & 0xFF)); v >>= 8; } while (v != 0);
        if ((bytes[0] & 0x80) != 0) bytes.Insert(0, 0);
        return Tlv(0x02, [.. bytes]);
    }

    public static byte[] ReadElement(byte[] b, ref int p, out byte tag)
    {
        tag = b[p++];
        var len = ReadLen(b, ref p);
        var v = b.AsSpan(p, len).ToArray();
        p += len;
        return v;
    }

    /// <summary>Yapılandırılmış öğeye girer; bitiş konumunu döndürür.</summary>
    public static int Enter(byte[] b, ref int p, byte tag)
    {
        if (b[p] != tag) throw new InvalidDataException("BER etiketi uyuşmuyor.");
        p++;
        var len = ReadLen(b, ref p);
        return p + len;
    }

    private static int ReadLen(byte[] b, ref int p)
    {
        int first = b[p++];
        if (first < 0x80) return first;
        var n = first & 0x7F;
        if (n is 0 or > 4) throw new InvalidDataException("Geçersiz uzunluk.");
        var len = 0;
        for (var i = 0; i < n; i++) len = (len << 8) | b[p++];
        if (len < 0 || p + len > b.Length) throw new InvalidDataException("Geçersiz uzunluk.");
        return len;
    }
}

