using System.Net;
using System.Net.Sockets;
using System.Text;

namespace XenonAnalyzer.Core.Net;

/// <summary>
/// Asgari SNMP v2c istemcisi (yalnızca GET, salt okunur). Dış bağımlılık yoktur: BER kodlama elle yapılır.
/// </summary>
public static class SnmpClient
{
    public const string SysDescr = "1.3.6.1.2.1.1.1.0";
    public const string SysUpTime = "1.3.6.1.2.1.1.3.0";
    public const string SysName = "1.3.6.1.2.1.1.5.0";

    public sealed record Value(string Oid, string Type, string? Text, long? Number);

    public static async Task<List<Value>> GetAsync(string host, int port, string community, IReadOnlyList<string> oids, int timeoutMs, CancellationToken ct)
    {
        var addrs = IPAddress.TryParse(host, out var ip) ? [ip] : await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        var target = addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork) ?? addrs.FirstOrDefault()
            ?? throw new InvalidOperationException("Adres çözülemedi.");
        var reqId = Random.Shared.Next(1, int.MaxValue);
        var packet = BuildGet(community, reqId, oids);
        using var udp = new UdpClient(target.AddressFamily);
        await udp.SendAsync(packet, new IPEndPoint(target, port), ct).ConfigureAwait(false);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        while (true)
        {
            UdpReceiveResult res;
            try { res = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false); }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested) { throw new TimeoutException("SNMP yanıtı gelmedi (community, ACL veya SNMP kapalı olabilir)."); }
            var (id, err, values) = ParseResponse(res.Buffer);
            if (id != reqId) continue;
            if (err != 0) throw new InvalidOperationException($"SNMP hata durumu: {err}");
            return values;
        }
    }

    // ------------------------------------------------------------------ BER

    public static byte[] BuildGet(string community, int requestId, IReadOnlyList<string> oids)
    {
        var varbinds = new List<byte>();
        foreach (var o in oids) varbinds.AddRange(Tlv(0x30, [.. Tlv(0x06, EncodeOid(o)), .. Tlv(0x05, [])]));
        var pdu = Tlv(0xA0, [.. Int(requestId), .. Int(0), .. Int(0), .. Tlv(0x30, [.. varbinds])]);
        return Tlv(0x30, [.. Int(1), .. Tlv(0x04, Encoding.ASCII.GetBytes(community)), .. pdu]);
    }

    public static (int RequestId, int Error, List<Value> Values) ParseResponse(byte[] buf)
    {
        var pos = 0;
        Expect(buf, ref pos, 0x30);
        ReadInt(buf, ref pos);                       // sürüm
        Skip(buf, ref pos);                          // community
        var tag = buf[pos];
        if (tag != 0xA2) throw new InvalidDataException("Beklenmeyen SNMP PDU.");
        pos++; ReadLen(buf, ref pos);
        var id = (int)ReadInt(buf, ref pos);
        var err = (int)ReadInt(buf, ref pos);
        ReadInt(buf, ref pos);
        Expect(buf, ref pos, 0x30);
        var values = new List<Value>();
        while (pos < buf.Length)
        {
            var end = Expect(buf, ref pos, 0x30);
            if (buf[pos] != 0x06) throw new InvalidDataException("OID bekleniyordu.");
            pos++;
            var ol = ReadLen(buf, ref pos);
            var oid = DecodeOid(buf.AsSpan(pos, ol));
            pos += ol;
            var vt = buf[pos++];
            var vl = ReadLen(buf, ref pos);
            var data = buf.AsSpan(pos, vl);
            values.Add(vt switch
            {
                0x02 => new Value(oid, "integer", null, BigEndian(data, signed: true)),
                0x04 => new Value(oid, "string", Printable(data), null),
                0x06 => new Value(oid, "oid", DecodeOid(data), null),
                0x40 when vl == 4 => new Value(oid, "ip", new IPAddress(data).ToString(), null),
                0x41 or 0x42 or 0x46 => new Value(oid, "counter", null, BigEndian(data, signed: false)),
                0x43 => new Value(oid, "timeticks", null, BigEndian(data, signed: false)),
                0x80 or 0x81 or 0x82 => new Value(oid, "missing", null, null),
                _ => new Value(oid, "other", null, null),
            });
            pos = end;
        }
        return (id, err, values);
    }

    private static string Printable(ReadOnlySpan<byte> data)
    {
        var s = Encoding.UTF8.GetString(data);
        return new string(s.Select(c => char.IsControl(c) && c != '\n' ? ' ' : c).ToArray()).Trim();
    }

    private static long BigEndian(ReadOnlySpan<byte> d, bool signed)
    {
        long v = signed && d.Length > 0 && (d[0] & 0x80) != 0 ? -1 : 0;
        foreach (var b in d) v = (v << 8) | b;
        return v;
    }

    private static int Expect(byte[] b, ref int pos, byte tag)
    {
        if (pos >= b.Length || b[pos] != tag) throw new InvalidDataException("SNMP yanıtı çözülemedi.");
        pos++;
        var len = ReadLen(b, ref pos);
        return pos + len;
    }

    private static void Skip(byte[] b, ref int pos) { pos++; var l = ReadLen(b, ref pos); pos += l; }

    private static long ReadInt(byte[] b, ref int pos)
    {
        if (b[pos] != 0x02) throw new InvalidDataException("INTEGER bekleniyordu.");
        pos++;
        var l = ReadLen(b, ref pos);
        var v = BigEndian(b.AsSpan(pos, l), signed: true);
        pos += l;
        return v;
    }

    private static int ReadLen(byte[] b, ref int pos)
    {
        int first = b[pos++];
        if (first < 0x80) return first;
        var n = first & 0x7F;
        if (n is 0 or > 4) throw new InvalidDataException("Geçersiz uzunluk.");
        var len = 0;
        for (var i = 0; i < n; i++) len = (len << 8) | b[pos++];
        if (len < 0 || pos + len > b.Length) throw new InvalidDataException("Geçersiz uzunluk.");
        return len;
    }

    private static byte[] Tlv(byte tag, byte[] value)
    {
        var len = value.Length;
        byte[] lb = len < 0x80 ? [(byte)len] : len < 0x100 ? [0x81, (byte)len] : [0x82, (byte)(len >> 8), (byte)len];
        return [tag, .. lb, .. value];
    }

    private static byte[] Int(long v)
    {
        var bytes = new List<byte>();
        do { bytes.Insert(0, (byte)(v & 0xFF)); v >>= 8; } while (v != 0 && v != -1);
        if (v == 0 && (bytes[0] & 0x80) != 0) bytes.Insert(0, 0);
        if (v == -1 && (bytes[0] & 0x80) == 0) bytes.Insert(0, 0xFF);
        return Tlv(0x02, [.. bytes]);
    }

    public static byte[] EncodeOid(string oid)
    {
        var parts = oid.Trim('.').Split('.').Select(long.Parse).ToArray();
        if (parts.Length < 2) throw new ArgumentException("Geçersiz OID.");
        var res = new List<byte> { (byte)(parts[0] * 40 + parts[1]) };
        foreach (var p in parts.Skip(2))
        {
            var stack = new Stack<byte>();
            var v = p;
            stack.Push((byte)(v & 0x7F));
            while ((v >>= 7) > 0) stack.Push((byte)(0x80 | (v & 0x7F)));
            res.AddRange(stack);
        }
        return [.. res];
    }

    public static string DecodeOid(ReadOnlySpan<byte> d)
    {
        if (d.Length == 0) return "";
        var sb = new StringBuilder();
        sb.Append(d[0] / 40).Append('.').Append(d[0] % 40);
        long v = 0;
        for (var i = 1; i < d.Length; i++)
        {
            v = (v << 7) | (uint)(d[i] & 0x7F);
            if ((d[i] & 0x80) == 0) { sb.Append('.').Append(v); v = 0; }
        }
        return sb.ToString();
    }

    public static bool IsValidOid(string s) => System.Text.RegularExpressions.Regex.IsMatch(s, @"^\.?\d+(\.\d+){1,40}$");

    public static string FormatTicks(long ticks)
    {
        var t = TimeSpan.FromMilliseconds(ticks * 10.0);
        return t.TotalDays >= 1 ? $"{(int)t.TotalDays} gün {t.Hours} sa" : $"{t.Hours} sa {t.Minutes} dk";
    }
}
