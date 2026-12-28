using System.Net;
using System.Net.Sockets;
using System.Text.Json;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Core.Intel;

/// <summary>Tehdit listesinin biçimi.</summary>
public enum FeedFormat
{
    /// <summary>Satır başına IP veya CIDR; '#' ve ';' yorum.</summary>
    IpList,
    /// <summary>Satır başına alan adı; '#' yorum.</summary>
    DomainList,
    /// <summary>hosts dosyası: "0.0.0.0 alan.adi" / "127.0.0.1 alan.adi".</summary>
    HostsFile,
    /// <summary>Spamhaus DROP JSON satırları: {"cidr":"1.2.3.0/24", ...}.</summary>
    SpamhausJson,
    /// <summary>Satır başına URL (oltalama listeleri): alan adı çıkarılır.</summary>
    UrlList,
}

/// <summary>Bir listenin ayrıştırılmış göstergeleri.</summary>
public sealed class FeedData
{
    public required string Name { get; init; }
    public HashSet<uint> Ips { get; } = [];
    public List<(uint Start, uint End)> Ranges { get; } = [];
    public HashSet<string> Domains { get; } = new(StringComparer.OrdinalIgnoreCase);
    public int Count => Ips.Count + Ranges.Count + Domains.Count;
}

public static class FeedParser
{
    public static FeedData Parse(string name, FeedFormat format, string content)
    {
        var f = new FeedData { Name = name };
        foreach (var raw in content.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] is '#' or ';' or '/') continue;
            switch (format)
            {
                case FeedFormat.IpList:
                    AddIpOrCidr(f, FirstToken(line));
                    break;
                case FeedFormat.DomainList:
                    AddDomain(f, FirstToken(line));
                    break;
                case FeedFormat.HostsFile:
                    var parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2) AddDomain(f, parts[1]);
                    else if (parts.Length == 1) AddDomain(f, parts[0]);
                    break;
                case FeedFormat.UrlList:
                    if (Uri.TryCreate(FirstToken(line), UriKind.Absolute, out var u) && !string.IsNullOrEmpty(u.Host))
                    {
                        if (IPAddress.TryParse(u.Host, out _)) AddIpOrCidr(f, u.Host);
                        else AddDomain(f, u.Host);
                    }
                    break;
                case FeedFormat.SpamhausJson:
                    if (line[0] != '{') break;
                    try
                    {
                        using var doc = JsonDocument.Parse(line);
                        if (doc.RootElement.TryGetProperty("cidr", out var c)) AddIpOrCidr(f, c.GetString());
                    }
                    catch (JsonException) { /* bozuk satır */ }
                    break;
            }
        }
        return f;
    }

    /// <summary>Kullanıcının elle girdiği liste: IP, CIDR veya alan adı karışık olabilir.</summary>
    public static FeedData ParseMixed(string name, IEnumerable<string> lines)
    {
        var f = new FeedData { Name = name };
        foreach (var raw in lines)
        {
            var t = FirstToken(raw.Trim());
            if (t.Length == 0 || t[0] == '#') continue;
            if (char.IsDigit(t[0]) && (t.Contains('/') || IPAddress.TryParse(t, out _))) AddIpOrCidr(f, t);
            else AddDomain(f, t);
        }
        return f;
    }

    private static string FirstToken(string line)
    {
        var i = line.IndexOfAny([' ', '\t', ';', '#', ',']);
        return i < 0 ? line : line[..i];
    }

    private static void AddDomain(FeedData f, string? d)
    {
        if (string.IsNullOrWhiteSpace(d)) return;
        d = d.Trim().TrimEnd('.').ToLowerInvariant();
        if (d is "localhost" or "0.0.0.0" or "127.0.0.1" || !d.Contains('.') || IPAddress.TryParse(d, out _)) return;
        if (d.StartsWith("*.", StringComparison.Ordinal)) d = d[2..];
        f.Domains.Add(d);
    }

    internal static void AddIpOrCidr(FeedData f, string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return;
        var slash = s.IndexOf('/');
        if (slash < 0)
        {
            if (TryV4(s, out var ip)) f.Ips.Add(ip);
            return;
        }
        if (!TryV4(s[..slash], out var net) || !int.TryParse(s[(slash + 1)..], out var bits) || bits < 0 || bits > 32) return;
        if (bits == 32) { f.Ips.Add(net); return; }
        var mask = bits == 0 ? 0u : uint.MaxValue << (32 - bits);
        var start = net & mask;
        f.Ranges.Add((start, start | ~mask));
    }

    public static bool TryV4(string? s, out uint value)
    {
        value = 0;
        if (s is null || !IPAddress.TryParse(s.Trim(), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = ip.GetAddressBytes();
        value = ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
        return true;
    }

    /// <summary>Özel/yerel IPv4 adresi mi (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, 100.64/10).</summary>
    public static bool IsPrivate(uint ip) =>
        (ip >> 24) == 10 || (ip >> 20) == 0xAC1 || (ip >> 16) == 0xC0A8 || (ip >> 24) == 127 || (ip >> 16) == 0xA9FE || (ip >> 22) == 0x191;
}

/// <summary>
/// Tüm listelerin birleşik, değişmez görüntüsü. Eşleştirici bu görüntüyü atomik olarak değiştirir;
/// log hattı kilit beklemez.
/// </summary>
public sealed class IntelSnapshot
{
    public static readonly IntelSnapshot Empty = new([]);

    private readonly Dictionary<uint, string> _ips = [];
    private readonly (uint Start, uint End, string Feed)[] _ranges;
    private readonly Dictionary<string, string> _domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<uint> _allow = [];
    private readonly HashSet<string> _allowDomains = new(StringComparer.OrdinalIgnoreCase);

    public IntelSnapshot(IEnumerable<FeedData> feeds, FeedData? allow = null)
    {
        var ranges = new List<(uint, uint, string)>();
        foreach (var f in feeds)
        {
            foreach (var ip in f.Ips) _ips.TryAdd(ip, f.Name);
            foreach (var (s, e) in f.Ranges) ranges.Add((s, e, f.Name));
            foreach (var d in f.Domains) _domains.TryAdd(d, f.Name);
        }
        _ranges = ranges.OrderBy(r => r.Item1).ToArray();
        if (allow is not null)
        {
            foreach (var ip in allow.Ips) _allow.Add(ip);
            foreach (var d in allow.Domains) _allowDomains.Add(d);
        }
    }

    public int IndicatorCount => _ips.Count + _ranges.Length + _domains.Count;

    public string? MatchIp(string? ip)
    {
        if (!FeedParser.TryV4(ip, out var v) || FeedParser.IsPrivate(v) || _allow.Contains(v)) return null;
        if (_ips.TryGetValue(v, out var feed)) return feed;
        // en büyük başlangıcı v'den küçük/eşit olan aralıklar arasında ara (aralıklar çakışabilir: geriye doğru sınırlı tarama)
        int lo = 0, hi = _ranges.Length - 1, idx = -1;
        while (lo <= hi)
        {
            var mid = (lo + hi) >> 1;
            if (_ranges[mid].Start <= v) { idx = mid; lo = mid + 1; } else hi = mid - 1;
        }
        for (var i = idx; i >= 0 && i > idx - 64; i--)
        {
            if (_ranges[i].End >= v) return _ranges[i].Feed;
        }
        return null;
    }

    public string? MatchDomain(string? host)
    {
        if (string.IsNullOrWhiteSpace(host)) return null;
        var h = host.Trim().TrimEnd('.');
        if (IPAddress.TryParse(h, out _)) return null;
        var probe = h;
        while (true)
        {
            if (_allowDomains.Contains(probe)) return null;
            var dot = probe.IndexOf('.');
            if (dot < 0) break;
            probe = probe[(dot + 1)..];
        }
        while (true)
        {
            if (_domains.TryGetValue(h, out var feed)) return feed;
            var dot = h.IndexOf('.');
            if (dot < 0 || h.IndexOf('.', dot + 1) < 0) break;
            h = h[(dot + 1)..];
        }
        return null;
    }
}

/// <summary>
/// Kayıtları tehdit listelerine göre işaretler. Yalnızca dışarıya giden bağlantıların hedefi
/// (hedef IP, alan adı) ve içeri kabul edilen bağlantıların kaynağı denetlenir.
/// </summary>
public sealed class ThreatIntelMatcher : ILogEnricher
{
    private volatile IntelSnapshot _snap = IntelSnapshot.Empty;

    public IntelSnapshot Snapshot => _snap;

    public void Update(IntelSnapshot s) => _snap = s;

    public void Enrich(IReadOnlyList<LogEntry> entries)
    {
        var s = _snap;
        if (s.IndicatorCount == 0) return;
        foreach (var e in entries)
        {
            var hit = Match(s, e);
            if (hit is not null) e.Ioc = hit;
        }
    }

    public static string? Match(IntelSnapshot s, LogEntry e)
    {
        if (e.Hostname is { } h && s.MatchDomain(h) is { } f1) return $"{f1}: {h}";
        if (e.DstIp is { } d && s.MatchIp(d) is { } f2) return $"{f2}: {d}";
        // içeri izin verilmiş bağlantı (ör. yayınlanmış sunucuya zararlı IP erişti)
        if (e.Category == LogCategory.TrafficForward && e.SrcIp is { } src && IsAllowed(e.Action) && s.MatchIp(src) is { } f3) return $"{f3}: {src}";
        return null;
    }

    private static bool IsAllowed(string? action) =>
        action is not null && (action.Equals("accept", StringComparison.OrdinalIgnoreCase) || action.Equals("close", StringComparison.OrdinalIgnoreCase)
            || action.Equals("timeout", StringComparison.OrdinalIgnoreCase) || action.Equals("server-rst", StringComparison.OrdinalIgnoreCase)
            || action.Equals("client-rst", StringComparison.OrdinalIgnoreCase));
}
