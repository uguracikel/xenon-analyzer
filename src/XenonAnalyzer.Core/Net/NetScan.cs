using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace XenonAnalyzer.Core.Net;

/// <summary>Ağ tarama yardımcıları: adres aralığı açma ve açık portlardan cihaz türü tahmini.</summary>
public static class NetScan
{
    public static string Guess(int[] ports, string? hostname)
    {
        var h = (hostname ?? "").ToLowerInvariant();
        var cam = ports.Contains(554) || ports.Contains(37777) || ports.Contains(34567) || ports.Contains(8000);
        if (cam && (h.Contains("nvr") || h.Contains("dvr") || h.Contains("xvr"))) return "nvr";
        if (cam) return "camera";
        if (ports.Contains(9100)) return "printer";
        if (ports.Contains(3389)) return "server";
        if (ports.Contains(445)) return "pc";
        if (ports.Contains(23) || (ports.Contains(22) && (ports.Contains(80) || ports.Contains(443)))) return "switch";
        if (ports.Contains(22)) return "server";
        return "other";
    }

    public static List<string> ExpandCidr(string cidr)
    {
        var parts = cidr.Trim().Split('/');
        if (!IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily != AddressFamily.InterNetwork) throw new ArgumentException("Geçerli bir IPv4 ağı girin (ör. 192.168.1.0/24).");
        var prefix = parts.Length > 1 && int.TryParse(parts[1], out var p) ? p : 24;
        if (prefix is < 24 or > 32) throw new ArgumentException("En fazla /24 (256 adres) taranabilir.");
        var b = ip.GetAddressBytes();
        var baseVal = (uint)(b[0] << 24 | b[1] << 16 | b[2] << 8 | b[3]);
        var mask = prefix == 32 ? 0xFFFFFFFFu : ~((1u << (32 - prefix)) - 1);
        var net = baseVal & mask;
        var count = 1u << (32 - prefix);
        var list = new List<string>();
        for (uint i = 0; i < count; i++)
        {
            if (prefix < 31 && (i == 0 || i == count - 1)) continue;
            var v = net + i;
            list.Add($"{v >> 24}.{(v >> 16) & 255}.{(v >> 8) & 255}.{v & 255}");
        }
        return list;
    }
}

/// <summary>Zafiyet kuralları: FortiOS sürüm normalleştirme ve desteği bitmiş işletim sistemleri.</summary>
public static class VulnRules
{
    public static string? NormalizeVersion(string? v)
    {
        var m = Regex.Match(v ?? "", @"(\d+)\.(\d+)\.(\d+)");
        return m.Success ? $"{m.Groups[1].Value}.{m.Groups[2].Value}.{m.Groups[3].Value}" : null;
    }

    private static readonly (Regex Pattern, string Reason)[] Eol =
    [
        (new(@"windows\s*(xp|vista)\b", RegexOptions.IgnoreCase), "Desteği yıllar önce bitti"),
        (new(@"windows\s*7\b", RegexOptions.IgnoreCase), "Desteği Ocak 2020'de bitti"),
        (new(@"windows\s*8(\.1)?\b", RegexOptions.IgnoreCase), "Desteği Ocak 2023'te bitti"),
        (new(@"windows\s*10\b(?!\s*/)", RegexOptions.IgnoreCase), "Desteği Ekim 2025'te bitti (yalnızca ücretli ESU ile güncelleme alır)"),
        (new(@"windows\s*server\s*(2003|2008)", RegexOptions.IgnoreCase), "Desteği bitti"),
        (new(@"windows\s*server\s*2012", RegexOptions.IgnoreCase), "Desteği Ekim 2023'te bitti"),
    ];

    public static string? EolReason(string? os)
    {
        if (string.IsNullOrWhiteSpace(os)) return null;
        foreach (var (p, r) in Eol) if (p.IsMatch(os)) return r;
        return null;
    }
}
