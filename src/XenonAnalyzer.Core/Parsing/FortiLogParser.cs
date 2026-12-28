using System.Globalization;
using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Core.Parsing;

/// <summary>
/// FortiGate syslog satırlarını (varsayılan "anahtar=değer" formatı) ayrıştırır.
/// RFC 3164 / RFC 5424 syslog başlıklarını ve &lt;PRI&gt; önekini ayıklar.
/// Thread-safe'tir; tek bir örnek paylaşılabilir.
/// </summary>
public sealed class FortiLogParser
{
    private readonly TimeSpan _defaultOffset;

    /// <param name="defaultOffset">Logda "tz" alanı yoksa kullanılacak saat dilimi farkı (varsayılan UTC).</param>
    public FortiLogParser(TimeSpan? defaultOffset = null)
    {
        _defaultOffset = defaultOffset ?? TimeSpan.Zero;
    }

    /// <summary>
    /// Satırı ayrıştırır. Anahtar=değer alanı bulunamazsa <c>false</c> döner.
    /// </summary>
    public bool TryParse(string line, DateTimeOffset receivedAt, string? sourceDevice, out LogEntry entry, out string? error)
    {
        entry = new LogEntry { Raw = line, ReceivedAt = receivedAt, SourceDevice = sourceDevice };
        error = null;

        if (string.IsNullOrWhiteSpace(line))
        {
            error = "Boş satır";
            return false;
        }

        var body = line.AsSpan().TrimEnd("\r\n\0 ");
        body = StripPri(body);

        var kvStart = FindFirstKeyValue(body);
        if (kvStart < 0)
        {
            error = "Anahtar=değer alanı bulunamadı";
            return false;
        }

        ParseKeyValues(body[kvStart..], entry.Fields);
        if (entry.Fields.Count == 0)
        {
            error = "Alan ayrıştırılamadı";
            return false;
        }

        MapKnownFields(entry);
        entry.Timestamp = ResolveTimestamp(entry.Fields, receivedAt, _defaultOffset);
        entry.Category = Classify(entry.Type, entry.Subtype);
        return true;
    }

    // ---------------------------------------------------------------- başlık

    private static ReadOnlySpan<char> StripPri(ReadOnlySpan<char> s)
    {
        if (s.Length > 2 && s[0] == '<')
        {
            var end = s.IndexOf('>');
            if (end > 1 && end <= 4)
            {
                var allDigits = true;
                for (var i = 1; i < end; i++)
                {
                    if (!char.IsAsciiDigit(s[i])) { allDigits = false; break; }
                }
                if (allDigits) return s[(end + 1)..];
            }
        }
        return s;
    }

    /// <summary>
    /// Mesajda ilk "anahtar=" belirtecinin konumunu bulur. Böylece önündeki RFC 3164/5424
    /// başlık alanları (tarih, host, uygulama adı, structured data) atlanır.
    /// Anahtar: harf veya '_' ile başlar, harf/rakam/'_'/'-'/'.' içerir ve hemen ardından '=' gelir.
    /// </summary>
    internal static int FindFirstKeyValue(ReadOnlySpan<char> s)
    {
        var i = 0;
        while (i < s.Length)
        {
            // belirteç başı
            while (i < s.Length && s[i] == ' ') i++;
            var tokenStart = i;

            if (i < s.Length && (char.IsAsciiLetter(s[i]) || s[i] == '_'))
            {
                var j = i + 1;
                while (j < s.Length && IsKeyChar(s[j])) j++;
                if (j < s.Length && s[j] == '=') return tokenStart;
            }

            // belirteç sonuna kadar ilerle (structured data köşeli parantezlerini atla)
            if (i < s.Length && s[i] == '[')
            {
                var close = s[i..].IndexOf(']');
                i = close < 0 ? s.Length : i + close + 1;
                continue;
            }
            while (i < s.Length && s[i] != ' ') i++;
        }
        return -1;
    }

    private static bool IsKeyChar(char c) => char.IsAsciiLetterOrDigit(c) || c == '_' || c == '-' || c == '.';

    // ---------------------------------------------------------------- anahtar=değer

    internal static void ParseKeyValues(ReadOnlySpan<char> s, Dictionary<string, string> fields)
    {
        var i = 0;
        var sb = new System.Text.StringBuilder();

        while (i < s.Length)
        {
            while (i < s.Length && s[i] == ' ') i++;
            if (i >= s.Length) break;

            var keyStart = i;
            while (i < s.Length && s[i] != '=' && s[i] != ' ') i++;

            if (i >= s.Length || s[i] == ' ')
            {
                // '=' içermeyen kopuk belirteç: atla
                continue;
            }

            var key = s[keyStart..i].ToString();
            i++; // '='

            string value;
            if (i < s.Length && s[i] == '"')
            {
                i++;
                sb.Clear();
                while (i < s.Length)
                {
                    var c = s[i];
                    if (c == '\\' && i + 1 < s.Length && (s[i + 1] == '"' || s[i + 1] == '\\'))
                    {
                        sb.Append(s[i + 1]);
                        i += 2;
                        continue;
                    }
                    if (c == '"')
                    {
                        i++;
                        break;
                    }
                    sb.Append(c);
                    i++;
                }
                value = sb.ToString();
            }
            else
            {
                var vStart = i;
                while (i < s.Length && s[i] != ' ') i++;
                value = s[vStart..i].ToString();
            }

            if (key.Length > 0)
            {
                fields[key] = value;
            }
        }
    }

    // ---------------------------------------------------------------- alan eşleme

    private static void MapKnownFields(LogEntry e)
    {
        var f = e.Fields;
        e.DevId = Str(f, "devid");
        e.DevName = Str(f, "devname");
        e.Vd = Str(f, "vd");
        e.LogId = Str(f, "logid");
        e.Type = Str(f, "type");
        e.Subtype = Str(f, "subtype");
        e.EventType = Str(f, "eventtype");
        e.Level = Str(f, "level");
        e.Action = Str(f, "action");

        e.SrcIp = Str(f, "srcip");
        e.SrcPort = Int(f, "srcport");
        e.SrcIntf = Str(f, "srcintf");
        e.SrcCountry = Str(f, "srccountry");
        e.DstIp = Str(f, "dstip");
        e.DstPort = Int(f, "dstport");
        e.DstIntf = Str(f, "dstintf");
        e.DstCountry = Str(f, "dstcountry");

        e.PolicyId = Int(f, "policyid");
        e.Service = Str(f, "service");
        e.Proto = Int(f, "proto");
        e.App = Str(f, "app");
        e.AppCat = Str(f, "appcat");
        // Kimlik doğrulamalı kural yoksa FortiGate "user" yerine yalnızca "unauthuser" (pasif tanıma) yazar.
        e.User = Str(f, "user") ?? Str(f, "unauthuser");
        e.SrcName = Str(f, "srcname");
        e.Group = Str(f, "group");
        e.SentByte = Long(f, "sentbyte");
        e.RcvdByte = Long(f, "rcvdbyte");
        e.Duration = Long(f, "duration");

        e.Attack = Str(f, "attack");
        e.AttackId = Long(f, "attackid");
        e.Severity = Str(f, "severity") ?? Str(f, "crlevel");
        e.Virus = Str(f, "virus");
        e.Url = Str(f, "url");
        e.Hostname = Str(f, "hostname");
        e.CatDesc = Str(f, "catdesc");
        e.Msg = Str(f, "msg");
        e.LogDesc = Str(f, "logdesc");

        e.RemIp = Str(f, "remip");
        e.TunnelType = Str(f, "tunneltype");
        e.TunnelId = Str(f, "tunnelid");
        e.Status = Str(f, "status");
        e.Reason = Str(f, "reason");

        // Olay loglarında kaynak IP bazen başka alanlarda gelir (admin girişi: srcip yok, "ui" alanında olabilir).
        if (e.SrcIp is null && e.Type == "event")
        {
            e.SrcIp = Str(f, "remip") ?? ExtractIpFromUi(Str(f, "ui"));
        }
    }

    /// <summary>"ui=https(185.1.2.3)" gibi değerlerden IP'yi çıkarır.</summary>
    internal static string? ExtractIpFromUi(string? ui)
    {
        if (string.IsNullOrEmpty(ui)) return null;
        var open = ui.IndexOf('(');
        var close = ui.LastIndexOf(')');
        if (open >= 0 && close > open + 1)
        {
            var candidate = ui[(open + 1)..close];
            if (System.Net.IPAddress.TryParse(candidate, out _)) return candidate;
        }
        return null;
    }

    private static string? Str(Dictionary<string, string> f, string key)
    {
        if (!f.TryGetValue(key, out var v)) return null;
        if (v.Length == 0 || v == "N/A") return null;
        return v;
    }

    private static int? Int(Dictionary<string, string> f, string key)
        => f.TryGetValue(key, out var v) && int.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    private static long? Long(Dictionary<string, string> f, string key)
        => f.TryGetValue(key, out var v) && long.TryParse(v, NumberStyles.Integer, CultureInfo.InvariantCulture, out var n) ? n : null;

    // ---------------------------------------------------------------- zaman

    /// <summary>
    /// Olay zamanını belirler. Önce "eventtime" (saniye / ms / µs / ns olabilir),
    /// sonra "date"+"time"+"tz", en son alınma zamanı kullanılır.
    /// </summary>
    internal static DateTimeOffset ResolveTimestamp(Dictionary<string, string> f, DateTimeOffset fallback, TimeSpan defaultOffset = default)
    {
        if (f.TryGetValue("eventtime", out var et) && long.TryParse(et, NumberStyles.Integer, CultureInfo.InvariantCulture, out var raw) && raw > 0)
        {
            var digits = raw.ToString(CultureInfo.InvariantCulture).Length;
            try
            {
                var ts = digits switch
                {
                    <= 10 => DateTimeOffset.FromUnixTimeSeconds(raw),
                    <= 13 => DateTimeOffset.FromUnixTimeMilliseconds(raw),
                    <= 16 => DateTimeOffset.FromUnixTimeMilliseconds(raw / 1_000).AddTicks(raw % 1_000 * 10),
                    _ => DateTimeOffset.FromUnixTimeMilliseconds(raw / 1_000_000).AddTicks(raw % 1_000_000 / 100),
                };
                if (IsPlausible(ts, fallback)) return ts.ToUniversalTime();
            }
            catch (ArgumentOutOfRangeException)
            {
                // geçersiz değer, sonraki yönteme düş
            }
        }

        if (f.TryGetValue("date", out var d) && f.TryGetValue("time", out var t))
        {
            var offset = ParseTz(f.TryGetValue("tz", out var tz) ? tz : null);
            if (DateTime.TryParseExact($"{d} {t}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local))
            {
                return new DateTimeOffset(local, offset ?? defaultOffset).ToUniversalTime();
            }
        }

        return fallback.ToUniversalTime();
    }

    private static bool IsPlausible(DateTimeOffset ts, DateTimeOffset reference)
        => ts.Year >= 2000 && ts < reference.AddDays(2);

    /// <summary>"+0300", "-05:30", "UTC" gibi değerleri çözer.</summary>
    internal static TimeSpan? ParseTz(string? tz)
    {
        if (string.IsNullOrWhiteSpace(tz)) return null;
        tz = tz.Trim();
        if (tz.Equals("UTC", StringComparison.OrdinalIgnoreCase) || tz.Equals("GMT", StringComparison.OrdinalIgnoreCase) || tz == "Z")
            return TimeSpan.Zero;

        var sign = tz[0] == '-' ? -1 : 1;
        var digits = tz.TrimStart('+', '-').Replace(":", "", StringComparison.Ordinal);
        if (digits.Length == 4
            && int.TryParse(digits[..2], NumberStyles.None, CultureInfo.InvariantCulture, out var h)
            && int.TryParse(digits[2..], NumberStyles.None, CultureInfo.InvariantCulture, out var m)
            && h <= 14 && m < 60)
        {
            return sign * new TimeSpan(h, m, 0);
        }
        return null;
    }

    // ---------------------------------------------------------------- sınıflandırma

    public static LogCategory Classify(string? type, string? subtype) => (type, subtype) switch
    {
        ("traffic", "forward") => LogCategory.TrafficForward,
        ("traffic", "local") => LogCategory.TrafficLocal,
        ("traffic", _) => LogCategory.TrafficOther,
        ("utm", "ips") or ("utm", "anomaly") => LogCategory.Ips,
        ("utm", "virus") => LogCategory.Virus,
        ("utm", "webfilter") => LogCategory.WebFilter,
        ("utm", "app-ctrl") => LogCategory.AppControl,
        ("utm", "dns") => LogCategory.DnsFilter,
        ("utm", "ssl") => LogCategory.Ssl,
        ("utm", _) => LogCategory.UtmOther,
        ("event", "system") => LogCategory.EventSystem,
        ("event", "vpn") => LogCategory.EventVpn,
        ("event", "user") => LogCategory.EventUser,
        ("event", _) => LogCategory.EventOther,
        _ => LogCategory.Unknown,
    };
}
