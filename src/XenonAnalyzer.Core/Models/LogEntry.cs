using System.Net;

namespace XenonAnalyzer.Core.Models;

/// <summary>Log kaydının üst düzey sınıfı (FortiGate type/subtype'tan türetilir).</summary>
public enum LogCategory
{
    Unknown = 0,
    TrafficForward,
    TrafficLocal,
    TrafficOther,
    Ips,
    Virus,
    WebFilter,
    AppControl,
    DnsFilter,
    Ssl,
    UtmOther,
    EventSystem,
    EventVpn,
    EventUser,
    EventOther,
}

/// <summary>
/// Ayrıştırılmış tek bir FortiGate log kaydı. Sık kullanılan alanlar ayrı özellik olarak,
/// tüm alanlar ise <see cref="Fields"/> sözlüğünde tutulur (hiçbir veri kaybolmaz).
/// </summary>
public sealed class LogEntry
{
    /// <summary>Olay zamanı (UTC).</summary>
    public DateTimeOffset Timestamp { get; set; }

    /// <summary>Syslog'un alındığı zaman (UTC).</summary>
    public DateTimeOffset ReceivedAt { get; set; }

    /// <summary>Logu gönderen cihazın IP adresi.</summary>
    public string? SourceDevice { get; set; }

    public LogCategory Category { get; set; }

    public string? DevId { get; set; }
    public string? DevName { get; set; }
    public string? Vd { get; set; }
    public string? LogId { get; set; }
    public string? Type { get; set; }
    public string? Subtype { get; set; }
    public string? EventType { get; set; }
    public string? Level { get; set; }
    public string? Action { get; set; }

    public string? SrcIp { get; set; }
    public int? SrcPort { get; set; }
    public string? SrcIntf { get; set; }
    public string? SrcCountry { get; set; }
    public string? DstIp { get; set; }
    public int? DstPort { get; set; }
    public string? DstIntf { get; set; }
    public string? DstCountry { get; set; }

    public int? PolicyId { get; set; }
    public string? Service { get; set; }
    public int? Proto { get; set; }
    public string? App { get; set; }
    public string? AppCat { get; set; }
    public string? User { get; set; }

    /// <summary>Kaynak cihazın adı (FortiGate cihaz tanıma: "srcname"). Kimlik doğrulama yoksa kullanıcı yerine gösterilir.</summary>
    public string? SrcName { get; set; }

    /// <summary>Tanınan bulut/yapay zekâ servisi (ör. "ChatGPT") ve kategorisi (ai, storage, remote, proxy, mail, social).</summary>
    public string? Svc { get; set; }
    public string? SvcCat { get; set; }

    /// <summary>Tehdit istihbaratı eşleşmesi: "liste: gösterge" (ör. "Feodo Tracker: 1.2.3.4").</summary>
    public string? Ioc { get; set; }
    public string? Group { get; set; }
    public long? SentByte { get; set; }
    public long? RcvdByte { get; set; }
    public long? Duration { get; set; }

    public string? Attack { get; set; }
    public long? AttackId { get; set; }
    public string? Severity { get; set; }
    public string? Virus { get; set; }
    public string? Url { get; set; }
    public string? Hostname { get; set; }
    public string? CatDesc { get; set; }
    public string? Msg { get; set; }
    public string? LogDesc { get; set; }

    public string? RemIp { get; set; }
    public string? TunnelType { get; set; }
    public string? TunnelId { get; set; }
    public string? Status { get; set; }
    public string? Reason { get; set; }

    /// <summary>Logdaki tüm anahtar=değer alanları (orijinal adlarıyla).</summary>
    public Dictionary<string, string> Fields { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Ham log satırı (syslog başlığı dahil).</summary>
    public string Raw { get; set; } = string.Empty;

    public string? Get(string key) => Fields.TryGetValue(key, out var v) ? v : null;
}

/// <summary>Ağdan alınmış, henüz ayrıştırılmamış syslog mesajı.</summary>
public readonly record struct SyslogMessage(
    DateTimeOffset ReceivedAt,
    IPAddress Source,
    string Text,
    SyslogTransport Transport);

public enum SyslogTransport
{
    Udp,
    Tcp,
}
