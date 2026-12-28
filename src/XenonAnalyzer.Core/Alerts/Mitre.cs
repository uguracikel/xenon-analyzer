namespace XenonAnalyzer.Core.Alerts;

/// <summary>MITRE ATT&CK (Enterprise) taktik ve teknikleri; yalnızca Xenon'un tespit edebildikleri.</summary>
public static class Mitre
{
    public sealed record Tactic(string Id, string Name, string NameTr);
    public sealed record Technique(string Id, string Name, string NameTr, string Tactic);

    /// <summary>ATT&CK matrisindeki sırasıyla taktikler.</summary>
    public static readonly Tactic[] Tactics =
    [
        new("TA0043", "Reconnaissance", "Keşif"),
        new("TA0001", "Initial Access", "İlk erişim"),
        new("TA0002", "Execution", "Çalıştırma"),
        new("TA0003", "Persistence", "Kalıcılık"),
        new("TA0005", "Defense Evasion", "Savunmadan kaçınma"),
        new("TA0006", "Credential Access", "Kimlik bilgisi erişimi"),
        new("TA0007", "Discovery", "Keşif (iç ağ)"),
        new("TA0008", "Lateral Movement", "Yanal hareket"),
        new("TA0011", "Command and Control", "Komuta ve kontrol"),
        new("TA0010", "Exfiltration", "Veri sızdırma"),
        new("TA0040", "Impact", "Etki"),
    ];

    public static readonly Technique[] Techniques =
    [
        new("T1595", "Active Scanning", "Aktif tarama", "TA0043"),
        new("T1190", "Exploit Public-Facing Application", "Dışa açık uygulamanın istismarı", "TA0001"),
        new("T1133", "External Remote Services", "Dış uzaktan erişim servisleri (VPN)", "TA0001"),
        new("T1078", "Valid Accounts", "Geçerli hesap kullanımı", "TA0001"),
        new("T1566", "Phishing", "Oltalama", "TA0001"),
        new("T1200", "Hardware Additions", "Ağa yeni donanım eklenmesi", "TA0001"),
        new("T1204", "User Execution", "Kullanıcının zararlı dosya çalıştırması", "TA0002"),
        new("T1098", "Account Manipulation", "Hesap değişikliği", "TA0003"),
        new("T1562", "Impair Defenses", "Savunmaların zayıflatılması", "TA0005"),
        new("T1110", "Brute Force", "Kaba kuvvet (parola deneme)", "TA0006"),
        new("T1046", "Network Service Discovery", "Ağ servis taraması", "TA0007"),
        new("T1021", "Remote Services", "Uzaktan erişim servisleri", "TA0008"),
        new("T1219", "Remote Access Software", "Uzaktan erişim yazılımı", "TA0011"),
        new("T1071", "Application Layer Protocol", "Uygulama katmanı üzerinden komuta-kontrol", "TA0011"),
        new("T1090", "Proxy", "Proxy / anonimleştirme", "TA0011"),
        new("T1048", "Exfiltration Over Alternative Protocol", "Alternatif yoldan veri sızdırma", "TA0010"),
        new("T1567", "Exfiltration Over Web Service", "Web servisi üzerinden veri sızdırma", "TA0010"),
        new("T1498", "Network Denial of Service", "Ağ hizmet engelleme", "TA0040"),
        new("T1499", "Endpoint Denial of Service", "Uç nokta hizmet engelleme", "TA0040"),
    ];

    private static readonly Dictionary<string, string[]> ByRule = new(StringComparer.OrdinalIgnoreCase)
    {
        ["admin-bruteforce"] = ["T1110"],
        ["vpn-bruteforce"] = ["T1110", "T1133"],
        ["admin-login"] = ["T1078"],
        ["ips-critical"] = ["T1190"],
        ["virus"] = ["T1204"],
        ["config-change"] = ["T1562", "T1098"],
        ["ioc-hit"] = ["T1071"],
        ["corr-admin-brute-success"] = ["T1110", "T1078"],
        ["corr-vpn-brute-success"] = ["T1110", "T1078", "T1133"],
        ["corr-scan-exploit"] = ["T1595", "T1190"],
        ["corr-virus-ioc"] = ["T1204", "T1071"],
        ["new-asset"] = ["T1200"],
        ["anomaly-upload"] = ["T1048"],
        ["anomaly-sessions"] = ["T1046"],
        ["shadow-ai-upload"] = ["T1567"],
        ["port-scan"] = ["T1595"],
    };

    private static readonly Dictionary<string, Technique> TechById = Techniques.ToDictionary(t => t.Id);

    /// <summary>Kurala ait teknikler (virgülle) veya null.</summary>
    public static string? ForRule(string ruleId) => ByRule.TryGetValue(ruleId, out var t) ? string.Join(",", t) : null;

    public static Technique? Get(string id) => TechById.TryGetValue(id.Trim(), out var t) ? t : null;

    public static IEnumerable<string> Split(string? mitre) =>
        string.IsNullOrWhiteSpace(mitre) ? [] : mitre.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
}
