using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.AspNetCore.DataProtection;
using XenonAnalyzer.Core.Config;
using XenonAnalyzer.Data;
using XenonAnalyzer.Service.Reports;

namespace XenonAnalyzer.Service.Noc;

/// <summary>
/// Yapılandırma denetimi: yüklenen yedeği bellekte inceler. FortiGate'e bağlanmaz ve hiçbir şey yazmaz.
/// Ham yedek diske veya veritabanına kaydedilmez; karşılaştırma özeti gizli değerler çıkarıldıktan sonra şifrelenir.
/// </summary>
public sealed class ConfigAuditService
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { Converters = { new JsonStringEnumConverter() } };
    private readonly ConfigAuditStore _store;
    private readonly IDataProtector _protector;

    public ConfigAuditService(ConfigAuditStore store, IDataProtectionProvider dp)
    {
        _store = store;
        _protector = dp.CreateProtector("Xenon.ConfigAudit.v1");
    }

    public async Task<long> RunAsync(string? device, string? fileName, string content, string? user, CancellationToken ct)
    {
        var cfg = FortiConfig.Parse(content);
        var result = ConfigAudit.Run(cfg, DateTime.Now);
        var name = Trim(device, 80) ?? Trim(result.Hostname, 80) ?? "FortiGate";
        var sha = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();
        return await _store.AddAsync(name, DateTimeOffset.UtcNow, user, Trim(Path.GetFileName(fileName), 160), sha, JsonSerializer.Serialize(result, Json), Pack(cfg.ToSnapshot()), ct).ConfigureAwait(false);
    }

    private static string? Trim(string? s, int max) => string.IsNullOrWhiteSpace(s) ? null : s.Trim().Length > max ? s.Trim()[..max] : s.Trim();

    private string Pack(ConfigSnapshot s)
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionLevel.Optimal, leaveOpen: true)) JsonSerializer.Serialize(gz, s, Json);
        return Convert.ToBase64String(_protector.Protect(ms.ToArray()));
    }

    private ConfigSnapshot Unpack(string s)
    {
        using var gz = new GZipStream(new MemoryStream(_protector.Unprotect(Convert.FromBase64String(s))), CompressionMode.Decompress);
        return JsonSerializer.Deserialize<ConfigSnapshot>(gz, Json)!;
    }

    public static AuditResult Result(ConfigAuditRow r) => JsonSerializer.Deserialize<AuditResult>(r.Result, Json)!;

    public async Task<List<ConfigChange>?> DiffAsync(long before, long after, CancellationToken ct)
    {
        if (await _store.SnapshotAsync(before, ct).ConfigureAwait(false) is not { } a || await _store.SnapshotAsync(after, ct).ConfigureAwait(false) is not { } b) return null;
        try { return ConfigDiff.Compare(Unpack(a), Unpack(b)); }
        catch (CryptographicException) { throw new ArgumentException("Karşılaştırma özeti açılamadı: sunucunun şifreleme anahtarı değişmiş. Yedeği yeniden yükleyin."); }
    }

    private static readonly Dictionary<AuditSeverity, string> Names = new()
    {
        [AuditSeverity.Critical] = "Kritik", [AuditSeverity.High] = "Yüksek", [AuditSeverity.Medium] = "Orta", [AuditSeverity.Low] = "Düşük", [AuditSeverity.Info] = "Bilgi",
    };

    public static ReportDocument Report(ConfigAuditRow row, IReadOnlyDictionary<string, ConfigAccept> accepts)
    {
        var r = Result(row);
        var open = r.Findings.Where(f => !accepts.ContainsKey(f.Key)).ToList();
        var ts = row.Ts.ToLocalTime();
        var doc = new ReportDocument
        {
            Title = "Yapılandırma Denetimi — " + row.Device, Lang = "tr", From = row.Ts, To = row.Ts,
            Subtitle = $"{r.Model} · FortiOS {r.Version ?? "bilinmiyor"} · {ts:dd.MM.yyyy HH:mm}",
            Footer = "Rapor yüklenen yedek dosyasına göre hazırlanmıştır; cihaza bağlanılmamıştır. Puan Xenon'un kendi değerlendirmesidir, resmî uyumluluk belgesi değildir.",
        };
        var sum = new ReportSection { Title = "Özet" };
        var score = ConfigAudit.Score(open);
        sum.Kpis.Add(new("Xenon puanı (100 üzerinden)", score.ToString(), score >= 80 ? "ok" : score >= 50 ? "warn" : "danger"));
        foreach (var s in new[] { AuditSeverity.Critical, AuditSeverity.High, AuditSeverity.Medium })
        {
            var n = open.Count(f => f.Severity == s);
            sum.Kpis.Add(new(Names[s], n.ToString(), n == 0 ? "ok" : s == AuditSeverity.Medium ? "warn" : "danger"));
        }
        doc.Sections.Add(sum);
        foreach (var g in open.GroupBy(f => f.Severity).OrderByDescending(g => g.Key))
        {
            var t = new ReportTable { Headers = ["Bulgu", "Nerede", "Açıklama", "Öneri"] };
            foreach (var f in g) t.Add([f.Title, f.Target, f.Detail, f.Fix]);
            doc.Sections.Add(new ReportSection { Title = $"{Names[g.Key]} ({g.Count()})", Table = t });
        }
        var acc = r.Findings.Where(f => accepts.ContainsKey(f.Key)).ToList();
        if (acc.Count > 0)
        {
            var t = new ReportTable { Headers = ["Bulgu", "Nerede", "Gerekçe", "Kabul eden"] };
            foreach (var f in acc) t.Add([f.Title, f.Target, accepts[f.Key].Note, $"{accepts[f.Key].By} · {accepts[f.Key].Ts.ToLocalTime():dd.MM.yyyy}"]);
            doc.Sections.Add(new ReportSection { Title = $"Kabul edilen riskler ({acc.Count})", Table = t });
        }
        return doc;
    }
}
