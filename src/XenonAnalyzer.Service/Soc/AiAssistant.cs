using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Soc;

public sealed class AiSettings
{
    public bool Enabled { get; set; }
    public string? ApiKey { get; set; }
    public string Model { get; set; } = "claude-sonnet-5-5";
    /// <summary>İlgili son logları da gönder (IP adresleri, kullanıcı adları dahil).</summary>
    public bool IncludeLogs { get; set; } = true;
}

/// <summary>
/// İsteğe bağlı yapay zekâ asistanı (Anthropic Claude API). Uyarı ve vakaları Türkçe açıklar,
/// olası nedenleri ve yapılacakları önerir. Kapalı başlar; açıldığında seçilen veriler şirket dışına gönderilir.
/// </summary>
public sealed class AiAssistant
{
    private const string Key = "ai.settings";
    private const string Masked = "••••••••";
    private readonly AlertStore _store;
    private readonly IncidentStore _incidents;
    private readonly LogQuery _logs;
    private readonly IHttpClientFactory _http;
    private readonly IDataProtector _protector;

    public AiAssistant(AlertStore store, IncidentStore incidents, LogQuery logs, IHttpClientFactory http, IDataProtectionProvider dp)
    {
        _store = store;
        _incidents = incidents;
        _logs = logs;
        _http = http;
        _protector = dp.CreateProtector("Xenon.Ai.v1");
    }

    public async Task<AiSettings> GetAsync(CancellationToken ct, bool masked = false)
    {
        var json = await _store.GetSettingAsync(Key, ct).ConfigureAwait(false);
        var s = string.IsNullOrWhiteSpace(json) ? new AiSettings() : JsonSerializer.Deserialize<AiSettings>(json, AlertStore.Json) ?? new AiSettings();
        if (!string.IsNullOrEmpty(s.ApiKey))
        {
            try { s.ApiKey = masked ? Masked : _protector.Unprotect(s.ApiKey); }
            catch (System.Security.Cryptography.CryptographicException) { s.ApiKey = null; }
        }
        return s;
    }

    public async Task SaveAsync(AiSettings s, CancellationToken ct)
    {
        if (s.ApiKey == Masked) s.ApiKey = (await GetAsync(ct).ConfigureAwait(false)).ApiKey;
        if (string.IsNullOrWhiteSpace(s.Model)) s.Model = "claude-sonnet-5-5";
        var toSave = new AiSettings { Enabled = s.Enabled, Model = s.Model.Trim(), IncludeLogs = s.IncludeLogs,
            ApiKey = string.IsNullOrWhiteSpace(s.ApiKey) ? null : _protector.Protect(s.ApiKey.Trim()) };
        await _store.SetSettingAsync(Key, JsonSerializer.Serialize(toSave, AlertStore.Json), ct).ConfigureAwait(false);
    }

    private const string SystemPrompt = """
        Sen bir kurumsal ağ güvenliği uzmanısın (SOC analisti). FortiGate güvenlik duvarı loglarından üretilen uyarıları
        BT yöneticisine Türkçe, açık ve kısa biçimde açıklıyorsun. Yanıtın şu başlıkları içersin:
        1) Ne oldu (2-3 cümle), 2) Olası nedenler, 3) Ne kadar ciddi, 4) Hemen yapılacaklar (madde madde, FortiGate menü yolları ile),
        5) Yanlış alarm olabilir mi ve nasıl anlaşılır. Verilmeyen bilgiyi uydurma; emin olmadığın yerde bunu söyle.
        """;

    public async Task<string> ExplainAlertAsync(Alert a, CancellationToken ct)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Uyarı: {a.RuleName} (seviye: {a.Level})");
        sb.AppendLine($"Mesaj: {a.Message}");
        sb.AppendLine($"Zaman: {a.Ts:O}; ilk/son: {a.FirstSeen:O} / {a.LastSeen:O}; olay sayısı: {a.Count}");
        if (a.Key is not null) sb.AppendLine($"Anahtar (kaynak): {a.Key}");
        if (a.Country is not null) sb.AppendLine($"Ülke: {a.Country}");
        foreach (var t in Mitre.Split(a.Mitre)) if (Mitre.Get(t) is { } tech) sb.AppendLine($"MITRE: {tech.Id} {tech.Name}");
        await AppendLogsAsync(sb, a.Key, ct).ConfigureAwait(false);
        return await AskAsync(sb.ToString(), ct).ConfigureAwait(false);
    }

    public async Task<string> ExplainIncidentAsync(long incidentId, IReadOnlyList<AlertStore.AlertRow> alerts, CancellationToken ct)
    {
        var inc = await _incidents.GetAsync(incidentId, ct).ConfigureAwait(false) ?? throw new InvalidOperationException("Vaka bulunamadı.");
        var notes = await _incidents.NotesAsync(incidentId, ct).ConfigureAwait(false);
        var sb = new StringBuilder();
        sb.AppendLine($"Vaka #{inc.Id}: {inc.Title} (önem: {inc.Severity}, durum: {IncidentStore.StatusLabel(inc.Status)})");
        if (!string.IsNullOrWhiteSpace(inc.Description)) sb.AppendLine("Açıklama: " + inc.Description);
        sb.AppendLine("Bağlı uyarılar:");
        foreach (var a in alerts.Take(30)) sb.AppendLine($"- {a.Ts:O} {a.RuleName}: {a.Message}");
        sb.AppendLine("Notlar:");
        foreach (var n in notes.Where(n => n.Kind != "ai").TakeLast(20)) sb.AppendLine($"- {n.Ts:O} {n.Author ?? "sistem"}: {n.Text}");
        await AppendLogsAsync(sb, inc.Key, ct).ConfigureAwait(false);
        return await AskAsync(sb.ToString(), ct).ConfigureAwait(false);
    }

    private async Task AppendLogsAsync(StringBuilder sb, string? key, CancellationToken ct)
    {
        var s = await GetAsync(ct).ConfigureAwait(false);
        if (!s.IncludeLogs || key is null || !System.Net.IPAddress.TryParse(key, out _)) return;
        var (rows, _) = await _logs.SearchAsync(new LogFilter { SrcIp = key, From = DateTimeOffset.UtcNow.AddHours(-24), To = DateTimeOffset.UtcNow, PageSize = 25 }, ct).ConfigureAwait(false);
        if (rows.Count == 0) return;
        sb.AppendLine("Bu kaynağın son 24 saatteki örnek logları:");
        foreach (var r in rows)
            sb.AppendLine($"- {r.Ts:O} {r.Type}/{r.Subtype} action={r.Action} {r.SrcIp}->{r.DstIp}:{r.DstPort} {r.Service} {r.Attack} {r.Hostname} {r.User} {r.Msg}".Trim());
    }

    public async Task<string> AskAsync(string content, CancellationToken ct)
    {
        var s = await GetAsync(ct).ConfigureAwait(false);
        if (!s.Enabled) throw new InvalidOperationException("Yapay zekâ asistanı kapalı. Otomasyon sayfasından açıp API anahtarını girin.");
        if (string.IsNullOrWhiteSpace(s.ApiKey)) throw new InvalidOperationException("Yapay zekâ API anahtarı girilmemiş.");
        var client = _http.CreateClient("ai");
        using var req = new HttpRequestMessage(HttpMethod.Post, "https://api.anthropic.com/v1/messages");
        req.Headers.Add("x-api-key", s.ApiKey);
        req.Headers.Add("anthropic-version", "2023-06-01");
        var body = JsonSerializer.Serialize(new
        {
            model = s.Model,
            max_tokens = 1500,
            system = SystemPrompt,
            messages = new[] { new { role = "user", content = content.Length > 30000 ? content[..30000] : content } },
        });
        req.Content = new StringContent(body, Encoding.UTF8);
        req.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
        using var res = await client.SendAsync(req, ct).ConfigureAwait(false);
        var text = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
        {
            string msg = text;
            try { msg = JsonDocument.Parse(text).RootElement.GetProperty("error").GetProperty("message").GetString() ?? text; } catch (Exception ex) when (ex is JsonException or KeyNotFoundException or InvalidOperationException) { }
            throw new InvalidOperationException($"Yapay zekâ servisi hata verdi ({(int)res.StatusCode}): {msg}");
        }
        using var doc = JsonDocument.Parse(text);
        var sbOut = new StringBuilder();
        foreach (var part in doc.RootElement.GetProperty("content").EnumerateArray())
            if (part.TryGetProperty("type", out var t) && t.GetString() == "text") sbOut.Append(part.GetProperty("text").GetString());
        return sbOut.ToString().Trim();
    }
}
