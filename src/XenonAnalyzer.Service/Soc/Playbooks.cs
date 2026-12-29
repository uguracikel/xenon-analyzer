using System.Text.Json;
using System.Threading.Channels;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Soc;

/// <summary>Otomasyon eylemi.</summary>
public sealed class PlaybookAction
{
    /// <summary>email, telegram, webhook, incident, ai</summary>
    public string Type { get; set; } = "email";
    /// <summary>email: alıcılar (boşsa bildirim ayarlarındaki alıcılar).</summary>
    public string? To { get; set; }
    /// <summary>webhook: adres.</summary>
    public string? Url { get; set; }
    /// <summary>incident: atanacak kişi.</summary>
    public string? Assignee { get; set; }
}

/// <summary>Tetikleyici + eylemler.</summary>
public sealed class Playbook
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string? Description { get; set; }
    /// <summary>Boş değilse yalnızca bu kurallarda çalışır.</summary>
    public string[]? RuleIds { get; set; }
    /// <summary>Kural listesi boşsa: bu seviye ve üstü.</summary>
    public AlertLevel MinLevel { get; set; } = AlertLevel.Critical;
    public List<PlaybookAction> Actions { get; set; } = [];
}

/// <summary>Alarmlar oluştukça eşleşen otomasyonları sırayla çalıştırır.</summary>
public sealed class PlaybookService : BackgroundService
{
    private const string Key = "playbooks";
    private readonly Channel<Alert> _queue = Channel.CreateBounded<Alert>(new BoundedChannelOptions(2000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly AlertStore _store;
    private readonly IncidentStore _incidents;
    private readonly PlaybookRunStore _runs;
    private readonly NotificationSettingsStore _notifySettings;
    private readonly NotificationService _notify;
    private readonly AiAssistant _ai;
    private readonly ILogger<PlaybookService> _logger;
    private List<Playbook>? _cache;

    public PlaybookService(AlertStore store, IncidentStore incidents, PlaybookRunStore runs, NotificationSettingsStore notifySettings,
        NotificationService notify, AiAssistant ai, ILogger<PlaybookService> logger)
    {
        _store = store;
        _incidents = incidents;
        _runs = runs;
        _notifySettings = notifySettings;
        _notify = notify;
        _ai = ai;
        _logger = logger;
    }

    public static List<Playbook> Defaults() =>
    [
        new()
        {
            Id = "auto-incident", Name = "Ciddi tehditlerde otomatik vaka aç", Enabled = true,
            Description = "Korelasyon, tehdit listesi eşleşmesi, veri sızdırma ve virüs uyarılarında vaka açar. Aynı kaynak için açık vaka varsa uyarıyı ona ekler.",
            RuleIds = ["corr-admin-brute-success", "corr-vpn-brute-success", "corr-scan-exploit", "corr-virus-ioc", "ioc-hit", "anomaly-upload", "virus"],
            Actions = [new() { Type = "incident" }],
        },
        new()
        {
            Id = "vpn-wan-mail", Name = "VPN / WAN kesintisinde BT ekibine e-posta", Enabled = false,
            Description = "Örnek: kesinti ve düzelme anlarında belirtilen adreslere e-posta gönderir (bildirim ayarlarından bağımsız).",
            RuleIds = ["fg-vpn-down", "fg-vpn-up", "fg-wan-down", "fg-wan-up", "fg-unreachable", "fg-reachable"],
            Actions = [new() { Type = "email", To = "" }],
        },
    ];

    public async Task<List<Playbook>> GetAsync(CancellationToken ct)
    {
        if (_cache is not null) return _cache;
        var json = await _store.GetSettingAsync(Key, ct).ConfigureAwait(false);
        var list = string.IsNullOrWhiteSpace(json) ? Defaults() : JsonSerializer.Deserialize<List<Playbook>>(json, AlertStore.Json) ?? Defaults();
        _cache = list;
        return list;
    }

    public async Task SaveAsync(List<Playbook> list, CancellationToken ct)
    {
        foreach (var p in list)
        {
            if (string.IsNullOrWhiteSpace(p.Name)) throw new ArgumentException("Otomasyon adı boş olamaz.");
            if (string.IsNullOrWhiteSpace(p.Id)) p.Id = Guid.NewGuid().ToString("N")[..8];
            if (p.Actions.Count == 0) throw new ArgumentException($"'{p.Name}': en az bir eylem ekleyin.");
            foreach (var a in p.Actions)
            {
                if (a.Type is not ("email" or "telegram" or "webhook" or "incident" or "ai" or "sms" or "whatsapp")) throw new ArgumentException($"Bilinmeyen eylem: {a.Type}");
                if (a.Type == "webhook" && (!Uri.TryCreate(a.Url, UriKind.Absolute, out var u) || (u.Scheme != "https" && u.Scheme != "http")))
                    throw new ArgumentException($"'{p.Name}': webhook adresi geçerli bir http(s) adresi olmalı.");
            }
        }
        if (list.Select(p => p.Id).Distinct().Count() != list.Count) throw new ArgumentException("Otomasyon kimlikleri benzersiz olmalı.");
        await _store.SetSettingAsync(Key, JsonSerializer.Serialize(list, AlertStore.Json), ct).ConfigureAwait(false);
        _cache = list;
    }

    public void Enqueue(Alert a) => _queue.Writer.TryWrite(a);

    public static bool Matches(Playbook p, Alert a) =>
        p.Enabled && (p.RuleIds is { Length: > 0 } ids ? ids.Contains(a.RuleId, StringComparer.Ordinal) : a.Level >= p.MinLevel);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var a in _queue.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                foreach (var p in (await GetAsync(stoppingToken).ConfigureAwait(false)).Where(p => Matches(p, a)))
                {
                    var result = await RunAsync(p, a, stoppingToken).ConfigureAwait(false);
                    await _runs.AddAsync(p.Id, p.Name, a.Id > 0 ? a.Id : null, result, stoppingToken).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _logger.LogError(ex, "Otomasyon çalıştırılamadı."); }
        }
    }

    /// <summary>Bir otomasyonu bir alarm için çalıştırır; eylem bazında sonuç özeti döner.</summary>
    public async Task<string> RunAsync(Playbook p, Alert a, CancellationToken ct)
    {
        var results = new List<string>();
        var ns = await _notifySettings.GetAsync(ct).ConfigureAwait(false);
        long? incidentId = a.IncidentId;
        foreach (var act in p.Actions)
        {
            try
            {
                switch (act.Type)
                {
                    case "email":
                        results.Add("e-posta:" + await _notify.EmailToAsync(ns, act.To, a, ct).ConfigureAwait(false));
                        break;
                    case "telegram":
                        results.Add("telegram:" + await _notify.TelegramAsync(ns, a, ct).ConfigureAwait(false));
                        break;
                    case "sms":
                        results.Add("sms:" + await _notify.SmsAsync(ns, act.To, a, ct).ConfigureAwait(false));
                        break;
                    case "whatsapp":
                        results.Add("whatsapp:" + await _notify.WhatsAppAsync(ns, act.To, a, ct).ConfigureAwait(false));
                        break;
                    case "webhook":
                        results.Add("webhook:" + await _notify.WebhookToAsync(act.Url!, a, ns.PanelUrl, ct).ConfigureAwait(false));
                        break;
                    case "incident":
                        incidentId = await AttachToIncidentAsync(a, act.Assignee, ct).ConfigureAwait(false);
                        results.Add($"vaka:#{incidentId}");
                        break;
                    case "ai":
                        if (incidentId is null) { results.Add("yz:atlandı(önce vaka eylemi gerekli)"); break; }
                        var text = await _ai.ExplainAlertAsync(a, ct).ConfigureAwait(false);
                        await _incidents.AddNoteAsync(incidentId.Value, "Yapay zekâ", "ai", text, ct).ConfigureAwait(false);
                        results.Add("yz:ok");
                        break;
                }
            }
            catch (Exception ex) when (ex is not OperationCanceledException)
            {
                var m = ex.Message.Replace('\n', ' ');
                results.Add($"{act.Type}:hata({(m.Length > 100 ? m[..100] : m)})");
            }
        }
        return string.Join(" ", results);
    }

    private async Task<long> AttachToIncidentAsync(Alert a, string? assignee, CancellationToken ct)
    {
        var key = a.Key ?? a.RuleId;
        var existing = await _incidents.FindActiveByKeyAsync(key, ct).ConfigureAwait(false);
        long id;
        if (existing is { } e)
        {
            id = e;
            await _incidents.AddNoteAsync(id, null, "alert", $"Yeni uyarı eklendi: {a.RuleName} — {a.Message}", ct).ConfigureAwait(false);
        }
        else
        {
            id = await _incidents.CreateAsync($"{a.RuleName}{(a.Key is null ? "" : $" — {a.Key}")}", a.Level, a.Message,
                string.IsNullOrWhiteSpace(assignee) ? null : assignee, null, key, a.Mitre, ct).ConfigureAwait(false);
        }
        if (a.Id > 0) await _store.SetIncidentAsync([a.Id], id, ct).ConfigureAwait(false);
        a.IncidentId = id;
        return id;
    }
}
