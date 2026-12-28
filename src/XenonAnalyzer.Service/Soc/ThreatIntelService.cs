using System.Text.Json;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Core.Intel;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Soc;

public sealed class IntelFeed
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public FeedFormat Format { get; set; }
    public bool Enabled { get; set; } = true;
    public bool BuiltIn { get; set; }
    public string? Description { get; set; }
}

public sealed class IntelSettings
{
    public List<IntelFeed> Feeds { get; set; } = [];
    /// <summary>Kullanıcının kendi gösterge listesi (IP, CIDR, alan adı; satır başına bir tane).</summary>
    public List<string> Custom { get; set; } = [];
    /// <summary>Hiçbir zaman eşleşmesin (yanlış pozitifler).</summary>
    public List<string> Allow { get; set; } = [];
    public int UpdateHours { get; set; } = 6;
}

public sealed record FeedStatus(string Id, int Count, bool Ok, string? Error, DateTimeOffset? Updated);

/// <summary>Ücretsiz tehdit listelerini indirir, birleştirir ve log hattındaki eşleştiriciyi günceller.</summary>
public sealed class ThreatIntelService : BackgroundService
{
    private const string SettingsKey = "intel.settings";
    private const string StatusKey = "intel.status";

    public static List<IntelFeed> DefaultFeeds() =>
    [
        new() { Id = "feodo", Name = "Feodo Tracker (abuse.ch)", BuiltIn = true, Format = FeedFormat.IpList,
            Url = "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", Description = "Botnet komuta-kontrol (C2) sunucuları: Emotet, QakBot, Dridex vb." },
        new() { Id = "urlhaus", Name = "URLhaus (abuse.ch)", BuiltIn = true, Format = FeedFormat.HostsFile,
            Url = "https://urlhaus.abuse.ch/downloads/hostfile/", Description = "Zararlı yazılım dağıtan alan adları." },
        new() { Id = "spamhaus-drop", Name = "Spamhaus DROP", BuiltIn = true, Format = FeedFormat.SpamhausJson,
            Url = "https://www.spamhaus.org/drop/drop_v4.json", Description = "Tamamen suçlulara ait ağ blokları (hiç trafik olmamalı)." },
        new() { Id = "et-compromised", Name = "Emerging Threats — ele geçirilmiş IP'ler", BuiltIn = true, Format = FeedFormat.IpList,
            Url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt", Description = "Saldırı kaynağı olduğu bilinen ele geçirilmiş sunucular." },
        new() { Id = "openphish", Name = "OpenPhish", BuiltIn = true, Format = FeedFormat.UrlList,
            Url = "https://openphish.com/feed.txt", Description = "Güncel oltalama (phishing) siteleri." },
    ];

    private readonly AlertStore _store;
    private readonly ThreatIntelMatcher _matcher;
    private readonly IHttpClientFactory _http;
    private readonly SocQuery _soc;
    private readonly ILogger<ThreatIntelService> _logger;
    private readonly string _dir;
    private readonly SemaphoreSlim _gate = new(1, 1);
    private readonly Dictionary<string, FeedData> _loaded = [];
    private Dictionary<string, FeedStatus> _status = [];

    public ThreatIntelService(AlertStore store, ThreatIntelMatcher matcher, IHttpClientFactory http, SocQuery soc, IOptions<AppOptions> opt, ILogger<ThreatIntelService> logger)
    {
        _store = store;
        _matcher = matcher;
        _http = http;
        _soc = soc;
        _logger = logger;
        _dir = Path.Combine(opt.Value.DataDirectory, "intel");
    }

    public async Task<IntelSettings> GetSettingsAsync(CancellationToken ct)
    {
        var json = await _store.GetSettingAsync(SettingsKey, ct).ConfigureAwait(false);
        var s = string.IsNullOrWhiteSpace(json) ? new IntelSettings() : JsonSerializer.Deserialize<IntelSettings>(json, AlertStore.Json) ?? new IntelSettings();
        // yerleşik listeler: yeni sürümle gelenler eklenir, kullanıcının aç/kapa seçimi korunur
        foreach (var d in DefaultFeeds())
        {
            var cur = s.Feeds.FirstOrDefault(f => f.Id == d.Id);
            if (cur is null) s.Feeds.Add(d);
            else { cur.BuiltIn = true; cur.Name = d.Name; cur.Description = d.Description; cur.Format = d.Format; if (string.IsNullOrWhiteSpace(cur.Url)) cur.Url = d.Url; }
        }
        return s;
    }

    public async Task SaveSettingsAsync(IntelSettings s, CancellationToken ct)
    {
        foreach (var f in s.Feeds)
        {
            if (!Uri.TryCreate(f.Url, UriKind.Absolute, out var u) || (u.Scheme != "https" && u.Scheme != "http"))
                throw new ArgumentException($"'{f.Name}' listesinin adresi geçerli bir http(s) adresi olmalı.");
            if (string.IsNullOrWhiteSpace(f.Id)) f.Id = "custom-" + Guid.NewGuid().ToString("N")[..6];
            if (string.IsNullOrWhiteSpace(f.Name)) f.Name = u.Host;
        }
        s.Custom = s.Custom.Select(x => x.Trim()).Where(x => x.Length > 0).Distinct().Take(50_000).ToList();
        s.Allow = s.Allow.Select(x => x.Trim()).Where(x => x.Length > 0).Distinct().Take(10_000).ToList();
        s.UpdateHours = Math.Clamp(s.UpdateHours, 1, 168);
        await _store.SetSettingAsync(SettingsKey, JsonSerializer.Serialize(s, AlertStore.Json), ct).ConfigureAwait(false);
        await RebuildAsync(s, ct).ConfigureAwait(false);
    }

    public IReadOnlyDictionary<string, FeedStatus> Status => _status;
    public int IndicatorCount => _matcher.Snapshot.IndicatorCount;

    /// <summary>Hemen güncelle (panelden).</summary>
    public async Task UpdateNowAsync(CancellationToken ct)
    {
        var s = await GetSettingsAsync(ct).ConfigureAwait(false);
        await DownloadAllAsync(s, ct).ConfigureAwait(false);
    }

    /// <summary>Bir değeri listelerde ara (panel arama kutusu).</summary>
    public string? Check(string value)
    {
        var snap = _matcher.Snapshot;
        return snap.MatchIp(value) ?? snap.MatchDomain(value);
    }

    /// <summary>Son N günün loglarını güncel listelere göre tarar ve eşleşenleri işaretler.</summary>
    public async Task<(int Indicators, int Logs)> RetroScanAsync(int days, CancellationToken ct)
    {
        var from = DateTimeOffset.UtcNow.AddDays(-Math.Clamp(days, 1, 90));
        var (ips, hosts) = await _soc.DistinctDestinationsAsync(from, ct).ConfigureAwait(false);
        var snap = _matcher.Snapshot;
        var ipHits = new Dictionary<string, string>();
        foreach (var ip in ips) if (snap.MatchIp(ip) is { } f) ipHits[ip] = $"{f}: {ip}";
        var hostHits = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in hosts) if (snap.MatchDomain(h) is { } f) hostHits[h] = $"{f}: {h}";
        var n = await _soc.MarkIocAsync(from, ipHits, hostHits, ct).ConfigureAwait(false);
        return (ipHits.Count + hostHits.Count, n);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var json = await _store.GetSettingAsync(StatusKey, stoppingToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(json))
                _status = JsonSerializer.Deserialize<Dictionary<string, FeedStatus>>(json, AlertStore.Json) ?? [];
        }
        catch (Exception ex) when (ex is JsonException or OperationCanceledException) { }

        // önce diskteki önbellekten yükle: ağ olmasa da eşleştirme hemen başlar
        try
        {
            var s = await GetSettingsAsync(stoppingToken).ConfigureAwait(false);
            foreach (var f in s.Feeds.Where(f => f.Enabled))
            {
                var path = CachePath(f.Id);
                if (File.Exists(path)) _loaded[f.Id] = FeedParser.Parse(f.Name, f.Format, await File.ReadAllTextAsync(path, stoppingToken).ConfigureAwait(false));
            }
            await RebuildAsync(s, stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            _logger.LogWarning(ex, "Tehdit listeleri önbellekten yüklenemedi.");
        }

        await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false);
        while (!stoppingToken.IsCancellationRequested)
        {
            var hours = 6;
            try
            {
                var s = await GetSettingsAsync(stoppingToken).ConfigureAwait(false);
                hours = s.UpdateHours;
                var due = s.Feeds.Where(f => f.Enabled).Any(f => !_status.TryGetValue(f.Id, out var st) || st.Updated is null || DateTimeOffset.UtcNow - st.Updated > TimeSpan.FromHours(hours) || !st.Ok);
                if (due) await DownloadAllAsync(s, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _logger.LogWarning(ex, "Tehdit listesi güncellemesi başarısız."); }

            try { await Task.Delay(TimeSpan.FromMinutes(Math.Min(60, hours * 60)), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task DownloadAllAsync(IntelSettings s, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            Directory.CreateDirectory(_dir);
            var client = _http.CreateClient("intel");
            foreach (var f in s.Feeds.Where(f => f.Enabled))
            {
                try
                {
                    using var res = await client.GetAsync(f.Url, ct).ConfigureAwait(false);
                    res.EnsureSuccessStatusCode();
                    var text = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
                    if (text.Length > 64 * 1024 * 1024) throw new InvalidDataException("Liste çok büyük (64 MB üstü).");
                    var data = FeedParser.Parse(f.Name, f.Format, text);
                    if (data.Count == 0) throw new InvalidDataException("Listede geçerli gösterge bulunamadı (biçim değişmiş olabilir).");
                    await File.WriteAllTextAsync(CachePath(f.Id), text, ct).ConfigureAwait(false);
                    _loaded[f.Id] = data;
                    _status[f.Id] = new FeedStatus(f.Id, data.Count, true, null, DateTimeOffset.UtcNow);
                    _logger.LogInformation("Tehdit listesi güncellendi: {Feed} ({Count} gösterge).", f.Name, data.Count);
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or InvalidDataException or IOException)
                {
                    var prev = _status.TryGetValue(f.Id, out var p) ? p : null;
                    _status[f.Id] = new FeedStatus(f.Id, _loaded.TryGetValue(f.Id, out var old) ? old.Count : 0, false, ex.Message, prev?.Updated);
                    _logger.LogWarning("Tehdit listesi indirilemedi ({Feed}): {Error}", f.Name, ex.Message);
                }
            }
            await _store.SetSettingAsync(StatusKey, JsonSerializer.Serialize(_status, AlertStore.Json), ct).ConfigureAwait(false);
            await RebuildAsync(s, ct).ConfigureAwait(false);
        }
        finally
        {
            _gate.Release();
        }
    }

    private Task RebuildAsync(IntelSettings s, CancellationToken ct)
    {
        var feeds = s.Feeds.Where(f => f.Enabled && _loaded.ContainsKey(f.Id)).Select(f => _loaded[f.Id]).ToList();
        if (s.Custom.Count > 0) feeds.Add(FeedParser.ParseMixed("Özel liste", s.Custom));
        var allow = s.Allow.Count > 0 ? FeedParser.ParseMixed("İzin listesi", s.Allow) : null;
        _matcher.Update(new IntelSnapshot(feeds, allow));
        return Task.CompletedTask;
    }

    private string CachePath(string id) => Path.Combine(_dir, string.Concat(id.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_')) + ".txt");
}
