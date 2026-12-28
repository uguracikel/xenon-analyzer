using System.Collections.Concurrent;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Intel;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Soc;

/// <summary>
/// Loglardan cihaz envanteri çıkarır (MAC, IP, bilgisayar adı, işletim sistemi, üretici).
/// Log hattını yavaşlatmamak için yalnızca bellekte toplar; <see cref="SocBackgroundService"/> periyodik yazar.
/// </summary>
public sealed class AssetTracker : ILogObserver
{
    private readonly ConcurrentDictionary<string, AssetSeen> _pending = new();

    public void OnBatch(IReadOnlyList<LogEntry> entries)
    {
        foreach (var e in entries)
        {
            if (e.Category is not (LogCategory.TrafficForward or LogCategory.WebFilter or LogCategory.AppControl or LogCategory.DnsFilter)) continue;
            if (!FeedParser.TryV4(e.SrcIp, out var ip) || !FeedParser.IsPrivate(ip)) continue;
            // Yalnızca MAC'i bilinen cihazlar: IP DHCP ile değişir, aynı cihaz iki kez sayılmasın
            var mac = NormalizeMac(e.Get("srcmac") ?? e.Get("mastersrcmac"));
            if (mac is null) continue;
            var key = "mac:" + mac;
            var seen = new AssetSeen(key, mac, e.SrcIp, e.SrcName ?? e.Get("srchostname"), e.Get("osname") ?? e.Get("srcswversion"),
                e.Get("devtype") ?? e.Get("srcfamily"), e.Get("srchwvendor"), e.User, e.DevName ?? e.SourceDevice, e.Get("srcintf"), e.Timestamp);
            _pending.AddOrUpdate(key, seen, (_, old) => Merge(old, seen));
        }
    }

    public List<AssetSeen> Drain()
    {
        var list = new List<AssetSeen>();
        foreach (var k in _pending.Keys.ToList())
            if (_pending.TryRemove(k, out var v)) list.Add(v);
        return list;
    }

    private static AssetSeen Merge(AssetSeen a, AssetSeen b) => new(a.Key, b.Mac ?? a.Mac, b.Ip ?? a.Ip, b.Hostname ?? a.Hostname, b.Os ?? a.Os,
        b.DevType ?? a.DevType, b.Vendor ?? a.Vendor, b.Who ?? a.Who, b.Device ?? a.Device, b.Intf ?? a.Intf, a.Ts > b.Ts ? a.Ts : b.Ts);

    internal static string? NormalizeMac(string? mac)
    {
        if (string.IsNullOrWhiteSpace(mac)) return null;
        var hex = new string(mac.Where(Uri.IsHexDigit).Select(char.ToLowerInvariant).ToArray());
        if (hex.Length != 12 || hex == "000000000000" || hex == "ffffffffffff") return null;
        return string.Join(":", Enumerable.Range(0, 6).Select(i => hex.Substring(i * 2, 2)));
    }
}

/// <summary>
/// Arka plan SOC işleri:
/// • her 30 sn: varlık envanterini yaz, yeni cihaz uyarısı
/// • her saat: trafik özetini çıkar, anomali ve Shadow IT yükleme kontrolü
/// • eski kayıtlarda servis sınıflandırmasını doldur, eski özet ve rapor dosyalarını temizle
/// </summary>
public sealed class SocBackgroundService : BackgroundService
{
    private const string LearningKey = "assets.learning_until";

    private readonly AssetTracker _assets;
    private readonly AssetStore _assetStore;
    private readonly TrafficHourlyStore _hourly;
    private readonly SocQuery _soc;
    private readonly AlertEngine _engine;
    private readonly AlertStore _settings;
    private readonly ReportFileStore _reports;
    private readonly ILogger<SocBackgroundService> _logger;
    private DateTimeOffset? _learningUntil;

    public SocBackgroundService(AssetTracker assets, AssetStore assetStore, TrafficHourlyStore hourly, SocQuery soc, AlertEngine engine,
        AlertStore settings, ReportFileStore reports, ILogger<SocBackgroundService> logger)
    {
        _assets = assets;
        _assetStore = assetStore;
        _hourly = hourly;
        _soc = soc;
        _engine = engine;
        _settings = settings;
        _reports = reports;
        _logger = logger;
    }

    public DateTimeOffset? LearningUntil => _learningUntil;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            var v = await _settings.GetSettingAsync(LearningKey, stoppingToken).ConfigureAwait(false);
            if (v is not null && DateTimeOffset.TryParse(v, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var lu)) _learningUntil = lu;
            else
            {
                _learningUntil = DateTimeOffset.UtcNow.AddHours(24);
                await _settings.SetSettingAsync(LearningKey, _learningUntil.Value.ToString("O"), stoppingToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) { return; }

        var hourly = Task.Run(() => HourlyLoopAsync(stoppingToken), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromSeconds(30), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            try { await FlushAssetsAsync(stoppingToken).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { _logger.LogWarning(ex, "Varlık envanteri yazılamadı."); }
        }
        try { await hourly.ConfigureAwait(false); } catch (OperationCanceledException) { }
    }

    public async Task FlushAssetsAsync(CancellationToken ct)
    {
        var seen = _assets.Drain();
        if (seen.Count == 0) return;
        var created = await _assetStore.UpsertAsync(seen, ct).ConfigureAwait(false);
        if (created.Count == 0 || _learningUntil is null || DateTimeOffset.UtcNow < _learningUntil) return;
        foreach (var a in created.Where(a => a.Mac is not null).Take(50))
        {
            var parts = new List<string> { $"MAC {a.Mac}" };
            if (a.Ip is not null) parts.Add($"IP {a.Ip}");
            if (a.Hostname is not null) parts.Add($"ad {a.Hostname}");
            if (a.Os is not null) parts.Add($"işletim sistemi {a.Os}");
            if (a.Vendor is not null) parts.Add($"üretici {a.Vendor}");
            if (a.Intf is not null) parts.Add($"arayüz {a.Intf}");
            _engine.RaiseExternal("new-asset", a.Key, $"Ağda ilk kez görülen cihaz: {string.Join(", ", parts)}.", device: a.Device);
        }
    }

    private async Task HourlyLoopAsync(CancellationToken ct)
    {
        try { await Task.Delay(TimeSpan.FromSeconds(45), ct).ConfigureAwait(false); }
        catch (OperationCanceledException) { return; }

        var backfillDone = false;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await RunHourlyAsync(DateTimeOffset.UtcNow, ct).ConfigureAwait(false);
                if (!backfillDone)
                {
                    var steps = 0;
                    while (await _soc.BackfillServiceStepAsync(20_000, ServiceCatalog.Classify, ct).ConfigureAwait(false))
                    {
                        steps++;
                        await Task.Delay(200, ct).ConfigureAwait(false);
                    }
                    if (steps > 0) _logger.LogInformation("Eski loglarda servis sınıflandırması tamamlandı ({Steps} adım).", steps);
                    backfillDone = true;
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _logger.LogWarning(ex, "Saatlik SOC işi tamamlanamadı."); }

            // bir sonraki saat başını 2 dk geçe bekle (son logların yazılması için)
            var now = DateTimeOffset.UtcNow;
            var next = DateTimeOffset.FromUnixTimeMilliseconds(TrafficHourlyStore.HourStart(now) + TrafficHourlyStore.HourMs).AddMinutes(2);
            try { await Task.Delay(next - now, ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>Tamamlanmış saatleri özetler (eksik son 48 saati de tamamlar) ve son saati değerlendirir.</summary>
    public async Task RunHourlyAsync(DateTimeOffset now, CancellationToken ct)
    {
        var lastComplete = TrafficHourlyStore.HourStart(now) - TrafficHourlyStore.HourMs;
        for (var h = lastComplete - 47 * TrafficHourlyStore.HourMs; h < lastComplete; h += TrafficHourlyStore.HourMs)
        {
            if (!await _hourly.HasHourAsync(h, ct).ConfigureAwait(false)) await _hourly.AggregateHourAsync(h, ct).ConfigureAwait(false);
        }
        await _hourly.AggregateHourAsync(lastComplete, ct).ConfigureAwait(false);
        await EvaluateAsync(lastComplete, ct).ConfigureAwait(false);

        await _hourly.PurgeAsync(now.AddDays(-120), ct).ConfigureAwait(false);
        foreach (var f in await _reports.OlderThanAsync(now.AddDays(-180), ct).ConfigureAwait(false))
        {
            try { if (File.Exists(f.Path)) File.Delete(f.Path); } catch (IOException) { continue; }
            await _reports.DeleteAsync(f.Id, ct).ConfigureAwait(false);
        }
    }

    public async Task<List<Anomaly>> EvaluateAsync(long hour, CancellationToken ct)
    {
        var current = await _hourly.RangeAsync(hour, hour + TrafficHourlyStore.HourMs, null, ct).ConfigureAwait(false);
        if (current.Count == 0) return [];
        var history = await _hourly.RangeAsync(hour - 14 * 24 * TrafficHourlyStore.HourMs, hour, null, ct).ConfigureAwait(false);

        var up = _engine.EnabledRule("anomaly-upload");
        var down = _engine.EnabledRule("anomaly-download");
        var ses = _engine.EnabledRule("anomaly-sessions");
        var th = new AnomalyThresholds(
            up?.MetricThreshold > 0 ? up.MetricThreshold : 500, up?.Threshold > 1 ? up.Threshold : 10,
            down?.MetricThreshold > 0 ? down.MetricThreshold : 5000, down?.Threshold > 1 ? down.Threshold : 10,
            ses?.MetricThreshold > 0 ? ses.MetricThreshold : 20000, ses?.Threshold > 1 ? ses.Threshold : 10,
            up is not null, down is not null, ses is not null);
        var found = AnomalyDetector.Evaluate(current, history, th);
        var at = DateTimeOffset.FromUnixTimeMilliseconds(hour).ToOffset(TimeSpan.FromHours(3));
        foreach (var a in found)
        {
            var who = a.Who is null ? a.SrcIp : $"{a.SrcIp} ({a.Who})";
            var (rule, text) = a.Metric switch
            {
                "upload" => ("anomaly-upload", $"{who} {at:HH}:00–{at.AddHours(1):HH}:00 arasında {Mb(a.Value)} veri GÖNDERDİ; bu cihazın olağan saatlik değeri en fazla {Mb(a.Baseline)}."),
                "download" => ("anomaly-download", $"{who} {at:HH}:00–{at.AddHours(1):HH}:00 arasında {Mb(a.Value)} veri İNDİRDİ; olağan saatlik değeri en fazla {Mb(a.Baseline)}."),
                _ => ("anomaly-sessions", $"{who} {at:HH}:00–{at.AddHours(1):HH}:00 arasında {a.Value:N0} bağlantı açtı; olağan saatlik değeri en fazla {a.Baseline:N0}."),
            };
            _engine.RaiseExternal(rule, a.SrcIp, text, (int)Math.Min(int.MaxValue, a.Value), a.Device);
        }

        // yapay zekâ / dosya paylaşım servislerine yükleme
        if (_engine.EnabledRule("shadow-ai-upload") is { } sr)
        {
            var limit = (sr.MetricThreshold > 0 ? sr.MetricThreshold : 100) * 1024 * 1024;
            foreach (var c in current.Where(c => c.ShadowSent >= limit))
            {
                var who = c.Who is null ? c.SrcIp : $"{c.SrcIp} ({c.Who})";
                _engine.RaiseExternal("shadow-ai-upload", c.SrcIp,
                    $"{who} {at:HH}:00–{at.AddHours(1):HH}:00 arasında yapay zekâ / dosya paylaşım servislerine {Mb(c.ShadowSent)} veri yükledi. Ayrıntı: Shadow IT sayfası.", device: c.Device);
            }
        }
        return found;
    }

    private static string Mb(double bytes) => bytes >= 1024d * 1024 * 1024 ? $"{bytes / (1024d * 1024 * 1024):N1} GB" : $"{bytes / (1024d * 1024):N0} MB";
}
