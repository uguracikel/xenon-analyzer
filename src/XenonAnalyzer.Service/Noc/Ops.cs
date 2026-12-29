using System.Collections.Concurrent;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.FortiGate;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Noc;

/// <summary>JSON ayar okuma/yazma kısayolu.</summary>
public static class JsonSetting
{
    public static async Task<T> GetAsync<T>(AlertStore store, string key, CancellationToken ct) where T : new()
    {
        var json = await store.GetSettingAsync(key, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json)) return new T();
        try { return JsonSerializer.Deserialize<T>(json, AlertStore.Json) ?? new T(); }
        catch (JsonException) { return new T(); }
    }

    public static Task SetAsync<T>(AlertStore store, string key, T value, CancellationToken ct)
        => store.SetSettingAsync(key, JsonSerializer.Serialize(value, AlertStore.Json), ct);
}

// ======================================================================= eskalasyon ve otomatik kapatma

public sealed class EscalationLevel
{
    /// <summary>Vaka açıldıktan kaç dakika sonra.</summary>
    public int AfterMinutes { get; set; } = 30;
    /// <summary>ack: hâlâ kimse müdahale etmediyse; resolve: hâlâ çözülmediyse.</summary>
    public string Condition { get; set; } = "ack";
    public AlertLevel MinSeverity { get; set; } = AlertLevel.Warning;
    public string? Email { get; set; }
    public string? Phones { get; set; }
    public bool Telegram { get; set; }
    public bool WhatsApp { get; set; }
    public string? WhatsAppTo { get; set; }
}

public sealed class EscalationSettings
{
    public bool Enabled { get; set; }
    public List<EscalationLevel> Levels { get; set; } =
    [
        new() { AfterMinutes = 30, Condition = "ack", MinSeverity = AlertLevel.Critical },
        new() { AfterMinutes = 120, Condition = "resolve", MinSeverity = AlertLevel.Critical },
    ];
    /// <summary>Arıza düzelince (VPN/WAN/cihaz tekrar açık) ilgili açık uyarıları otomatik onayla.</summary>
    public bool AutoAckAlerts { get; set; } = true;
    /// <summary>Arıza düzelince aynı anahtarlı açık vakaları otomatik "çözüldü" yap.</summary>
    public bool AutoResolveIncidents { get; set; } = true;
    /// <summary>Eskalasyon açıldığı an: yalnızca bundan sonra açılan vakalar eskale edilir (eski vakalar için toplu bildirim gitmez).</summary>
    public DateTimeOffset? EnabledSince { get; set; }
}

public sealed class EscalationService : BackgroundService
{
    public const string Key = "escalation.settings";
    private readonly AlertStore _store;
    private readonly IncidentStore _incidents;
    private readonly AnalyticsQuery _analytics;
    private readonly NotificationSettingsStore _notifySettings;
    private readonly NotificationService _notify;
    private readonly ILogger<EscalationService> _logger;
    private readonly Channel<(string Rule, string Key, string Message)> _recovered = Channel.CreateBounded<(string, string, string)>(1000);

    public EscalationService(AlertStore store, IncidentStore incidents, AnalyticsQuery analytics, NotificationSettingsStore notifySettings,
        NotificationService notify, AlertEngine engine, ILogger<EscalationService> logger)
    {
        _store = store;
        _incidents = incidents;
        _analytics = analytics;
        _notifySettings = notifySettings;
        _notify = notify;
        _logger = logger;
        engine.StateRecovered += (rule, key, msg) => _recovered.Writer.TryWrite((rule, key, msg));
    }

    public Task<EscalationSettings> GetAsync(CancellationToken ct) => JsonSetting.GetAsync<EscalationSettings>(_store, Key, ct);

    public async Task SaveAsync(EscalationSettings s, CancellationToken ct)
    {
        var cur = await GetAsync(ct).ConfigureAwait(false);
        s.EnabledSince = !s.Enabled ? null : cur.Enabled && cur.EnabledSince is not null ? cur.EnabledSince : DateTimeOffset.UtcNow;
        if (s.Levels.Count > 5) throw new ArgumentException("En fazla 5 eskalasyon seviyesi tanımlanabilir.");
        foreach (var l in s.Levels)
        {
            l.AfterMinutes = Math.Clamp(l.AfterMinutes, 1, 7 * 24 * 60);
            if (l.Condition is not ("ack" or "resolve")) l.Condition = "ack";
        }
        s.Levels = s.Levels.OrderBy(l => l.AfterMinutes).ToList();
        await JsonSetting.SetAsync(_store, Key, s, ct).ConfigureAwait(false);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        var recover = Task.Run(() => RecoveryLoopAsync(ct), ct);
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            try { await RunOnceAsync(ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { _logger.LogWarning(ex, "Eskalasyon kontrolü başarısız."); }
        }
        await recover.ConfigureAwait(false);
    }

    private async Task RecoveryLoopAsync(CancellationToken ct)
    {
        try
        {
            await foreach (var (rule, key, msg) in _recovered.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    var s = await GetAsync(ct).ConfigureAwait(false);
                    if (s.AutoAckAlerts) await _analytics.AckByRuleKeyAsync(rule, key, "otomatik (düzeldi)", ct).ConfigureAwait(false);
                    if (s.AutoResolveIncidents)
                    {
                        var ids = await _incidents.ResolveByKeyAsync(key, msg, ct).ConfigureAwait(false);
                        if (ids.Count > 0) _logger.LogInformation("Durum düzeldi, {Count} vaka otomatik çözüldü ({Key}).", ids.Count, key);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException) { _logger.LogWarning(ex, "Otomatik kapatma başarısız."); }
            }
        }
        catch (OperationCanceledException) { }
    }

    public async Task<int> RunOnceAsync(CancellationToken ct)
    {
        var s = await GetAsync(ct).ConfigureAwait(false);
        if (!s.Enabled || s.Levels.Count == 0) return 0;
        var fired = 0;
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var (inc, ackTs, level, _) in await _incidents.ActiveForEscalationAsync(ct).ConfigureAwait(false))
        {
            if (s.EnabledSince is { } since && inc.Created < since) continue;
            if (fired >= 20) break; // bildirim seli olmasın
            var lvl = level;
            while (lvl < s.Levels.Count)
            {
                var L = s.Levels[lvl];
                if (now - inc.Created.ToUnixTimeMilliseconds() < L.AfterMinutes * 60_000L) break;
                var applies = inc.Severity >= L.MinSeverity && (L.Condition == "resolve" || ackTs is null);
                if (!applies)
                {
                    lvl++;
                    await _incidents.SetEscalationAsync(inc.Id, lvl, null, ct).ConfigureAwait(false);
                    continue;
                }
                var result = await NotifyAsync(inc, lvl + 1, L, ct).ConfigureAwait(false);
                lvl++;
                await _incidents.SetEscalationAsync(inc.Id, lvl,
                    $"Eskalasyon seviye {lvl}: vaka {L.AfterMinutes} dakikadır {(L.Condition == "ack" ? "müdahale bekliyor" : "çözülmedi")}. Bildirim: {(result.Length == 0 ? "kanal yok" : result)}", ct).ConfigureAwait(false);
                fired++;
                break; // her dakikada bir vaka için en fazla bir seviye
            }
        }
        return fired;
    }

    private async Task<string> NotifyAsync(Incident inc, int level, EscalationLevel L, CancellationToken ct)
    {
        var ns = await _notifySettings.GetAsync(ct).ConfigureAwait(false);
        var a = new Alert
        {
            Ts = DateTimeOffset.UtcNow, RuleId = "escalation", RuleName = $"ESKALASYON (seviye {level})", Level = inc.Severity, Key = inc.Key,
            Message = $"Vaka #{inc.Id} \"{inc.Title}\" {L.AfterMinutes} dakikadır {(L.Condition == "ack" ? "kimse tarafından ele alınmadı" : "çözülmedi")}. Durum: {IncidentStore.StatusLabel(inc.Status)}{(inc.Assignee is null ? "" : $", atanan: {inc.Assignee}")}.",
            FirstSeen = inc.Created, LastSeen = DateTimeOffset.UtcNow,
        };
        var r = new List<string>();
        if (!string.IsNullOrWhiteSpace(L.Email)) r.Add("e-posta:" + await _notify.EmailToAsync(ns, L.Email, a, ct).ConfigureAwait(false));
        if (!string.IsNullOrWhiteSpace(L.Phones)) r.Add("sms:" + await _notify.SmsAsync(ns, L.Phones, a, ct).ConfigureAwait(false));
        if (L.Telegram) r.Add("telegram:" + await _notify.TelegramAsync(ns, a, ct).ConfigureAwait(false));
        if (L.WhatsApp) r.Add("whatsapp:" + await _notify.WhatsAppAsync(ns, L.WhatsAppTo, a, ct).ConfigureAwait(false));
        return string.Join(" ", r);
    }
}

// ======================================================================= log bütünlüğü, otomatik yedek

public sealed class IntegrityService : BackgroundService
{
    private readonly IntegrityStore _store;
    private readonly BackupStore _backup;
    private readonly AlertStore _settings;
    private readonly string _dataDir;
    private readonly ILogger<IntegrityService> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);

    public IntegrityService(IntegrityStore store, BackupStore backup, AlertStore settings, IOptions<AppOptions> opt, ILogger<IntegrityService> logger)
    {
        _store = store;
        _backup = backup;
        _settings = settings;
        _dataDir = opt.Value.DataDirectory;
        _logger = logger;
    }

    public static TimeZoneInfo Tz { get; } = GetTz();

    private static TimeZoneInfo GetTz()
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById("Europe/Istanbul"); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Local; }
    }

    public static (DateTimeOffset Start, DateTimeOffset End) DayRange(string day)
    {
        var d = DateTime.ParseExact(day, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        var start = new DateTimeOffset(d, Tz.GetUtcOffset(d));
        var next = d.AddDays(1);
        return (start, new DateTimeOffset(next, Tz.GetUtcOffset(next)));
    }

    public static string DayOf(DateTimeOffset t) => TimeZoneInfo.ConvertTime(t, Tz).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await SealPendingAsync(ct).ConfigureAwait(false);
                await AutoBackupAsync(ct).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OperationCanceledException) { _logger.LogWarning(ex, "Bütünlük/yedek görevi başarısız."); }
            try { await Task.Delay(TimeSpan.FromMinutes(30), ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>Henüz mühürlenmemiş geçmiş günleri (dün dahil) özetler.</summary>
    public async Task<int> SealPendingAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var digests = await _store.ListAsync(1, ct).ConfigureAwait(false);
            var today = DayOf(DateTimeOffset.UtcNow);
            string? startDay;
            if (digests.Count > 0) startDay = DateTime.ParseExact(digests[0].Day, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture).AddDays(1).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            else startDay = (await _store.OldestLogAsync(ct).ConfigureAwait(false)) is { } o ? DayOf(o) : null;
            if (startDay is null) return 0;
            var n = 0;
            for (var day = startDay; string.CompareOrdinal(day, today) < 0 && n < 400;
                 day = DateTime.ParseExact(day, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture).AddDays(1).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture))
            {
                var (s, e) = DayRange(day);
                var (count, first, last, hash) = await _store.ComputeAsync(s, e, ct).ConfigureAwait(false);
                var prev = await _store.PreviousHashAsync(day, ct).ConfigureAwait(false);
                await _store.SaveAsync(new LogDigest(day, first, last, count, IntegrityStore.Chain(prev, hash), prev, DateTimeOffset.UtcNow), ct).ConfigureAwait(false);
                n++;
            }
            return n;
        }
        finally { _lock.Release(); }
    }

    public sealed record VerifyResult(string Day, string Status, long StoredCount, long CurrentCount, string Message);

    public async Task<VerifyResult> VerifyAsync(string day, CancellationToken ct)
    {
        var d = await _store.GetAsync(day, ct).ConfigureAwait(false) ?? throw new KeyNotFoundException("Bu gün için özet yok.");
        var (s, e) = DayRange(day);
        var (count, _, _, hash) = await _store.ComputeAsync(s, e, ct).ConfigureAwait(false);
        var oldest = await _store.OldestLogAsync(ct).ConfigureAwait(false);
        if (count == 0 && d.Count > 0 && (oldest is null || oldest.Value >= e))
            return new VerifyResult(day, "purged", d.Count, 0, "Bu günün logları saklama süresi dolduğu için silinmiş; özet kayıt olarak duruyor.");
        var chained = IntegrityStore.Chain(d.PrevHash, hash);
        var prev = await _store.PreviousHashAsync(day, ct).ConfigureAwait(false);
        if (prev != d.PrevHash)
            return new VerifyResult(day, "chain", d.Count, count, "Zincir kırık: önceki günün özeti değişmiş veya silinmiş.");
        if (chained == d.Hash)
            return new VerifyResult(day, "ok", d.Count, count, "Doğrulandı: loglar mühürlendiği andan beri değişmemiş.");
        return new VerifyResult(day, "tampered", d.Count, count, count == d.Count
            ? "UYARI: kayıt sayısı aynı ama içerik değişmiş."
            : $"UYARI: kayıt sayısı değişmiş ({d.Count} → {count}).");
    }

    // -------------------------------------------------- yedek

    public string BackupDir => Path.Combine(_dataDir, "backups");

    private async Task AutoBackupAsync(CancellationToken ct)
    {
        if (await _settings.GetSettingAsync("backup.auto", ct).ConfigureAwait(false) == "0") return;
        Directory.CreateDirectory(BackupDir);
        var name = $"xenon-backup-{DateTime.Now:yyyyMMdd}.json";
        var path = Path.Combine(BackupDir, name);
        if (File.Exists(path)) return;
        await File.WriteAllBytesAsync(path, await CreateBackupAsync(ct).ConfigureAwait(false), ct).ConfigureAwait(false);
        foreach (var old in new DirectoryInfo(BackupDir).GetFiles("xenon-backup-*.json").OrderByDescending(f => f.Name).Skip(14)) old.Delete();
    }

    public async Task<byte[]> CreateBackupAsync(CancellationToken ct)
    {
        var data = await _backup.ExportAsync(ct).ConfigureAwait(false);
        var doc = new Dictionary<string, object?>
        {
            ["product"] = "XenonAnalyzer",
            ["version"] = typeof(IntegrityService).Assembly.GetName().Version?.ToString(3),
            ["created"] = DateTimeOffset.UtcNow,
            ["note"] = "Gizli bilgiler (API anahtarları, şifreler) bu sunucunun anahtarıyla şifrelidir; yalnızca aynı sunucuya geri yüklemede çalışır.",
            ["tables"] = data,
        };
        return JsonSerializer.SerializeToUtf8Bytes(doc, new JsonSerializerOptions { WriteIndented = true });
    }

    public List<(string Name, long Size, DateTime Modified)> ListBackups()
        => Directory.Exists(BackupDir)
            ? new DirectoryInfo(BackupDir).GetFiles("xenon-backup-*.json").OrderByDescending(f => f.Name).Select(f => (f.Name, f.Length, f.LastWriteTime)).ToList()
            : [];
}

// ======================================================================= log iletme (SIEM)

public sealed class ForwardTarget
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string Host { get; set; } = "";
    public int Port { get; set; } = 514;
    /// <summary>udp, tcp veya tls</summary>
    public string Proto { get; set; } = "udp";
    /// <summary>all, security (yalnızca güvenlik olayları) veya ioc (tehdit listesi eşleşmeleri)</summary>
    public string Filter { get; set; } = "all";
    /// <summary>TLS için isteğe bağlı sabitlenmiş sertifika parmak izi (SHA-256). Boşsa Windows sertifika deposu.</summary>
    public string? CertSha256 { get; set; }
}

public sealed class ForwardSettings
{
    public List<ForwardTarget> Targets { get; set; } = [];
}

public sealed class ForwardStats
{
    public long Sent;
    public long Dropped;
    public long Errors;
    public string? LastError;
    public DateTimeOffset? LastSent;
}

/// <summary>Gelen FortiGate loglarını ham haliyle başka bir SIEM / syslog sunucusuna iletir (RFC 6587 çerçeveleme TCP/TLS'te).</summary>
public sealed class LogForwarder : BackgroundService, ILogObserver
{
    public const string Key = "forward.settings";
    private readonly AlertStore _store;
    private readonly ILogger<LogForwarder> _logger;
    private readonly Channel<LogEntry> _queue = Channel.CreateBounded<LogEntry>(new BoundedChannelOptions(50_000) { FullMode = BoundedChannelFullMode.DropWrite });
    private volatile List<ForwardTarget> _targets = [];
    public ConcurrentDictionary<string, ForwardStats> Stats { get; } = new();
    private long _queueDropped;

    public LogForwarder(AlertStore store, ILogger<LogForwarder> logger)
    {
        _store = store;
        _logger = logger;
    }

    public long QueueDropped => Interlocked.Read(ref _queueDropped);

    public async Task<ForwardSettings> GetAsync(CancellationToken ct) => await JsonSetting.GetAsync<ForwardSettings>(_store, Key, ct).ConfigureAwait(false);

    public async Task SaveAsync(ForwardSettings s, CancellationToken ct)
    {
        if (s.Targets.Count > 5) throw new ArgumentException("En fazla 5 hedef tanımlanabilir.");
        foreach (var t in s.Targets)
        {
            if (string.IsNullOrWhiteSpace(t.Host) || !System.Text.RegularExpressions.Regex.IsMatch(t.Host.Trim(), @"^[A-Za-z0-9._:\-]{1,253}$")) throw new ArgumentException("Geçersiz hedef adresi.");
            if (t.Port is < 1 or > 65535) throw new ArgumentException("Port 1-65535 olmalı.");
            if (t.Proto is not ("udp" or "tcp" or "tls")) throw new ArgumentException("Protokol udp, tcp veya tls olmalı.");
            if (t.Filter is not ("all" or "security" or "ioc")) t.Filter = "all";
            t.Host = t.Host.Trim();
            if (string.IsNullOrWhiteSpace(t.Name)) t.Name = t.Host;
        }
        await JsonSetting.SetAsync(_store, Key, s, ct).ConfigureAwait(false);
        _targets = s.Targets.Where(t => t.Enabled).ToList();
        _restart = true;
    }

    private volatile bool _restart;

    public void OnBatch(IReadOnlyList<LogEntry> entries)
    {
        if (_targets.Count == 0) return;
        foreach (var e in entries)
            if (!_queue.Writer.TryWrite(e)) Interlocked.Increment(ref _queueDropped);
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        try { _targets = (await GetAsync(ct).ConfigureAwait(false)).Targets.Where(t => t.Enabled).ToList(); }
        catch (Exception ex) when (ex is not OperationCanceledException) { _logger.LogWarning(ex, "Log iletme ayarları okunamadı."); }

        var conns = new Dictionary<string, Sender>();
        try
        {
            await foreach (var e in _queue.Reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (_restart)
                {
                    _restart = false;
                    foreach (var c in conns.Values) c.Dispose();
                    conns.Clear();
                }
                foreach (var t in _targets)
                {
                    if (!Wants(t, e)) continue;
                    var st = Stats.GetOrAdd(t.Id, _ => new ForwardStats());
                    try
                    {
                        if (!conns.TryGetValue(t.Id, out var s)) conns[t.Id] = s = await Sender.OpenAsync(t, ct).ConfigureAwait(false);
                        await s.SendAsync(Line(e), ct).ConfigureAwait(false);
                        Interlocked.Increment(ref st.Sent);
                        st.LastSent = DateTimeOffset.UtcNow;
                    }
                    catch (Exception ex) when (ex is SocketException or IOException or System.Security.Authentication.AuthenticationException or ObjectDisposedException or InvalidOperationException)
                    {
                        Interlocked.Increment(ref st.Errors);
                        Interlocked.Increment(ref st.Dropped);
                        st.LastError = ex.Message;
                        if (conns.Remove(t.Id, out var bad)) bad.Dispose();
                    }
                }
            }
        }
        catch (OperationCanceledException) { }
        finally { foreach (var c in conns.Values) c.Dispose(); }
    }

    private static bool Wants(ForwardTarget t, LogEntry e) => t.Filter switch
    {
        "security" => Core.Parsing.SecurityEventClassifier.Classify(e) != Core.Parsing.SecurityEventKind.None,
        "ioc" => e.Ioc is not null,
        _ => true,
    };

    private static string Line(LogEntry e)
    {
        var raw = e.Raw;
        if (string.IsNullOrEmpty(raw)) raw = string.Join(' ', e.Fields.Select(kv => kv.Value.Contains(' ') ? $"{kv.Key}=\"{kv.Value}\"" : $"{kv.Key}={kv.Value}"));
        return raw.TrimEnd('\r', '\n');
    }

    private sealed class Sender : IDisposable
    {
        private UdpClient? _udp;
        private TcpClient? _tcp;
        private Stream? _stream;

        public static async Task<Sender> OpenAsync(ForwardTarget t, CancellationToken ct)
        {
            var s = new Sender();
            if (t.Proto == "udp")
            {
                s._udp = new UdpClient();
                s._udp.Connect(t.Host, t.Port);
                return s;
            }
            s._tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            await s._tcp.ConnectAsync(t.Host, t.Port, cts.Token).ConfigureAwait(false);
            s._stream = s._tcp.GetStream();
            if (t.Proto == "tls")
            {
                var ssl = new SslStream(s._stream, false, (_, cert, _, errors) =>
                {
                    if (cert is null) return false;
                    using var c2 = new X509Certificate2(cert);
                    var mode = string.IsNullOrWhiteSpace(t.CertSha256) ? CertificateMode.System : CertificateMode.Pinned;
                    return CertificatePolicy.Evaluate(c2, errors, mode, t.CertSha256, null, false, DateTimeOffset.UtcNow).Accepted;
                });
                await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = t.Host }, cts.Token).ConfigureAwait(false);
                s._stream = ssl;
            }
            return s;
        }

        public async Task SendAsync(string line, CancellationToken ct)
        {
            var bytes = Encoding.UTF8.GetBytes(line);
            if (_udp is not null)
            {
                if (bytes.Length > 65000) bytes = bytes[..65000];
                await _udp.SendAsync(bytes, ct).ConfigureAwait(false);
                return;
            }
            // RFC 6587 octet-counting çerçeveleme
            var framed = Encoding.ASCII.GetBytes(bytes.Length.ToString(System.Globalization.CultureInfo.InvariantCulture) + " ").Concat(bytes).ToArray();
            await _stream!.WriteAsync(framed, ct).ConfigureAwait(false);
        }

        public void Dispose()
        {
            _udp?.Dispose();
            _stream?.Dispose();
            _tcp?.Dispose();
        }
    }
}

// ======================================================================= kişisel panolar

public sealed class DashWidget
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Type { get; set; } = "";
    public string? Title { get; set; }
    public Dictionary<string, string>? Params { get; set; }
    public int Size { get; set; } = 1;
}

public sealed class UserDashboard
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "Panom";
    public List<DashWidget> Widgets { get; set; } = [];
}

public sealed class DashboardList
{
    public List<UserDashboard> Dashboards { get; set; } = [];
}
