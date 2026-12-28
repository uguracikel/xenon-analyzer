using System.Text.Json.Serialization;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;

namespace XenonAnalyzer.Core.Alerts;

public enum AlertLevel
{
    Info,
    Warning,
    Critical,
}

public enum AlertRuleType
{
    /// <summary>Belirli türdeki olayların zaman penceresi içinde eşik sayısına ulaşması.</summary>
    EventThreshold,

    /// <summary>Bir cihazdan belirli süredir log gelmemesi.</summary>
    DeviceSilent,

    /// <summary>FortiGate API metriği (CPU, RAM, oturum) eşiği belirli süre aşarsa (izleme toplayıcısı tetikler).</summary>
    Metric,

    /// <summary>FortiGate durum değişikliği: bağlantı kesildi, WAN koptu, VPN düştü, HA değişti (izleme toplayıcısı tetikler).</summary>
    State,
}

/// <summary>Alarm kuralı. Kurallar JSON olarak saklanır ve panelden düzenlenir.</summary>
public sealed class AlertRule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "";
    public string? Description { get; set; }
    public bool Enabled { get; set; } = true;
    public bool BuiltIn { get; set; }
    public AlertRuleType Type { get; set; } = AlertRuleType.EventThreshold;
    public AlertLevel Level { get; set; } = AlertLevel.Warning;

    /// <summary>Eşleşecek olay türleri.</summary>
    public SecurityEventKind[] Kinds { get; set; } = [];

    /// <summary>Boş değilse yalnızca bu şiddet değerleri (IPS için: critical, high...).</summary>
    public string[]? Severities { get; set; }

    /// <summary>Sayımın gruplanacağı alan: srcip, user, attack, device veya none.</summary>
    public string GroupBy { get; set; } = "srcip";

    /// <summary>Pencere içinde alarmı tetikleyecek olay sayısı.</summary>
    public int Threshold { get; set; } = 1;

    public int WindowMinutes { get; set; } = 10;

    /// <summary>Aynı kural + grup için tekrar bildirim yapılmayacak süre.</summary>
    public int CooldownMinutes { get; set; } = 30;

    /// <summary>DeviceSilent kuralları için: bu kadar dakika log gelmezse alarm.</summary>
    public int SilentMinutes { get; set; } = 15;

    /// <summary>Metric kuralları için eşik değeri (yüzde veya adet). Süre: <see cref="WindowMinutes"/>.</summary>
    public double MetricThreshold { get; set; }

    /// <summary>Metric/State kuralının izlediği ölçüm: cpu, mem, sessions, unreachable, wan, vpn, ha.</summary>
    public string? Metric { get; set; }
}

/// <summary>Tetiklenmiş alarm.</summary>
public sealed class Alert
{
    public long Id { get; set; }
    public DateTimeOffset Ts { get; set; }
    public string RuleId { get; set; } = "";
    public string RuleName { get; set; } = "";
    public AlertLevel Level { get; set; }
    public string? Key { get; set; }
    public int Count { get; set; }
    public DateTimeOffset FirstSeen { get; set; }
    public DateTimeOffset LastSeen { get; set; }
    public string Message { get; set; } = "";
    public string? Country { get; set; }
    public bool Acknowledged { get; set; }

    [JsonIgnore]
    public SecurityEventKind Kind { get; set; }
}

/// <summary>
/// Gelen logları kurallara göre değerlendirir. Her (kural, grup anahtarı) için kayan pencerede
/// zaman damgaları tutulur; eşik aşıldığında ve tekrar bildirim süresi geçtiyse alarm üretilir.
/// Thread-safe'tir. Ağır iş yapmaz: üretilen alarmlar <see cref="AlertRaised"/> ile dışarı verilir.
/// </summary>
public sealed class AlertEngine : ILogObserver
{
    private const int MaxKeysPerRule = 50_000;

    private readonly object _gate = new();
    private readonly Func<DateTimeOffset> _clock;
    private List<AlertRule> _rules = [];
    private readonly Dictionary<(string Rule, string Key), Window> _windows = new();
    private readonly Dictionary<(string Rule, string Key), DateTimeOffset> _lastFired = new();

    public AlertEngine(IEnumerable<AlertRule>? rules = null, Func<DateTimeOffset>? clock = null)
    {
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        if (rules is not null) SetRules(rules);
    }

    public event Action<Alert>? AlertRaised;

    public IReadOnlyList<AlertRule> Rules
    {
        get { lock (_gate) return _rules.ToList(); }
    }

    public void SetRules(IEnumerable<AlertRule> rules)
    {
        lock (_gate)
        {
            _rules = rules.ToList();
            // kuralı silinen veya değişen pencereleri temizle
            var ids = _rules.Select(r => r.Id).ToHashSet();
            foreach (var k in _windows.Keys.Where(k => !ids.Contains(k.Rule)).ToList()) _windows.Remove(k);
        }
    }

    public void OnBatch(IReadOnlyList<LogEntry> entries)
    {
        List<Alert>? fired = null;
        var now = _clock();

        lock (_gate)
        {
            foreach (var e in entries)
            {
                var kind = SecurityEventClassifier.Classify(e);
                if (kind == SecurityEventKind.None) continue;

                foreach (var rule in _rules)
                {
                    if (!rule.Enabled || rule.Type != AlertRuleType.EventThreshold) continue;
                    if (Array.IndexOf(rule.Kinds, kind) < 0) continue;
                    if (rule.Severities is { Length: > 0 } && (e.Severity is null || !rule.Severities.Contains(e.Severity, StringComparer.OrdinalIgnoreCase))) continue;

                    var key = GroupKey(rule.GroupBy, e);
                    var wk = (rule.Id, key);
                    if (!_windows.TryGetValue(wk, out var w))
                    {
                        if (_windows.Count(x => x.Key.Rule == rule.Id) >= MaxKeysPerRule) continue; // bellek koruması
                        w = new Window();
                        _windows[wk] = w;
                    }

                    w.Add(now, e);
                    w.Trim(now - TimeSpan.FromMinutes(Math.Max(1, rule.WindowMinutes)));

                    if (w.Count < Math.Max(1, rule.Threshold)) continue;
                    if (_lastFired.TryGetValue(wk, out var last) && now - last < TimeSpan.FromMinutes(Math.Max(0, rule.CooldownMinutes))) continue;

                    _lastFired[wk] = now;
                    (fired ??= []).Add(Build(rule, kind, key, w, now));
                    w.Clear();
                }
            }
        }

        if (fired is not null)
        {
            foreach (var a in fired) AlertRaised?.Invoke(a);
        }
    }

    /// <summary>Cihaz sessizlik kurallarını kontrol eder (zamanlayıcıdan çağrılır).</summary>
    public void CheckDevices(IReadOnlyDictionary<string, (long Count, DateTimeOffset LastSeen)> devices)
    {
        List<Alert>? fired = null;
        var now = _clock();
        lock (_gate)
        {
            foreach (var rule in _rules.Where(r => r.Enabled && r.Type == AlertRuleType.DeviceSilent))
            {
                foreach (var (ip, info) in devices)
                {
                    var silentFor = now - info.LastSeen;
                    if (silentFor < TimeSpan.FromMinutes(Math.Max(1, rule.SilentMinutes))) continue;
                    var wk = (rule.Id, ip);
                    if (_lastFired.TryGetValue(wk, out var last) && now - last < TimeSpan.FromMinutes(Math.Max(1, rule.CooldownMinutes))) continue;
                    _lastFired[wk] = now;
                    (fired ??= []).Add(new Alert
                    {
                        Ts = now, RuleId = rule.Id, RuleName = rule.Name, Level = rule.Level, Key = ip, Count = 0,
                        FirstSeen = info.LastSeen, LastSeen = info.LastSeen,
                        Message = $"{ip} cihazından {(int)silentFor.TotalMinutes} dakikadır log gelmiyor.",
                    });
                }
            }
        }
        if (fired is not null)
        {
            foreach (var a in fired) AlertRaised?.Invoke(a);
        }
    }

    /// <summary>
    /// Dışarıdan (izleme toplayıcısından) gelen bir durumu ilgili kurala göre alarma çevirir.
    /// Kural kapalıysa veya aynı anahtar için tekrar bildirim süresi dolmadıysa hiçbir şey yapmaz.
    /// </summary>
    /// <returns>Alarm üretildiyse true.</returns>
    public bool RaiseExternal(string ruleId, string key, string message, int count = 0, string? device = null)
    {
        Alert? alert = null;
        var now = _clock();
        lock (_gate)
        {
            var rule = _rules.FirstOrDefault(r => r.Id == ruleId);
            if (rule is null || !rule.Enabled) return false;
            var wk = (rule.Id, key);
            if (_lastFired.TryGetValue(wk, out var last) && now - last < TimeSpan.FromMinutes(Math.Max(0, rule.CooldownMinutes))) return false;
            _lastFired[wk] = now;
            alert = new Alert
            {
                Ts = now, RuleId = rule.Id, RuleName = rule.Name, Level = rule.Level, Key = key, Count = count,
                FirstSeen = now, LastSeen = now, Message = device is null || message.Contains(device, StringComparison.Ordinal) ? message : $"{message} Cihaz: {device}.",
            };
        }
        AlertRaised?.Invoke(alert);
        return true;
    }

    /// <summary>Kuralı döndürür (kapalıysa null).</summary>
    public AlertRule? EnabledRule(string ruleId)
    {
        lock (_gate) return _rules.FirstOrDefault(r => r.Id == ruleId && r.Enabled);
    }

    /// <summary>Uzun süredir olay gelmeyen pencereleri bellekten atar.</summary>
    public void Cleanup()
    {
        var now = _clock();
        lock (_gate)
        {
            foreach (var (k, w) in _windows.ToList())
            {
                if (w.Count == 0 || now - w.Newest > TimeSpan.FromHours(6)) _windows.Remove(k);
            }
            foreach (var (k, t) in _lastFired.ToList())
            {
                if (now - t > TimeSpan.FromDays(1)) _lastFired.Remove(k);
            }
        }
    }

    internal static string GroupKey(string groupBy, LogEntry e) => groupBy.ToLowerInvariant() switch
    {
        "srcip" => e.SrcIp ?? e.RemIp ?? "-",
        "user" => e.User ?? "-",
        "attack" => e.Attack ?? "-",
        "device" => e.DevName ?? e.SourceDevice ?? "-",
        _ => "*",
    };

    private static Alert Build(AlertRule rule, SecurityEventKind kind, string key, Window w, DateTimeOffset now)
    {
        var last = w.LastEntry!;
        return new Alert
        {
            Ts = now,
            RuleId = rule.Id,
            RuleName = rule.Name,
            Level = rule.Level,
            Kind = kind,
            Key = key == "*" ? null : key,
            Count = w.Count,
            FirstSeen = w.Oldest,
            LastSeen = w.Newest,
            Country = last.SrcCountry,
            Message = Describe(rule, kind, key, w.Count, last),
        };
    }

    internal static string Describe(AlertRule rule, SecurityEventKind kind, string key, int count, LogEntry e)
    {
        var src = e.SrcIp ?? e.RemIp;
        var where = src is null ? "" : $" Kaynak: {src}{(e.SrcCountry is { } c ? $" ({c})" : "")}.";
        var dev = e.DevName is null ? "" : $" Cihaz: {e.DevName}.";
        var win = count > 1 ? $"{rule.WindowMinutes} dk içinde {count} kez" : "";
        return kind switch
        {
            SecurityEventKind.AdminLoginFailed => $"Yönetim paneline başarısız giriş: {win}.{where} Denenen kullanıcı: {e.User ?? "?"}.{dev}",
            SecurityEventKind.VpnLoginFailed => $"VPN'e başarısız giriş: {win}.{where} Kullanıcı: {e.User ?? "?"}.{dev}",
            SecurityEventKind.AdminLoginSucceeded => $"Yönetici girişi: {e.User ?? "?"}.{where}{dev}",
            SecurityEventKind.IpsAttack => $"IPS saldırısı ({e.Severity ?? "?"}): {e.Attack ?? "?"}{(count > 1 ? $", {win}" : "")}.{where} Hedef: {e.DstIp}:{e.DstPort}. Aksiyon: {e.Action}.{dev}",
            SecurityEventKind.VirusDetected => $"Virüs tespit edildi: {e.Virus ?? "?"}. Kullanıcı/IP: {e.User ?? e.SrcIp ?? "?"}. Aksiyon: {e.Action}.{dev}",
            SecurityEventKind.ConfigChanged => $"FortiGate yapılandırması değişti: {e.Msg ?? e.LogDesc}. Kullanıcı: {e.User ?? "?"}.{dev}",
            SecurityEventKind.LocalDenied => $"Tarama/engellenen bağlantı: {win}.{where} Port: {e.DstPort}.{dev}",
            _ => $"{rule.Name}: {win}.{where}{dev}",
        };
    }

    public static List<AlertRule> DefaultRules() =>
    [
        new()
        {
            Id = "admin-bruteforce", BuiltIn = true, Name = "Yönetim paneline kaba kuvvet", Level = AlertLevel.Critical,
            Description = "Aynı IP'den kısa sürede çok sayıda başarısız admin girişi.",
            Kinds = [SecurityEventKind.AdminLoginFailed], GroupBy = "srcip", Threshold = 5, WindowMinutes = 10, CooldownMinutes = 60,
        },
        new()
        {
            Id = "vpn-bruteforce", BuiltIn = true, Name = "VPN'e kaba kuvvet", Level = AlertLevel.Warning,
            Description = "Aynı IP'den kısa sürede çok sayıda başarısız VPN girişi.",
            Kinds = [SecurityEventKind.VpnLoginFailed], GroupBy = "srcip", Threshold = 10, WindowMinutes = 10, CooldownMinutes = 60,
        },
        new()
        {
            Id = "admin-login", BuiltIn = true, Name = "Başarılı yönetici girişi", Level = AlertLevel.Info, Enabled = false,
            Description = "FortiGate'e her başarılı yönetici girişi.",
            Kinds = [SecurityEventKind.AdminLoginSucceeded], GroupBy = "user", Threshold = 1, WindowMinutes = 1, CooldownMinutes = 0,
        },
        new()
        {
            Id = "ips-critical", BuiltIn = true, Name = "Kritik IPS saldırısı", Level = AlertLevel.Critical,
            Description = "Kritik veya yüksek şiddette IPS saldırısı (aynı saldırı için 30 dk'da bir bildirim).",
            Kinds = [SecurityEventKind.IpsAttack], Severities = ["critical", "high"], GroupBy = "attack", Threshold = 1, WindowMinutes = 5, CooldownMinutes = 30,
        },
        new()
        {
            Id = "virus", BuiltIn = true, Name = "Virüs tespiti", Level = AlertLevel.Critical,
            Description = "AntiVirus tarafından tespit edilen her zararlı dosya (aynı kullanıcı/IP için 15 dk'da bir).",
            Kinds = [SecurityEventKind.VirusDetected], GroupBy = "srcip", Threshold = 1, WindowMinutes = 5, CooldownMinutes = 15,
        },
        new()
        {
            Id = "config-change", BuiltIn = true, Name = "Yapılandırma değişikliği", Level = AlertLevel.Warning,
            Description = "FortiGate ayarlarında yapılan değişiklikler.",
            Kinds = [SecurityEventKind.ConfigChanged], GroupBy = "user", Threshold = 1, WindowMinutes = 5, CooldownMinutes = 10,
        },
        new()
        {
            Id = "device-silent", BuiltIn = true, Name = "Syslog toplayıcıya log gelmiyor", Level = AlertLevel.Critical,
            Description = "Bir FortiGate'ten belirtilen süre boyunca hiç syslog gelmemesi (toplayıcı bağlantısı kesildi).",
            Type = AlertRuleType.DeviceSilent, SilentMinutes = 15, CooldownMinutes = 120,
        },

        // ---- FortiGate izleme (salt okunur REST API) ----
        new()
        {
            Id = "fg-unreachable", BuiltIn = true, Name = "FortiGate bağlantısı kesildi", Level = AlertLevel.Critical,
            Description = "API ile art arda 3 yoklamada FortiGate'e ulaşılamadı.",
            Type = AlertRuleType.State, Metric = "unreachable", CooldownMinutes = 60,
        },
        new()
        {
            Id = "fg-cpu", BuiltIn = true, Name = "FortiGate CPU kritik", Level = AlertLevel.Critical,
            Description = "CPU kullanımı eşik değerinin üzerinde kaldı (süre: pencere).",
            Type = AlertRuleType.Metric, Metric = "cpu", MetricThreshold = 90, WindowMinutes = 5, CooldownMinutes = 60,
        },
        new()
        {
            Id = "fg-mem", BuiltIn = true, Name = "FortiGate RAM kritik", Level = AlertLevel.Critical,
            Description = "Bellek kullanımı eşik değerinin üzerinde kaldı (süre: pencere).",
            Type = AlertRuleType.Metric, Metric = "mem", MetricThreshold = 90, WindowMinutes = 5, CooldownMinutes = 60,
        },
        new()
        {
            Id = "fg-sessions", BuiltIn = true, Name = "Oturum sayısı kritik", Level = AlertLevel.Warning, Enabled = false,
            Description = "Aktif oturum sayısı eşiği aştı. FortiGate API oturum kapasitesini vermez: eşiği cihaz modelinizin kapasitesine göre girin.",
            Type = AlertRuleType.Metric, Metric = "sessions", MetricThreshold = 500_000, WindowMinutes = 5, CooldownMinutes = 60,
        },
        new()
        {
            Id = "fg-wan-down", BuiltIn = true, Name = "WAN hattı koptu", Level = AlertLevel.Critical,
            Description = "WAN rolündeki bir arayüzün bağlantısı (link) düştü veya SD-WAN sağlık kontrolü 'down' oldu.",
            Type = AlertRuleType.State, Metric = "wan", CooldownMinutes = 30,
        },
        new()
        {
            Id = "fg-vpn-down", BuiltIn = true, Name = "VPN tüneli düştü", Level = AlertLevel.Warning,
            Description = "Daha önce açık olan site-to-site IPsec tüneli kapandı (dial-up tüneller hariç).",
            Type = AlertRuleType.State, Metric = "vpn", CooldownMinutes = 30,
        },
        new()
        {
            Id = "fg-vpn-up", BuiltIn = true, Name = "VPN tüneli yeniden açıldı", Level = AlertLevel.Info,
            Description = "Düşen site-to-site IPsec tüneli tekrar açıldı (arızanın bittiğini bildirir).",
            Type = AlertRuleType.State, Metric = "vpn-up", CooldownMinutes = 5,
        },
        new()
        {
            Id = "fg-wan-up", BuiltIn = true, Name = "WAN hattı geri geldi", Level = AlertLevel.Info,
            Description = "Kopan WAN bağlantısı veya SD-WAN üyesi tekrar çalışıyor.",
            Type = AlertRuleType.State, Metric = "wan-up", CooldownMinutes = 5,
        },
        new()
        {
            Id = "fg-reachable", BuiltIn = true, Name = "FortiGate'e yeniden ulaşıldı", Level = AlertLevel.Info,
            Description = "Bağlantısı kesilen FortiGate'e API ile tekrar ulaşılabiliyor.",
            Type = AlertRuleType.State, Metric = "reachable", CooldownMinutes = 5,
        },
        new()
        {
            Id = "fg-ha-change", BuiltIn = true, Name = "HA durumu değişti", Level = AlertLevel.Critical,
            Description = "HA modu, üye sayısı veya birincil/ikincil rolleri değişti.",
            Type = AlertRuleType.State, Metric = "ha", CooldownMinutes = 10,
        },
    ];

    private sealed class Window
    {
        private readonly Queue<DateTimeOffset> _times = new();
        public LogEntry? LastEntry { get; private set; }
        public int Count => _times.Count;
        public DateTimeOffset Oldest => _times.Count > 0 ? _times.Peek() : default;
        public DateTimeOffset Newest { get; private set; }

        public void Add(DateTimeOffset t, LogEntry e)
        {
            _times.Enqueue(t);
            Newest = t;
            LastEntry = e;
            while (_times.Count > 10_000) _times.Dequeue();
        }

        public void Trim(DateTimeOffset cutoff)
        {
            while (_times.Count > 0 && _times.Peek() < cutoff) _times.Dequeue();
        }

        public void Clear() => _times.Clear();
    }
}
