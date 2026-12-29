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

    /// <summary>Aynı kaynaktan (grup anahtarı) sırayla gerçekleşen adımlar: ör. 5 başarısız giriş → başarılı giriş.</summary>
    Correlation,
}

/// <summary>Korelasyon kuralının bir adımı: bu olay türlerinden en az <see cref="Threshold"/> tane.</summary>
public sealed class CorrelationStep
{
    public SecurityEventKind[] Kinds { get; set; } = [];
    public int Threshold { get; set; } = 1;
    public string? Label { get; set; }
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

    /// <summary>MITRE ATT&CK teknikleri (virgülle). Boşsa yerleşik eşleme kullanılır.</summary>
    public string? Mitre { get; set; }

    /// <summary>Korelasyon adımları (sırayla, <see cref="WindowMinutes"/> içinde, aynı grup anahtarıyla).</summary>
    public CorrelationStep[]? Steps { get; set; }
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

    /// <summary>MITRE ATT&CK teknik kimlikleri (virgülle), ör. "T1110,T1078".</summary>
    public string? Mitre { get; set; }

    /// <summary>Bağlı vaka (varsa).</summary>
    public long? IncidentId { get; set; }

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
    private readonly Dictionary<(string Rule, string Key), CorrState> _corr = new();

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
                    if (rule.Enabled && rule.Type == AlertRuleType.Correlation)
                    {
                        if (Correlate(rule, kind, e, now) is { } ca) (fired ??= []).Add(ca);
                        continue;
                    }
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

    private sealed class CorrState
    {
        public int Step;
        public int Count;
        public DateTimeOffset Start;
        public readonly int[] Done = new int[8];
        public LogEntry? Last;
    }

    /// <summary>Korelasyon kuralı adımlarını ilerletir; son adım tamamlanınca alarm döndürür. Kilit içinde çağrılır.</summary>
    private Alert? Correlate(AlertRule rule, SecurityEventKind kind, LogEntry e, DateTimeOffset now)
    {
        var steps = rule.Steps;
        if (steps is null || steps.Length == 0 || steps.Length > 8) return null;
        var key = GroupKey(rule.GroupBy, e);
        if (key == "-") return null;
        var wk = (rule.Id, key);
        var window = TimeSpan.FromMinutes(Math.Max(1, rule.WindowMinutes));

        if (_corr.TryGetValue(wk, out var st) && now - st.Start > window)
        {
            _corr.Remove(wk);
            st = null;
        }
        if (st is null)
        {
            if (Array.IndexOf(steps[0].Kinds, kind) < 0) return null;
            if (_corr.Count >= MaxKeysPerRule) return null; // bellek koruması
            st = new CorrState { Start = now };
            _corr[wk] = st;
        }

        var cur = steps[st.Step];
        if (Array.IndexOf(cur.Kinds, kind) < 0)
        {
            // ilk adımın olayları tekrar gelirse pencere başlangıcı korunur; diğer olaylar yok sayılır
            return null;
        }
        st.Count++;
        st.Done[st.Step] = st.Count;
        st.Last = e;
        if (st.Count < Math.Max(1, cur.Threshold)) return null;
        if (st.Step < steps.Length - 1)
        {
            st.Step++;
            st.Count = 0;
            return null;
        }

        _corr.Remove(wk);
        if (_lastFired.TryGetValue(wk, out var last) && now - last < TimeSpan.FromMinutes(Math.Max(0, rule.CooldownMinutes))) return null;
        _lastFired[wk] = now;
        var trail = string.Join(" → ", steps.Select((s, i) => $"{st.Done[i]} × {s.Label ?? string.Join("/", s.Kinds)}"));
        var minutes = Math.Max(1, (int)Math.Ceiling((now - st.Start).TotalMinutes));
        var src = e.SrcIp ?? e.RemIp;
        return new Alert
        {
            Ts = now, RuleId = rule.Id, RuleName = rule.Name, Level = rule.Level, Kind = kind,
            Key = key == "*" ? null : key, Count = st.Done.Take(steps.Length).Sum(),
            FirstSeen = st.Start, LastSeen = now, Country = e.SrcCountry,
            Message = $"{rule.Name}: {trail} ({minutes} dk içinde)."
                + (src is null ? "" : $" Kaynak: {src}{(e.SrcCountry is { } c ? $" ({c})" : "")}.")
                + (e.User is null ? "" : $" Kullanıcı: {e.User}.")
                + (e.DevName is null ? "" : $" Cihaz: {e.DevName}."),
        };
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
        // Düzelme bildirimi kural kapalı olsa da yayınlanır (otomatik kapatma için)
        if (RecoveryOf.TryGetValue(ruleId, out var failRule)) StateRecovered?.Invoke(failRule, key, message);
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

    /// <summary>Düzelme kuralı → arıza kuralı eşlemesi (otomatik kapatma).</summary>
    public static readonly IReadOnlyDictionary<string, string> RecoveryOf = new Dictionary<string, string>
    {
        ["fg-vpn-up"] = "fg-vpn-down", ["fg-wan-up"] = "fg-wan-down", ["fg-reachable"] = "fg-unreachable", ["mon-up"] = "mon-down",
    };

    /// <summary>Bir arıza durumu düzeldi: (arıza kuralı, anahtar, mesaj).</summary>
    public event Action<string, string, string>? StateRecovered;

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
            var maxWindow = TimeSpan.FromMinutes(Math.Max(60, _rules.Where(r => r.Type == AlertRuleType.Correlation).Select(r => r.WindowMinutes).DefaultIfEmpty(60).Max()));
            foreach (var (k, c) in _corr.ToList())
            {
                if (now - c.Start > maxWindow) _corr.Remove(k);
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
            SecurityEventKind.IocMatch => $"Tehdit listesindeki adresle iletişim: {e.Ioc}. İç kaynak: {e.SrcIp ?? "?"}{(e.SrcName is { } n ? $" ({n})" : "")}{(e.User is { } u ? $", kullanıcı {u}" : "")}. Hedef: {e.Hostname ?? e.DstIp}:{e.DstPort}. Aksiyon: {e.Action}.{dev}",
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
            Id = "ioc-hit", BuiltIn = true, Name = "Tehdit listesindeki adresle iletişim", Level = AlertLevel.Critical,
            Description = "İç ağdaki bir cihaz, tehdit istihbaratı listelerinde (zararlı yazılım komuta sunucusu, botnet, oltalama) bulunan bir IP veya alan adıyla iletişim kurdu.",
            Kinds = [SecurityEventKind.IocMatch], GroupBy = "srcip", Threshold = 1, WindowMinutes = 10, CooldownMinutes = 60,
        },
        new()
        {
            Id = "corr-admin-brute-success", BuiltIn = true, Name = "Kaba kuvvet sonrası başarılı yönetici girişi", Level = AlertLevel.Critical,
            Description = "Korelasyon: aynı IP'den önce çok sayıda başarısız, ardından başarılı yönetici girişi. Parola ele geçirilmiş olabilir.",
            Type = AlertRuleType.Correlation, GroupBy = "srcip", WindowMinutes = 30, CooldownMinutes = 60,
            Steps = [
                new() { Kinds = [SecurityEventKind.AdminLoginFailed], Threshold = 5, Label = "başarısız yönetici girişi" },
                new() { Kinds = [SecurityEventKind.AdminLoginSucceeded], Threshold = 1, Label = "başarılı yönetici girişi" },
            ],
        },
        new()
        {
            Id = "corr-vpn-brute-success", BuiltIn = true, Name = "Kaba kuvvet sonrası başarılı VPN girişi", Level = AlertLevel.Critical,
            Description = "Korelasyon: aynı IP'den önce çok sayıda başarısız, ardından başarılı VPN girişi.",
            Type = AlertRuleType.Correlation, GroupBy = "srcip", WindowMinutes = 30, CooldownMinutes = 60,
            Steps = [
                new() { Kinds = [SecurityEventKind.VpnLoginFailed], Threshold = 5, Label = "başarısız VPN girişi" },
                new() { Kinds = [SecurityEventKind.VpnLoginSucceeded, SecurityEventKind.VpnTunnelUp], Threshold = 1, Label = "başarılı VPN girişi" },
            ],
        },
        new()
        {
            Id = "corr-scan-exploit", BuiltIn = true, Name = "Tarama sonrası saldırı", Level = AlertLevel.Critical,
            Description = "Korelasyon: aynı IP önce port taradı (engellenen bağlantılar), ardından IPS saldırı imzası tetikledi.",
            Type = AlertRuleType.Correlation, GroupBy = "srcip", WindowMinutes = 60, CooldownMinutes = 120,
            Steps = [
                new() { Kinds = [SecurityEventKind.LocalDenied], Threshold = 20, Label = "engellenen bağlantı (tarama)" },
                new() { Kinds = [SecurityEventKind.IpsAttack], Threshold = 1, Label = "IPS saldırısı" },
            ],
        },
        new()
        {
            Id = "corr-virus-ioc", BuiltIn = true, Name = "Virüslü cihaz zararlı sunucuyla iletişimde", Level = AlertLevel.Critical,
            Description = "Korelasyon: virüs tespit edilen iç cihaz, ardından tehdit listesindeki bir adresle iletişim kurdu (komuta sunucusu bağlantısı olabilir).",
            Type = AlertRuleType.Correlation, GroupBy = "srcip", WindowMinutes = 240, CooldownMinutes = 240,
            Steps = [
                new() { Kinds = [SecurityEventKind.VirusDetected], Threshold = 1, Label = "virüs" },
                new() { Kinds = [SecurityEventKind.IocMatch], Threshold = 1, Label = "zararlı adresle iletişim" },
            ],
        },
        new()
        {
            Id = "new-asset", BuiltIn = true, Name = "Ağda yeni cihaz görüldü", Level = AlertLevel.Warning,
            Description = "Varlık envanterinde daha önce görülmemiş bir cihaz (MAC adresi) ağda trafik oluşturdu. İlk 24 saat öğrenme süresidir, uyarı üretilmez.",
            Type = AlertRuleType.State, Metric = "asset", CooldownMinutes = 0,
        },
        new()
        {
            Id = "anomaly-upload", BuiltIn = true, Name = "Olağandışı veri yükleme", Level = AlertLevel.Critical,
            Description = "Bir cihaz son bir saatte, kendi olağan değerinin çok üzerinde veri dışarı gönderdi (veri sızdırma olabilir). Eşik: en az 'Eşik' MB ve olağan değerin 'Olay sayısı' katı.",
            Type = AlertRuleType.State, Metric = "anomaly-upload", MetricThreshold = 500, Threshold = 10, CooldownMinutes = 180,
        },
        new()
        {
            Id = "anomaly-download", BuiltIn = true, Name = "Olağandışı veri indirme", Level = AlertLevel.Warning,
            Description = "Bir cihaz son bir saatte, kendi olağan değerinin çok üzerinde veri indirdi. Eşik: en az 'Eşik' MB ve olağan değerin 'Olay sayısı' katı.",
            Type = AlertRuleType.State, Metric = "anomaly-download", MetricThreshold = 5000, Threshold = 10, CooldownMinutes = 360,
        },
        new()
        {
            Id = "anomaly-sessions", BuiltIn = true, Name = "Olağandışı bağlantı sayısı", Level = AlertLevel.Warning,
            Description = "Bir cihaz son bir saatte olağanın çok üzerinde bağlantı açtı (tarama yapan zararlı yazılım olabilir). Eşik: en az 'Eşik' oturum ve olağan değerin 'Olay sayısı' katı.",
            Type = AlertRuleType.State, Metric = "anomaly-sessions", MetricThreshold = 20000, Threshold = 10, CooldownMinutes = 180,
        },
        new()
        {
            Id = "shadow-ai-upload", BuiltIn = true, Name = "Yapay zekâ / dosya paylaşım servisine büyük yükleme", Level = AlertLevel.Warning,
            Description = "Bir cihaz son bir saatte yapay zekâ veya dosya paylaşım servislerine 'Eşik' MB'tan fazla veri yükledi (şirket verisi dışarı çıkıyor olabilir).",
            Type = AlertRuleType.State, Metric = "shadow-upload", MetricThreshold = 100, CooldownMinutes = 360,
        },
        new()
        {
            Id = "mon-down", BuiltIn = true, Name = "İzlenen cihaz erişilemiyor", Level = AlertLevel.Critical,
            Description = "Cihaz İzleme'deki bir cihaz (sunucu, switch, kamera, NVR, yazıcı...) art arda kontrollerde yanıt vermedi.",
            Type = AlertRuleType.State, Metric = "mon-down", CooldownMinutes = 30,
        },
        new()
        {
            Id = "mon-up", BuiltIn = true, Name = "İzlenen cihaz tekrar erişilebilir", Level = AlertLevel.Info,
            Description = "Erişilemeyen cihaz tekrar yanıt veriyor (arızanın bittiğini bildirir).",
            Type = AlertRuleType.State, Metric = "mon-up", CooldownMinutes = 5,
        },
        new()
        {
            Id = "vuln-kev", BuiltIn = true, Name = "FortiGate sürümünde aktif istismar edilen açık", Level = AlertLevel.Critical,
            Description = "Cihazın FortiOS sürümünü etkileyen ve CISA KEV listesinde (saldırganların aktif kullandığı) bulunan bir açık var. Firmware güncellemesi gerekir.",
            Type = AlertRuleType.State, Metric = "vuln-kev", CooldownMinutes = 7 * 24 * 60,
        },
        new()
        {
            Id = "vuln-critical", BuiltIn = true, Name = "FortiGate sürümünde kritik açık", Level = AlertLevel.Warning,
            Description = "Cihazın FortiOS sürümünü etkileyen CVSS 9.0 ve üzeri yeni bir açık bulundu.",
            Type = AlertRuleType.State, Metric = "vuln-critical", CooldownMinutes = 7 * 24 * 60,
        },
        new()
        {
            Id = "eol-os", BuiltIn = true, Name = "Desteği bitmiş işletim sistemi", Level = AlertLevel.Warning, Enabled = false,
            Description = "Ağda güvenlik güncellemesi almayan bir işletim sistemi (ör. Windows 7) görüldü.",
            Type = AlertRuleType.State, Metric = "eol-os", CooldownMinutes = 30 * 24 * 60,
        },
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
