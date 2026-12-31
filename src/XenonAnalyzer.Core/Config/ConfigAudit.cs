using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace XenonAnalyzer.Core.Config;

public enum AuditSeverity { Info, Low, Medium, High, Critical }

public sealed class AuditFinding
{
    /// <summary>Kontrol kimliği (ör. POL-01).</summary>
    public required string Check { get; init; }
    public required AuditSeverity Severity { get; init; }
    public required string Category { get; init; }
    public required string Title { get; init; }
    /// <summary>Etkilenen nesne (kural numarası, arayüz, kullanıcı).</summary>
    public required string Target { get; init; }
    public required string Detail { get; init; }
    public required string Fix { get; init; }
    /// <summary>Aynı bulguyu sonraki yedeklerde tanımak için sabit kimlik.</summary>
    public string Key { get; set; } = "";
}

public sealed class AuditResult
{
    public string? Hostname { get; set; }
    public string? Model { get; set; }
    public string? Version { get; set; }
    public string? Build { get; set; }
    public int Vdoms { get; set; }
    public int Policies { get; set; }
    public int DisabledPolicies { get; set; }
    public int Addresses { get; set; }
    public int Vips { get; set; }
    public int Tunnels { get; set; }
    public int Admins { get; set; }
    public List<string> WanInterfaces { get; set; } = [];
    public List<AuditFinding> Findings { get; set; } = [];
}

/// <summary>
/// FortiGate yedeği üzerinde çevrimdışı güvenlik denetimi. Cihaza bağlanmaz, hiçbir ayar değiştirmez.
/// Yedekte yazmayan ayarlar için FortiOS 7.4 varsayılanları esas alınır.
/// </summary>
public sealed class ConfigAudit
{
    public const string Policy = "Kurallar", System = "Yönetim ve sistem", Vpn = "VPN ve kullanıcılar", Network = "Ağ", Logging = "Loglama";

    private static readonly Dictionary<int, string> Sensitive = new()
    {
        [21] = "FTP", [22] = "SSH", [23] = "Telnet", [135] = "RPC", [139] = "NetBIOS", [445] = "SMB", [1433] = "MSSQL", [1521] = "Oracle", [3306] = "MySQL", [3389] = "RDP",
        [5432] = "PostgreSQL", [5900] = "VNC", [6379] = "Redis", [8291] = "Winbox", [9200] = "Elasticsearch", [27017] = "MongoDB",
    };
    private static readonly string[] Profiles =
        ["av-profile", "webfilter-profile", "dnsfilter-profile", "ips-sensor", "application-list", "profile-group", "file-filter-profile", "waf-profile", "dlp-profile"];

    private readonly FortiConfig _c;
    private readonly DateTime _now;
    private readonly AuditResult _r = new();
    private readonly HashSet<string> _wan = new(StringComparer.Ordinal);

    private ConfigAudit(FortiConfig c, DateTime localNow) { _c = c; _now = localNow; }

    public static AuditResult Run(FortiConfig c, DateTime localNow) => new ConfigAudit(c, localNow).Execute();

    private AuditResult Execute()
    {
        _r.Hostname = _c.Hostname; _r.Model = _c.Model; _r.Version = _c.Version; _r.Build = _c.Build; _r.Vdoms = _c.Vdoms.Count;
        FindWan();
        _r.WanInterfaces = _wan.Order(StringComparer.Ordinal).ToList();
        Admins();
        SystemSettings();
        Interfaces();
        LogTargets();
        Snmp();
        PlainSecrets();
        foreach (var (name, node) in _c.Vdoms)
        {
            var scope = _c.Vdoms.Count > 1 ? $"[{name}] " : "";
            Policies(node, scope);
            VpnChecks(node, scope);
            Users(node, scope);
            BackupLine(node, scope);
        }
        foreach (var f in _r.Findings)
            f.Key = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(f.Check + "|" + f.Target)))[..16].ToLowerInvariant();
        _r.Findings = _r.Findings.OrderByDescending(f => f.Severity).ThenBy(f => f.Check, StringComparer.Ordinal).ToList();
        return _r;
    }

    private void Add(string check, AuditSeverity sev, string cat, string title, string target, string detail, string fix) =>
        _r.Findings.Add(new AuditFinding { Check = check, Severity = sev, Category = cat, Title = title, Target = target, Detail = detail, Fix = fix });

    private static string Names(IEnumerable<string> items, int max = 15)
    {
        var l = items.ToList();
        return string.Join(", ", l.Take(max)) + (l.Count > max ? $" ve {l.Count - max} tane daha" : "");
    }

    // ------------------------------------------------------------------ arayüzler

    private IEnumerable<ConfigNode> Ifaces => _c.Global.Section("system interface")?.Edits ?? [];

    private void FindWan()
    {
        var tunnels = Ifaces.Where(i => i.Is("type", "tunnel")).Select(i => i.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var (_, v) in _c.Vdoms)
            foreach (var t in v.Section("vpn ipsec phase1-interface")?.Edits ?? []) tunnels.Add(t.Name);

        foreach (var i in Ifaces)
            if (!tunnels.Contains(i.Name) && (i.Is("role", "wan") || i.Is("mode", "pppoe") || i.Name.StartsWith("wan", StringComparison.OrdinalIgnoreCase))) _wan.Add(i.Name);
        foreach (var (_, v) in _c.Vdoms)
        {
            foreach (var r in v.Section("router static")?.Edits ?? [])
            {
                if (r.Is("status", "disable") || r.Is("blackhole", "enable") || r.Get("device") is not { } dev || tunnels.Contains(dev)) continue;
                var dst = r.List("dst");
                if ((dst.Count == 0 && r.Get("dstaddr") is null && r.Get("internet-service") is null) || (dst.Count >= 2 && dst[0] == "0.0.0.0" && dst[1] == "0.0.0.0")) _wan.Add(dev);
            }
            foreach (var m in v.Section("system sdwan")?.Section("members")?.Edits ?? [])
                if (m.Get("interface") is { } n && !tunnels.Contains(n)) { _wan.Add(n); _wan.Add(m.Get("zone") ?? "virtual-wan-link"); }
            foreach (var z in v.Section("system zone")?.Edits ?? [])
                if (z.List("interface").Any(_wan.Contains)) _wan.Add(z.Name);
        }
    }

    private bool IsWan(IReadOnlyList<string> intf) => intf.Any(_wan.Contains);

    private bool AllAdminsTrusted()
    {
        var admins = _c.Global.Section("system admin")?.Edits.ToList() ?? [];
        return admins.Count > 0 && admins.All(HasTrustedHost);
    }

    /// <summary>En az bir güvenilen adres var ve hiçbiri "her yer" değil.</summary>
    private static bool HasTrustedHost(ConfigNode a)
    {
        var hosts = a.Sets.Where(s => s.Key.StartsWith("trusthost", StringComparison.Ordinal)).Select(s => string.Join(' ', s.Value)).ToList();
        return hosts.Count > 0 && !hosts.Contains("0.0.0.0 0.0.0.0");
    }

    private void Interfaces()
    {
        var trusted = AllAdminsTrusted();
        var localIn = _c.Vdoms.Any(v => v.Node.Section("firewall local-in-policy")?.Edits.Any(PolicyModel.Enabled) == true);
        foreach (var i in Ifaces.Where(i => !i.Is("status", "down")))
        {
            var acc = i.List("allowaccess");
            var clear = acc.Where(a => a is "http" or "telnet").ToList();
            var label = i.Get("alias") is { Length: > 0 } al ? $"{i.Name} ({al})" : i.Name;
            if (_wan.Contains(i.Name))
            {
                var mgmt = acc.Where(a => a is "https" or "http" or "ssh" or "telnet" or "snmp" or "fgfm").ToList();
                if (mgmt.Count == 0) continue;
                var admin = mgmt.Any(m => m is not "fgfm");
                var sev = clear.Count > 0 ? AuditSeverity.Critical : !admin ? AuditSeverity.Low : trusted || localIn ? AuditSeverity.Medium : AuditSeverity.High;
                Add("SYS-01", sev, System, "Yönetim erişimi internete açık", label,
                    $"İnternet arayüzünde açık: {string.Join(", ", mgmt).ToUpperInvariant()}. "
                    + (trusted ? "Bütün yöneticilerde güvenilen adres tanımlı olduğu için erişim kısıtlı." : localIn ? "Local-in kuralı var; erişimi gerçekten sınırladığını kontrol edin." : "Yönetim sayfasını internetteki herkes deneyebilir."),
                    "Önce VPN veya yerel ağdan yönetebildiğinizi doğrulayın. Sonra Network > Interfaces altında bu arayüzün Administrative Access seçeneklerinden kapatın. Uzaktan yönetim gerekiyorsa VPN kullanın veya yöneticilere güvenilen adres (Trusted Hosts) tanımlayın.");
            }
            else if (clear.Count > 0)
                Add("SYS-02", AuditSeverity.Medium, System, "Şifresiz yönetim protokolü açık", label,
                    $"{string.Join(", ", clear).ToUpperInvariant()} açık. Yönetici parolası ağda okunabilir biçimde geçebilir.",
                    "HTTPS ile girebildiğinizi doğruladıktan sonra bu arayüzde HTTP ve TELNET seçeneklerini kapatın.");
        }
    }

    /// <summary>DHCP ile adres alan ikinci hattın, statik varsayılan yolu ezmesi (internet kesintisi riski).</summary>
    private void BackupLine(ConfigNode vdom, string scope)
    {
        var statics = (vdom.Section("router static")?.Edits ?? [])
            .Where(r => !r.Is("status", "disable") && !r.Is("blackhole", "enable") && r.Get("device") is { } d && _wan.Contains(d) && (r.List("dst").Count == 0 || r.List("dst")[0] == "0.0.0.0") && r.Get("dstaddr") is null)
            .Select(r => (Dev: r.Get("device")!, Dist: int.TryParse(r.Get("distance"), out var x) ? x : 10)).ToList();
        if (statics.Count == 0) return;
        foreach (var i in Ifaces.Where(i => i.Is("mode", "dhcp") || i.Is("mode", "pppoe")))
        {
            if (_c.Vdoms.Count > 1 && i.Get("vdom") is { } v && !ReferenceEquals(_c.Vdoms.FirstOrDefault(x => x.Name == v).Node, vdom)) continue;
            if (i.Is("status", "down") || i.Is("defaultgw", "disable")) continue;
            var dist = int.TryParse(i.Get("distance"), out var x) ? x : 5;
            var main = statics.Where(s => s.Dev != i.Name && s.Dist > dist).ToList();
            if (main.Count == 0) continue;
            Add("NET-01", AuditSeverity.Medium, Network, "Bu hat takılınca ana internet yolu değişir", scope + i.Name,
                $"{i.Name} {i.Get("mode")!.ToUpperInvariant()} ile ağ geçidi alıyor ve mesafesi {dist}. {main[0].Dev} üzerindeki statik yolun mesafesi {main[0].Dist}. Küçük olan kazanır: kablo takıldığında bütün internet trafiği {i.Name} hattına geçer; uygun kural yoksa internet kesilir.",
                "Yedek hat olacaksa mesafesini ana hattınkinden büyük yapın (ör. 20) veya \"Retrieve default gateway from server\" seçeneğini kapatın.");
        }
    }

    // ------------------------------------------------------------------ yönetim

    private void Admins()
    {
        var admins = _c.Global.Section("system admin")?.Edits.ToList() ?? [];
        _r.Admins = admins.Count;
        foreach (var a in admins)
        {
            var remote = a.Is("remote-auth", "enable") || a.Is("peer-auth", "enable");
            if (!HasTrustedHost(a))
                Add("SYS-03", AuditSeverity.Medium, System, "Yöneticide güvenilen adres yok", a.Name,
                    "Bu hesapla, yönetim erişimi açık olan her arayüzden ve her IP'den giriş denenebilir.",
                    "System > Administrators altında \"Restrict login to trusted hosts\" açın ve yalnızca kendi bilgisayarlarınızın/VPN ağınızın adresini yazın. Kendi adresinizi yazmadan kaydederseniz erişiminiz kesilir.");
            if (a.Get("two-factor") is null or "disable" && !remote)
                Add("SYS-04", AuditSeverity.Medium, System, "Yöneticide iki aşamalı giriş yok", a.Name,
                    "Parola ele geçirilirse güvenlik duvarına doğrudan girilebilir.", "Hesaba FortiToken Mobile (her cihazda 2 ücretsiz lisans vardır) veya e-posta ile iki aşamalı giriş tanımlayın.");
            if (!a.Sets.ContainsKey("password") && !remote)
                Add("SYS-05", AuditSeverity.High, System, "Yöneticinin parolası görünmüyor", a.Name,
                    "Yedekte bu hesap için parola kaydı yok. Parola hiç verilmemiş olabilir.", "Hesaba uzun ve benzersiz bir parola verin.");
        }
        foreach (var u in _c.Global.Section("system api-user")?.Edits ?? [])
        {
            var trusted = u.Section("trusthost")?.Edits.Any(t => t.List("ipv4-trusthost") is { Count: >= 2 } v && !(v[0] == "0.0.0.0" && v[1] == "0.0.0.0")) == true;
            if (!trusted)
                Add("SYS-06", AuditSeverity.High, System, "API kullanıcısında güvenilen adres yok", u.Name, "API anahtarını ele geçiren herkes, erişebildiği her adresten kullanabilir.",
                    "REST API kullanıcısına yalnızca bağlanan sunucunun IP'sini Trusted Hosts olarak yazın.");
            if (u.Is("accprofile", "super_admin"))
                Add("SYS-07", AuditSeverity.High, System, "API kullanıcısı tam yetkili", u.Name, "Profil super_admin: anahtar sızarsa bütün ayarlar değiştirilebilir.", "Yalnızca gereken okuma izinlerini içeren ayrı bir profil oluşturup atayın.");
        }
        if (_c.Global.Section("system password-policy")?.Is("status", "enable") != true)
            Add("SYS-08", AuditSeverity.Low, System, "Parola kuralı kapalı", "Password Policy", "Yöneticiler kısa ve kolay parola belirleyebilir.",
                "System > Settings > Password Policy altında en az 12 karakter ve karışık karakter zorunluluğu açın.");
    }

    private void SystemSettings()
    {
        var g = _c.Global.Section("system global");
        if (g is null) return;
        if (int.TryParse(g.Get("admintimeout"), out var t) && t > 15)
            Add("SYS-09", AuditSeverity.Low, System, "Yönetim oturumu uzun süre açık kalıyor", $"{t} dakika", "Açık unutulan yönetim sayfasını başkası kullanabilir.", "System > Settings altında Idle timeout değerini 15 dakika veya daha kısa yapın.");
        if (g.Is("strong-crypto", "disable"))
            Add("SYS-10", AuditSeverity.Medium, System, "Güçlü şifreleme kapalı", "strong-crypto", "Yönetim ve VPN bağlantıları eski şifreleme yöntemlerini kabul eder.", "CLI: config system global > set strong-crypto enable. Eski istemci varsa önce onları güncelleyin.");
        var tls = g.List("admin-https-ssl-versions").Where(v => v is "tlsv1-0" or "tlsv1-1").ToList();
        if (tls.Count > 0)
            Add("SYS-11", AuditSeverity.Medium, System, "Yönetim sayfası eski TLS kabul ediyor", string.Join(", ", tls), "TLS 1.0/1.1 artık güvenli sayılmıyor.", "admin-https-ssl-versions ayarında yalnızca tlsv1-2 ve tlsv1-3 bırakın.");
        if (g.Is("admin-ssh-v1", "enable"))
            Add("SYS-12", AuditSeverity.High, System, "SSH sürüm 1 açık", "admin-ssh-v1", "SSH v1 kırılmış bir protokoldür.", "CLI: config system global > set admin-ssh-v1 disable.");
        if (int.TryParse(g.Get("admin-lockout-threshold"), out var l) && l > 5)
            Add("SYS-13", AuditSeverity.Low, System, "Yönetici kilidi geç devreye giriyor", $"{l} deneme", "Parola denemesi yapan saldırgana fazla hak tanınıyor.", "admin-lockout-threshold değerini 3–5 yapın.");
        if (!g.Is("private-data-encryption", "enable"))
            Add("SYS-14", AuditSeverity.Low, System, "Yedekteki parolalar ortak anahtarla şifreli", "private-data-encryption",
                "Cihaza özel anahtar kullanılmadığından, yedek dosyasını ele geçiren biri içindeki bazı parolaları çözebilir (CVE-2026-25815).",
                "Yedekleri yalnızca güvenli yerde tutun ve kimseyle paylaşmayın. private-data-encryption açılabilir; ancak anahtar kaybolursa yedek geri yüklenemez, bu yüzden önce planlayın.");
        if (_c.Global.Section("system ntp")?.Is("ntpsync", "disable") == true)
            Add("SYS-15", AuditSeverity.Low, System, "Saat eşitleme kapalı", "NTP", "Log saatleri kayar; olay inceleme ve iki aşamalı giriş kodları etkilenir.", "System > Settings altında NTP eşitlemesini açın.");
    }

    private void LogTargets()
    {
        // Loglama ayarları VDOM'lu yedekte genel bölümde veya VDOM içinde olabilir
        var scopes = _c.Vdoms.Select(v => v.Node).Append(_c.Global).ToList();
        string[] sections = ["log syslogd setting", "log syslogd2 setting", "log syslogd3 setting", "log syslogd4 setting", "log fortianalyzer setting", "log fortianalyzer2 setting",
            "log fortianalyzer3 setting", "log fortianalyzer-cloud setting", "log fortiguard setting"];
        if (!scopes.Any(s => sections.Any(x => s.Section(x)?.Is("status", "enable") == true)))
            Add("LOG-01", AuditSeverity.Medium, Logging, "Loglar başka bir yere gönderilmiyor", "Log Settings", "Cihaz yeniden başlarsa veya ele geçirilirse kayıtlar kaybolur; bellekteki loglar kısa sürede silinir.",
                "Log & Report > Log Settings altında syslog'u açıp Xenon Analyzer sunucusunun IP'sini yazın.");
    }

    private void Snmp()
    {
        if (_c.Global.Section("system snmp sysinfo")?.Is("status", "enable") != true) return;
        foreach (var s in _c.Global.Section("system snmp community")?.Edits ?? [])
        {
            if (s.Is("status", "disable")) continue;
            var guess = s.Get("name") == FortiConfig.HiddenPlain;
            var hosts = s.Section("hosts")?.Edits.Any(h => h.List("ip") is { Count: > 0 } ip && !(ip[0] == "0.0.0.0")) == true;
            if (guess || !hosts)
                Add("SYS-16", guess ? AuditSeverity.High : AuditSeverity.Medium, System, guess ? "SNMP varsayılan adla açık" : "SNMP her adrese açık", $"Community {s.Name}",
                    (guess ? "Community adı herkesin bildiği varsayılanlardan biri (public/private). " : "") + (hosts ? "" : "Sorgulayabilecek sunucu sınırlandırılmamış."),
                    "Tahmin edilemeyen bir community adı verin, yalnızca izleme sunucusunun IP'sini ekleyin. Mümkünse SNMPv3 kullanın.");
        }
    }

    private void PlainSecrets()
    {
        var hits = new List<string>();
        void Walk(ConfigNode n, string path)
        {
            foreach (var (k, v) in n.Sets)
                if (k is "password" or "passwd" or "psksecret" or "secret" or "passphrase" && v.Contains(FortiConfig.HiddenPlain)) hits.Add($"{path}: {k}");
            foreach (var c in n.Children) Walk(c, path.Length == 0 ? c.Name : path + " / " + c.Name);
        }
        Walk(_c.Root, "");
        if (hits.Count > 0)
            Add("SYS-17", AuditSeverity.High, System, "Yedekte düz metin parola var", $"{hits.Count} alan", "Şifrelenmemiş parola alanları: " + Names(hits) + ". Değerler Xenon'da saklanmaz.",
                "Bu parolaları değiştirin ve yedek dosyasını paylaşmayın.");
    }

    // ------------------------------------------------------------------ kurallar

    private void Policies(ConfigNode vdom, string scope)
    {
        var m = new PolicyModel(vdom);
        _r.Policies += m.Policies.Count;
        _r.Addresses += m.AddressNames.Count();
        _r.Vips += m.Vips.Count;
        string T(ConfigNode p) => $"{scope}Kural {p.Name}" + (p.Get("name") is { Length: > 0 } n ? $" ({n})" : "");
        static string Route(ConfigNode p) => $"{string.Join("+", p.List("srcintf"))} → {string.Join("+", p.List("dstintf"))}";

        var disabled = m.Policies.Where(p => !PolicyModel.Enabled(p)).ToList();
        _r.DisabledPolicies += disabled.Count;
        if (disabled.Count > 0)
            Add("POL-05", AuditSeverity.Info, Policy, "Kapalı kurallar duruyor", scope + "Kapalı kurallar", $"{disabled.Count} kural kapalı: {Names(disabled.Select(p => p.Name + (p.Get("name") is { } n ? $" ({n})" : "")))}.",
                "Artık gerekmeyenleri yedek aldıktan sonra silin.");

        var active = m.Policies.Where(PolicyModel.Enabled).ToList();
        var schedules = (vdom.Section("firewall schedule onetime")?.Edits ?? []).ToDictionary(e => e.Name, e => e, StringComparer.Ordinal);
        var noLog = new List<string>(); var partialLog = new List<string>();
        foreach (var p in active)
        {
            var accept = PolicyModel.Accepts(p);
            var srcAny = m.IsAny(p.List("srcaddr")) && !p.Is("srcaddr-negate", "enable") && !p.Is("internet-service-src", "enable");
            var dstAny = m.IsAny(p.List("dstaddr")) && !p.Is("dstaddr-negate", "enable") && !p.Is("internet-service", "enable");
            var allSvc = m.IsAllServices(p.List("service")) && !p.Is("service-negate", "enable") && !p.Is("internet-service", "enable");
            var fromWan = IsWan(p.List("srcintf")) || p.List("srcintf").Contains("any");
            var toWan = IsWan(p.List("dstintf"));
            var identity = p.Sets.ContainsKey("groups") || p.Sets.ContainsKey("users") || p.Sets.ContainsKey("fsso-groups");
            var hasProfile = p.Is("utm-status", "enable") && Profiles.Any(k => p.Get(k) is { Length: > 0 });

            if (Expired(p, schedules) is { } exp)
                Add("POL-08", AuditSeverity.Low, Policy, "Süresi dolmuş kural", T(p), $"Kural {exp:dd.MM.yyyy HH:mm} tarihinde sona ermiş, artık çalışmıyor.", "Gerekmiyorsa silin.");

            if (!accept) continue;

            if (fromWan && IsWan(p.List("srcintf")) && !toWan)
            {
                var vips = m.VipsOf(p.List("dstaddr")).ToList();
                var open = new SortedSet<int>();
                var full = false;
                var targets = new List<string>();
                if (vips.Count > 0)
                {
                    foreach (var v in vips)
                    {
                        var ip = string.Join(' ', v.List("mappedip"));
                        if (v.Is("portforward", "enable"))
                        {
                            var ext = v.Get("extport") ?? "?"; var map = v.Get("mappedport") ?? ext;
                            targets.Add($"{v.Name}: {ext} → {ip}:{map}");
                            foreach (var s in Sensitive.Keys.Where(k => InRange(map, k))) open.Add(s);
                        }
                        else
                        {
                            targets.Add($"{v.Name}: tüm portlar → {ip}");
                            if (allSvc) full = true;
                            foreach (var s in m.Matching(p.List("service"), Sensitive.Keys)) open.Add(s);
                        }
                    }
                }
                else
                {
                    if (allSvc) full = true;
                    foreach (var s in m.Matching(p.List("service"), Sensitive.Keys)) open.Add(s);
                }
                var sens = full ? "tüm portlar" : string.Join(", ", open.Select(o => $"{Sensitive[o]} ({o})"));
                var sev = srcAny && !identity ? (full || open.Count > 0 ? AuditSeverity.Critical : AuditSeverity.Medium) : full || open.Count > 0 ? AuditSeverity.Medium : AuditSeverity.Info;
                Add("POL-01", sev, Policy, sev == AuditSeverity.Critical ? "İnternetten iç ağa tehlikeli erişim" : "İnternetten iç ağa açık kural", T(p),
                    $"{Route(p)}. Kaynak: {(srcAny ? "herkes" : Names(p.List("srcaddr"), 6))}. Hedef: {(targets.Count > 0 ? Names(targets, 8) : Names(p.List("dstaddr"), 8))}. Servis: {Names(p.List("service"), 8)}."
                    + (sens.Length > 0 ? $" Riskli açık servis: {sens}." : ""),
                    "Gerekmiyorsa kapatın. Gerekiyorsa kaynağı bilinen IP'lerle sınırlayın, yalnızca gereken portu bırakın ve IPS profili ekleyin. Uzak masaüstü, SSH ve dosya paylaşımını internete açmak yerine VPN kullanın.");
                if (!hasProfile)
                    Add("POL-02", AuditSeverity.Medium, Policy, "Dışarıya açık kuralda saldırı koruması yok", T(p), $"{Route(p)}. Kurala IPS/antivirüs profili bağlı değil.", "Kurala IPS profili ekleyin.");
            }
            else if (toWan && !hasProfile && dstAny)
                Add("POL-03", AuditSeverity.Medium, Policy, "İnternet çıkışında güvenlik profili yok", T(p), $"{Route(p)}. Antivirüs, IPS, web filtre, DNS filtre veya uygulama denetiminden hiçbiri bağlı değil.",
                    "Kurala en az antivirüs, IPS ve web/DNS filtre profili ekleyin. Kesinti olmaması için önce yalnızca izleyen (monitor) profillerle deneyin.");

            if (srcAny && dstAny && allSvc && !identity && !(IsWan(p.List("srcintf")) && !toWan))
                Add("POL-04", toWan ? AuditSeverity.Low : AuditSeverity.Medium, Policy, "Kural her şeye izin veriyor", T(p), $"{Route(p)}. Kaynak, hedef ve servis sınırsız.",
                    toWan ? "Kaynağı yerel ağ nesnesiyle, servisi gereken portlarla (HTTP, HTTPS, DNS, e-posta…) sınırlayın." : "Ağlar arasında yalnızca gereken sunucu ve portlara izin verin; bir bilgisayara bulaşan zararlı diğer ağa bu kuralla yayılabilir.");

            if (p.Is("logtraffic", "disable")) noLog.Add(T(p)[scope.Length..]);
            else if (!p.Is("logtraffic", "all")) partialLog.Add(T(p)[scope.Length..]);
        }
        if (noLog.Count > 0)
            Add("LOG-02", AuditSeverity.Medium, Logging, "Loglaması kapalı kurallar", scope + "Loglama kapalı", $"{noLog.Count} izin kuralının trafiği hiç kaydedilmiyor: {Names(noLog)}.", "Kuralda Log Allowed Traffic seçeneğini açın (All Sessions).");
        if (partialLog.Count > 0)
            Add("LOG-03", AuditSeverity.Low, Logging, "Yalnızca güvenlik olaylarını loglayan kurallar", scope + "Kısmi loglama", $"{partialLog.Count} kuralda sadece profil olayları kaydediliyor: {Names(partialLog)}. Xenon trafik grafiklerinde bu kurallar eksik görünür.", "Trafiği de görmek istiyorsanız Log Allowed Traffic: All Sessions seçin.");

        // Hiç çalışmayan (gölgelenen) kurallar
        for (var j = 1; j < active.Count && j < 5000; j++)
            for (var i = 0; i < j; i++)
            {
                if (!m.Shadows(active[i], active[j])) continue;
                var conflict = PolicyModel.Accepts(active[i]) != PolicyModel.Accepts(active[j]);
                Add(conflict ? "POL-06" : "POL-07", conflict ? AuditSeverity.High : AuditSeverity.Low, Policy, conflict ? "Kural hiç çalışmıyor, sonucu da ters" : "Gereksiz kural: önceki kural aynı trafiği karşılıyor", T(active[j]),
                    $"{T(active[i])} listede daha yukarıda ve aynı trafiğin tamamını karşılıyor" + (conflict ? $", ama {(PolicyModel.Accepts(active[i]) ? "izin veriyor; bu engelleme kuralı etkisiz" : "engelliyor; bu izin kuralı etkisiz")}." : ". Profil veya NAT ayarı farklıysa bu kuraldaki ayarlar uygulanmıyor."),
                    conflict ? "Hangisinin geçerli olması gerektiğine karar verin; bu kuralı yukarı taşıyın veya silin." : "İki kuralı karşılaştırın; alttaki gerekmiyorsa önce kapatıp birkaç gün izleyin, sonra silin.");
                break;
            }

        Unused(vdom, m, scope);
    }

    private static bool InRange(string range, int port)
    {
        var e = range.Split('-');
        return int.TryParse(e[0], out var lo) && int.TryParse(e[^1], out var hi) && lo <= port && port <= hi;
    }

    private DateTime? Expired(ConfigNode p, Dictionary<string, ConfigNode> schedules)
    {
        if (p.Is("policy-expiry", "enable") && DateTime.TryParse(string.Join(' ', p.List("policy-expiry-date")), CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) && d.Year > 2000 && d < _now) return d;
        if (p.Get("schedule") is { } s && schedules.TryGetValue(s, out var n)
            && DateTime.TryParseExact(string.Join(' ', n.List("end")), ["HH:mm yyyy/MM/dd", "H:mm yyyy/MM/dd"], CultureInfo.InvariantCulture, DateTimeStyles.None, out var e) && e.Year > 2000 && e < _now) return e;
        return null;
    }

    private void Unused(ConfigNode vdom, PolicyModel m, string scope)
    {
        var used = new HashSet<string>(StringComparer.Ordinal);
        void Walk(ConfigNode n, bool skipSelf)
        {
            foreach (var (k, v) in n.Sets) if (!skipSelf || k == "member") foreach (var x in v) used.Add(x);
            foreach (var c in n.Children) Walk(c, c.Name is "firewall address" or "firewall addrgrp" || skipSelf);
        }
        Walk(vdom, false);
        if (!ReferenceEquals(vdom, _c.Global)) Walk(_c.Global, false);
        // FortiGate'in hazır getirdiği nesneler sayılmaz
        var idle = m.AddressNames.Concat(m.AddressGroupNames).Where(a => !used.Contains(a) && a is not ("all" or "none" or "FIREWALL_AUTH_PORTAL_ADDRESS" or "FABRIC_DEVICE")
            && !a.StartsWith("SSLVPN_", StringComparison.Ordinal) && !a.StartsWith("EMS_", StringComparison.Ordinal) && !a.Contains('*') && a is not ("gmail.com" or "wildcard.google.com" or "wildcard.dropbox.com" or "login.microsoftonline.com" or "login.microsoft.com" or "login.windows.net" or "G Suite" or "Microsoft Office 365")).ToList();
        if (idle.Count > 0)
            Add("POL-09", AuditSeverity.Info, Policy, "Kullanılmayan adres nesneleri", scope + "Adres nesneleri", $"{idle.Count} nesne hiçbir yerde kullanılmıyor: {Names(idle)}.", "Temizlik için silinebilir; güvenlik riski değildir.");
    }

    // ------------------------------------------------------------------ VPN ve kullanıcılar

    private void VpnChecks(ConfigNode vdom, string scope)
    {
        foreach (var (section, p2) in new[] { ("vpn ipsec phase1-interface", "vpn ipsec phase2-interface"), ("vpn ipsec phase1", "vpn ipsec phase2") })
        {
            var phase2 = vdom.Section(p2)?.Edits.ToList() ?? [];
            foreach (var t in vdom.Section(section)?.Edits ?? [])
            {
                _r.Tunnels++;
                var target = scope + t.Name;
                var mine = phase2.Where(x => x.Is("phase1name", t.Name)).ToList();
                var props = t.List("proposal").Concat(mine.SelectMany(x => x.List("proposal"))).Distinct().ToList();
                var broken = props.Where(x => x.Split('-').Any(y => y is "des" or "3des" or "md5" or "null")).ToList();
                var sha1 = props.Where(x => x.EndsWith("-sha1", StringComparison.Ordinal) && !broken.Contains(x)).ToList();
                if (broken.Count > 0)
                    Add("VPN-01", AuditSeverity.High, Vpn, "VPN kırılabilir şifreleme kullanıyor", target, $"Kabul edilen: {string.Join(", ", broken)}.", "İki uçta da AES256-SHA256 veya AES256-GCM seçin. Değişiklik tüneli kısa süre keser; iki tarafı birlikte değiştirin.");
                else if (sha1.Count > 0)
                    Add("VPN-02", AuditSeverity.Low, Vpn, "VPN'de eski SHA1 kabul ediliyor", target, $"Kabul edilen: {string.Join(", ", sha1)}.", "Karşı uç destekliyorsa listeden SHA1 seçeneklerini çıkarın, SHA256 bırakın.");
                var aggressive = t.Is("mode", "aggressive") && !t.Is("ike-version", "2");
                if (aggressive && t.Get("authmethod") is null or "psk")
                    Add("VPN-03", AuditSeverity.High, Vpn, "VPN paylaşılan anahtarı dışarıdan denenebilir", target, "IKEv1 aggressive mode ile paylaşılan anahtar birlikte kullanılıyor; anahtarın özeti yakalanıp kırılmaya çalışılabilir.", "IKEv2'ye geçin veya main mode kullanın; uzun ve rastgele bir anahtar belirleyin.");
                else if (!t.Is("ike-version", "2"))
                    Add("VPN-04", AuditSeverity.Low, Vpn, "VPN eski IKEv1 kullanıyor", target, "IKEv2 daha güvenli ve kopmalara daha dayanıklıdır.", "Uygun bir bakım saatinde iki ucu birlikte IKEv2'ye geçirin.");
                var dh = t.List("dhgrp").Concat(mine.SelectMany(x => x.List("dhgrp"))).Where(x => x is "1" or "2" or "5").Distinct().ToList();
                if (dh.Count > 0)
                    Add("VPN-05", AuditSeverity.Low, Vpn, "VPN zayıf anahtar grubunu kabul ediyor", target, $"DH grubu: {string.Join(", ", dh)}.", "İki uçta da DH 14 veya üstünü (19, 20, 21) seçin.");
                var noPfs = mine.Where(x => x.Is("pfs", "disable")).Select(x => x.Name).ToList();
                if (noPfs.Count > 0)
                    Add("VPN-06", AuditSeverity.Low, Vpn, "VPN'de PFS kapalı", target, $"Phase 2: {string.Join(", ", noPfs)}. Anahtar ele geçerse eski kayıtlı trafik de çözülebilir.", "İki uçta da Perfect Forward Secrecy açın.");
            }
        }

        var ssl = vdom.Section("vpn ssl settings");
        if (ssl is not null && !ssl.Is("status", "disable") && ssl.List("source-interface").Count > 0)
        {
            var old = ssl.Get("ssl-min-proto-ver") is "tls1-0" or "tls1-1";
            Add("VPN-07", old ? AuditSeverity.High : AuditSeverity.Medium, Vpn, old ? "SSL-VPN eski TLS kabul ediyor" : "SSL-VPN açık", scope + "SSL-VPN",
                $"Dinlenen arayüz: {string.Join(", ", ssl.List("source-interface"))}, port {ssl.Get("port") ?? "443"}. SSL-VPN sık saldırı alan bir servistir ve FortiOS 7.6.3'ten itibaren tünel modu kaldırıldı.",
                "Kullanıcıları IPsec dial-up VPN'e taşıyın; herkes geçtikten sonra SSL-VPN'i kapatın." + (old ? " O zamana kadar en düşük sürümü TLS 1.2 yapın." : ""));
        }
    }

    private void Users(ConfigNode vdom, string scope)
    {
        var members = (vdom.Section("user group")?.Edits ?? []).SelectMany(g => g.List("member")).ToHashSet(StringComparer.Ordinal);
        var weak = (vdom.Section("user local")?.Edits ?? [])
            .Where(u => !u.Is("status", "disable") && u.Get("type") is null or "password" && u.Get("two-factor") is null or "disable" && members.Contains(u.Name) && u.Name != "guest").Select(u => u.Name).ToList();
        if (weak.Count > 0)
            Add("VPN-08", AuditSeverity.Medium, Vpn, "Kullanıcılarda iki aşamalı giriş yok", scope + "Yerel kullanıcılar", $"{weak.Count} kullanıcı yalnızca parolayla giriyor: {Names(weak)}. VPN'e bu hesaplarla dışarıdan girilebilir.",
                "VPN kullanıcılarına FortiToken veya e-posta ile iki aşamalı giriş tanımlayın.");
        foreach (var l in vdom.Section("user ldap")?.Edits ?? [])
            if (l.Get("secure") is null or "disable")
                Add("VPN-09", AuditSeverity.Medium, Vpn, "LDAP bağlantısı şifresiz", scope + l.Name, "Kullanıcı parolaları sunucuya şifresiz gidiyor.", "LDAPS (636) seçin ve sunucu sertifikasının CA'sını FortiGate'e yükleyin.");
    }

    // ------------------------------------------------------------------ puan

    /// <summary>Xenon'un kendi puanı (0–100): kabul edilmemiş bulgulara göre. Resmî bir uyumluluk puanı değildir.</summary>
    public static int Score(IEnumerable<AuditFinding> findings)
    {
        double penalty = 0;
        foreach (var g in findings.GroupBy(f => (f.Check, f.Severity)))
        {
            var w = g.Key.Severity switch { AuditSeverity.Critical => 25, AuditSeverity.High => 12, AuditSeverity.Medium => 4, AuditSeverity.Low => 1, _ => 0 };
            // Aynı türden bulgular azalan ağırlıkla sayılır
            penalty += w * Math.Min(2.0, 1 + (g.Count() - 1) * 0.25);
        }
        // Üstel azalma: çok bulgu varken de her düzeltme puana yansır
        return (int)Math.Round(100 * Math.Exp(-penalty / 70));
    }
}
