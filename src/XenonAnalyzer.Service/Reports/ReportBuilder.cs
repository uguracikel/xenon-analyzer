using System.Globalization;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Intel;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Reports;

// ------------------------------------------------------------------ rapor modeli (biçimden bağımsız)

public sealed record Kpi(string Label, string Value, string? Tone = null);

public sealed class ReportTable
{
    public required string[] Headers { get; init; }
    public List<string[]> Rows { get; } = [];
    /// <summary>Excel'de sayı olarak yazılacak sütunlar ve bunların ham değerleri (biçimlenmiş metin yerine).</summary>
    public HashSet<int> NumericCols { get; init; } = [];
    public List<double?[]> Raw { get; } = [];

    public void Add(string[] cells, params double?[] raw)
    {
        Rows.Add(cells);
        Raw.Add(raw.Length == 0 ? new double?[cells.Length] : raw);
    }
}

public sealed class ReportSection
{
    public required string Title { get; init; }
    public string? Note { get; set; }
    public List<Kpi> Kpis { get; } = [];
    public List<(string Label, double Value, string Display)> Bars { get; } = [];
    public ReportTable? Table { get; set; }
}

public sealed class ReportDocument
{
    public required string Title { get; init; }
    public required string Subtitle { get; init; }
    public required string Lang { get; init; }
    public DateTimeOffset From { get; init; }
    public DateTimeOffset To { get; init; }
    public List<ReportSection> Sections { get; } = [];
    public string Footer { get; init; } = "";
}

public sealed record ReportTemplate(string Id, string NameTr, string NameEn, string DescriptionTr);

/// <summary>Kullanıcının hazır şablon bölümlerinden oluşturduğu özel rapor.</summary>
public sealed class CustomReport
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "";
    public string? Note { get; set; }
    /// <summary>Sırasıyla eklenecek bölümler: "şablon" (tüm bölümleri) veya "şablon:Bölüm başlığı".</summary>
    public List<string> Sections { get; set; } = [];
}

public sealed class CustomReportList
{
    public List<CustomReport> Reports { get; set; } = [];
}

public sealed record ReportRequest(string Template, DateTimeOffset From, DateTimeOffset To, IReadOnlyList<long>? DeviceIds, string Lang);

/// <summary>Hazır rapor şablonlarını veriden üretir.</summary>
public sealed class ReportBuilder
{
    public static readonly ReportTemplate[] Templates =
    [
        new("executive", "Yönetici özeti", "Executive summary", "Tek sayfada güvenlik ve ağ durumu: uyarılar, vakalar, saldırılar, trafik, tehditler."),
        new("security", "Güvenlik olayları", "Security events", "IPS saldırıları, virüsler, başarısız girişler, taramalar; en çok saldıran IP ve ülkeler."),
        new("traffic", "Bant genişliği ve uygulamalar", "Bandwidth and applications", "Toplam trafik, en çok kullanan IP/kullanıcılar, hedefler, uygulamalar, portlar."),
        new("users", "Kullanıcı / bilgisayar etkinliği", "User / computer activity", "Her kullanıcı veya bilgisayarın trafiği, web kategorileri ve kullandığı bulut servisleri."),
        new("web", "Web kullanımı", "Web usage", "Ziyaret edilen siteler ve kategoriler, engellenen siteler."),
        new("vpn", "VPN raporu", "VPN report", "Başarılı/başarısız VPN girişleri, kullanıcılar, tünel olayları."),
        new("threat", "Tehdit istihbaratı ve anomaliler", "Threat intelligence and anomalies", "Zararlı adreslerle iletişim, olağandışı trafik, yeni cihazlar."),
        new("shadow", "Shadow IT ve yapay zekâ", "Shadow IT and AI", "Yapay zekâ, dosya paylaşımı, uzaktan erişim ve VPN/proxy servisleri kullanımı."),
        new("incidents", "Uyarılar, vakalar ve MITRE ATT&CK", "Alerts, incidents and MITRE ATT&CK", "Dönemdeki uyarılar, açılan/kapanan vakalar, MITRE teknikleri."),
        new("health", "Cihaz sağlığı", "Device health", "FortiGate CPU, RAM, disk, oturum ve erişilebilirlik özeti (salt okunur API)."),
    ];

    private readonly LogQuery _logs;
    private readonly TrafficQuery _traffic;
    private readonly SocQuery _soc;
    private readonly AlertStore _alerts;
    private readonly IncidentStore _incidents;
    private readonly AssetStore _assets;
    private readonly DeviceStore _devices;
    private readonly MetricStore _metrics;

    public ReportBuilder(LogQuery logs, TrafficQuery traffic, SocQuery soc, AlertStore alerts, IncidentStore incidents, AssetStore assets, DeviceStore devices, MetricStore metrics)
    {
        _logs = logs;
        _traffic = traffic;
        _soc = soc;
        _alerts = alerts;
        _incidents = incidents;
        _assets = assets;
        _devices = devices;
        _metrics = metrics;
    }

    public const string CustomKey = "report.custom";

    public async Task<List<CustomReport>> GetCustomAsync(CancellationToken ct)
        => (await Noc.JsonSetting.GetAsync<CustomReportList>(_alerts, CustomKey, ct).ConfigureAwait(false)).Reports;

    public async Task SaveCustomAsync(List<CustomReport> list, CancellationToken ct)
    {
        foreach (var c in list)
        {
            if (string.IsNullOrWhiteSpace(c.Name)) throw new ArgumentException("Özel rapor adı gerekli.");
            c.Sections = c.Sections.Where(x => Templates.Any(t => t.Id == x.Split(':', 2)[0])).Distinct().Take(40).ToList();
            if (c.Sections.Count == 0) throw new ArgumentException($"'{c.Name}': en az bir bölüm seçin.");
        }
        await Noc.JsonSetting.SetAsync(_alerts, CustomKey, new CustomReportList { Reports = list }, ct).ConfigureAwait(false);
    }

    /// <summary>Bir şablonun bölüm başlıkları (özel rapor tasarımcısı için; boş aralıkla hızlıca üretilir).</summary>
    public async Task<List<string>> SectionTitlesAsync(string template, string lang, CancellationToken ct)
    {
        var now = DateTimeOffset.UtcNow;
        var doc = await BuildAsync(new ReportRequest(template, now.AddHours(-1), now, null, lang), ct).ConfigureAwait(false);
        return doc.Sections.Select(x => x.Title).ToList();
    }

    public async Task<ReportDocument> BuildAsync(ReportRequest req, CancellationToken ct)
    {
        if (req.Template.StartsWith("custom:", StringComparison.Ordinal))
        {
            var def = (await GetCustomAsync(ct).ConfigureAwait(false)).FirstOrDefault(c => "custom:" + c.Id == req.Template)
                ?? throw new ArgumentException("Özel rapor bulunamadı: " + req.Template);
            ReportDocument? result = null;
            var cache = new Dictionary<string, ReportDocument>();
            foreach (var sec in def.Sections)
            {
                var parts = sec.Split(':', 2);
                if (!cache.TryGetValue(parts[0], out var sub))
                    cache[parts[0]] = sub = await BuildAsync(req with { Template = parts[0] }, ct).ConfigureAwait(false);
                result ??= new ReportDocument { Title = def.Name, Subtitle = sub.Subtitle, Lang = req.Lang, From = req.From, To = req.To, Footer = sub.Footer };
                foreach (var x in sub.Sections.Where(x => parts.Length == 1 || x.Title == parts[1]))
                    if (!result.Sections.Contains(x)) result.Sections.Add(x);
            }
            if (result is null) throw new ArgumentException("Özel raporda bölüm yok.");
            if (!string.IsNullOrWhiteSpace(def.Note)) result.Sections.Insert(0, new ReportSection { Title = req.Lang == "en" ? "Note" : "Not", Note = def.Note });
            return result;
        }
        var tpl = Templates.FirstOrDefault(t => t.Id == req.Template) ?? throw new ArgumentException("Bilinmeyen rapor şablonu: " + req.Template);
        var en = req.Lang == "en";
        string T(string tr, string e) => en ? e : tr;
        var all = await _devices.ListAsync(ct).ConfigureAwait(false);
        var devs = req.DeviceIds is { Count: > 0 } ids ? all.Where(d => ids.Contains(d.Id)).ToList() : all;
        var devFilter = req.DeviceIds is { Count: > 0 }
            ? string.Join(",", devs.SelectMany(d => new[] { d.EffectiveSyslogSource, d.Hostname }).Where(x => !string.IsNullOrWhiteSpace(x)).Distinct())
            : null;
        var tz = TimeZoneInfo.FindSystemTimeZoneById("Europe/Istanbul");
        string D(DateTimeOffset t) => TimeZoneInfo.ConvertTime(t, tz).ToString("dd.MM.yyyy HH:mm", CultureInfo.InvariantCulture);
        var deviceText = devs.Count == 0 ? T("tüm loglar", "all logs") : string.Join(", ", devs.Select(d => d.Name));

        var doc = new ReportDocument
        {
            Title = en ? tpl.NameEn : tpl.NameTr,
            Subtitle = $"{D(req.From)} – {D(req.To)} · {T("Cihazlar", "Devices")}: {deviceText}",
            Lang = req.Lang, From = req.From, To = req.To,
            Footer = $"Xenon Analyzer · {T("Oluşturulma", "Generated")}: {D(DateTimeOffset.UtcNow)} · {T("Veriler FortiGate syslog ve salt okunur REST API kaynaklıdır; kaynakta olmayan değerler gösterilmez.", "Data from FortiGate syslog and read-only REST API; values not provided by the source are not shown.")}",
        };

        switch (tpl.Id)
        {
            case "executive": await ExecutiveAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "security": await SecurityAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "traffic": await TrafficAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "users": await UsersAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "web": await WebAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "vpn": await VpnAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "threat": await ThreatAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "shadow": await ShadowAsync(doc, req, devFilter, en, ct).ConfigureAwait(false); break;
            case "incidents": await IncidentsAsync(doc, req, en, ct).ConfigureAwait(false); break;
            case "health": await HealthAsync(doc, req, devs, en, ct).ConfigureAwait(false); break;
        }
        return doc;
    }

    // ------------------------------------------------------------------ yardımcılar

    private static readonly CultureInfo Tr = CultureInfo.GetCultureInfo("tr-TR");
    private static string N(long v) => v.ToString("N0", Tr);
    public static string Bytes(long b) => b >= 1L << 40 ? string.Format(Tr, "{0:N2} TB", b / (double)(1L << 40)) : b >= 1L << 30 ? string.Format(Tr, "{0:N2} GB", b / (double)(1L << 30))
        : b >= 1L << 20 ? string.Format(Tr, "{0:N1} MB", b / (double)(1L << 20)) : b >= 1024 ? string.Format(Tr, "{0:N0} KB", b / 1024d) : $"{b} B";

    private LogFilter F(ReportRequest r, string? dev) => new() { From = r.From, To = r.To, Device = dev };

    private static ReportSection TopSection(string title, string keyHeader, IReadOnlyList<TopItem> items, string countHeader, string? extraHeader = null, int bars = 10)
    {
        var s = new ReportSection { Title = title };
        var headers = extraHeader is null ? new[] { keyHeader, countHeader } : new[] { keyHeader, extraHeader, countHeader };
        s.Table = new ReportTable { Headers = headers, NumericCols = [headers.Length - 1] };
        foreach (var i in items)
        {
            if (extraHeader is null) s.Table.Add([i.Key, N(i.Count)], null, i.Count);
            else s.Table.Add([i.Key, i.Extra ?? "—", N(i.Count)], null, null, i.Count);
        }
        foreach (var i in items.Take(bars)) s.Bars.Add((i.Key, i.Count, N(i.Count)));
        if (items.Count == 0) s.Note = "—";
        return s;
    }

    private static ReportSection TrafficTopSection(string title, string keyHeader, IReadOnlyList<TrafficTop> items, bool en, string? extraHeader = null)
    {
        var s = new ReportSection { Title = title };
        var h = new List<string> { keyHeader };
        if (extraHeader is not null) h.Add(extraHeader);
        h.AddRange(en ? ["Download", "Upload", "Total", "Sessions"] : ["İndirilen", "Yüklenen", "Toplam", "Oturum"]);
        var off = extraHeader is null ? 1 : 2;
        s.Table = new ReportTable { Headers = h.ToArray(), NumericCols = [off, off + 1, off + 2, off + 3] };
        foreach (var t in items)
        {
            var cells = new List<string> { t.Key };
            if (extraHeader is not null) cells.Add(t.Extra ?? "—");
            cells.AddRange([Bytes(t.Received), Bytes(t.Sent), Bytes(t.Total), N(t.Sessions)]);
            var raw = new double?[cells.Count];
            raw[off] = t.Received; raw[off + 1] = t.Sent; raw[off + 2] = t.Total; raw[off + 3] = t.Sessions;
            s.Table.Add(cells.ToArray(), raw);
        }
        foreach (var t in items.Take(10)) s.Bars.Add((t.Key, t.Total, Bytes(t.Total)));
        return s;
    }

    // ------------------------------------------------------------------ şablonlar

    private async Task ExecutiveAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var d = await _logs.GetDashboardAsync(r.From, r.To, ct, dev).ConfigureAwait(false);
        var tr = await _traffic.GetAsync(r.From, r.To, dev, ct).ConfigureAwait(false);
        var ioc = await _soc.IocAsync(r.From, r.To, dev, ct).ConfigureAwait(false);
        var (alerts, _) = await _alerts.ListAsync(5000, new AlertStore.AlertFilter { From = r.From }, ct).ConfigureAwait(false);
        alerts = alerts.Where(a => a.Ts <= r.To).ToList();
        var inc = await _incidents.ListAsync(null, null, 1000, ct).ConfigureAwait(false);
        var opened = inc.Count(i => i.Created >= r.From && i.Created <= r.To);
        var active = inc.Count(i => i.Status is IncidentStatus.Open or IncidentStatus.Investigating);
        var (_, new7, _) = await _assets.CountsAsync(ct).ConfigureAwait(false);

        var s = new ReportSection { Title = T("Genel durum", "Overview") };
        var crit = alerts.Count(a => a.Level == AlertLevel.Critical);
        s.Kpis.Add(new(T("Kritik uyarı", "Critical alerts"), N(crit), crit > 0 ? "danger" : "ok"));
        s.Kpis.Add(new(T("Toplam uyarı", "Total alerts"), N(alerts.Count)));
        s.Kpis.Add(new(T("Açılan vaka", "Incidents opened"), N(opened)));
        s.Kpis.Add(new(T("Açık vaka (şu an)", "Active incidents (now)"), N(active), active > 0 ? "warn" : "ok"));
        s.Kpis.Add(new(T("IPS saldırısı", "IPS attacks"), N(d.IpsAttacks), d.IpsAttacks > 0 ? "warn" : null));
        s.Kpis.Add(new(T("Virüs", "Viruses"), N(d.Viruses), d.Viruses > 0 ? "danger" : null));
        s.Kpis.Add(new(T("Zararlı adresle iletişim", "Contacts with malicious hosts"), N(ioc.Hits), ioc.Hits > 0 ? "danger" : "ok"));
        s.Kpis.Add(new(T("Başarısız yönetici / VPN girişi", "Failed admin / VPN logins"), $"{N(d.AdminLoginFailed)} / {N(d.VpnLoginFailed)}"));
        s.Kpis.Add(new(T("Toplam trafik", "Total traffic"), Bytes(tr.Sent + tr.Received)));
        s.Kpis.Add(new(T("Yeni cihaz (7 gün)", "New devices (7 days)"), N(new7)));
        doc.Sections.Add(s);

        var top = new ReportSection { Title = T("En önemli uyarılar", "Top alerts") };
        top.Table = new ReportTable { Headers = en ? ["Alert", "Level", "Count", "Last"] : ["Uyarı", "Seviye", "Adet", "Son"], NumericCols = [2] };
        foreach (var g in alerts.GroupBy(a => (a.RuleName, a.Level)).OrderByDescending(g => g.Key.Level).ThenByDescending(g => g.Count()).Take(15))
            top.Table.Add([g.Key.RuleName, Level(g.Key.Level, en), N(g.Count()), g.Max(a => a.Ts).ToOffset(TimeSpan.FromHours(3)).ToString("dd.MM HH:mm")], null, null, g.Count(), null);
        if (alerts.Count == 0) top.Note = T("Bu dönemde uyarı yok.", "No alerts in this period.");
        doc.Sections.Add(top);

        doc.Sections.Add(TopSection(T("En çok saldıran IP'ler", "Top attacking IPs"), "IP", d.TopAttackers, T("Olay", "Events"), T("Ülke", "Country")));
        doc.Sections.Add(TrafficTopSection(T("En çok trafik yapan kullanıcı / bilgisayarlar", "Top users / computers by traffic"), T("Kullanıcı / bilgisayar", "User / computer"), tr.TopUsers.Take(10).ToList(), en));
    }

    private async Task SecurityAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var d = await _logs.GetDashboardAsync(r.From, r.To, ct, dev).ConfigureAwait(false);
        var s = new ReportSection { Title = T("Özet", "Summary") };
        s.Kpis.Add(new(T("IPS saldırısı", "IPS attacks"), N(d.IpsAttacks), d.IpsAttacks > 0 ? "warn" : null));
        s.Kpis.Add(new(T("Virüs", "Viruses"), N(d.Viruses), d.Viruses > 0 ? "danger" : null));
        s.Kpis.Add(new(T("Başarısız yönetici girişi", "Failed admin logins"), N(d.AdminLoginFailed)));
        s.Kpis.Add(new(T("Başarısız VPN girişi", "Failed VPN logins"), N(d.VpnLoginFailed)));
        s.Kpis.Add(new(T("Engellenen bağlantı (tarama)", "Blocked connections (scans)"), N(d.LocalDenied)));
        s.Kpis.Add(new(T("Engellenen site", "Blocked sites"), N(d.WebBlocked)));
        s.Kpis.Add(new(T("Yapılandırma değişikliği", "Config changes"), N(d.ConfigChanged)));
        s.Kpis.Add(new(T("Toplam log", "Total logs"), N(d.TotalLogs)));
        doc.Sections.Add(s);
        doc.Sections.Add(TopSection(T("En çok saldıran IP'ler", "Top attacking IPs"), "IP", d.TopAttackers, T("Olay", "Events"), T("Ülke", "Country")));
        doc.Sections.Add(TopSection(T("Saldırı kaynağı ülkeler", "Attack source countries"), T("Ülke", "Country"), d.TopCountries, T("Olay", "Events")));
        doc.Sections.Add(TopSection(T("En sık IPS imzaları", "Top IPS signatures"), T("Saldırı", "Attack"), d.TopAttacks, T("Olay", "Events"), T("Önem", "Severity")));
        doc.Sections.Add(TopSection(T("En çok taranan portlar", "Most scanned ports"), "Port", d.TopScannedPorts, T("Olay", "Events")));
        var viruses = await _logs.GetTopAsync("virus", new LogFilter { From = r.From, To = r.To, Device = dev, EventKinds = [SecurityEventKind.VirusDetected] }, 20, ct).ConfigureAwait(false);
        doc.Sections.Add(TopSection(T("Tespit edilen virüsler", "Detected viruses"), T("Virüs", "Virus"), viruses, T("Olay", "Events")));
        var logins = await _logs.GetTopAsync("srcip", new LogFilter { From = r.From, To = r.To, Device = dev, EventKinds = [SecurityEventKind.AdminLoginFailed] }, 20, ct).ConfigureAwait(false);
        doc.Sections.Add(TopSection(T("Yönetim paneline giriş deneyen IP'ler", "IPs trying admin login"), "IP", logins, T("Deneme", "Attempts")));
    }

    private async Task TrafficAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var t = await _traffic.GetAsync(r.From, r.To, dev, ct).ConfigureAwait(false);
        var s = new ReportSection { Title = T("Özet", "Summary") };
        s.Kpis.Add(new(T("Toplam trafik", "Total traffic"), Bytes(t.Sent + t.Received)));
        s.Kpis.Add(new(T("İndirilen", "Downloaded"), Bytes(t.Received)));
        s.Kpis.Add(new(T("Yüklenen", "Uploaded"), Bytes(t.Sent)));
        s.Kpis.Add(new(T("Oturum", "Sessions"), N(t.Sessions)));
        doc.Sections.Add(s);
        doc.Sections.Add(TrafficTopSection(T("En çok trafik yapan IP'ler", "Top IPs"), T("Kaynak IP", "Source IP"), t.TopSources, en, T("Kullanıcı / PC", "User / PC")));
        doc.Sections.Add(TrafficTopSection(T("Kullanıcı / bilgisayar", "Users / computers"), T("Kullanıcı / bilgisayar", "User / computer"), t.TopUsers, en, T("Tür", "Type")));
        doc.Sections.Add(TrafficTopSection(T("En çok gidilen hedefler", "Top destinations"), T("Hedef", "Destination"), t.TopDestinations, en, T("Ülke", "Country")));
        doc.Sections.Add(TrafficTopSection(T("Uygulamalar", "Applications"), T("Uygulama", "Application"), t.TopApps, en, T("Kategori", "Category")));
        doc.Sections.Add(TrafficTopSection(T("Port / servis", "Ports / services"), "Port", t.TopPorts, en, T("Servis", "Service")));
        doc.Sections.Add(TrafficTopSection(T("Arayüz yönleri", "Interface directions"), T("Kaynak → hedef", "Source → destination"), t.TopInterfaces, en));
    }

    private async Task UsersAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var t = await _traffic.GetAsync(r.From, r.To, dev, ct).ConfigureAwait(false);
        doc.Sections.Add(TrafficTopSection(T("Kullanıcı / bilgisayar trafiği", "User / computer traffic"), T("Kullanıcı / bilgisayar", "User / computer"), t.TopUsers, en, T("Tür", "Type")));
        var sh = await _soc.ShadowAsync(r.From, r.To, dev, null, ct).ConfigureAwait(false);
        var s = new ReportSection { Title = T("Kullandıkları bulut / yapay zekâ servisleri", "Cloud / AI services used") };
        s.Table = new ReportTable { Headers = en ? ["User / computer", "Category", "Services", "Upload", "Download", "Sessions"] : ["Kullanıcı / bilgisayar", "Kategori", "Servisler", "Yüklenen", "İndirilen", "Oturum"], NumericCols = [3, 4, 5] };
        foreach (var u in sh.Users.Take(60))
            s.Table.Add([u.Who, Cat(u.Category, en), u.Services, Bytes(u.Sent), Bytes(u.Rcvd), N(u.Sessions)], null, null, null, u.Sent, u.Rcvd, u.Sessions);
        if (sh.Users.Count == 0) s.Note = T("Tanınan bulut servisi kullanımı yok.", "No known cloud service usage.");
        doc.Sections.Add(s);
        var cats = await _logs.GetTopAsync("who", new LogFilter { From = r.From, To = r.To, Device = dev, Categories = [LogCategory.WebFilter], Action = "blocked" }, 30, ct).ConfigureAwait(false);
        doc.Sections.Add(TopSection(T("En çok engellenen site isteği olanlar", "Most blocked web requests"), T("Kullanıcı / bilgisayar", "User / computer"), cats, T("Engellenen", "Blocked")));
    }

    private async Task WebAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var f = new LogFilter { From = r.From, To = r.To, Device = dev, Categories = [LogCategory.WebFilter] };
        doc.Sections.Add(TopSection(T("En çok ziyaret edilen siteler", "Most visited sites"), T("Site", "Site"), await _logs.GetTopAsync("hostname", f, 30, ct).ConfigureAwait(false), T("İstek", "Requests")));
        doc.Sections.Add(TopSection(T("Kategoriler", "Categories"), T("Kategori", "Category"), await _logs.GetTopAsync("catdesc", f, 30, ct).ConfigureAwait(false), T("İstek", "Requests")));
        var blocked = new LogFilter { From = r.From, To = r.To, Device = dev, Categories = [LogCategory.WebFilter], Action = "blocked" };
        doc.Sections.Add(TopSection(T("Engellenen siteler", "Blocked sites"), T("Site", "Site"), await _logs.GetTopAsync("hostname", blocked, 30, ct).ConfigureAwait(false), T("Engellenen", "Blocked")));
        doc.Sections.Add(TopSection(T("Engellenen kategoriler", "Blocked categories"), T("Kategori", "Category"), await _logs.GetTopAsync("catdesc", blocked, 20, ct).ConfigureAwait(false), T("Engellenen", "Blocked")));
        doc.Sections.Add(TopSection(T("En çok web isteği yapanlar", "Top web users"), T("Kullanıcı / bilgisayar", "User / computer"), await _logs.GetTopAsync("who", f, 30, ct).ConfigureAwait(false), T("İstek", "Requests")));
    }

    private async Task VpnAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        LogFilter K(params SecurityEventKind[] k) => new() { From = r.From, To = r.To, Device = dev, EventKinds = k };
        var ok = await _logs.GetTopAsync("user", K(SecurityEventKind.VpnLoginSucceeded, SecurityEventKind.VpnTunnelUp), 50, ct).ConfigureAwait(false);
        var fail = await _logs.GetTopAsync("user", K(SecurityEventKind.VpnLoginFailed), 50, ct).ConfigureAwait(false);
        var failIp = await _logs.GetTopAsync("srcip", K(SecurityEventKind.VpnLoginFailed), 30, ct).ConfigureAwait(false);
        var downs = await _logs.GetTopAsync("tunnelid", K(SecurityEventKind.VpnTunnelDown), 30, ct).ConfigureAwait(false);
        var s = new ReportSection { Title = T("Özet", "Summary") };
        s.Kpis.Add(new(T("Başarılı VPN bağlantısı", "Successful VPN connections"), N(ok.Sum(x => x.Count))));
        s.Kpis.Add(new(T("Başarısız VPN girişi", "Failed VPN logins"), N(fail.Sum(x => x.Count)), fail.Count > 0 ? "warn" : null));
        s.Kpis.Add(new(T("Bağlanan kullanıcı", "Connected users"), N(ok.Count)));
        s.Kpis.Add(new(T("Tünel kapanma olayı", "Tunnel down events"), N(downs.Sum(x => x.Count))));
        doc.Sections.Add(s);
        doc.Sections.Add(TopSection(T("Bağlanan kullanıcılar", "Connected users"), T("Kullanıcı", "User"), ok, T("Bağlantı", "Connections")));
        doc.Sections.Add(TopSection(T("Başarısız giriş yapılan kullanıcı adları", "Usernames with failed logins"), T("Kullanıcı", "User"), fail, T("Deneme", "Attempts")));
        doc.Sections.Add(TopSection(T("Başarısız giriş yapan IP'ler", "IPs with failed logins"), "IP", failIp, T("Deneme", "Attempts"), T("Ülke", "Country")));
    }

    private async Task ThreatAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var ioc = await _soc.IocAsync(r.From, r.To, dev, ct).ConfigureAwait(false);
        var s = new ReportSection { Title = T("Tehdit istihbaratı", "Threat intelligence") };
        s.Kpis.Add(new(T("Eşleşen bağlantı", "Matched connections"), N(ioc.Hits), ioc.Hits > 0 ? "danger" : "ok"));
        s.Kpis.Add(new(T("Etkilenen iç cihaz", "Affected internal hosts"), N(ioc.Hosts), ioc.Hosts > 0 ? "danger" : "ok"));
        s.Kpis.Add(new(T("Farklı zararlı adres", "Distinct malicious indicators"), N(ioc.Indicators)));
        if (ioc.Hits == 0) s.Note = T("Bu dönemde tehdit listelerindeki bir adresle iletişim görülmedi.", "No communication with listed malicious addresses in this period.");
        doc.Sections.Add(s);
        doc.Sections.Add(TopSection(T("Zararlı adresler", "Malicious indicators"), T("Liste: adres", "Feed: indicator"), ioc.TopIndicators.Select(x => new TopItem(x.Key, x.Count, x.Extra)).ToList(), T("Bağlantı", "Connections"), T("Cihaz", "Hosts")));
        doc.Sections.Add(TopSection(T("İletişim kuran iç cihazlar", "Internal hosts involved"), "IP", ioc.TopHosts.Select(x => new TopItem(x.Key, x.Count, x.Extra)).ToList(), T("Bağlantı", "Connections"), T("Kullanıcı / PC", "User / PC")));

        var (alerts, _) = await _alerts.ListAsync(2000, new AlertStore.AlertFilter { From = r.From }, ct).ConfigureAwait(false);
        var anomalies = alerts.Where(a => a.Ts <= r.To && (a.RuleId.StartsWith("anomaly-", StringComparison.Ordinal) || a.RuleId is "shadow-ai-upload" or "new-asset")).ToList();
        var an = new ReportSection { Title = T("Anomaliler ve yeni cihazlar", "Anomalies and new devices") };
        an.Table = new ReportTable { Headers = en ? ["Time", "Alert", "Details"] : ["Zaman", "Uyarı", "Ayrıntı"] };
        foreach (var a in anomalies.Take(100)) an.Table.Add([a.Ts.ToOffset(TimeSpan.FromHours(3)).ToString("dd.MM HH:mm"), a.RuleName, a.Message]);
        if (anomalies.Count == 0) an.Note = T("Bu dönemde anomali uyarısı yok.", "No anomaly alerts in this period.");
        doc.Sections.Add(an);
    }

    private async Task ShadowAsync(ReportDocument doc, ReportRequest r, string? dev, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var sh = await _soc.ShadowAsync(r.From, r.To, dev, null, ct).ConfigureAwait(false);
        var s = new ReportSection { Title = T("Kategoriler", "Categories") };
        s.Table = new ReportTable { Headers = en ? ["Category", "Services", "Users", "Upload", "Download", "Sessions"] : ["Kategori", "Servis", "Kullanıcı", "Yüklenen", "İndirilen", "Oturum"], NumericCols = [1, 2, 3, 4, 5] };
        foreach (var c in sh.Categories)
        {
            s.Table.Add([Cat(c.Category, en), N(c.Services), N(c.Users), Bytes(c.Sent), Bytes(c.Rcvd), N(c.Sessions)], null, c.Services, c.Users, c.Sent, c.Rcvd, c.Sessions);
            s.Bars.Add((Cat(c.Category, en), c.Sent + c.Rcvd, Bytes(c.Sent + c.Rcvd)));
        }
        if (sh.Categories.Count == 0) s.Note = T("Tanınan servis kullanımı yok.", "No known service usage.");
        doc.Sections.Add(s);
        var sv = new ReportSection { Title = T("Servisler", "Services") };
        sv.Table = new ReportTable { Headers = en ? ["Service", "Category", "Users", "Upload", "Download", "Sessions"] : ["Servis", "Kategori", "Kullanıcı", "Yüklenen", "İndirilen", "Oturum"], NumericCols = [2, 3, 4, 5] };
        foreach (var x in sh.Services) sv.Table.Add([x.Service, Cat(x.Category, en), N(x.Users), Bytes(x.Sent), Bytes(x.Rcvd), N(x.Sessions)], null, null, x.Users, x.Sent, x.Rcvd, x.Sessions);
        doc.Sections.Add(sv);
        var ai = new ReportSection { Title = T("Yapay zekâ servislerine en çok veri yükleyenler", "Top uploaders to AI services") };
        ai.Table = new ReportTable { Headers = en ? ["User / computer", "Services", "Upload", "Download"] : ["Kullanıcı / bilgisayar", "Servisler", "Yüklenen", "İndirilen"], NumericCols = [2, 3] };
        foreach (var u in sh.Users.Where(u => u.Category == "ai").OrderByDescending(u => u.Sent).Take(30)) ai.Table.Add([u.Who, u.Services, Bytes(u.Sent), Bytes(u.Rcvd)], null, null, u.Sent, u.Rcvd);
        doc.Sections.Add(ai);
    }

    private async Task IncidentsAsync(ReportDocument doc, ReportRequest r, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var (alerts, _) = await _alerts.ListAsync(5000, new AlertStore.AlertFilter { From = r.From }, ct).ConfigureAwait(false);
        alerts = alerts.Where(a => a.Ts <= r.To).ToList();
        var inc = (await _incidents.ListAsync(null, null, 1000, ct).ConfigureAwait(false)).Where(i => i.Created <= r.To && (i.Closed is null || i.Closed >= r.From)).ToList();
        var s = new ReportSection { Title = T("Özet", "Summary") };
        s.Kpis.Add(new(T("Uyarı", "Alerts"), N(alerts.Count)));
        s.Kpis.Add(new(T("Kritik", "Critical"), N(alerts.Count(a => a.Level == AlertLevel.Critical)), "danger"));
        s.Kpis.Add(new(T("Açılan vaka", "Incidents opened"), N(inc.Count(i => i.Created >= r.From))));
        s.Kpis.Add(new(T("Çözülen vaka", "Incidents resolved"), N(inc.Count(i => i.Closed is { } c && c >= r.From && c <= r.To))));
        doc.Sections.Add(s);
        var it = new ReportSection { Title = T("Vakalar", "Incidents") };
        it.Table = new ReportTable { Headers = en ? ["#", "Title", "Severity", "Status", "Assignee", "Opened", "Alerts"] : ["#", "Başlık", "Önem", "Durum", "Atanan", "Açılış", "Uyarı"], NumericCols = [6] };
        foreach (var i in inc) it.Table.Add([i.Id.ToString(CultureInfo.InvariantCulture), i.Title, Level(i.Severity, en), IncidentStore.StatusLabel(i.Status), i.Assignee ?? "—",
            i.Created.ToOffset(TimeSpan.FromHours(3)).ToString("dd.MM HH:mm"), N(i.AlertCount)], null, null, null, null, null, null, i.AlertCount);
        if (inc.Count == 0) it.Note = T("Bu dönemde vaka yok.", "No incidents in this period.");
        doc.Sections.Add(it);
        var mitre = new Dictionary<string, int>();
        foreach (var a in alerts) foreach (var t in Mitre.Split(a.Mitre)) mitre[t] = mitre.GetValueOrDefault(t) + 1;
        var ms = new ReportSection { Title = "MITRE ATT&CK" };
        ms.Table = new ReportTable { Headers = en ? ["Technique", "Name", "Tactic", "Alerts"] : ["Teknik", "Ad", "Taktik", "Uyarı"], NumericCols = [3] };
        foreach (var (id, c) in mitre.OrderByDescending(x => x.Value))
        {
            var tech = Mitre.Get(id);
            var tac = tech is null ? null : Mitre.Tactics.FirstOrDefault(x => x.Id == tech.Tactic);
            ms.Table.Add([id, tech is null ? "?" : en ? tech.Name : tech.NameTr, tac is null ? "?" : en ? tac.Name : tac.NameTr, N(c)], null, null, null, c);
            ms.Bars.Add(($"{id} {(tech is null ? "" : en ? tech.Name : tech.NameTr)}", c, N(c)));
        }
        if (mitre.Count == 0) ms.Note = T("Bu dönemde MITRE eşlemeli uyarı yok.", "No MITRE-mapped alerts.");
        doc.Sections.Add(ms);
        var al = new ReportSection { Title = T("Uyarı türleri", "Alert types") };
        al.Table = new ReportTable { Headers = en ? ["Alert", "Level", "Count"] : ["Uyarı", "Seviye", "Adet"], NumericCols = [2] };
        foreach (var g in alerts.GroupBy(a => (a.RuleName, a.Level)).OrderByDescending(g => g.Count()))
            al.Table.Add([g.Key.RuleName, Level(g.Key.Level, en), N(g.Count())], null, null, g.Count());
        doc.Sections.Add(al);
    }

    private async Task HealthAsync(ReportDocument doc, ReportRequest r, List<Device> devs, bool en, CancellationToken ct)
    {
        string T(string tr, string e) => en ? e : tr;
        var s = new ReportSection { Title = T("FortiGate cihazları", "FortiGate devices") };
        s.Table = new ReportTable
        {
            Headers = en ? ["Device", "Model / version", "CPU avg", "CPU max", "RAM avg", "RAM max", "Disk max", "Sessions max", "Availability"]
                         : ["Cihaz", "Model / sürüm", "CPU ort.", "CPU en yüksek", "RAM ort.", "RAM en yüksek", "Disk en yüksek", "Oturum en yüksek", "Erişilebilirlik"],
            NumericCols = [2, 3, 4, 5, 6, 7, 8],
        };
        static string P(double? v) => v is null ? "—" : string.Format(Tr, "%{0:N1}", v);
        foreach (var d in devs)
        {
            var cpu = await _metrics.StatsAsync(d.Id, "cpu", r.From, r.To, ct).ConfigureAwait(false);
            var mem = await _metrics.StatsAsync(d.Id, "mem", r.From, r.To, ct).ConfigureAwait(false);
            var disk = await _metrics.StatsAsync(d.Id, "disk", r.From, r.To, ct).ConfigureAwait(false);
            var ses = await _metrics.StatsAsync(d.Id, "sessions", r.From, r.To, ct).ConfigureAwait(false);
            var down = await _metrics.StatsAsync(d.Id, "reachable", r.From, r.To, ct).ConfigureAwait(false);
            var total = cpu.Count + down.Count;
            double? avail = total == 0 ? null : 100.0 * cpu.Count / total;
            s.Table.Add([d.Name, $"{d.Model ?? "—"} {d.Version ?? ""}".Trim(), P(cpu.Avg), P(cpu.Max), P(mem.Avg), P(mem.Max), P(disk.Max), ses.Max is null ? "—" : N((long)ses.Max.Value), P(avail)],
                null, null, cpu.Avg, cpu.Max, mem.Avg, mem.Max, disk.Max, ses.Max, avail);
        }
        if (devs.Count == 0) s.Note = T("Kayıtlı FortiGate yok.", "No FortiGate registered.");
        else s.Note = T("Erişilebilirlik: başarılı API yoklamalarının oranı. Kaynakta olmayan değerler '—'.", "Availability: share of successful API polls. Missing values shown as '—'.");
        doc.Sections.Add(s);
    }

    private static string Level(AlertLevel l, bool en) => l switch
    {
        AlertLevel.Critical => en ? "Critical" : "Kritik",
        AlertLevel.Warning => en ? "Warning" : "Uyarı",
        _ => en ? "Info" : "Bilgi",
    };

    private static string Cat(string c, bool en) => en
        ? c switch { "ai" => "AI", "storage" => "File sharing / storage", "remote" => "Remote access", "proxy" => "VPN / proxy", "mail" => "Personal e-mail", "social" => "Social media", _ => c }
        : ServiceCatalog.CategoryLabels.TryGetValue(c, out var l) ? l : c;
}
