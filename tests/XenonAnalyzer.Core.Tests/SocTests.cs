using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Intel;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class CorrelationTests
{
    private DateTimeOffset _now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    private static LogEntry Login(bool ok, string ip = "203.0.113.9") => new()
    {
        Category = LogCategory.EventSystem, Type = "event", Subtype = "system", Action = "login", Status = ok ? "success" : "failed",
        SrcIp = ip, User = "admin", LogDesc = ok ? "Admin login successful" : "Admin login failed",
    };

    private (AlertEngine, List<Alert>) Engine()
    {
        var rules = AlertEngine.DefaultRules();
        foreach (var r in rules.Where(r => r.Id != "corr-admin-brute-success")) r.Enabled = false;
        var e = new AlertEngine(rules, () => _now);
        var fired = new List<Alert>();
        e.AlertRaised += fired.Add;
        return (e, fired);
    }

    [Fact]
    public void Five_failures_then_success_fires_once()
    {
        Assert.Equal(SecurityEventKind.AdminLoginFailed, SecurityEventClassifier.Classify(Login(false)));
        Assert.Equal(SecurityEventKind.AdminLoginSucceeded, SecurityEventClassifier.Classify(Login(true)));
        var (e, fired) = Engine();
        e.OnBatch(Enumerable.Range(0, 5).Select(_ => Login(false)).ToList());
        Assert.Empty(fired);
        _now = _now.AddMinutes(3);
        e.OnBatch([Login(true)]);
        var a = Assert.Single(fired);
        Assert.Equal("corr-admin-brute-success", a.RuleId);
        Assert.Equal("203.0.113.9", a.Key);
        Assert.Contains("5 × başarısız yönetici girişi → 1 × başarılı yönetici girişi", a.Message);
        Assert.Equal(AlertLevel.Critical, a.Level);
    }

    [Fact]
    public void Success_alone_or_too_few_failures_or_other_ip_does_not_fire()
    {
        var (e, fired) = Engine();
        e.OnBatch([Login(true)]);
        e.OnBatch(Enumerable.Range(0, 4).Select(_ => Login(false)).ToList());
        e.OnBatch([Login(true)]);
        e.OnBatch(Enumerable.Range(0, 5).Select(_ => Login(false, "198.51.100.1")).ToList());
        e.OnBatch([Login(true, "198.51.100.2")]);
        Assert.Empty(fired);
    }

    [Fact]
    public void Window_expiry_resets_sequence()
    {
        var (e, fired) = Engine();
        e.OnBatch(Enumerable.Range(0, 5).Select(_ => Login(false)).ToList());
        _now = _now.AddMinutes(31);
        e.OnBatch([Login(true)]);
        Assert.Empty(fired);
    }
}

public class ThreatIntelTests
{
    [Fact]
    public void Feed_formats_parse()
    {
        var ips = FeedParser.Parse("F", FeedFormat.IpList, "# yorum\n1.2.3.4\n5.6.7.0/24 ; not\n\nbozuk\n10.0.0.0/8\n");
        Assert.Equal(1, ips.Ips.Count);
        Assert.Equal(2, ips.Ranges.Count);
        var hosts = FeedParser.Parse("U", FeedFormat.HostsFile, "# hosts\n127.0.0.1 localhost\n0.0.0.0 kotu.example\n127.0.0.1\tzararli.test\n");
        Assert.Equal(["kotu.example", "zararli.test"], hosts.Domains.OrderBy(x => x));
        var sh = FeedParser.Parse("S", FeedFormat.SpamhausJson, "{\"cidr\":\"192.0.2.0/24\",\"sblid\":\"SBL1\"}\n{\"type\":\"metadata\"}\n");
        Assert.Single(sh.Ranges);
        var urls = FeedParser.Parse("P", FeedFormat.UrlList, "https://login.phish.example/a/b?x=1\nhttp://198.51.100.7/x\n");
        Assert.Contains("login.phish.example", urls.Domains);
        Assert.Single(urls.Ips);
    }

    [Fact]
    public void Snapshot_matches_subdomains_cidr_and_respects_private_and_allow()
    {
        var feeds = new[]
        {
            FeedParser.Parse("C2", FeedFormat.IpList, "1.2.3.4\n5.6.7.0/24\n10.0.0.0/8"),
            FeedParser.Parse("Phish", FeedFormat.DomainList, "evil.example\nok.example"),
        };
        var s = new IntelSnapshot(feeds, FeedParser.ParseMixed("allow", ["ok.example", "5.6.7.99"]));
        Assert.Equal("C2", s.MatchIp("1.2.3.4"));
        Assert.Equal("C2", s.MatchIp("5.6.7.200"));
        Assert.Null(s.MatchIp("5.6.8.1"));
        Assert.Null(s.MatchIp("10.1.2.3"));       // özel adres asla eşleşmez
        Assert.Null(s.MatchIp("5.6.7.99"));       // izin listesi
        Assert.Equal("Phish", s.MatchDomain("cdn.evil.example"));
        Assert.Null(s.MatchDomain("ok.example"));
        Assert.Null(s.MatchDomain("notevil.example"));
    }

    [Fact]
    public void Matcher_marks_outbound_and_classifier_reports_ioc()
    {
        var m = new ThreatIntelMatcher();
        m.Update(new IntelSnapshot([FeedParser.Parse("Feodo", FeedFormat.IpList, "1.2.3.4")]));
        var outbound = new LogEntry { Category = LogCategory.TrafficForward, SrcIp = "192.168.100.5", DstIp = "1.2.3.4", Action = "accept" };
        var inboundDenied = new LogEntry { Category = LogCategory.TrafficForward, SrcIp = "1.2.3.4", DstIp = "192.168.100.5", Action = "deny" };
        var inboundAllowed = new LogEntry { Category = LogCategory.TrafficForward, SrcIp = "1.2.3.4", DstIp = "192.168.100.5", Action = "accept" };
        m.Enrich([outbound, inboundDenied, inboundAllowed]);
        Assert.Equal("Feodo: 1.2.3.4", outbound.Ioc);
        Assert.Null(inboundDenied.Ioc);              // engellenen gelen tarama gürültü üretmesin
        Assert.Equal("Feodo: 1.2.3.4", inboundAllowed.Ioc);
        Assert.Equal(SecurityEventKind.IocMatch, SecurityEventClassifier.Classify(outbound));
    }
}

public class ServiceCatalogTests
{
    [Fact]
    public void Classifies_by_domain_suffix_and_app()
    {
        Assert.Equal(("ai", "ChatGPT / OpenAI"), ServiceCatalog.Classify("chatgpt.com", null));
        Assert.Equal("ai", ServiceCatalog.Classify("files.oaiusercontent.com", null)?.Cat);
        Assert.Equal("storage", ServiceCatalog.Classify("download.wetransfer.com", null)?.Cat);
        Assert.Equal("remote", ServiceCatalog.Classify(null, "AnyDesk")?.Cat);
        Assert.Equal("ai", ServiceCatalog.Classify(null, "ChatGPT_File.Upload")?.Cat);
        Assert.Null(ServiceCatalog.Classify("www.hurriyet.com.tr", "HTTPS.BROWSER"));
        Assert.Null(ServiceCatalog.Classify("com", null));
        var e = new LogEntry { Hostname = "claude.ai" };
        new ServiceClassifier().Enrich([e]);
        Assert.Equal("Claude", e.Svc);
        Assert.Equal("ai", e.SvcCat);
    }
}

public class AnomalyTests
{
    private const long H = TrafficHourlyStore.HourMs;
    private static readonly AnomalyThresholds Th = new(500, 10, 5000, 10, 20000, 10);

    private static List<HourlyRow> History(string ip, int hours, long sent) =>
        Enumerable.Range(1, hours).Select(i => new HourlyRow(-i * H, ip, "fg", null, sent, sent * 2, 100, 0)).ToList();

    [Fact]
    public void Detects_upload_spike_against_own_baseline()
    {
        var hist = History("192.168.100.5", 48, 20L << 20);   // olağan: 20 MB/saat
        var cur = new[] { new HourlyRow(0, "192.168.100.5", "fg", "MUHASEBE4", 3L << 30, 1L << 20, 120, 0) }; // 3 GB
        var a = Assert.Single(AnomalyDetector.Evaluate(cur, hist, Th));
        Assert.Equal("upload", a.Metric);
        Assert.Equal("MUHASEBE4", a.Who);
    }

    [Fact]
    public void Ignores_normal_values_small_values_and_learning_hosts()
    {
        var hist = History("192.168.100.5", 48, 400L << 20);     // olağan 400 MB
        Assert.Empty(AnomalyDetector.Evaluate([new HourlyRow(0, "192.168.100.5", "fg", null, 1L << 30, 0, 100, 0)], hist, Th)); // 1 GB < 10×400MB
        var small = History("192.168.100.6", 48, 1L << 20);
        Assert.Empty(AnomalyDetector.Evaluate([new HourlyRow(0, "192.168.100.6", "fg", null, 300L << 20, 0, 100, 0)], small, Th)); // < 500 MB alt sınır
        var young = History("192.168.100.7", 10, 1L << 20);
        Assert.Empty(AnomalyDetector.Evaluate([new HourlyRow(0, "192.168.100.7", "fg", null, 5L << 30, 0, 100, 0)], young, Th)); // öğrenme
    }

    [Fact]
    public void Percentile_is_interpolated()
    {
        Assert.Equal(9.55, AnomalyDetector.Percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 0.95), 2);
        Assert.Equal(0, AnomalyDetector.Percentile([], 0.95));
    }
}

public class SocStoreTests
{
    [Fact]
    public async Task Incidents_mitre_and_alert_links()
    {
        await using var t = await TestDb.CreateAsync();
        var alerts = new AlertStore(t.Db);
        var inc = new IncidentStore(t.Db);
        var now = DateTimeOffset.UtcNow;
        var a1 = await alerts.InsertAsync(new Alert { Ts = now, RuleId = "corr-admin-brute-success", RuleName = "X", Level = AlertLevel.Critical, Key = "203.0.113.9",
            FirstSeen = now, LastSeen = now, Message = "m", Mitre = Mitre.ForRule("corr-admin-brute-success") }, default);
        var a2 = await alerts.InsertAsync(new Alert { Ts = now, RuleId = "admin-bruteforce", RuleName = "Y", Level = AlertLevel.Critical, Key = "203.0.113.9",
            FirstSeen = now, LastSeen = now, Message = "m", Mitre = Mitre.ForRule("admin-bruteforce") }, default);

        var counts = await alerts.MitreCountsAsync(now.AddDays(-1), default);
        Assert.Equal(2, counts["T1110"].Count);
        Assert.Equal(1, counts["T1078"].Count);
        Assert.Single((await alerts.ListAsync(10, new AlertStore.AlertFilter { Mitre = "T1078" }, default)).Rows);

        var id = await inc.CreateAsync("Kaba kuvvet", AlertLevel.Critical, "açıklama", null, "ugur", "203.0.113.9", "T1110", default);
        await alerts.SetIncidentAsync([a1, a2], id, default);
        Assert.Equal(id, await inc.FindActiveByKeyAsync("203.0.113.9", default));
        Assert.Equal(2, (await inc.GetAsync(id, default))!.AlertCount);

        Assert.True(await inc.UpdateAsync(id, IncidentStatus.Investigating, "ugur", null, null, null, "ugur", default));
        await inc.AddNoteAsync(id, "ugur", "note", "IP engellendi.", default);
        Assert.True(await inc.UpdateAsync(id, IncidentStatus.Resolved, null, null, null, null, "ugur", default));
        var cur = (await inc.GetAsync(id, default))!;
        Assert.Equal(IncidentStatus.Resolved, cur.Status);
        Assert.NotNull(cur.Closed);
        Assert.Null(await inc.FindActiveByKeyAsync("203.0.113.9", default));
        var notes = await inc.NotesAsync(id, default);
        Assert.Contains(notes, n => n.Kind == "status" && n.Text.Contains("Açık → İnceleniyor"));
        Assert.Contains(notes, n => n.Kind == "note" && n.Text == "IP engellendi.");
        await Assert.ThrowsAsync<ArgumentException>(() => inc.UpdateAsync(id, "bilinmez", null, null, null, null, "u", default));
    }

    [Fact]
    public async Task Assets_report_new_only_once()
    {
        await using var t = await TestDb.CreateAsync();
        var s = new AssetStore(t.Db);
        var now = DateTimeOffset.UtcNow;
        var a = new AssetSeen("mac:aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff", "192.168.100.5", "MUHASEBE4", "Windows", null, "Dell", "ugur", "FG", "internal", now);
        Assert.Single(await s.UpsertAsync([a], default));
        Assert.Empty(await s.UpsertAsync([a with { Ip = "192.168.100.6", Hostname = null, Ts = now.AddMinutes(5) }], default));
        var row = Assert.Single(await s.ListAsync("dell", null, null, 10, default));
        Assert.Equal("192.168.100.6", row.Ip);
        Assert.Equal("MUHASEBE4", row.Hostname);   // eksik alan eskisini silmez
        Assert.Equal(1, (await s.CountsAsync(default)).New7);
    }

    [Fact]
    public async Task Hourly_aggregation_and_shadow_queries()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        var hour = TrafficHourlyStore.HourStart(DateTimeOffset.UtcNow) - TrafficHourlyStore.HourMs;
        var ts = DateTimeOffset.FromUnixTimeMilliseconds(hour + 60_000);
        LogEntry Tr(string src, long sent, string? host) => new()
        {
            Timestamp = ts, ReceivedAt = ts, SourceDevice = "192.168.100.200", Category = LogCategory.TrafficForward, Type = "traffic", Subtype = "forward",
            SrcIp = src, DstIp = "8.8.8.8", Action = "close", SentByte = sent, RcvdByte = 10, Hostname = host, SrcName = "PC-" + src[^1],
        };
        var entries = new List<LogEntry> { Tr("192.168.100.5", 1000, "chatgpt.com"), Tr("192.168.100.5", 500, null), Tr("8.8.4.4", 99, null) };
        new ServiceClassifier().Enrich(entries);
        await w.WriteBatchAsync(entries, default);

        var h = new TrafficHourlyStore(t.Db);
        await h.AggregateHourAsync(hour, default);
        var row = Assert.Single(await h.RangeAsync(hour, hour + TrafficHourlyStore.HourMs, null, default)); // dış IP özetlenmez
        Assert.Equal(1500, row.Sent);
        Assert.Equal(1000, row.ShadowSent);
        Assert.Equal(2, row.Sessions);

        var q = new SocQuery(t.Db);
        var sh = await q.ShadowAsync(ts.AddHours(-1), ts.AddHours(1), null, null, default);
        var svc = Assert.Single(sh.Services);
        Assert.Equal("ChatGPT / OpenAI", svc.Service);
        Assert.Equal(1000, svc.Sent);
        Assert.Equal("PC-5", Assert.Single(sh.Users).Who);
    }
}
