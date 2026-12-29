using XenonAnalyzer.Core.Intel;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class MailTests
{
    [Fact]
    public void Classifies_provider_and_protocol()
    {
        Assert.Equal("Microsoft 365 / Outlook", MailClassifier.Classify("outlook.office365.com", null, 443)!.Provider);
        Assert.Equal("Gmail / Google Workspace", MailClassifier.Classify("smtp.gmail.com", null, 465)!.Provider);
        Assert.Equal("mail.firma.com.tr", MailClassifier.Classify("mail.firma.com.tr", null, 993)!.Provider);
        Assert.True(MailClassifier.Classify(null, null, 110)!.MaybePlain);
        Assert.Equal(MailClassifier.Other, MailClassifier.Classify(null, null, 25)!.Provider);
        Assert.Null(MailClassifier.Classify("www.google.com", "HTTPS.BROWSER", 443));
        Assert.Null(MailClassifier.Classify("notgmail.com", null, 443));
        Assert.Null(MailClassifier.Classify(null, null, null));
    }

    [Fact]
    public async Task Traffic_dedupes_sessions_and_finds_direct_smtp()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        var now = DateTimeOffset.UtcNow;
        var parser = new FortiLogParser();
        var head = $"date={now.AddHours(3):yyyy-MM-dd} time={now.AddHours(3):HH:mm:ss} eventtime={now.ToUnixTimeMilliseconds() * 1_000_000} tz=\"+0300\" devname=\"FG\" devid=\"FG1\" ";
        string Fwd(string src, string name, string dst, int port, int sid, string act, int sent, string extra = "") =>
            head + $"logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" srcip={src} srcname=\"{name}\" dstip={dst} dstport={port} sessionid={sid} action=\"{act}\" sentbyte={sent} rcvdbyte=10 {extra}";
        var lines = new List<string>
        {
            // aynı oturum: web filtresi + trafik → tek oturum, trafik logunun toplamı
            head + "logid=\"0317013312\" type=\"utm\" subtype=\"webfilter\" level=\"notice\" srcip=192.168.1.5 srcname=\"PC-5\" dstip=52.1.1.1 dstport=443 sessionid=100 action=\"passthrough\" hostname=\"outlook.office365.com\" sentbyte=50 rcvdbyte=5",
            Fwd("192.168.1.5", "PC-5", "52.1.1.1", 443, 100, "close", 1000, "app=\"Microsoft.Outlook.Office.365\""),
            Fwd("192.168.1.6", "PC-6", "52.1.1.2", 443, 101, "close", 999, "hostname=\"www.example.com\""),
            Fwd("192.168.1.7", "PC-7", "85.1.1.1", 110, 102, "close", 20),
            Fwd("203.0.113.4", "", "192.168.1.20", 25, 103, "close", 500),
        };
        for (var i = 0; i < 12; i++) lines.Add(Fwd("192.168.1.9", "PC-9", $"198.51.100.{i + 1}", 25, 200 + i, i < 4 ? "deny" : "close", 100));
        var entries = lines.Select(l => { Assert.True(parser.TryParse(l, now, "192.168.1.1", out var e, out _)); return e; }).ToList();
        await w.WriteBatchAsync(entries, default);

        var r = await new MailQuery(t.Db).TrafficAsync(now.AddHours(-1), now.AddHours(1), null, 3_600_000, default);
        Assert.Equal(10L, r.Sessions);      // 1 Outlook + 1 POP3 + 8 izinli SMTP
        Assert.Equal(4L, r.Denied);
        Assert.Equal(1L, r.Inbound);
        var o = r.Providers.Single(p => p.Key == "Microsoft 365 / Outlook");
        Assert.Equal(1L, o.Sessions);
        Assert.Equal(1000L, o.Sent);
        var d = Assert.Single(r.DirectSmtp);
        Assert.Equal("PC-9", d.Who);
        Assert.Equal(12, d.Servers);
        Assert.Equal("PC-7", Assert.Single(r.PlainUsers).Who);
        Assert.True(r.TopUsers.All(u => u.Who != "PC-6"));
    }

    [Fact]
    public async Task Messages_search()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        var now = DateTimeOffset.UtcNow;
        var gen = new FortiLogSimulator.LogGenerator("FG", "FG1", "+0300", 5);
        var parser = new FortiLogParser();
        var entries = Enumerable.Range(0, 60).Select(n => { Assert.True(parser.TryParse(gen.EmailFilter(now), now, "192.168.1.1", out var e, out _)); return e; }).ToList();
        await w.WriteBatchAsync(entries, default);
        var q = new MailQuery(t.Db);
        var all = await q.MessagesAsync(now.AddHours(-1), now.AddHours(1), null, null, false, 500, default);
        Assert.Equal(60, all.Count);
        var spam = await q.MessagesAsync(now.AddHours(-1), now.AddHours(1), null, null, true, 500, default);
        Assert.True(spam.Count > 0 && spam.Count < 60);
        var hit = await q.MessagesAsync(now.AddHours(-1), now.AddHours(1), null, "tedarikci", false, 500, default);
        Assert.True(hit.Count > 0 && hit.All(m => m.From!.Contains("tedarikci") && m.Subject!.StartsWith("Siparis")));
    }
}
