using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

/// <summary>v0.5.0: kullanıcı yerine bilgisayar adı, alan filtresi, çoklu cihaz filtresi, eski kayıt doldurma.</summary>
public class FilterAndNameTests
{
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    private static LogEntry Parse(string line, string source)
    {
        Assert.True(new FortiLogParser().TryParse(line, Now, source, out var e, out var err), err);
        return e;
    }

    private static string Traffic(string srcip, string? user = null, string? unauth = null, string? srcname = null) =>
        $"<189>devname=\"FG-{srcip.Split('.')[2]}\" devid=\"FGT1\" type=\"traffic\" subtype=\"forward\" level=\"notice\" " +
        $"srcip={srcip} srcintf=\"internal\" dstip=8.8.8.8 dstport=443 dstintf=\"wan1\" proto=6 service=\"HTTPS\" action=\"close\" " +
        $"sentbyte=100 rcvdbyte=900 app=\"Google.Services\" appcat=\"General.Interest\"" +
        (user is null ? "" : $" user=\"{user}\"") + (unauth is null ? "" : $" unauthuser=\"{unauth}\"") + (srcname is null ? "" : $" srcname=\"{srcname}\"");

    private static string Web(string srcip, string cat, string? srcname = null) =>
        $"<189>devname=\"FG\" devid=\"FGT1\" type=\"utm\" subtype=\"webfilter\" level=\"notice\" " +
        $"srcip={srcip} dstip=1.1.1.1 hostname=\"ornek.com\" action=\"passthrough\" catdesc=\"{cat}\"" + (srcname is null ? "" : $" srcname=\"{srcname}\"");

    [Fact]
    public void Parser_uses_unauthuser_and_keeps_srcname()
    {
        var a = Parse(Traffic("192.168.100.5", unauth: "ugur", srcname: "MUHASEBE4"), "192.168.100.200");
        Assert.Equal("ugur", a.User);
        Assert.Equal("MUHASEBE4", a.SrcName);

        var b = Parse(Traffic("192.168.100.6", user: "ali", unauth: "baska"), "192.168.100.200");
        Assert.Equal("ali", b.User);   // gerçek kullanıcı adı önceliklidir
    }

    [Fact]
    public async Task Field_filter_who_column_and_multi_device()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        await w.WriteBatchAsync(
        [
            Parse(Traffic("192.168.100.5", srcname: "MUHASEBE4"), "192.168.100.200"),
            Parse(Traffic("192.168.100.6", user: "ali"), "192.168.100.200"),
            Parse(Traffic("192.168.1.7", srcname: "SIVAS-PC"), "192.168.1.1"),
            Parse(Web("192.168.100.5", "Web-based Email", "MUHASEBE4"), "192.168.100.200"),
            Parse(Web("192.168.100.6", "Information Technology"), "192.168.100.200"),
        ], default);
        var q = new LogQuery(t.Db);
        var range = new LogFilter { From = Now.AddHours(-1), To = Now.AddHours(1) };

        // Kategoriye tıklama: birebir alan filtresi (eskiden serbest metne gidip boş dönüyordu)
        var (rows, total) = await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Field = "catdesc", Value = "Web-based Email" }, default);
        Assert.Equal(1, total);
        Assert.Equal("MUHASEBE4", rows[0].SrcName);

        // Serbest metin de kategoriyi bulur
        Assert.True((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Text = "Information Tech" }, default)).Total == 1, "adim 1: " + ((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Text = "Information Tech" }, default)).Total));

        // Kullanıcı / bilgisayar: kullanıcı adı yoksa bilgisayar adı
        var who = await q.GetTopAsync("who", new LogFilter { From = range.From, To = range.To, Categories = [LogCategory.TrafficForward] }, 10, default);
        Assert.Equal(["MUHASEBE4", "SIVAS-PC", "ali"], who.Select(x => x.Key).OrderBy(x => x, StringComparer.Ordinal));
        Assert.True((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Field = "who", Value = "SIVAS-PC" }, default)).Total == 1, "adim 2: " + ((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Field = "who", Value = "SIVAS-PC" }, default)).Total));

        // Beyaz liste dışı alan reddedilir
        await Assert.ThrowsAsync<ArgumentException>(() => q.SearchAsync(new LogFilter { Field = "password_hash", Value = "x" }, default));

        // Cihaz filtresi: tek, çoklu, cihaz adıyla
        Assert.True((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Device = "192.168.1.1" }, default)).Total == 1, "adim 3: " + ((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Device = "192.168.1.1" }, default)).Total));
        Assert.True((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Device = "192.168.1.1,192.168.100.200" }, default)).Total == 5, "adim 4: " + ((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Device = "192.168.1.1,192.168.100.200" }, default)).Total));
        Assert.True((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Device = "FG-1" }, default)).Total == 1, "adim 5: " + ((await q.SearchAsync(new LogFilter { From = range.From, To = range.To, Device = "FG-1" }, default)).Total));

        // Özet ve trafik sorguları da cihaza göre süzülür
        Assert.True((await q.GetDashboardAsync(Now.AddHours(-1), Now.AddHours(1), default, "192.168.1.1")).TotalLogs == 1, "adim 6: " + ((await q.GetDashboardAsync(Now.AddHours(-1), Now.AddHours(1), default, "192.168.1.1")).TotalLogs));
        Assert.Throws<ArgumentException>(() => LogQuery.DeviceClause("1.1.1.1' OR 1=1 --"));
        var tq = new TrafficQuery(t.Db);
        var sivas = await tq.GetAsync(Now.AddHours(-1), Now.AddHours(1), "192.168.1.1", default);
        Assert.Equal(1, sivas.Sessions);
        var all = await tq.GetAsync(Now.AddHours(-1), Now.AddHours(1), null, default);
        Assert.Equal(3, all.Sessions);
        Assert.Contains(all.TopUsers, u => u.Key == "MUHASEBE4" && u.Extra == "Bilgisayar");
        Assert.Contains(all.TopUsers, u => u.Key == "ali" && u.Extra == "Kullanıcı");
        Assert.Contains(all.TopSources, s => s.Key == "192.168.100.5" && s.Extra == "MUHASEBE4");
    }

    [Fact]
    public async Task Backfill_moves_old_json_values_into_columns()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        var entries = Enumerable.Range(1, 50).Select(i => Parse(Traffic($"192.168.100.{i}", unauth: i % 2 == 0 ? "u" + i : null, srcname: "PC" + i), "192.168.100.200")).ToList();
        await w.WriteBatchAsync(entries, default);

        // v5 öncesi kayıtları taklit et: kolonları boşalt, doldurma işaretini koy
        await using (var conn = await t.Db.OpenAsync(default))
        {
            await Database.ExecAsync(conn, "UPDATE logs SET srcname = NULL, usr = NULL;", default);
            await Database.ExecAsync(conn, "INSERT OR REPLACE INTO maintenance (key, value) SELECT 'backfill_srcname_upto', MAX(id) FROM logs;", default);
        }

        var r = new RetentionService(t.Db, new RetentionOptions());
        var steps = 0;
        while (await r.BackfillSrcNameStepAsync(7, default)) steps++;
        Assert.True(steps >= 6);
        Assert.False(await r.BackfillSrcNameStepAsync(7, default));   // iş bitti, tekrar çalışmaz

        var q = new LogQuery(t.Db);
        var (rows, total) = await q.SearchAsync(new LogFilter { PageSize = 100 }, default);
        Assert.Equal(50, total);
        Assert.All(rows, x => Assert.StartsWith("PC", x.SrcName));
        Assert.Equal(25, rows.Count(x => x.User is not null));
    }
}
