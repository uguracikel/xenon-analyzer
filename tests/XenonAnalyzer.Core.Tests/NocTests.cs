using System.Text;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Net;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;
using FortiLogSimulator;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class TotpTests
{
    // RFC 6238 ek B test anahtarı (SHA-1): "12345678901234567890"
    private static readonly byte[] Key = Encoding.ASCII.GetBytes("12345678901234567890");

    [Theory]
    [InlineData(59L, "287082")]
    [InlineData(1111111109L, "081804")]
    [InlineData(1234567890L, "005924")]
    [InlineData(2000000000L, "279037")]
    public void Rfc6238_vectors(long unix, string code) => Assert.Equal(code, Totp.Compute(Key, unix / 30));

    [Fact]
    public void Base32_roundtrip_and_verify_window()
    {
        var secret = Totp.Base32(Key);
        Assert.Equal("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", secret);
        Assert.Equal(Key, Totp.FromBase32(secret));
        var now = DateTimeOffset.FromUnixTimeSeconds(1111111109);
        Assert.Equal(1111111109L / 30, Totp.Verify(secret, "081804", now));
        Assert.Equal(1111111109L / 30, Totp.Verify(secret, "081 804", now.AddSeconds(25)));   // ±1 adım
        Assert.Null(Totp.Verify(secret, "081804", now.AddSeconds(95)));
        Assert.Null(Totp.Verify(secret, "12345", now));
        Assert.StartsWith("otpauth://totp/", Totp.Uri(Totp.NewSecret(), "ugur"));
    }
}

public class SnmpTests
{
    [Theory]
    [InlineData("1.3.6.1.2.1.1.3.0")]
    [InlineData("1.3.6.1.4.1.12356.101.4.1.3.0")]
    [InlineData("1.3.6.1.4.1.2147483647.1")]
    public void Oid_roundtrip(string oid) => Assert.Equal(oid, SnmpClient.DecodeOid(SnmpClient.EncodeOid(oid)));

    [Fact]
    public void Builds_get_and_parses_response()
    {
        var req = SnmpClient.BuildGet("public", 4242, [SnmpClient.SysName, SnmpClient.SysUpTime]);
        Assert.Equal(0x30, req[0]);
        Assert.Contains((byte)0xA0, req);

        // Yanıt: sysName = "SW-1", sysUpTime = 123456 (TimeTicks), bilinmeyen OID = noSuchObject
        static byte[] T(byte tag, params byte[][] parts) { var v = parts.SelectMany(x => x).ToArray(); return [tag, (byte)v.Length, .. v]; }
        var vb1 = T(0x30, T(0x06, SnmpClient.EncodeOid(SnmpClient.SysName)), T(0x04, Encoding.ASCII.GetBytes("SW-1")));
        var vb2 = T(0x30, T(0x06, SnmpClient.EncodeOid(SnmpClient.SysUpTime)), T(0x43, [0x01, 0xE2, 0x40]));
        var vb3 = T(0x30, T(0x06, SnmpClient.EncodeOid("1.3.6.1.9.9")), T(0x80));
        var pdu = T(0xA2, T(0x02, [0x10, 0x92]), T(0x02, [0]), T(0x02, [0]), T(0x30, vb1, vb2, vb3));
        var msg = T(0x30, T(0x02, [1]), T(0x04, Encoding.ASCII.GetBytes("public")), pdu);
        var (id, err, values) = SnmpClient.ParseResponse(msg);
        Assert.Equal(4242, id);
        Assert.Equal(0, err);
        Assert.Equal("SW-1", values[0].Text);
        Assert.Equal(123456, values[1].Number);
        Assert.Equal("missing", values[2].Type);
        Assert.Equal("20 dk", SnmpClient.FormatTicks(123456)[^5..]);
    }
}

public class LdapWireTests
{
    private sealed class FakeStream(byte[] responses) : Stream
    {
        private readonly MemoryStream _in = new(responses);
        public MemoryStream Written { get; } = new();
        public override bool CanRead => true; public override bool CanSeek => false; public override bool CanWrite => true;
        public override long Length => 0; public override long Position { get => 0; set { } }
        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => _in.Read(buffer, offset, count);
        public override long Seek(long offset, SeekOrigin origin) => 0;
        public override void SetLength(long value) { }
        public override void Write(byte[] buffer, int offset, int count) => Written.Write(buffer, offset, count);
    }

    private static byte[] Msg(int id, byte[] op) => Ber.Tlv(0x30, [.. Ber.Int(id), .. op]);
    private static byte[] Result(byte tag, int code) => Ber.Tlv(tag, [.. Ber.Tlv(0x0A, [(byte)code]), .. Ber.Str(0x04, ""), .. Ber.Str(0x04, "")]);

    [Fact]
    public async Task Bind_and_memberOf_search()
    {
        var entry = Ber.Tlv(0x64, [.. Ber.Str(0x04, "CN=Ugur,DC=firma,DC=local"),
            .. Ber.Tlv(0x30, Ber.Tlv(0x30, [.. Ber.Str(0x04, "memberOf"), .. Ber.Tlv(0x31, [.. Ber.Str(0x04, "CN=Xenon-Admins,OU=G,DC=firma,DC=local"), .. Ber.Str(0x04, "CN=Domain Users,DC=firma,DC=local")])]))]);
        var s = new FakeStream([.. Msg(1, Result(0x61, 0)), .. Msg(2, entry), .. Msg(2, Result(0x65, 0))]);
        var c = new LdapConnection(s);
        Assert.Equal(0, await c.BindAsync("ugur@firma.local", "x", default));
        var groups = await c.SearchMemberOfAsync("DC=firma,DC=local", "sAMAccountName", "ugur", default);
        Assert.Equal(2, groups.Count);
        Assert.StartsWith("CN=Xenon-Admins", groups[0]);
        // Bind isteği: sürüm 3, ad ve basit kimlik bilgisi [0]
        var w = s.Written.ToArray();
        Assert.Equal(0x30, w[0]);
        Assert.Contains((byte)0x60, w);

        var bad = new LdapConnection(new FakeStream(Msg(1, Result(0x61, 49))));
        Assert.Equal(49, await bad.BindAsync("ugur@firma.local", "yanlis", default));
    }
}

public class NetRulesTests
{
    [Fact]
    public void Cidr_expansion_limits()
    {
        Assert.Equal(254, NetScan.ExpandCidr("192.168.1.0/24").Count);
        Assert.Equal(["10.0.0.1", "10.0.0.2"], NetScan.ExpandCidr("10.0.0.0/30"));
        Assert.Single(NetScan.ExpandCidr("10.0.0.7/32"));
        Assert.Throws<ArgumentException>(() => NetScan.ExpandCidr("10.0.0.0/16"));
        Assert.Throws<ArgumentException>(() => NetScan.ExpandCidr("fe80::1/64"));
    }

    [Fact]
    public void Device_type_guess()
    {
        Assert.Equal("camera", NetScan.Guess([80, 554], null));
        Assert.Equal("nvr", NetScan.Guess([80, 8000], "Depo-NVR"));
        Assert.Equal("printer", NetScan.Guess([80, 9100], null));
        Assert.Equal("server", NetScan.Guess([3389], null));
        Assert.Equal("other", NetScan.Guess([], null));
    }

    [Fact]
    public void Vuln_rules()
    {
        Assert.Equal("7.4.13", VulnRules.NormalizeVersion("v7.4.13,build2933"));
        Assert.Null(VulnRules.NormalizeVersion("bilinmiyor"));
        Assert.NotNull(VulnRules.EolReason("Windows 7"));
        Assert.NotNull(VulnRules.EolReason("Windows 10"));
        Assert.Null(VulnRules.EolReason("Windows 10 / 2016"));
        Assert.Null(VulnRules.EolReason("Windows 11"));
        Assert.NotNull(VulnRules.EolReason("Windows Server 2012 R2"));
    }

    [Fact]
    public void Recovery_rules_publish_even_when_disabled()
    {
        var rules = AlertEngine.DefaultRules();
        rules.First(r => r.Id == "mon-up").Enabled = false;
        var e = new AlertEngine(rules);
        var got = new List<(string, string)>();
        e.StateRecovered += (r, k, _) => got.Add((r, k));
        Assert.False(e.RaiseExternal("mon-up", "mon:5", "tekrar açık"));
        Assert.Equal(("mon-down", "mon:5"), Assert.Single(got));
    }
}

public class NocStoreTests
{
    [Fact]
    public async Task Monitor_crud_status_uptime_and_events()
    {
        await using var t = await TestDb.CreateAsync();
        var s = new MonitorStore(t.Db);
        var id = await s.AddAsync(new MonitorItem { Name = "Kamera 1", Kind = "rtsp", Host = "192.168.1.64", Port = 554, DeviceType = "camera", Group = "Depo" }, default);
        await Assert.ThrowsAsync<ArgumentException>(() => s.AddAsync(new MonitorItem { Name = "x", Kind = "tcp", Host = "10.0.0.1" }, default));
        await Assert.ThrowsAsync<ArgumentException>(() => s.AddAsync(new MonitorItem { Name = "x", Kind = "ping", Host = "a b;rm" }, default));
        var now = DateTimeOffset.UtcNow;
        await s.AddChecksAsync([(id, now.AddMinutes(-3), true, 10), (id, now.AddMinutes(-2), false, null), (id, now.AddMinutes(-1), true, 20), (id, now, true, 30)], default);
        await s.SetStatusAsync(id, "up", now, now, 30, null, "RTSP/1.0 200 OK", default);
        await s.AddEventAsync(id, false, "kesinti", default);
        await s.AddEventAsync(id, true, "düzeldi", default);
        var up = (await s.UptimeAsync(now.AddHours(-1), now.AddMinutes(1), default))[id];
        Assert.Equal(4, up.Checks);
        Assert.Equal(3, up.Up);
        Assert.Equal(20, up.AvgLatency!.Value, 3);
        var m = (await s.GetAsync(id, default))!;
        Assert.Equal("up", m.Status);
        Assert.Equal("RTSP/1.0 200 OK", m.Info);
        Assert.Equal(2, (await s.EventsAsync(id, now.AddHours(-1), 10, default)).Count);
        Assert.NotEmpty(await s.SeriesAsync(id, now.AddHours(-1), now.AddMinutes(1), 60_000, default));
        var child = await s.AddAsync(new MonitorItem { Name = "Kamera 2", Kind = "ping", Host = "192.168.1.65", Parent = "mon:" + id }, default);
        await s.DeleteAsync(id, default);
        Assert.Null((await s.GetAsync(child, default))!.Parent);
        Assert.Empty(await s.EventsAsync(id, now.AddHours(-1), 10, default));
    }

    [Fact]
    public async Task Integrity_detects_change_and_deletion()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        var day = new DateTimeOffset(2026, 12, 20, 0, 0, 0, TimeSpan.Zero);
        var gen = new LogGenerator("FortiGate-80F", "FGT1", "+0300", 3);
        var parser = new FortiLogParser();
        var list = new List<LogEntry>();
        for (var i = 0; i < 200; i++) { Assert.True(parser.TryParse(gen.Next(day.AddMinutes(i)), day.AddMinutes(i), "192.168.100.200", out var e, out _)); list.Add(e); }
        await w.WriteBatchAsync(list, default);
        var s = new IntegrityStore(t.Db);
        var (count, first, last, hash) = await s.ComputeAsync(day, day.AddDays(1), default);
        Assert.Equal(200, count);
        var chained = IntegrityStore.Chain(null, hash);
        await s.SaveAsync(new LogDigest("2026-12-20", first, last, count, chained, null, DateTimeOffset.UtcNow), default);
        Assert.Equal(hash, (await s.ComputeAsync(day, day.AddDays(1), default)).DayHash);

        await using (var conn = await t.Db.OpenAsync())
        await using (var cmd = conn.CreateCommand()) { cmd.CommandText = $"UPDATE logs SET msg = 'x' WHERE id = {first};"; await cmd.ExecuteNonQueryAsync(); }
        Assert.NotEqual(hash, (await s.ComputeAsync(day, day.AddDays(1), default)).DayHash);
        Assert.NotEqual(IntegrityStore.Chain(null, hash), IntegrityStore.Chain("ABC", hash));
    }

    [Fact]
    public async Task Kb_filter_by_rule_and_seed_once()
    {
        await using var t = await TestDb.CreateAsync();
        var kb = new KbStore(t.Db);
        var settings = new AlertStore(t.Db);
        await kb.SeedAsync([new KbArticle { Title = "VPN düştü", Body = "1. kontrol", RuleIds = "fg-vpn-down, fg-vpn-up" }, new KbArticle { Title = "Virüs", Body = "x", RuleIds = "virus" }], settings, default);
        await kb.SeedAsync([new KbArticle { Title = "tekrar", Body = "x" }], settings, default);
        Assert.Equal(2, (await kb.ListAsync(null, null, default)).Count);
        Assert.Equal("VPN düştü", Assert.Single(await kb.ListAsync(null, "fg-vpn-up", default)).Title);
        Assert.Empty(await kb.ListAsync(null, "fg-vpn", default));
        Assert.Single(await kb.ListAsync("kontrol", null, default));
    }

    [Fact]
    public async Task Analytics_facets_map_email_and_backup()
    {
        await using var t = await TestDb.CreateAsync();
        await using var w = new LogWriter(t.Db);
        var now = DateTimeOffset.UtcNow;
        var gen = new LogGenerator("FortiGate-80F", "FGT1", "+0300", 11);
        var parser = new FortiLogParser();
        var list = new List<LogEntry>();
        for (var i = 0; i < 4000; i++) { Assert.True(parser.TryParse(gen.Next(now), now, "192.168.100.200", out var e, out _)); list.Add(e); }
        await w.WriteBatchAsync(list, default);
        var q = new AnalyticsQuery(t.Db);
        var f = await q.FacetsAsync(now.AddHours(-1), now.AddMinutes(1), null, new Dictionary<string, string>(), new Dictionary<string, string?>(), 20, default);
        Assert.NotEmpty(f["kind"]);
        var topSrc = f["src"][0];
        var f2 = await q.FacetsAsync(now.AddHours(-1), now.AddMinutes(1), null, new Dictionary<string, string> { ["src"] = topSrc.Key }, new Dictionary<string, string?>(), 20, default);
        Assert.Equal(topSrc.Count, f2["kind"].Sum(k => k.Count));
        Assert.Equal(topSrc.Count, f2["src"].First(x => x.Key == topSrc.Key).Count);  // kendi sütunu süzülmez

        var (countries, events) = await q.ThreatMapAsync(now.AddHours(-1), now.AddMinutes(1), null, 10, default);
        Assert.Contains(countries, c => c.Direction == "in" && c.Count > 0);
        Assert.Equal(10, events.Count);

        var email = await q.EmailAsync(now.AddHours(-1), now.AddMinutes(1), null, 3_600_000, default);
        Assert.True(email.Total > 0);
        Assert.True(email.Spam > 0 && email.Spam <= email.Total);
        Assert.NotEmpty(email.Senders);

        var who = list.First(e => !string.IsNullOrEmpty(e.User) && e.Category == LogCategory.TrafficForward).User!;
        var b = await q.BehaviorAsync(who, null, now.AddHours(-1), now.AddMinutes(1), null, default);
        Assert.True(b.Events > 0);
        Assert.Equal(24, b.Hours.Count);

        var backup = new BackupStore(t.Db);
        var settings = new AlertStore(t.Db);
        await settings.SetSettingAsync("x.test", "1", default);
        var data = await backup.ExportAsync(default);
        Assert.Contains(data["settings"], r => (string?)r["key"] == "x.test");
        var json = System.Text.Json.JsonSerializer.Serialize(data);
        var back = System.Text.Json.JsonSerializer.Deserialize<Dictionary<string, List<Dictionary<string, System.Text.Json.JsonElement>>>>(json)!;
        await settings.SetSettingAsync("x.test", "2", default);
        var counts = await backup.ImportAsync(back, default);
        Assert.Equal("1", await settings.GetSettingAsync("x.test", default));
        Assert.True(counts["settings"] >= 1);
    }

    [Fact]
    public async Task Incident_mtta_mttr_and_auto_resolve()
    {
        await using var t = await TestDb.CreateAsync();
        var inc = new IncidentStore(t.Db);
        var a = await inc.CreateAsync("VPN düştü", AlertLevel.Warning, null, null, null, "1:Sivas", null, default);
        var b = await inc.CreateAsync("Kamera", AlertLevel.Critical, null, null, null, "mon:3", null, default);
        await inc.UpdateAsync(b, IncidentStatus.Investigating, "ugur", null, null, null, "ugur", default);
        Assert.Equal([a], await inc.ResolveByKeyAsync("1:Sivas", "VPN tekrar açık", default));
        Assert.Equal(IncidentStatus.Resolved, (await inc.GetAsync(a, default))!.Status);
        var st = await inc.StatsAsync(DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddMinutes(1), default);
        Assert.Equal(2, st.Total);
        Assert.Equal(1, st.Resolved);
        Assert.NotNull(st.MttaMinutes);
        Assert.NotNull(st.MttrMinutes);
        var esc = await inc.ActiveForEscalationAsync(default);
        Assert.Equal(b, Assert.Single(esc).Inc.Id);
        await inc.SetEscalationAsync(b, 1, "seviye 1", default);
        Assert.Equal(1, Assert.Single(await inc.ActiveForEscalationAsync(default)).Level);
    }
}
