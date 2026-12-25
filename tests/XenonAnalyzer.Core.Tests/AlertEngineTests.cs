using FortiLogSimulator;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class AlertEngineTests
{
    private readonly FortiLogParser _parser = new();
    private DateTimeOffset _now = new(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);

    private LogEntry Parse(string line)
    {
        Assert.True(_parser.TryParse(line, _now, "10.0.0.1", out var e, out var err), err);
        return e;
    }

    private static string AdminFail(string ip, string user = "admin") =>
        $"<185>date=2026-12-25 time=15:00:00 type=\"event\" subtype=\"system\" logid=\"0100032002\" logdesc=\"Admin login failed\" user=\"{user}\" ui=\"https({ip})\" srcip={ip} action=\"login\" status=\"failed\" devname=\"FG\"";

    private AlertEngine Engine(List<Alert> sink, params AlertRule[] rules)
    {
        var e = new AlertEngine(rules.Length > 0 ? rules : AlertEngine.DefaultRules(), () => _now);
        e.AlertRaised += sink.Add;
        return e;
    }

    [Fact]
    public void BruteForce_FiresAtThreshold_PerSourceIp_ThenCooldown()
    {
        var alerts = new List<Alert>();
        var engine = Engine(alerts);

        for (var i = 0; i < 4; i++) engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);
        Assert.Empty(alerts);                                     // 4 < eşik (5)

        engine.OnBatch([Parse(AdminFail("99.9.9.9"))]);           // başka IP sayılmaz
        Assert.Empty(alerts);

        engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);           // 5. deneme
        var a = Assert.Single(alerts);
        Assert.Equal("admin-bruteforce", a.RuleId);
        Assert.Equal("45.1.1.1", a.Key);
        Assert.Equal(5, a.Count);
        Assert.Equal(AlertLevel.Critical, a.Level);
        Assert.Contains("45.1.1.1", a.Message);

        for (var i = 0; i < 10; i++) engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);
        Assert.Single(alerts);                                    // tekrar bildirim süresi (60 dk) içinde

        _now = _now.AddMinutes(61);
        for (var i = 0; i < 5; i++) engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);
        Assert.Equal(2, alerts.Count);
    }

    [Fact]
    public void Window_ExpiresOldEvents()
    {
        var alerts = new List<Alert>();
        var engine = Engine(alerts);
        for (var i = 0; i < 4; i++) engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);
        _now = _now.AddMinutes(11);                               // pencere (10 dk) dışına çık
        engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);
        Assert.Empty(alerts);
    }

    [Fact]
    public void IpsCritical_RespectsSeverityFilter()
    {
        var alerts = new List<Alert>();
        var engine = Engine(alerts);
        engine.OnBatch([Parse("<185>type=\"utm\" subtype=\"ips\" severity=\"low\" attack=\"Nmap.Script.Scanner\" srcip=1.2.3.4 action=\"dropped\"")]);
        Assert.Empty(alerts);
        engine.OnBatch([Parse("<185>type=\"utm\" subtype=\"ips\" severity=\"critical\" attack=\"Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow\" srcip=1.2.3.4 dstip=5.6.7.8 dstport=9443 action=\"dropped\"")]);
        var a = Assert.Single(alerts);
        Assert.Equal("ips-critical", a.RuleId);
        Assert.Equal("Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow", a.Key);
    }

    [Fact]
    public void DisabledRule_DoesNotFire()
    {
        var alerts = new List<Alert>();
        var rules = AlertEngine.DefaultRules();
        rules.Single(r => r.Id == "admin-bruteforce").Enabled = false;
        var engine = Engine(alerts, rules.ToArray());
        for (var i = 0; i < 20; i++) engine.OnBatch([Parse(AdminFail("45.1.1.1"))]);
        Assert.Empty(alerts);
    }

    [Fact]
    public void DeviceSilent_FiresOnce_ThenCooldown()
    {
        var alerts = new List<Alert>();
        var engine = Engine(alerts);
        var devices = new Dictionary<string, (long, DateTimeOffset)> { ["192.168.100.200"] = (100, _now.AddMinutes(-5)) };
        engine.CheckDevices(devices);
        Assert.Empty(alerts);

        devices["192.168.100.200"] = (100, _now.AddMinutes(-20));
        engine.CheckDevices(devices);
        engine.CheckDevices(devices);
        var a = Assert.Single(alerts);
        Assert.Equal("device-silent", a.RuleId);
        Assert.Equal("192.168.100.200", a.Key);
    }

    [Fact]
    public void MixedTraffic_FromSimulator_ProducesAlerts()
    {
        var alerts = new List<Alert>();
        var engine = Engine(alerts);
        var gen = new LogGenerator("FG", "FGT1", "+0300", seed: 5);
        var batch = Enumerable.Range(0, 3000).Select(_ => Parse(gen.Next(_now))).ToList();
        engine.OnBatch(batch);
        Assert.Contains(alerts, a => a.RuleId == "admin-bruteforce");
        Assert.Contains(alerts, a => a.RuleId == "ips-critical");
        Assert.Contains(alerts, a => a.RuleId == "virus");
        Assert.DoesNotContain(alerts, a => a.RuleId == "admin-login"); // varsayılan olarak kapalı
    }
}
