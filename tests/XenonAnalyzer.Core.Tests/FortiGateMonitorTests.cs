using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.FortiGate;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class CertificatePolicyTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    private static X509Certificate2 SelfSigned(string cn, DateTimeOffset from, DateTimeOffset to)
    {
        using var key = RSA.Create(2048);
        var req = new CertificateRequest($"CN={cn}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        using var c = req.CreateSelfSigned(from, to);
        return new X509Certificate2(c.Export(X509ContentType.Cert));
    }

    private static X509Certificate2 Valid(string cn = "FGT80F") => SelfSigned(cn, Now.AddDays(-10), Now.AddYears(1));

    [Fact]
    public void NotConfigured_never_trusts_even_without_errors()
    {
        var c = Valid();
        var d = CertificatePolicy.Evaluate(c, SslPolicyErrors.None, CertificateMode.NotConfigured, null, null, false, Now);
        Assert.False(d.Accepted);
    }

    [Fact]
    public void Pinned_accepts_only_exact_fingerprint_in_any_notation()
    {
        var c = Valid();
        var fp = CertificatePolicy.Sha256Fingerprint(c);
        var colon = string.Join(":", Enumerable.Range(0, fp.Length / 2).Select(i => fp.Substring(i * 2, 2))).ToLowerInvariant();
        Assert.True(CertificatePolicy.Evaluate(c, SslPolicyErrors.RemoteCertificateChainErrors, CertificateMode.Pinned, colon, null, false, Now).Accepted);

        var other = CertificatePolicy.Sha256Fingerprint(Valid());
        Assert.False(CertificatePolicy.Evaluate(c, SslPolicyErrors.None, CertificateMode.Pinned, other, null, false, Now).Accepted);
        Assert.False(CertificatePolicy.Evaluate(c, SslPolicyErrors.None, CertificateMode.Pinned, null, null, false, Now).Accepted);
    }

    [Fact]
    public void Expired_certificate_is_rejected_even_when_pinned()
    {
        var c = SelfSigned("FGT", Now.AddYears(-3), Now.AddDays(-1));
        var d = CertificatePolicy.Evaluate(c, SslPolicyErrors.None, CertificateMode.Pinned, CertificatePolicy.Sha256Fingerprint(c), null, false, Now);
        Assert.False(d.Accepted);
        Assert.Contains("geçerlilik", d.Reason);
    }

    [Fact]
    public void System_mode_requires_no_os_errors()
    {
        var c = Valid();
        Assert.True(CertificatePolicy.Evaluate(c, SslPolicyErrors.None, CertificateMode.System, null, null, false, Now).Accepted);
        Assert.False(CertificatePolicy.Evaluate(c, SslPolicyErrors.RemoteCertificateChainErrors, CertificateMode.System, null, null, false, Now).Accepted);
        Assert.False(CertificatePolicy.Evaluate(c, SslPolicyErrors.RemoteCertificateNameMismatch, CertificateMode.System, null, null, false, Now).Accepted);
    }

    [Fact]
    public void CustomCa_accepts_uploaded_certificate_and_rejects_others()
    {
        var c = Valid();
        var pem = c.ExportCertificatePem();
        Assert.True(CertificatePolicy.Evaluate(c, SslPolicyErrors.RemoteCertificateChainErrors, CertificateMode.CustomCa, null, pem, true, Now).Accepted);
        Assert.False(CertificatePolicy.Evaluate(Valid("baska"), SslPolicyErrors.RemoteCertificateChainErrors, CertificateMode.CustomCa, null, pem, true, Now).Accepted);
        Assert.False(CertificatePolicy.Evaluate(c, SslPolicyErrors.None, CertificateMode.CustomCa, null, null, true, Now).Accepted);
    }
}

public class MonitorParserTests
{
    private static JsonNode J(string s) => JsonNode.Parse(s)!;

    [Fact]
    public void Resource_usage_reads_current_values_and_keeps_missing_as_null()
    {
        var m = MonitorParser.ParseResourceUsage(J("""{"results":{"cpu":[{"current":37}],"mem":[{"current":46}],"session":[{"current":1834}]}}"""));
        Assert.Equal(37.0, m.CpuPercent);
        Assert.Equal(46.0, m.MemPercent);
        Assert.Equal(1834L, m.Sessions);
        Assert.Null(m.DiskPercent);
        Assert.Null(m.SessionSetupRate);
        Assert.Null(m.UptimeSeconds);
        Assert.Empty(m.Temperatures);
    }

    [Fact]
    public void Sensors_keep_only_temperatures()
    {
        var s = MonitorParser.ParseSensors(J("""{"results":[{"name":"CPU","type":"temperature","value":51,"alarm":false},{"name":"FAN1","type":"fan","value":4000}]}"""));
        var t = Assert.Single(s);
        Assert.Equal("CPU", t.Name);
        Assert.Equal(51.0, t.Value);
    }

    [Fact]
    public void Interfaces_merge_monitor_and_cmdb()
    {
        var mon = J("""{"results":{"wan1":{"name":"wan1","ip":"84.44.76.118","mask":24,"link":true,"speed":1000,"rx_bytes":100,"tx_bytes":50}}}""");
        var cmdb = J("""{"results":[{"name":"wan1","role":"wan","type":"physical","status":"up"}]}""");
        var i = Assert.Single(MonitorParser.ParseInterfaces(mon, cmdb));
        Assert.Equal("wan", i.Role);
        Assert.Equal("84.44.76.118/24", i.Ip);
        Assert.Equal(true, i.Link);
        Assert.Equal(1000L, i.SpeedMbps);
        Assert.Null(i.RxErrors);
    }

    [Fact]
    public void Ipsec_status_from_selectors_and_dialup_detection()
    {
        var r = MonitorParser.ParseIpsec(J("""
          {"results":[
            {"name":"GncTkstlSivas","rgwy":"88.247.147.109","type":"automatic","proxyid":[{"status":"up","incoming_bytes":10,"outgoing_bytes":20},{"status":"down"}]},
            {"name":"IPsec-Uzak_0","rgwy":"5.6.7.8","parent":"IPsec-Uzak","xauth_user":"ali","proxyid":[{"status":"up"}]},
            {"name":"IPsec-Uzak","rgwy":"0.0.0.0","proxyid":[]}
          ]}
        """));
        Assert.Equal(3, r.Count);
        Assert.True(r[0].Up);
        Assert.Equal(1, r[0].SelectorsUp);
        Assert.Equal(2, r[0].SelectorsTotal);
        Assert.Equal(10L, r[0].RxBytes);
        Assert.False(r[0].IsDialup);
        Assert.True(r[1].IsDialup);
        Assert.Equal("ali", r[1].User);
        Assert.True(r[2].IsDialup);
        Assert.False(r[2].Up);
    }

    [Fact]
    public void Ha_standalone_has_no_invented_members()
    {
        var h = MonitorParser.ParseHa(null, J("""{"results":{"mode":"standalone"}}"""));
        Assert.Equal("standalone", h.Mode);
        Assert.Empty(h.Members);
    }
}

public class FortiGateAlertTests
{
    private DateTimeOffset _now = new(2026, 12, 28, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void RaiseExternal_respects_cooldown_and_disabled_rules()
    {
        var sink = new List<Alert>();
        var e = new AlertEngine(AlertEngine.DefaultRules(), () => _now);
        e.AlertRaised += sink.Add;

        Assert.True(e.RaiseExternal("fg-wan-down", "1:wan2", "WAN wan2 koptu.", device: "genç"));
        Assert.False(e.RaiseExternal("fg-wan-down", "1:wan2", "WAN wan2 koptu.", device: "genç"));
        Assert.True(e.RaiseExternal("fg-wan-down", "1:wan1", "WAN wan1 koptu."));
        _now = _now.AddMinutes(31);
        Assert.True(e.RaiseExternal("fg-wan-down", "1:wan2", "genç: WAN wan2 koptu.", device: "genç"));

        Assert.False(e.RaiseExternal("fg-sessions", "1", "Oturum sayısı yüksek."));   // varsayılan kapalı
        Assert.False(e.RaiseExternal("yok-boyle-kural", "1", "x"));
        Assert.Null(e.EnabledRule("fg-sessions"));
        Assert.NotNull(e.EnabledRule("fg-cpu"));

        Assert.Equal(3, sink.Count);
        Assert.Equal("WAN wan2 koptu. Cihaz: genç.", sink[0].Message);
        Assert.Equal("genç: WAN wan2 koptu.", sink[2].Message);   // cihaz adı tekrar eklenmez
        Assert.Equal(AlertLevel.Critical, sink[0].Level);
    }

    [Fact]
    public void Importance_levels_follow_event_type_and_severity()
    {
        Assert.Equal(EventImportance.Critical, SecurityEventClassifier.Importance(SecurityEventKind.IpsAttack, "critical", "alert"));
        Assert.Equal(EventImportance.Low, SecurityEventClassifier.Importance(SecurityEventKind.IpsAttack, "low", "alert"));
        Assert.Equal(EventImportance.High, SecurityEventClassifier.Importance(SecurityEventKind.IpsAttack, null, null));
        Assert.Equal(EventImportance.High, SecurityEventClassifier.Importance(SecurityEventKind.VirusDetected, null, "warning"));
        Assert.Equal(EventImportance.Medium, SecurityEventClassifier.Importance(SecurityEventKind.AdminLoginFailed, null, "alert"));
        Assert.Equal(EventImportance.Low, SecurityEventClassifier.Importance(SecurityEventKind.LocalDenied, null, "notice"));
        Assert.Equal(EventImportance.Info, SecurityEventClassifier.Importance(SecurityEventKind.None, null, "information"));
    }
}
