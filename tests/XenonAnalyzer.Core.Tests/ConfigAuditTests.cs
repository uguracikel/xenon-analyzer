using System.Text.Json;
using XenonAnalyzer.Core.Config;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class ConfigAuditTests
{
    // Örnek veriler uydurmadır (RFC 5737 belge adresleri); gerçek cihaz yedeği değildir.
    internal static readonly string Sample = """
        #config-version=FGT80F-7.4.13-FW-build2933-260801:opmode=0:vdom=0:user=admin
        #conf_file_ver=123456
        config system global
            set hostname "Ornek-FW"
            set admintimeout 60
            set admin-ssh-v1 enable
        end
        config system interface
            edit "wan1"
                set ip 203.0.113.2 255.255.255.252
                set allowaccess https
                set type physical
            next
            edit "wan2"
                set mode dhcp
                set allowaccess ping
                set type physical
                set alias "Yedek"
            next
            edit "internal"
                set ip 192.168.100.1 255.255.255.0
                set allowaccess ping https http
            next
            edit "Sube"
                set type tunnel
                set interface "wan1"
            next
        end
        config system admin
            edit "admin"
                set accprofile "super_admin"
                set password ENC SH2COKGIZLIOZET=
            next
            edit "bt"
                set trusthost1 192.168.100.50 255.255.255.255
                set two-factor fortitoken
                set password ENC SH2BASKAOZET=
            next
        end
        config system api-user
            edit "xenon"
                set accprofile "salt_okunur"
                config trusthost
                    edit 1
                        set ipv4-trusthost 192.168.100.55 255.255.255.255
                    next
                end
            next
        end
        config system snmp sysinfo
            set status enable
        end
        config system snmp community
            edit 1
                set name "public"
            next
        end
        config log syslogd setting
            set status enable
            set server "192.168.100.55"
        end
        config firewall address
            edit "all"
            next
            edit "Yerel"
                set subnet 192.168.100.0 255.255.255.0
            next
            edit "Muhasebe"
                set type iprange
                set start-ip 192.168.100.10
                set end-ip 192.168.100.20
            next
            edit "Bos-Nesne"
                set subnet 10.9.9.0 255.255.255.0
            next
            edit "Site"
                set type fqdn
                set fqdn "example.com"
            next
        end
        config firewall service custom
            edit "ALL"
                set protocol IP
            next
            edit "HTTPS"
                set tcp-portrange 443
            next
            edit "WEB"
                set tcp-portrange 80 443
            next
            edit "RDP"
                set tcp-portrange 3389
            next
        end
        config firewall vip
            edit "Sunucu-RDP"
                set extip 203.0.113.2
                set mappedip "192.168.100.10"
                set extintf "wan1"
                set portforward enable
                set extport 53389
                set mappedport 3389
            next
        end
        config vpn ipsec phase1-interface
            edit "Sube"
                set interface "wan1"
                set proposal 3des-md5 aes256-sha256
                set dhgrp 5
                set psksecret ENC COKGIZLIANAHTAR==
                set comments "iki satırlı
        açıklama \"tırnaklı\""
            next
        end
        config vpn ipsec phase2-interface
            edit "Sube-p2"
                set phase1name "Sube"
                set proposal aes256-sha256
                set pfs disable
            next
        end
        config vpn certificate local
            edit "Sunucu"
                set password ENC BUDAGIZLI==
                set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
        MIIGIZLIICERIK
        -----END ENCRYPTED PRIVATE KEY-----"
            next
        end
        config router static
            edit 1
                set gateway 203.0.113.1
                set device "wan1"
            next
            edit 2
                set device "Sube"
            next
        end
        config firewall policy
            edit 1
                set name "Internet"
                set srcintf "internal"
                set dstintf "wan1"
                set action accept
                set srcaddr "all"
                set dstaddr "all"
                set schedule "always"
                set service "ALL"
                set nat enable
            next
            edit 2
                set name "Muhasebe-Web"
                set srcintf "internal"
                set dstintf "wan1"
                set action accept
                set srcaddr "Muhasebe"
                set dstaddr "Site"
                set schedule "always"
                set service "HTTPS"
                set logtraffic all
            next
            edit 3
                set name "RDP-Disaridan"
                set srcintf "wan1"
                set dstintf "internal"
                set action accept
                set srcaddr "all"
                set dstaddr "Sunucu-RDP"
                set schedule "always"
                set service "ALL"
                set logtraffic disable
            next
            edit 4
                set name "Engel"
                set srcintf "internal"
                set dstintf "wan1"
                set srcaddr "Yerel"
                set dstaddr "all"
                set schedule "always"
                set service "WEB"
            next
            edit 5
                set status disable
                set name "Eski"
                set srcintf "internal"
                set dstintf "wan1"
                set action accept
                set srcaddr "all"
                set dstaddr "all"
                set schedule "always"
                set service "ALL"
            next
        end
        """.ReplaceLineEndings("\n");

    private static AuditResult Audit(string conf) => ConfigAudit.Run(FortiConfig.Parse(conf), new DateTime(2026, 12, 31));
    private static AuditFinding? F(AuditResult r, string check, string? target = null) => r.Findings.FirstOrDefault(f => f.Check == check && (target is null || f.Target.Contains(target)));

    [Fact]
    public void Reads_header_and_structure()
    {
        var c = FortiConfig.Parse(Sample);
        Assert.Equal("FGT80F", c.Model);
        Assert.Equal("7.4.13", c.Version);
        Assert.Equal("2933", c.Build);
        Assert.Equal("Ornek-FW", c.Hostname);
        var p1 = c.Root.Section("vpn ipsec phase1-interface")!.Edits.Single();
        Assert.Contains("\"tırnaklı\"", p1.Get("comments"));
        Assert.Equal("3des-md5,aes256-sha256", string.Join(",", p1.List("proposal")));
    }

    [Fact]
    public void Secrets_never_reach_findings_or_snapshot()
    {
        var c = FortiConfig.Parse(Sample);
        var all = JsonSerializer.Serialize(c.ToSnapshot()) + JsonSerializer.Serialize(ConfigAudit.Run(c, DateTime.Now)) + JsonSerializer.Serialize(c.Root);
        foreach (var s in new[] { "GIZLI", "SH2", "OZET", "PRIVATE KEY", "public\"" }) Assert.DoesNotContain(s, all);
        var plain = FortiConfig.Parse("config user local\n edit \"ali\"\n  set passwd \"Duz-Parola1\"\n next\nend\n");
        Assert.DoesNotContain("Duz-Parola1", JsonSerializer.Serialize(plain.Root));
        Assert.NotNull(F(ConfigAudit.Run(plain, DateTime.Now), "SYS-17"));
    }

    [Fact]
    public void Finds_expected_problems()
    {
        var r = Audit(Sample);
        Assert.Equal("wan1,wan2", string.Join(",", r.WanInterfaces));                                 // tünel üzerindeki yol WAN sayılmaz
        Assert.Equal(AuditSeverity.High, F(r, "SYS-01")!.Severity);
        Assert.NotNull(F(r, "SYS-02", "internal"));
        Assert.NotNull(F(r, "SYS-03", "admin"));
        Assert.NotNull(F(r, "SYS-04", "admin"));
        Assert.NotNull(F(r, "SYS-09"));
        Assert.NotNull(F(r, "SYS-12"));
        Assert.Equal(AuditSeverity.High, F(r, "SYS-16")!.Severity);
        Assert.Equal(AuditSeverity.Critical, F(r, "POL-01", "Kural 3")!.Severity);
        Assert.Contains("RDP (3389)", F(r, "POL-01")!.Detail);
        Assert.NotNull(F(r, "POL-02", "Kural 3"));
        Assert.NotNull(F(r, "POL-03", "Kural 1"));
        Assert.Equal(AuditSeverity.Low, F(r, "POL-04", "Kural 1")!.Severity);
        Assert.NotNull(F(r, "POL-06", "Kural 4"));                                       // engelleme kuralı etkisiz
        Assert.NotNull(F(r, "POL-07", "Kural 2"));
        Assert.Contains("Bos-Nesne", F(r, "POL-09")!.Detail);
        Assert.NotNull(F(r, "VPN-01", "Sube"));
        Assert.NotNull(F(r, "VPN-05"));
        Assert.NotNull(F(r, "VPN-06"));
        Assert.Contains("Kural 3", F(r, "LOG-02")!.Detail);
        Assert.Contains("wan2", F(r, "NET-01")!.Target);                                 // DHCP yedek hat ana yolu ezer
    }

    [Fact]
    public void No_false_alarm_for_clean_settings()
    {
        var r = Audit(Sample);
        Assert.Null(F(r, "SYS-03", "bt"));
        Assert.Null(F(r, "SYS-04", "bt"));
        Assert.Null(F(r, "SYS-05"));
        Assert.Null(F(r, "SYS-06"));
        Assert.Null(F(r, "SYS-17"));
        Assert.Null(F(r, "LOG-01"));
        Assert.DoesNotContain(r.Findings, f => f.Target.Contains("Kural 5") && f.Check != "POL-05");
        // Yedek hat statik ve mesafesi büyükse uyarı yok
        var ok = Audit(Sample.Replace("set mode dhcp", "set ip 192.168.50.250 255.255.255.0"));
        Assert.Null(F(ok, "NET-01"));
        Assert.Null(F(Audit(Sample.Replace("set mode dhcp", "set mode dhcp\nset distance 20")), "NET-01"));
    }

    [Theory]
    [InlineData("set groups \"VPN\"")]
    [InlineData("set srcaddr-negate enable")]
    [InlineData("set schedule \"mesai\"")]
    [InlineData("set internet-service enable")]
    [InlineData("set status disable")]
    public void Conditional_rule_does_not_shadow(string extra)
    {
        var r = Audit(Sample.Replace("        set nat enable", "        " + extra));
        Assert.Null(F(r, "POL-06"));
        Assert.Null(F(r, "POL-07"));
    }

    [Fact]
    public void Shadow_uses_address_and_port_containment()
    {
        const string head = """
            config firewall address
                edit "A"
                    set subnet 10.0.0.0 255.255.255.128
                next
                edit "B"
                    set subnet 10.0.0.128 255.255.255.128
                next
                edit "Hepsi"
                    set subnet 10.0.0.0 255.255.255.0
                next
            end
            config firewall addrgrp
                edit "AB"
                    set member "A" "B"
                next
            end
            config firewall service custom
                edit "P1"
                    set tcp-portrange 100-200
                next
                edit "P2"
                    set tcp-portrange 150
                next
                edit "P3"
                    set tcp-portrange 150-250
                next
            end

            """;
        static string Pol(int id, string src, string svc) => $"edit {id}\nset srcintf a\nset dstintf b\nset srcaddr {src}\nset dstaddr all\nset service {svc}\nset action accept\nnext\n";
        PolicyModel M(string s1, string v1, string s2, string v2) => new(FortiConfig.Parse(head + "config firewall policy\n" + Pol(1, s1, v1) + Pol(2, s2, v2) + "end\n").Root);
        bool S(PolicyModel m) => m.Shadows(m.Policies[0], m.Policies[1]);
        Assert.True(S(M("AB", "P1", "Hepsi", "P2")));      // iki yarım ağ birlikte bütün ağı kapsar
        Assert.False(S(M("A", "P1", "Hepsi", "P2")));
        Assert.False(S(M("AB", "P1", "Hepsi", "P3")));     // 201-250 açıkta kalır
        Assert.False(S(M("AB", "Bilinmeyen", "A", "P2")));
    }

    [Fact]
    public void Vdom_backup_is_split()
    {
        var c = FortiConfig.Parse("""
            config vdom
            edit root
            next
            edit Misafir
            next
            end
            config global
            config system global
                set hostname "V"
            end
            end
            config vdom
            edit root
            config firewall policy
                edit 7
                    set action accept
                next
            end
            next
            edit Misafir
            config firewall policy
                edit 9
                    set action accept
                next
            end
            next
            end
            """);
        Assert.Equal("V", c.Hostname);
        Assert.Equal("root,Misafir", string.Join(",", c.Vdoms.Select(v => v.Name)));
        Assert.Equal(2, ConfigAudit.Run(c, DateTime.Now).Policies);
    }

    [Theory]
    [InlineData("")]
    [InlineData("merhaba dünya")]
    [InlineData("#FGBK|4|sifreli")]
    [InlineData("config system global\n set hostname \"yarım")]
    [InlineData("config firewall policy\n edit 1\n  set name a\n")]
    public void Bad_files_are_rejected(string text) => Assert.Throws<FortiConfigException>(() => FortiConfig.Parse(text));

    [Fact]
    public void Diff_shows_changes_but_not_secrets()
    {
        var a = FortiConfig.Parse(Sample).ToSnapshot();
        var after = Sample.Replace("SH2COKGIZLIOZET", "YENIOZET").Replace("set allowaccess https\n", "set allowaccess ping\n").Replace("edit \"Bos-Nesne\"", "edit \"Yeni-Nesne\"");
        var d = ConfigDiff.Compare(a, FortiConfig.Parse(after).ToSnapshot());
        Assert.Equal(3, d.Count);
        Assert.Contains(d, x => x is { Kind: "changed", Path: "system interface / wan1", Key: "allowaccess", Old: "https", New: "ping" });
        Assert.Contains(d, x => x.Kind == "added" && x.Path.EndsWith("Yeni-Nesne"));
        Assert.Contains(d, x => x.Kind == "removed" && x.Path.EndsWith("Bos-Nesne"));
        Assert.Empty(ConfigDiff.Compare(a, a));
        // Windows satır sonlarıyla kaydedilmiş aynı yedek fark üretmez
        Assert.Empty(ConfigDiff.Compare(a, FortiConfig.Parse(Sample.Replace("\n", "\r\n")).ToSnapshot()));
    }

    [Fact]
    public void Score_and_keys_are_stable()
    {
        var r = Audit(Sample);
        Assert.Equal(100, ConfigAudit.Score([]));
        Assert.InRange(ConfigAudit.Score(r.Findings), 0, 60);
        Assert.Equal(string.Join(",", r.Findings.Select(f => f.Key)), string.Join(",", Audit(Sample).Findings.Select(f => f.Key)));
        Assert.Equal(r.Findings.Count, r.Findings.Select(f => f.Key).Distinct().Count());
    }
}
