using System.Globalization;
using System.Text;

namespace FortiLogSimulator;

/// <summary>
/// Gerçekçi FortiGate (FortiOS 7.4) syslog satırları üretir. Alan adları ve değer biçimleri
/// FortiOS Log Message Reference'taki örneklere göre seçilmiştir. Üretilen IP'ler ve
/// kullanıcılar tamamen kurgusaldır.
/// </summary>
public sealed class LogGenerator
{
    private readonly Random _rnd;
    private readonly string _devName;
    private readonly string _devId;
    private readonly string _tz;
    private long _sessionId = 100_000;

    private static readonly (string Ip, string Country)[] Attackers =
    [
        ("185.216.145.180", "Netherlands"), ("147.185.133.220", "United States"), ("45.155.205.12", "Russian Federation"),
        ("103.145.13.77", "China"), ("194.26.29.104", "Seychelles"), ("80.94.95.115", "Romania"),
        ("162.142.125.9", "United States"), ("218.92.0.31", "China"), ("91.240.118.172", "Russian Federation"),
        ("179.43.180.106", "Brazil"), ("5.188.206.14", "Russian Federation"), ("61.177.172.140", "China"),
        ("141.98.11.62", "Lithuania"), ("88.214.25.17", "Ukraine"), ("196.251.70.20", "Germany"),
    ];

    private static readonly string[] IpsAttacks =
    [
        "Fortinet.FortiOS.SSL.VPN.Heap.Buffer.Overflow|53212|critical",
        "Fortinet.FortiOS.Authentication.Bypass|51006|critical",
        "Apache.Log4j.Error.Log.Remote.Code.Execution|51006|critical",
        "HTTP.URI.SQL.Injection|15621|high",
        "Nmap.Script.Scanner|39890|low",
        "SSH.Brute.Force.Login|14526|medium",
        "MS.Windows.SMB.Server.SMBv1.Remote.Code.Execution|43796|critical",
        "Masscan.Scanner|43567|low",
        "PHP.CGI.Argument.Injection|33162|high",
        "Zgrab.Scanner|47143|info",
    ];

    private static readonly string[] Viruses =
    [
        "EICAR_TEST_FILE", "W32/Agent.ABC!tr", "JS/Miner.BP!tr", "MSOffice/Downloader.X!tr", "W32/Emotet.A!tr",
    ];

    private static readonly (string Host, string Cat, string Action)[] WebSites =
    [
        ("www.google.com", "Search Engines and Portals", "passthrough"),
        ("www.youtube.com", "Streaming Media and Download", "passthrough"),
        ("outlook.office365.com", "Information Technology", "passthrough"),
        ("www.facebook.com", "Social Networking", "passthrough"),
        ("www.sahibinden.com", "Shopping", "passthrough"),
        ("www.hurriyet.com.tr", "News and Media", "passthrough"),
        ("login-microsoft-verify.xyz", "Phishing", "blocked"),
        ("bet-casino-online.example", "Gambling", "blocked"),
        ("free-miner-pool.example", "Crypto Mining", "blocked"),
        ("drive.google.com", "File Sharing and Storage", "passthrough"),
        ("web.whatsapp.com", "Instant Messaging", "passthrough"),
        ("chatgpt.com", "Artificial Intelligence Technology", "passthrough"),
        ("claude.ai", "Artificial Intelligence Technology", "passthrough"),
        ("wetransfer.com", "File Sharing and Storage", "passthrough"),
        ("net.anydesk.com", "Remote Access", "passthrough"),
    ];

    private static readonly string[] Os = ["Windows 11", "Windows 10", "Android", "macOS", "Linux"];

    private static readonly string[] LanUsers = ["ugur", "nedim", "kemal", "muhasebe1", "ihracat2", ""];
    private static readonly string[] VpnUsers = ["uguracikel", "nedim", "ugur"];
    private static readonly string[] BruteUsers = ["admin", "administrator", "root", "fortinet", "test", "user", "guest"];

    public LogGenerator(string devName, string devId, string tz = "+0300", int? seed = null)
    {
        _devName = devName;
        _devId = devId;
        _tz = tz;
        _rnd = seed.HasValue ? new Random(seed.Value) : new Random();
    }

    /// <summary>Ağırlıklı rastgele bir log satırı üretir (gerçek ağdaki dağılıma yakın).</summary>
    public string Next(DateTimeOffset now)
    {
        var r = _rnd.Next(1000);
        return r switch
        {
            < 600 => TrafficForward(now),
            < 750 => WebFilter(now),
            < 860 => TrafficLocalDeny(now),
            < 920 => Ips(now),
            < 950 => AdminLoginFailed(now),
            < 975 => VpnEvent(now),
            < 985 => Virus(now),
            < 990 => SystemPerf(now),
            < 993 => EmailFilter(now),
            < 996 => MailTraffic(now),
            _ => AdminLoginSuccess(now),
        };
    }

    // ------------------------------------------------------------------ üreticiler

    public string TrafficForward(DateTimeOffset now)
    {
        var (host, _, _) = Pick(WebSites);
        var src = LanIp();
        var sb = Header(now, "0000000013", "traffic", "forward", "notice");
        sb.Append($" srcip={src} srcport={_rnd.Next(49152, 65535)} srcintf=\"internal\" srcintfrole=\"lan\"");
        sb.Append($" dstip={PublicIp()} dstport=443 dstintf=\"wan1\" dstintfrole=\"wan\" srccountry=\"Reserved\" dstcountry=\"United States\"");
        sb.Append($" sessionid={NextSession()} proto=6 action=\"close\" policyid=1 policytype=\"policy\" poluuid=\"9c1f0b3e-1a2b-51ee-0000-000000000001\" policyname=\"LAN to WAN1\"");
        sb.Append($" service=\"HTTPS\" trandisp=\"snat\" transip=84.44.76.118 transport={_rnd.Next(1024, 65535)}");
        sb.Append($" appcat=\"unscanned\" duration={_rnd.Next(1, 600)} sentbyte={_rnd.Next(500, 200_000)} rcvdbyte={_rnd.Next(1_000, 5_000_000)} sentpkt={_rnd.Next(5, 500)} rcvdpkt={_rnd.Next(5, 5000)}");
        sb.Append($" hostname=\"{host}\"");
        // FortiGate cihaz tanıma alanları (IP'ye bağlı sabit değerler: envanter testi için)
        var last = int.Parse(src[(src.LastIndexOf('.') + 1)..], System.Globalization.CultureInfo.InvariantCulture);
        sb.Append($" srcmac=\"00:50:56:a1:{last / 256:x2}:{last % 256:x2}\" srcname=\"PC-{last:000}\" osname=\"{Os[last % Os.Length]}\" srchwvendor=\"{(last % 2 == 0 ? "Dell" : "HP")}\"");
        var user = Pick(LanUsers);
        if (user.Length > 0) sb.Append($" user=\"{user}\"");
        return sb.ToString();
    }

    public string TrafficLocalDeny(DateTimeOffset now)
    {
        var (ip, country) = Pick(Attackers);
        var port = Pick(new[] { 4443, 9443, 22, 23, 3389, 8080, 445, 1433, 5060, 8443 });
        var sb = Header(now, "0001000014", "traffic", "local", "notice");
        sb.Append($" srcip={ip} srcport={_rnd.Next(1024, 65535)} srcintf=\"wan1\" srcintfrole=\"wan\" dstip=84.44.76.118 dstport={port} dstintf=\"root\" dstintfrole=\"undefined\"");
        sb.Append($" srccountry=\"{country}\" dstcountry=\"Turkey\" sessionid={NextSession()} proto=6 action=\"deny\" policyid=0 policytype=\"local-in-policy\"");
        sb.Append($" service=\"tcp/{port}\" trandisp=\"noop\" app=\"tcp/{port}\" duration=0 sentbyte=0 rcvdbyte=0 sentpkt=0 rcvdpkt=0 appcat=\"unscanned\" crscore=5 craction=262144 crlevel=\"low\"");
        return sb.ToString();
    }

    public string Ips(DateTimeOffset now)
    {
        var (ip, country) = Pick(Attackers);
        var parts = Pick(IpsAttacks).Split('|');
        var dstPort = parts[0].Contains("SSL.VPN") ? 9443 : parts[0].Contains("SMB") ? 445 : parts[0].Contains("SSH") ? 22 : 443;
        var sb = Header(now, "0419016384", "utm", "ips", "alert");
        sb.Append($" eventtype=\"signature\" severity=\"{parts[2]}\" srcip={ip} srccountry=\"{country}\" dstip=84.44.76.118 dstcountry=\"Turkey\"");
        sb.Append($" srcintf=\"wan1\" srcintfrole=\"wan\" dstintf=\"root\" dstintfrole=\"undefined\" sessionid={NextSession()} action=\"dropped\" proto=6");
        sb.Append($" service=\"HTTPS\" policyid=0 poluuid=\"00000000-0000-0000-0000-000000000000\" policytype=\"local-in-policy\"");
        sb.Append($" attack=\"{parts[0]}\" srcport={_rnd.Next(1024, 65535)} dstport={dstPort} direction=\"outgoing\" attackid={parts[1]} profile=\"default\"");
        sb.Append($" ref=\"http://www.fortinet.com/ids/VID{parts[1]}\" incidentserialno={_rnd.Next(100_000_000, 999_999_999)}");
        sb.Append($" msg=\"web_server: {parts[0]},\" crscore=50 craction=4096 crlevel=\"critical\"");
        return sb.ToString();
    }

    public string Virus(DateTimeOffset now)
    {
        var virus = Pick(Viruses);
        var src = LanIp();
        var sb = Header(now, "0211008192", "utm", "virus", "warning");
        sb.Append($" eventtype=\"infected\" msg=\"File is infected.\" action=\"blocked\" service=\"{(_rnd.Next(4) == 0 ? "SMTP" : "HTTPS")}\" sessionid={NextSession()}");
        sb.Append($" srcip={src} dstip={PublicIp()} srcport={_rnd.Next(49152, 65535)} dstport=443 srcintf=\"internal\" srcintfrole=\"lan\" dstintf=\"wan1\" dstintfrole=\"wan\"");
        sb.Append($" policyid=1 proto=6 direction=\"incoming\" filename=\"invoice_{_rnd.Next(1000, 9999)}.zip\" quarskip=\"File-was-not-quarantined\"");
        sb.Append($" virus=\"{virus}\" viruscat=\"Virus\" dtype=\"av-engine\" ref=\"http://www.fortinet.com/ve?vn={Uri.EscapeDataString(virus)}\"");
        sb.Append($" virusid={_rnd.Next(1_000_000, 9_999_999)} url=\"https://files.example.net/dl/invoice.zip\" profile=\"default\" agent=\"Chrome/120.0\" analyticssubmit=\"false\"");
        var user = Pick(LanUsers);
        if (user.Length > 0) sb.Append($" user=\"{user}\"");
        return sb.ToString();
    }

    private static readonly string[] MailFrom = ["fatura@e-fatura-portal.xyz", "noreply@kargo-takip.top", "satis@tedarikci.com.tr", "info@banka-guvenlik.click", "ik@firma.com.tr"];
    private static readonly string[] MailTo = ["muhasebe@firma.com.tr", "satis@firma.com.tr", "ik@firma.com.tr", "bt@firma.com.tr"];

    private static readonly (string Host, int Port, string Service)[] MailServers =
        [("outlook.office365.com", 443, "HTTPS"), ("smtp.gmail.com", 465, "SMTPS"), ("mail.firma.com.tr", 993, "IMAPS"), ("mail.firma.com.tr", 587, "SMTP"), ("mail.firma.com.tr", 110, "POP3"), ("", 25, "SMTP")];

    public string MailTraffic(DateTimeOffset now)
    {
        var (host, port, svc) = Pick(MailServers);
        var src = LanIp();
        var last = int.Parse(src[(src.LastIndexOf('.') + 1)..], System.Globalization.CultureInfo.InvariantCulture);
        var sb = Header(now, "0000000013", "traffic", "forward", "notice");
        sb.Append($" srcip={src} srcport={_rnd.Next(49152, 65535)} srcintf=\"internal\" srcintfrole=\"lan\" dstip={PublicIp()} dstport={port} dstintf=\"wan1\" dstintfrole=\"wan\" srccountry=\"Reserved\" dstcountry=\"Turkey\"");
        sb.Append($" sessionid={NextSession()} proto=6 action=\"close\" policyid=1 service=\"{svc}\" duration=12 sentbyte={_rnd.Next(2_000, 3_000_000)} rcvdbyte={_rnd.Next(2_000, 2_000_000)} srcname=\"PC-{last:000}\"");
        if (host.Length > 0) sb.Append($" hostname=\"{host}\"");
        return sb.ToString();
    }

    public string EmailFilter(DateTimeOffset now)
    {
        var from = Pick(MailFrom);
        var spam = from.EndsWith(".xyz", StringComparison.Ordinal) || from.EndsWith(".top", StringComparison.Ordinal) || from.EndsWith(".click", StringComparison.Ordinal);
        var sb = Header(now, spam ? "0510020511" : "0508020491", "utm", "emailfilter", spam ? "notice" : "information");
        sb.Append($" eventtype=\"{(spam ? "spam" : "smtp")}\" policyid=3 sessionid={NextSession()} srcip={PublicIp()} srcport={_rnd.Next(1024, 65535)} srcintf=\"wan1\" srcintfrole=\"wan\"");
        sb.Append($" dstip=192.168.100.20 dstport=25 dstintf=\"internal\" dstintfrole=\"lan\" proto=6 service=\"SMTP\" profile=\"default\" action=\"{(spam ? (_rnd.Next(2) == 0 ? "blocked" : "tagged") : "log-only")}\"");
        sb.Append($" from=\"{from}\" to=\"{Pick(MailTo)}\" sender=\"{from}\" recipient=\"{Pick(MailTo)}\" direction=\"incoming\" subject=\"{(spam ? "Hesabiniz askiya alindi" : "Siparis " + _rnd.Next(1000, 9999))}\" size=\"{_rnd.Next(2_000, 900_000)}\" attachment=\"{(_rnd.Next(3) == 0 ? "yes" : "no")}\"");
        sb.Append($" msg=\"{(spam ? "SPAM: FortiGuard - AntiSpam ip check" : "general email log")}\"");
        return sb.ToString();
    }

    public string WebFilter(DateTimeOffset now)
    {
        var (host, cat, action) = Pick(WebSites);
        var blocked = action == "blocked";
        var sb = Header(now, blocked ? "0316013056" : "0317013312", "utm", "webfilter", blocked ? "warning" : "notice");
        sb.Append($" eventtype=\"ftgd_{(blocked ? "blk" : "allow")}\" policyid=1 sessionid={NextSession()}");
        var user = Pick(LanUsers);
        if (user.Length > 0) sb.Append($" user=\"{user}\"");
        sb.Append($" srcip={LanIp()} srcport={_rnd.Next(49152, 65535)} srcintf=\"internal\" srcintfrole=\"lan\" dstip={PublicIp()} dstport=443 dstintf=\"wan1\" dstintfrole=\"wan\"");
        sb.Append($" proto=6 service=\"HTTPS\" hostname=\"{host}\" profile=\"monitor-all\" action=\"{action}\" reqtype=\"direct\" url=\"https://{host}/\" sentbyte={_rnd.Next(100, 2000)} rcvdbyte=0 direction=\"outgoing\"");
        sb.Append($" msg=\"URL belongs to {(blocked ? "a denied" : "an allowed")} category in policy\" method=\"domain\" cat={_rnd.Next(1, 90)} catdesc=\"{cat}\"");
        return sb.ToString();
    }

    public string AdminLoginFailed(DateTimeOffset now)
    {
        var (ip, _) = Pick(Attackers);
        var user = Pick(BruteUsers);
        var sb = Header(now, "0100032002", "event", "system", "alert");
        sb.Append($" logdesc=\"Admin login failed\" sn=\"0\" user=\"{user}\" ui=\"https({ip})\" method=\"https\" srcip={ip} dstip=84.44.76.118");
        sb.Append($" action=\"login\" status=\"failed\" reason=\"passwd_invalid\" msg=\"Administrator {user} login failed from https({ip}) because of invalid password\"");
        return sb.ToString();
    }

    public string AdminLoginSuccess(DateTimeOffset now)
    {
        var src = "192.168.100." + _rnd.Next(10, 60);
        var sb = Header(now, "0100032001", "event", "system", "information");
        sb.Append($" logdesc=\"Admin login successful\" sn=\"{_rnd.Next(1_700_000_000, 1_800_000_000)}\" user=\"admin\" ui=\"https({src})\" method=\"https\" srcip={src} dstip=192.168.100.200");
        sb.Append($" action=\"login\" profile=\"super_admin\" status=\"success\" reason=\"none\" msg=\"Administrator admin logged in successfully from https({src})\"");
        return sb.ToString();
    }

    public string VpnEvent(DateTimeOffset now)
    {
        var r = _rnd.Next(10);
        if (r < 5)
        {
            // dışarıdan IPsec phase 1 tarama/başarısız deneme
            var (ip, country) = Pick(Attackers);
            var sb = Header(now, "0101037124", "event", "vpn", "error");
            sb.Append($" logdesc=\"IPsec phase 1 error\" msg=\"IPsec phase 1 error\" action=\"negotiate\" remip={ip} locip=84.44.76.118 remport=500 locport=500 outintf=\"wan1\"");
            sb.Append($" cookies=\"{RandHex(16)}/0000000000000000\" user=\"N/A\" group=\"N/A\" useralt=\"N/A\" xauthuser=\"N/A\" xauthgroup=\"N/A\" assignip=N/A vpntunnel=\"IPsec-Uzak\"");
            sb.Append($" status=\"negotiate_error\" reason=\"peer SA proposal not match local policy\" peer_notif=\"NOT-APPLICABLE\" srccountry=\"{country}\"");
            return sb.ToString();
        }
        if (r < 7)
        {
            // SSL-VPN başarısız giriş
            var (ip, country) = Pick(Attackers);
            var user = Pick(BruteUsers);
            var sb = Header(now, "0101039426", "event", "vpn", "alert");
            sb.Append($" logdesc=\"SSL VPN login fail\" action=\"ssl-login-fail\" tunneltype=\"ssl-web\" tunnelid=0 remip={ip} srccountry=\"{country}\"");
            sb.Append($" user=\"{user}\" group=\"N/A\" dst_host=\"N/A\" reason=\"sslvpn_login_permission_denied\" msg=\"SSL user failed to logged in\"");
            return sb.ToString();
        }

        // meşru kullanıcının IPsec tüneli açılması
        var vu = Pick(VpnUsers);
        var rem = $"176.55.{_rnd.Next(1, 254)}.{_rnd.Next(1, 254)}";
        var up = Header(now, "0101037138", "event", "vpn", "notice");
        up.Append($" logdesc=\"IPsec connection status changed\" msg=\"IPsec connection status change\" action=\"tunnel-up\" remip={rem} locip=84.44.76.118 remport=4500 locport=4500 outintf=\"wan1\"");
        up.Append($" cookies=\"{RandHex(16)}/{RandHex(16)}\" user=\"{rem}\" group=\"N/A\" useralt=\"N/A\" xauthuser=\"{vu}\" xauthgroup=\"VPN Users\" assignip=10.212.135.{_rnd.Next(1, 20)}");
        up.Append($" vpntunnel=\"IPsec-Uzak_0\" tunnelip=N/A tunnelid={_rnd.Next(100_000, 999_999)} tunneltype=\"ipsec\" duration=0 sentbyte=0 rcvdbyte=0 nextstat=0 srccountry=\"Turkey\"");
        return up.ToString();
    }

    public string SystemPerf(DateTimeOffset now)
    {
        var sb = Header(now, "0100040704", "event", "system", "notice");
        sb.Append($" logdesc=\"System performance statistics\" action=\"perf-stats\" cpu={_rnd.Next(1, 40)} mem={_rnd.Next(38, 50)} totalsession={_rnd.Next(800, 2500)}");
        sb.Append($" disk=0 bandwidth=\"{_rnd.Next(100, 9000)}/{_rnd.Next(100, 20000)}\" setuprate={_rnd.Next(5, 80)} disklograte=0 fazlograte=0 freediskstorage=0 sysuptime={_rnd.Next(100, 100000)} waninfo=\"name=wan1,bytes=0/0,packets=0/0\" msg=\"Performance statistics\"");
        return sb.ToString();
    }

    // ------------------------------------------------------------------ yardımcılar

    private StringBuilder Header(DateTimeOffset now, string logId, string type, string subtype, string level)
    {
        var local = now.ToOffset(ParseTz(_tz));
        var eventTimeNs = now.ToUnixTimeMilliseconds() * 1_000_000L + _rnd.Next(0, 999_999);
        var pri = level switch { "alert" => 185, "error" => 187, "warning" => 188, "notice" => 189, _ => 190 }; // facility local7
        var sb = new StringBuilder(512);
        sb.Append(CultureInfo.InvariantCulture, $"<{pri}>date={local:yyyy-MM-dd} time={local:HH:mm:ss} devname=\"{_devName}\" devid=\"{_devId}\"");
        sb.Append(CultureInfo.InvariantCulture, $" eventtime={eventTimeNs} tz=\"{_tz}\" logid=\"{logId}\" type=\"{type}\" subtype=\"{subtype}\" level=\"{level}\" vd=\"root\"");
        return sb;
    }

    private static TimeSpan ParseTz(string tz)
    {
        var sign = tz.StartsWith('-') ? -1 : 1;
        var d = tz.TrimStart('+', '-');
        return sign * new TimeSpan(int.Parse(d[..2], CultureInfo.InvariantCulture), int.Parse(d[2..], CultureInfo.InvariantCulture), 0);
    }

    private T Pick<T>(IReadOnlyList<T> items) => items[_rnd.Next(items.Count)];

    private string LanIp() => $"192.168.100.{_rnd.Next(15, 199)}";

    private string PublicIp() => $"{Pick(new[] { 142, 172, 104, 13, 20, 52, 151, 31 })}.{_rnd.Next(0, 255)}.{_rnd.Next(0, 255)}.{_rnd.Next(1, 254)}";

    private long NextSession() => Interlocked.Increment(ref _sessionId);

    private string RandHex(int len)
    {
        Span<byte> b = stackalloc byte[len / 2];
        _rnd.NextBytes(b);
        return Convert.ToHexString(b).ToLowerInvariant();
    }
}
