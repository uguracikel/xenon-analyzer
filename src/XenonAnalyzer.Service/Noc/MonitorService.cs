using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using Microsoft.AspNetCore.DataProtection;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Net;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Noc;

public sealed record CheckResult(bool Up, double? LatencyMs, string? Error, string? Info);

public sealed record ScanHost(string Ip, bool Ping, int[] OpenPorts, string Guess, string? Hostname, string? Vendor, string? Mac, string? Os, long? MonitorId);

/// <summary>
/// Cihaz izleme: ping, TCP port, HTTP(S), SNMP v2c ve RTSP (kamera/NVR) kontrolleri. Durum değişikliklerinde
/// olay kaydı ve alarm üretir; üst cihazı kapalı olan cihazın alarmı bastırılır (alarm gürültüsünü azaltır).
/// Yalnızca okuma/erişilebilirlik kontrolü yapar, hiçbir cihazda ayar değiştirmez.
/// </summary>
public sealed class MonitorService : BackgroundService
{
    private readonly MonitorStore _store;
    private readonly AlertEngine _alerts;
    private readonly AssetStore _assets;
    private readonly IDataProtector _protector;
    private readonly ILogger<MonitorService> _logger;
    private readonly ConcurrentDictionary<long, int> _fails = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _next = new();
    private readonly ConcurrentQueue<(long, DateTimeOffset, bool, double?)> _checks = new();
    private readonly SemaphoreSlim _gate = new(32);
    private volatile List<MonitorItem> _items = [];
    private volatile bool _reload = true;

    private static readonly HttpClient Strict = new(new SocketsHttpHandler { AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(10) }) { Timeout = Timeout.InfiniteTimeSpan };
    // Kullanıcının açıkça "sertifikayı denetleme" seçtiği HTTPS kontrolleri için (yalnızca erişilebilirlik ölçülür, veri gönderilmez)
    private static readonly HttpClient Lenient = new(new SocketsHttpHandler
    {
        AllowAutoRedirect = false, ConnectTimeout = TimeSpan.FromSeconds(10),
        SslOptions = new System.Net.Security.SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
    }) { Timeout = Timeout.InfiniteTimeSpan };

    public MonitorService(MonitorStore store, AlertEngine alerts, AssetStore assets, IDataProtectionProvider dp, ILogger<MonitorService> logger)
    {
        _store = store;
        _alerts = alerts;
        _assets = assets;
        _protector = dp.CreateProtector("Xenon.Monitors.v1");
        _logger = logger;
    }

    public void Reload() => _reload = true;

    public string? Protect(string? v) => string.IsNullOrEmpty(v) ? null : _protector.Protect(v);

    private string? Unprotect(string? v)
    {
        if (string.IsNullOrEmpty(v)) return null;
        try { return _protector.Unprotect(v); }
        catch (System.Security.Cryptography.CryptographicException) { return null; }
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromSeconds(8), ct).ConfigureAwait(false);
        var lastReload = DateTimeOffset.MinValue;
        var lastFlush = DateTimeOffset.UtcNow;
        var lastPurge = DateTimeOffset.MinValue;
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                if (_reload || now - lastReload > TimeSpan.FromSeconds(30))
                {
                    _reload = false;
                    _items = await _store.ListAsync(ct).ConfigureAwait(false);
                    lastReload = now;
                }
                foreach (var m in _items.Where(m => m.Enabled))
                {
                    if (_next.TryGetValue(m.Id, out var due) && due > now) continue;
                    _next[m.Id] = now.AddSeconds(m.IntervalSec);
                    _ = RunCheckAsync(m, ct);
                }
                if (now - lastFlush > TimeSpan.FromSeconds(15))
                {
                    lastFlush = now;
                    await FlushAsync(ct).ConfigureAwait(false);
                }
                if (now - lastPurge > TimeSpan.FromHours(6))
                {
                    lastPurge = now;
                    await _store.PurgeAsync(now.AddDays(-90), now.AddDays(-400), ct).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { _logger.LogWarning(ex, "Cihaz izleme döngüsü hatası."); }
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
        }
        try { await FlushAsync(CancellationToken.None).ConfigureAwait(false); } catch { /* kapanış */ }
    }

    private async Task FlushAsync(CancellationToken ct)
    {
        var batch = new List<(long, DateTimeOffset, bool, double?)>();
        while (batch.Count < 5000 && _checks.TryDequeue(out var c)) batch.Add(c);
        await _store.AddChecksAsync(batch, ct).ConfigureAwait(false);
    }

    private async Task RunCheckAsync(MonitorItem m, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var r = await CheckAsync(m, ct).ConfigureAwait(false);
            var now = DateTimeOffset.UtcNow;
            _checks.Enqueue((m.Id, now, r.Up, r.LatencyMs));
            await ApplyAsync(m, r, now, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { }
        catch (Exception ex) { _logger.LogWarning(ex, "Kontrol hatası: {Name}", m.Name); }
        finally { _gate.Release(); }
    }

    private async Task ApplyAsync(MonitorItem m, CheckResult r, DateTimeOffset now, CancellationToken ct)
    {
        var current = _items.FirstOrDefault(x => x.Id == m.Id) ?? m;
        var prev = current.Status ?? "unknown";
        string next;
        if (r.Up) { _fails[m.Id] = 0; next = "up"; }
        else
        {
            var f = _fails.AddOrUpdate(m.Id, 1, (_, v) => v + 1);
            next = f >= m.FailThreshold ? "down" : prev == "unknown" ? "unknown" : prev;
        }
        DateTimeOffset? changed = next != prev ? now : null;
        current.Status = next;
        current.LastCheck = now;
        current.LatencyMs = r.LatencyMs;
        current.LastError = r.Up ? null : r.Error;
        if (r.Info is not null) current.Info = r.Info;
        if (changed is not null) current.LastChange = changed;
        await _store.SetStatusAsync(m.Id, next, changed, now, r.LatencyMs, r.Up ? null : r.Error, r.Info, ct).ConfigureAwait(false);
        if (changed is null || (prev == "unknown" && next == "up")) return;

        var what = $"{m.Name} ({m.Host}{(m.Port is null ? "" : ":" + m.Port)}, {KindLabel(m.Kind)})";
        if (next == "down")
        {
            var parent = ParentDown(current);
            var msg = parent is null
                ? $"{what} yanıt vermiyor: {r.Error ?? "zaman aşımı"}."
                : $"{what} yanıt vermiyor; üst cihaz {parent} de kapalı olduğu için alarm bastırıldı.";
            await _store.AddEventAsync(m.Id, false, msg, ct).ConfigureAwait(false);
            if (parent is null) _alerts.RaiseExternal("mon-down", "mon:" + m.Id, msg);
        }
        else
        {
            var msg = $"{what} tekrar yanıt veriyor{(r.LatencyMs is { } l ? $" ({l:0} ms)" : "")}.";
            await _store.AddEventAsync(m.Id, true, msg, ct).ConfigureAwait(false);
            if (prev == "down") _alerts.RaiseExternal("mon-up", "mon:" + m.Id, msg);
        }
    }

    private string? ParentDown(MonitorItem m)
    {
        var seen = new HashSet<long>();
        var p = m.Parent;
        while (p is { } s && s.StartsWith("mon:", StringComparison.Ordinal) && long.TryParse(s[4..], out var pid) && seen.Add(pid))
        {
            var pm = _items.FirstOrDefault(x => x.Id == pid);
            if (pm is null) return null;
            if (pm.Status == "down") return pm.Name;
            p = pm.Parent;
        }
        return null;
    }

    public static string KindLabel(string k) => k switch
    {
        "ping" => "ping", "tcp" => "TCP port", "http" => "HTTP", "https" => "HTTPS", "snmp" => "SNMP", "rtsp" => "RTSP", _ => k,
    };

    // ------------------------------------------------------------------ kontroller

    public async Task<CheckResult> CheckAsync(MonitorItem m, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        try
        {
            switch (m.Kind)
            {
                case "ping":
                {
                    using var p = new Ping();
                    var reply = await p.SendPingAsync(m.Host, TimeSpan.FromMilliseconds(m.TimeoutMs), cancellationToken: ct).ConfigureAwait(false);
                    return reply.Status == IPStatus.Success
                        ? new CheckResult(true, reply.RoundtripTime > 0 ? reply.RoundtripTime : sw.Elapsed.TotalMilliseconds, null, null)
                        : new CheckResult(false, null, PingText(reply.Status), null);
                }
                case "tcp":
                    await ConnectAsync(m.Host, m.Port!.Value, m.TimeoutMs, ct).ConfigureAwait(false);
                    return new CheckResult(true, sw.Elapsed.TotalMilliseconds, null, null);
                case "http":
                case "https":
                {
                    var port = m.Port ?? (m.Kind == "https" ? 443 : 80);
                    var path = string.IsNullOrWhiteSpace(m.Path) ? "/" : m.Path.StartsWith('/') ? m.Path : "/" + m.Path;
                    var host = m.Host.Contains(':') && !m.Host.StartsWith('[') ? $"[{m.Host}]" : m.Host;
                    var url = new Uri($"{m.Kind}://{host}:{port}{path}");
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(m.TimeoutMs);
                    using var req = new HttpRequestMessage(HttpMethod.Get, url);
                    req.Headers.UserAgent.ParseAdd("XenonAnalyzer-Monitor/1.0");
                    using var resp = await (m.Kind == "https" && m.TlsIgnore ? Lenient : Strict).SendAsync(req, HttpCompletionOption.ResponseHeadersRead, cts.Token).ConfigureAwait(false);
                    var code = (int)resp.StatusCode;
                    var server = resp.Headers.Server.ToString();
                    var info = $"HTTP {code}{(server.Length > 0 ? " · " + server : "")}";
                    return code < 500 ? new CheckResult(true, sw.Elapsed.TotalMilliseconds, null, info) : new CheckResult(false, null, $"Sunucu hatası: HTTP {code}", info);
                }
                case "snmp":
                {
                    var community = Unprotect(m.CommunityProtected) ?? "public";
                    var oids = new List<string> { SnmpClient.SysName, SnmpClient.SysUpTime, SnmpClient.SysDescr };
                    if (!string.IsNullOrWhiteSpace(m.Path) && SnmpClient.IsValidOid(m.Path)) oids.Add(m.Path.Trim('.'));
                    var vals = await SnmpClient.GetAsync(m.Host, m.Port ?? 161, community, oids, m.TimeoutMs, ct).ConfigureAwait(false);
                    var parts = new List<string>();
                    var name = vals.FirstOrDefault(v => v.Oid == SnmpClient.SysName)?.Text;
                    if (!string.IsNullOrEmpty(name)) parts.Add(name);
                    if (vals.FirstOrDefault(v => v.Oid == SnmpClient.SysUpTime)?.Number is { } ticks) parts.Add("açık kalma: " + SnmpClient.FormatTicks(ticks));
                    var descr = vals.FirstOrDefault(v => v.Oid == SnmpClient.SysDescr)?.Text;
                    if (!string.IsNullOrEmpty(descr)) parts.Add(descr.Length > 120 ? descr[..120] : descr);
                    if (oids.Count > 3 && vals.FirstOrDefault(v => v.Oid == oids[3]) is { } custom)
                        parts.Add($"{oids[3]} = {(custom.Type == "missing" ? "yok" : custom.Text ?? custom.Number?.ToString(System.Globalization.CultureInfo.InvariantCulture) ?? "?")}");
                    return new CheckResult(true, sw.Elapsed.TotalMilliseconds, null, string.Join(" · ", parts));
                }
                case "rtsp":
                {
                    var port = m.Port ?? 554;
                    using var client = await ConnectAsync(m.Host, port, m.TimeoutMs, ct).ConfigureAwait(false);
                    var stream = client.GetStream();
                    stream.ReadTimeout = m.TimeoutMs;
                    var req = Encoding.ASCII.GetBytes($"OPTIONS rtsp://{m.Host}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: XenonAnalyzer-Monitor\r\n\r\n");
                    using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    cts.CancelAfter(m.TimeoutMs);
                    await stream.WriteAsync(req, cts.Token).ConfigureAwait(false);
                    var buf = new byte[2048];
                    var n = await stream.ReadAsync(buf, cts.Token).ConfigureAwait(false);
                    var text = Encoding.ASCII.GetString(buf, 0, n);
                    if (!text.StartsWith("RTSP/", StringComparison.Ordinal)) return new CheckResult(false, null, "Port açık ama RTSP yanıtı yok.", null);
                    var first = text.Split('\n')[0].Trim();
                    var server = text.Split('\n').FirstOrDefault(l => l.StartsWith("Server:", StringComparison.OrdinalIgnoreCase))?[7..].Trim();
                    return new CheckResult(true, sw.Elapsed.TotalMilliseconds, null, first + (server is null ? "" : " · " + server));
                }
                default:
                    return new CheckResult(false, null, "Bilinmeyen kontrol türü.", null);
            }
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new CheckResult(false, null, "Zaman aşımı.", null); }
        catch (Exception ex) when (ex is SocketException or HttpRequestException or IOException or TimeoutException or PingException or InvalidOperationException or InvalidDataException or ArgumentException)
        {
            var msg = ex is PingException pe && pe.InnerException is not null ? pe.InnerException.Message
                : ex is HttpRequestException { InnerException: System.Security.Authentication.AuthenticationException }
                    ? "HTTPS sertifikası doğrulanamadı (cihaz kendinden imzalı sertifika kullanıyorsa 'sertifikayı denetleme' seçeneğini açın)."
                : ex.Message;
            return new CheckResult(false, null, msg.Length > 200 ? msg[..200] : msg, null);
        }
    }

    private static string PingText(IPStatus s) => s switch
    {
        IPStatus.TimedOut => "Ping zaman aşımı.",
        IPStatus.DestinationHostUnreachable => "Hedef erişilemez.",
        IPStatus.DestinationNetworkUnreachable => "Ağ erişilemez.",
        _ => "Ping başarısız: " + s,
    };

    private static async Task<TcpClient> ConnectAsync(string host, int port, int timeoutMs, CancellationToken ct)
    {
        var client = new TcpClient();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeoutMs);
        try
        {
            await client.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    // ------------------------------------------------------------------ ağ tarama (kamera/NVR/yazıcı bulma)

    public static readonly int[] ScanPorts = [554, 80, 443, 8000, 37777, 34567, 8080, 22, 23, 3389, 445, 9100, 161];

    /// <summary>
    /// Bir alt ağdaki (en fazla /24) cihazları TCP port yoklamasıyla bulur. Yalnızca bağlantı açılıp kapatılır.
    /// </summary>
    public async Task<List<ScanHost>> ScanAsync(string cidr, CancellationToken ct)
    {
        var hosts = ExpandCidr(cidr);
        var monitors = await _store.ListAsync(ct).ConfigureAwait(false);
        var assets = await _assets.ListAsync(null, null, null, 5000, ct).ConfigureAwait(false);
        var found = new ConcurrentBag<ScanHost>();
        using var sem = new SemaphoreSlim(48);
        var tasks = hosts.Select(async ip =>
        {
            await sem.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                var open = new ConcurrentBag<int>();
                await Task.WhenAll(ScanPorts.Where(p => p != 161).Select(async p =>
                {
                    try { using var c = await ConnectAsync(ip, p, 500, ct).ConfigureAwait(false); open.Add(p); }
                    catch (Exception ex) when (ex is SocketException or OperationCanceledException) { }
                })).ConfigureAwait(false);
                bool ping = false;
                try { using var pg = new Ping(); ping = (await pg.SendPingAsync(ip, TimeSpan.FromMilliseconds(500), cancellationToken: ct).ConfigureAwait(false)).Status == IPStatus.Success; }
                catch (Exception ex) when (ex is PingException or InvalidOperationException or SocketException) { }
                if (!ping && open.IsEmpty) return;
                var ports = open.OrderBy(x => x).ToArray();
                var a = assets.FirstOrDefault(x => x.Ip == ip);
                found.Add(new ScanHost(ip, ping, ports, Guess(ports, a?.Hostname), a?.Hostname, a?.Vendor, a?.Mac, a?.Os,
                    monitors.FirstOrDefault(mm => mm.Host == ip)?.Id));
            }
            finally { sem.Release(); }
        });
        await Task.WhenAll(tasks).ConfigureAwait(false);
        return found.OrderBy(h => IPAddress.Parse(h.Ip).GetAddressBytes(), ByteComparer.Instance).ToList();
    }

    private sealed class ByteComparer : IComparer<byte[]>
    {
        public static readonly ByteComparer Instance = new();
        public int Compare(byte[]? x, byte[]? y)
        {
            for (var i = 0; i < Math.Min(x!.Length, y!.Length); i++) if (x[i] != y[i]) return x[i].CompareTo(y[i]);
            return x.Length.CompareTo(y.Length);
        }
    }

    public static string Guess(int[] ports, string? hostname) => NetScan.Guess(ports, hostname);

    public static List<string> ExpandCidr(string cidr) => NetScan.ExpandCidr(cidr);
}
