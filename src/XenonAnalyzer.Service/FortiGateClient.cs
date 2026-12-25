using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

public sealed record FortiGateStatus(string? Hostname, string? Serial, string? Model, string? Version);

public sealed class FortiGateException(string message) : Exception(message);

/// <summary>
/// FortiOS REST API istemcisi (API anahtarı ile). FortiGate'ler genelde kendinden imzalı sertifika
/// kullandığı için "ilk bağlantıda güven" (TOFU) uygulanır: ilk bağlantıda sertifika parmak izi
/// kaydedilir, sonraki bağlantılarda birebir eşleşmesi zorunludur.
/// </summary>
public sealed class FortiGateClient : IDisposable
{
    private readonly HttpClient _http;
    private readonly string? _pinned;
    private string? _seen;

    public FortiGateClient(string host, int port, string apiToken, string? pinnedThumbprint)
    {
        _pinned = pinnedThumbprint;
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(8),
            UseProxy = false,
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, cert, _, _) =>
                {
                    if (cert is null) return false;
                    var tp = new X509Certificate2(cert).Thumbprint;
                    _seen = tp;
                    return _pinned is null || string.Equals(_pinned, tp, StringComparison.OrdinalIgnoreCase);
                },
            },
        };
        _http = new HttpClient(handler) { BaseAddress = new Uri($"https://{host}:{port}/"), Timeout = TimeSpan.FromSeconds(20) };
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
    }

    /// <summary>Son bağlantıda görülen sertifika parmak izi (sabitlemek için).</summary>
    public string? SeenThumbprint => _seen;

    public async Task<FortiGateStatus> GetStatusAsync(CancellationToken ct)
    {
        var json = await SendAsync(HttpMethod.Get, "api/v2/monitor/system/status", null, ct).ConfigureAwait(false);
        var r = json["results"];
        var model = string.Join(" ", new[] { (string?)r?["model_name"], (string?)r?["model_number"] }.Where(x => !string.IsNullOrEmpty(x)));
        return new FortiGateStatus(
            (string?)r?["hostname"],
            (string?)json["serial"],
            model.Length > 0 ? model : (string?)r?["model"],
            (string?)json["version"]);
    }

    public Task<JsonNode> GetAsync(string path, CancellationToken ct) => SendAsync(HttpMethod.Get, path, null, ct);

    public Task<JsonNode> PutAsync(string path, object body, CancellationToken ct) => SendAsync(HttpMethod.Put, path, body, ct);

    private async Task<JsonNode> SendAsync(HttpMethod method, string path, object? body, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, path);
        if (body is not null) req.Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");

        HttpResponseMessage res;
        try
        {
            res = await _http.SendAsync(req, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException) when (_pinned is not null && _seen is not null && !string.Equals(_pinned, _seen, StringComparison.OrdinalIgnoreCase))
        {
            throw new FortiGateException($"FortiGate sertifikası değişmiş (beklenen {_pinned[..8]}…, gelen {_seen[..8]}…). Cihaz değiştirildiyse sertifikayı sıfırlayın.");
        }
        catch (HttpRequestException ex)
        {
            throw new FortiGateException("FortiGate'e bağlanılamadı: " + (ex.InnerException?.Message ?? ex.Message));
        }
        catch (TaskCanceledException)
        {
            throw new FortiGateException("FortiGate zaman aşımı (adres veya port yanlış olabilir).");
        }

        using (res)
        {
            var text = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (res.StatusCode == HttpStatusCode.Unauthorized)
                throw new FortiGateException("API anahtarı geçersiz veya bu IP'den erişime izin verilmiyor (REST API yöneticisinin 'Trusted Hosts' ayarını kontrol edin).");
            if (res.StatusCode == HttpStatusCode.Forbidden)
                throw new FortiGateException("API yöneticisinin bu işlem için yetkisi yok (yönetici profiline 'Log & Report: Read/Write' verin).");
            if (!res.IsSuccessStatusCode)
                throw new FortiGateException($"FortiGate hata döndürdü: {(int)res.StatusCode} {Trim(text)}");
            try
            {
                return JsonNode.Parse(text) ?? new JsonObject();
            }
            catch (JsonException)
            {
                throw new FortiGateException("FortiGate beklenmeyen yanıt verdi (REST API kapalı veya port yanlış olabilir).");
            }
        }
    }

    private static string Trim(string s) => s.Length > 200 ? s[..200] : s;

    public void Dispose() => _http.Dispose();
}

/// <summary>Cihaz yönetimi: bağlantı testi, syslog yapılandırması, izin listesi ve güvenlik duvarı güncellemesi.</summary>
public sealed class DeviceService
{
    private readonly DeviceStore _store;
    private readonly IDataProtector _protector;
    private readonly IngestHostedService _ingest;
    private readonly AppOptions _options;
    private readonly ILogger<DeviceService> _logger;

    public DeviceService(DeviceStore store, IDataProtectionProvider dp, IngestHostedService ingest, IOptions<AppOptions> options, ILogger<DeviceService> logger)
    {
        _store = store;
        _protector = dp.CreateProtector("Xenon.Devices.v1");
        _ingest = ingest;
        _options = options.Value;
        _logger = logger;
    }

    public string? Protect(string? token) => string.IsNullOrWhiteSpace(token) ? null : _protector.Protect(token.Trim());

    private string Unprotect(Device d)
    {
        if (string.IsNullOrEmpty(d.ApiTokenProtected)) throw new FortiGateException("Bu cihaz için API anahtarı girilmemiş.");
        try { return _protector.Unprotect(d.ApiTokenProtected); }
        catch (System.Security.Cryptography.CryptographicException) { throw new FortiGateException("Kayıtlı API anahtarı çözülemedi; anahtarı yeniden girin."); }
    }

    public async Task<FortiGateStatus> TestAsync(Device d, CancellationToken ct)
    {
        using var c = new FortiGateClient(d.Host, d.Port, Unprotect(d), d.CertThumbprint);
        try
        {
            var st = await c.GetStatusAsync(ct).ConfigureAwait(false);
            d.CertThumbprint ??= c.SeenThumbprint;
            d.Serial = st.Serial; d.Model = st.Model; d.Version = st.Version; d.Hostname = st.Hostname;
            d.LastStatus = "ok";
            return st;
        }
        catch (FortiGateException ex)
        {
            d.LastStatus = ex.Message;
            throw;
        }
        finally
        {
            d.LastCheck = DateTimeOffset.UtcNow;
            await _store.UpdateAsync(d, CancellationToken.None).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// FortiGate'te syslog'u bu sunucuya yönlendirir. Mevcut syslog ayarı başka bir sunucuya işaret ediyorsa
    /// <paramref name="overwrite"/> false iken işlem yapılmaz ve bilgi döner.
    /// </summary>
    public async Task<string> ConfigureSyslogAsync(Device d, string serverIp, bool reliable, bool overwrite, CancellationToken ct)
    {
        using var c = new FortiGateClient(d.Host, d.Port, Unprotect(d), d.CertThumbprint);
        var current = await c.GetAsync("api/v2/cmdb/log.syslogd/setting", ct).ConfigureAwait(false);
        var r = current["results"];
        var curStatus = (string?)r?["status"];
        var curServer = (string?)r?["server"];
        if (!overwrite && curStatus == "enable" && !string.IsNullOrEmpty(curServer) && curServer != serverIp)
        {
            throw new FortiGateException($"Bu FortiGate'in syslog'u şu an başka bir sunucuya ({curServer}) gönderiyor. Üzerine yazmak için 'Mevcut ayarın üzerine yaz' " +
                   "seçeneğini işaretleyin veya FortiGate'in ikinci syslog yuvasını (syslogd2) elle kullanın.");
        }

        var port = reliable ? (_options.Syslog.TcpPorts.Contains(601) ? 601 : _options.Syslog.TcpPorts.FirstOrDefault()) : _options.Syslog.UdpPort;
        if (port <= 0) throw new FortiGateException(reliable ? "Xenon'da TCP syslog portu açık değil." : "Xenon'da UDP syslog portu açık değil.");

        await c.PutAsync("api/v2/cmdb/log.syslogd/setting", new
        {
            status = "enable",
            server = serverIp,
            mode = reliable ? "reliable" : "udp",
            port,
            facility = "local7",
            format = "default",
        }, ct).ConfigureAwait(false);

        await c.PutAsync("api/v2/cmdb/log.syslogd/filter", new
        {
            severity = "information",
            @forward_traffic = "enable",
            @local_traffic = "enable",
        }.ToFortiNames(), ct).ConfigureAwait(false);

        await c.PutAsync("api/v2/cmdb/log/setting", new Dictionary<string, string> { ["local-in-deny-unicast"] = "enable" }, ct).ConfigureAwait(false);

        d.CertThumbprint ??= c.SeenThumbprint;
        d.LastCheck = DateTimeOffset.UtcNow;
        d.LastStatus = "ok";
        await _store.UpdateAsync(d, ct).ConfigureAwait(false);
        _logger.LogInformation("{Device} syslog yapılandırıldı: {Server}:{Port} ({Mode})", d.Name, serverIp, port, reliable ? "reliable" : "udp");
        return $"Syslog yapılandırıldı: {serverIp}:{port} ({(reliable ? "TCP reliable" : "UDP")}). Loglar birkaç saniye içinde gelmeye başlar.";
    }

    /// <summary>FortiGate'e hangi yerel IP'den ulaşıldığını bulur (syslog sunucu adresi olarak verilecek IP).</summary>
    public static string? LocalIpFor(string host)
    {
        try
        {
            using var s = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp);
            s.Connect(host, 9); // UDP connect paket göndermez, yalnızca yönlendirme seçer
            return (s.LocalEndPoint as IPEndPoint)?.Address.ToString();
        }
        catch (SocketException)
        {
            return null;
        }
    }

    /// <summary>İzin listesini (config.json + kayıtlı cihazlar) alıcıya uygular ve Windows güvenlik duvarını günceller.</summary>
    public async Task ApplyAllowListAsync(CancellationToken ct)
    {
        var devices = await _store.ListAsync(ct).ConfigureAwait(false);
        var list = _options.Syslog.AllowedSources.Concat(devices.Select(d => d.EffectiveSyslogSource))
            .Select(x => x.Trim()).Where(x => IPAddress.TryParse(x, out _)).Distinct().ToList();
        _ingest.Receiver?.UpdateAllowedSources(list);

        if (OperatingSystem.IsWindows() && list.Count > 0)
        {
            var remote = string.Join(",", list);
            foreach (var rule in new[] { "Xenon Analyzer Syslog UDP", "Xenon Analyzer Syslog TCP" })
            {
                RunNetsh($"advfirewall firewall set rule name=\"{rule}\" new remoteip={remote}");
            }
        }
    }

    private void RunNetsh(string args)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("netsh.exe", args) { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true });
            p?.WaitForExit(10_000);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            _logger.LogWarning("Güvenlik duvarı kuralı güncellenemedi: {Message}", ex.Message);
        }
    }
}

internal static class FortiNameExtensions
{
    /// <summary>C# adlarındaki '_' karakterini FortiOS alan adlarındaki '-' karakterine çevirir.</summary>
    public static Dictionary<string, object?> ToFortiNames(this object o)
        => o.GetType().GetProperties().ToDictionary(p => p.Name.Replace('_', '-'), p => p.GetValue(o));
}

/// <summary>Açılışta, alıcı hazır olunca kayıtlı cihazları izin listesine ekler.</summary>
public sealed class DeviceStartupService(DeviceService devices, IngestHostedService ingest, ILogger<DeviceStartupService> logger) : BackgroundService
{
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        for (var i = 0; i < 60 && ingest.Receiver is null && !stoppingToken.IsCancellationRequested; i++)
        {
            await Task.Delay(500, stoppingToken).ConfigureAwait(false);
        }
        try
        {
            await devices.ApplyAllowListAsync(stoppingToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            logger.LogWarning(ex, "Cihaz izin listesi uygulanamadı.");
        }
    }
}
