using System.Diagnostics;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Core.FortiGate;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

public sealed class FortiGateException(string message, HttpStatusCode? status = null) : Exception(message)
{
    public HttpStatusCode? Status { get; } = status;
}

/// <summary>
/// FortiOS REST API istemcisi — <b>SALT OKUNUR</b>.
/// <list type="bullet">
/// <item>Yalnızca HTTP GET gönderir; başka bir metot kod seviyesinde reddedilir (<see cref="EnsureReadOnly"/>).</item>
/// <item>API anahtarı yalnızca <c>Authorization: Bearer</c> başlığında gönderilir, asla URL'de değil.</item>
/// <item>Sertifika <see cref="CertificatePolicy"/> ile doğrulanır; kullanıcı onayı olmadan hiçbir sertifika kabul edilmez.</item>
/// </list>
/// </summary>
public sealed class FortiGateClient : IDisposable
{
    /// <summary>İzin verilen tek HTTP metodu.</summary>
    public static readonly HttpMethod AllowedMethod = HttpMethod.Get;

    private readonly HttpClient _http;
    private readonly string? _vdom;
    private string? _certError;

    public FortiGateClient(Device d, string apiToken)
    {
        _vdom = string.IsNullOrWhiteSpace(d.Vdom) ? null : d.Vdom.Trim();
        var handler = new SocketsHttpHandler
        {
            ConnectTimeout = TimeSpan.FromSeconds(8),
            UseProxy = false,
            AllowAutoRedirect = false,
            SslOptions =
            {
                RemoteCertificateValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert is null) { _certError = "Sunucu sertifika göndermedi."; return false; }
                    using var c2 = new X509Certificate2(cert);
                    var decision = CertificatePolicy.Evaluate(c2, errors, d.CertMode, d.CertSha256, d.CaPem, d.AllowNameMismatch, DateTimeOffset.UtcNow);
                    _certError = decision.Accepted ? null : decision.Reason;
                    return decision.Accepted;
                },
            },
        };
        _http = new HttpClient(handler) { BaseAddress = new Uri($"https://{d.Host}:{d.Port}/"), Timeout = TimeSpan.FromSeconds(20) };
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", apiToken);
        _http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
    }

    /// <summary>Yalnızca GET'e izin verir. Başka her metot için istisna fırlatır (savunma katmanı).</summary>
    public static void EnsureReadOnly(HttpMethod method)
    {
        if (method != AllowedMethod)
            throw new InvalidOperationException($"Xenon Analyzer FortiGate'e yazma işlemi yapmaz: {method} isteği engellendi.");
    }

    /// <summary>GET isteği. <paramref name="path"/> "api/v2/monitor/..." veya "api/v2/cmdb/..." olmalı.</summary>
    public Task<JsonNode> GetAsync(string path, CancellationToken ct, params (string Key, string Value)[] query)
        => SendAsync(AllowedMethod, path, query, ct);

    private async Task<JsonNode> SendAsync(HttpMethod method, string path, (string Key, string Value)[] query, CancellationToken ct)
    {
        EnsureReadOnly(method);
        if (!path.StartsWith("api/v2/", StringComparison.Ordinal)) throw new ArgumentException("Geçersiz API yolu", nameof(path));

        var q = query.ToList();
        if (_vdom is not null) q.Add(("vdom", _vdom));
        var url = q.Count == 0 ? path : path + "?" + string.Join("&", q.Select(p => Uri.EscapeDataString(p.Key) + "=" + Uri.EscapeDataString(p.Value)));

        using var req = new HttpRequestMessage(method, url);
        HttpResponseMessage res;
        try
        {
            res = await _http.SendAsync(req, ct).ConfigureAwait(false);
        }
        catch (HttpRequestException) when (_certError is not null)
        {
            throw new FortiGateException("HTTPS sertifikası doğrulanamadı: " + _certError);
        }
        catch (HttpRequestException ex)
        {
            throw new FortiGateException("FortiGate'e bağlanılamadı: " + (ex.InnerException?.Message ?? ex.Message));
        }
        catch (TaskCanceledException) when (!ct.IsCancellationRequested)
        {
            throw new FortiGateException("FortiGate yanıt vermedi (zaman aşımı). Adres ve yönetim portunu kontrol edin.");
        }

        using (res)
        {
            var text = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            switch (res.StatusCode)
            {
                case HttpStatusCode.Unauthorized:
                    throw new FortiGateException("API anahtarı reddedildi: anahtar geçersiz ya da Xenon sunucusunun IP'si REST API yöneticisinin 'Trusted Hosts' listesinde değil.", res.StatusCode);
                case HttpStatusCode.Forbidden:
                    throw new FortiGateException("API yöneticisinin bu kaynağı okuma yetkisi yok.", res.StatusCode);
                case HttpStatusCode.NotFound:
                    throw new FortiGateException("Bu FortiOS sürümü veya model bu kaynağı desteklemiyor.", res.StatusCode);
            }
            if (!res.IsSuccessStatusCode)
                throw new FortiGateException($"FortiGate hata döndürdü: {(int)res.StatusCode}", res.StatusCode);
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

    /// <summary>
    /// Sunucunun sunduğu sertifikayı <b>güvenmeden</b> okur (kullanıcıya gösterip onay almak için).
    /// Hiçbir HTTP isteği gönderilmez; yalnızca TLS el sıkışması yapılır.
    /// </summary>
    public static async Task<(CertificateInfo Info, SslPolicyErrors Errors, string Pem)> FetchCertificateAsync(string host, int port, CancellationToken ct)
    {
        X509Certificate2? seen = null;
        var errors = SslPolicyErrors.None;
        using var tcp = new TcpClient();
        using (var cts = CancellationTokenSource.CreateLinkedTokenSource(ct))
        {
            cts.CancelAfter(TimeSpan.FromSeconds(8));
            try { await tcp.ConnectAsync(host, port, cts.Token).ConfigureAwait(false); }
            catch (Exception ex) when (ex is SocketException or OperationCanceledException)
            {
                throw new FortiGateException($"{host}:{port} adresine bağlanılamadı.");
            }
        }

        await using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, err) =>
        {
            if (cert is not null) seen = new X509Certificate2(cert);
            errors = err;
            return false; // asla güvenme: yalnızca oku
        });
        try
        {
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is System.Security.Authentication.AuthenticationException or IOException)
        {
            // beklenen: doğrulama reddedildi
        }

        if (seen is null) throw new FortiGateException("Sunucu TLS sertifikası göndermedi (HTTPS değil mi?).");
        using (seen)
        {
            return (CertificatePolicy.Describe(seen), errors, seen.ExportCertificatePem());
        }
    }

    public void Dispose() => _http.Dispose();
}

/// <summary>Bağlantı testi adımı (şartname M bölümü).</summary>
public sealed record ConnectionCheck(string Id, string Name, string Status, string Message);

/// <summary>Cihaz yönetimi: bağlantı testleri, sertifika onayı, izin listesi ve güvenlik duvarı güncellemesi.</summary>
public sealed class DeviceService
{
    public const string Ok = "ok";
    public const string Warn = "warn";
    public const string Fail = "fail";
    public const string Skip = "skip";

    private readonly DeviceStore _store;
    private readonly IDataProtector _protector;
    private readonly IngestHostedService _ingest;
    private readonly IngestStats _stats;
    private readonly AppOptions _options;
    private readonly ILogger<DeviceService> _logger;

    public DeviceService(DeviceStore store, IDataProtectionProvider dp, IngestHostedService ingest, IngestStats stats, IOptions<AppOptions> options, ILogger<DeviceService> logger)
    {
        _store = store;
        _protector = dp.CreateProtector("Xenon.Devices.v1");
        _ingest = ingest;
        _stats = stats;
        _options = options.Value;
        _logger = logger;
    }

    public string? Protect(string? token) => string.IsNullOrWhiteSpace(token) ? null : _protector.Protect(token.Trim());

    public string? TryUnprotect(Device d)
    {
        if (string.IsNullOrEmpty(d.ApiTokenProtected)) return null;
        try { return _protector.Unprotect(d.ApiTokenProtected); }
        catch (System.Security.Cryptography.CryptographicException) { return null; }
    }

    /// <summary>İzlemeye hazır mı? (anahtar + onaylı sertifika)</summary>
    public static string? NotReadyReason(Device d)
    {
        if (string.IsNullOrEmpty(d.ApiTokenProtected)) return "API anahtarı girilmedi.";
        if (d.CertMode == CertificateMode.NotConfigured) return "HTTPS sertifikası henüz onaylanmadı.";
        return null;
    }

    /// <summary>Şartnamedeki bağlantı testlerini çalıştırır. Hiçbir test FortiGate'e yazmaz.</summary>
    public async Task<List<ConnectionCheck>> RunChecksAsync(Device d, CancellationToken ct)
    {
        var checks = new List<ConnectionCheck>();
        void Add(string id, string name, string status, string msg) => checks.Add(new(id, name, status, msg));

        // Yazma yasağı (kod seviyesinde)
        try
        {
            FortiGateClient.EnsureReadOnly(HttpMethod.Put);
            Add("write-block", "Yetkisiz yazma işlemi engeli", Fail, "PUT isteği engellenmedi!");
        }
        catch (InvalidOperationException)
        {
            Add("write-block", "Yetkisiz yazma işlemi engeli", Ok, "İstemci yalnızca GET gönderebilir; POST/PUT/DELETE kod seviyesinde engellidir.");
        }

        // Sertifika
        try
        {
            var (info, errors, pem) = await FortiGateClient.FetchCertificateAsync(d.Host, d.Port, ct).ConfigureAwait(false);
            using var tmp = X509Certificate2.CreateFromPem(pem);
            var dec = CertificatePolicy.Evaluate(tmp, errors, d.CertMode, d.CertSha256, d.CaPem, d.AllowNameMismatch, DateTimeOffset.UtcNow);
            Add("cert", "HTTPS sertifika testi", dec.Accepted ? Ok : Fail,
                dec.Accepted ? $"Sertifika doğrulandı ({ModeText(d.CertMode)}). Geçerlilik: {info.NotAfter:yyyy-MM-dd}." : dec.Reason!);
        }
        catch (FortiGateException ex)
        {
            Add("cert", "HTTPS sertifika testi", Fail, ex.Message);
        }

        var token = TryUnprotect(d);
        if (token is null)
        {
            Add("api", "REST API bağlantı testi", Skip, "API anahtarı girilmedi veya çözülemedi.");
            return await FinishAsync(d, checks, ct).ConfigureAwait(false);
        }
        if (checks.Any(c => c.Id == "cert" && c.Status == Fail))
        {
            Add("api", "REST API bağlantı testi", Skip, "Sertifika doğrulanmadan API'ye bağlanılmaz.");
            return await FinishAsync(d, checks, ct).ConfigureAwait(false);
        }

        using var c = new FortiGateClient(d, token);

        // Bağlantı + token
        try
        {
            var status = await c.GetAsync("api/v2/monitor/system/status", ct).ConfigureAwait(false);
            var r = status["results"];
            d.Serial = (string?)status["serial"];
            d.Version = (string?)status["version"];
            d.Hostname = MonitorParser.Str(r?["hostname"]);
            var model = string.Join(" ", new[] { MonitorParser.Str(r?["model_name"]), MonitorParser.Str(r?["model_number"]) }.Where(x => x is not null));
            d.Model = model.Length > 0 ? model : MonitorParser.Str(r?["model"]);
            Add("api", "REST API bağlantı testi", Ok, $"{d.Hostname} ({d.Model}) yanıt verdi.");
            Add("token", "API token doğrulaması", Ok, "Anahtar kabul edildi (Authorization: Bearer başlığıyla).");
            Add("trusted", "Trusted Host kontrolü", Ok, $"Bu sunucunun IP'si ({DeviceServiceNet.LocalIpFor(d.Host) ?? "?"}) erişim listesinde.");
        }
        catch (FortiGateException ex) when (ex.Status == HttpStatusCode.Unauthorized)
        {
            Add("api", "REST API bağlantı testi", Ok, "FortiGate'e ulaşıldı.");
            Add("token", "API token doğrulaması", Fail, ex.Message);
            Add("trusted", "Trusted Host kontrolü", Warn, "Anahtar reddedildi; neden geçersiz anahtar veya Trusted Hosts olabilir (FortiGate ikisini ayırt etmez).");
            return await FinishAsync(d, checks, ct).ConfigureAwait(false);
        }
        catch (FortiGateException ex)
        {
            Add("api", "REST API bağlantı testi", Fail, ex.Message);
            return await FinishAsync(d, checks, ct).ConfigureAwait(false);
        }

        // FortiOS sürümü
        var ver = ParseVersion(d.Version);
        Add("version", "FortiOS sürüm uyumluluğu",
            ver is null ? Warn : ver >= new Version(7, 0) ? Ok : ver >= new Version(6, 4) ? Warn : Fail,
            ver is null ? "Sürüm okunamadı." :
            ver >= new Version(7, 0) ? $"{d.Version} destekleniyor (7.0–7.6 test edildi)." :
            ver >= new Version(6, 4) ? $"{d.Version}: bazı metrikler eksik olabilir." : $"{d.Version} desteklenmiyor (en az 6.4 gerekli).");

        // VDOM
        if (string.IsNullOrWhiteSpace(d.Vdom))
            Add("vdom", "VDOM erişim testi", Skip, "VDOM belirtilmedi (varsayılan VDOM kullanılır).");
        else
            await TryAsync("vdom", "VDOM erişim testi", async () => { await c.GetAsync("api/v2/monitor/system/resource/usage", ct, ("interval", "1-min")).ConfigureAwait(false); return $"'{d.Vdom}' VDOM'una erişildi."; }).ConfigureAwait(false);

        // Salt okunur yetki
        await CheckReadOnlyAsync(c, d, Add, ct).ConfigureAwait(false);

        // Metrikler
        await TryAsync("traffic", "Trafik (arayüz) metrikleri testi", async () =>
        {
            var j = await c.GetAsync("api/v2/monitor/system/interface", ct).ConfigureAwait(false);
            return $"{(j["results"] as JsonObject)?.Count ?? 0} arayüz okundu.";
        }).ConfigureAwait(false);
        await TryAsync("vpn", "VPN metrikleri testi", async () =>
        {
            var j = await c.GetAsync("api/v2/monitor/vpn/ipsec", ct).ConfigureAwait(false);
            return $"{(j["results"] as JsonArray)?.Count ?? 0} IPsec tüneli okundu.";
        }).ConfigureAwait(false);

        d.LastOk = DateTimeOffset.UtcNow;
        return await FinishAsync(d, checks, ct).ConfigureAwait(false);

        async Task TryAsync(string id, string name, Func<Task<string>> f)
        {
            try { Add(id, name, Ok, await f().ConfigureAwait(false)); }
            catch (FortiGateException ex) { Add(id, name, ex.Status == HttpStatusCode.Forbidden ? Warn : Fail, ex.Message); }
        }
    }

    private async Task<List<ConnectionCheck>> FinishAsync(Device d, List<ConnectionCheck> checks, CancellationToken ct)
    {
        // Syslog ve SNMP testleri API'den bağımsızdır
        var src = d.EffectiveSyslogSource;
        if (_stats.Devices.TryGetValue(src, out var s))
        {
            var age = DateTimeOffset.UtcNow - s.LastSeen;
            checks.Add(new("syslog", "Syslog alım testi", age < TimeSpan.FromMinutes(5) ? Ok : Warn,
                age < TimeSpan.FromMinutes(5) ? $"{src} adresinden syslog alınıyor ({s.Count:N0} kayıt, son {Math.Max(0, (int)age.TotalSeconds)} sn önce)."
                                              : $"{src} adresinden son syslog {(int)age.TotalMinutes} dk önce geldi."));
        }
        else
        {
            checks.Add(new("syslog", "Syslog alım testi", Warn, $"{src} adresinden henüz syslog gelmedi. Cihazda syslog'un açık olduğunu kontrol edin (komutlar aşağıda)."));
        }
        checks.Add(new("snmp", "SNMPv3 bağlantı testi", Skip, "SNMPv3 toplayıcısı sonraki sürümde eklenecek; metrikler şu an REST API'den alınıyor."));

        d.LastCheck = DateTimeOffset.UtcNow;
        var failed = checks.Where(x => x.Status == Fail).ToList();
        d.LastStatus = failed.Count == 0 ? "ok" : failed[0].Message;
        d.Checks = JsonSerializer.Serialize(checks, AlertStore.Json);
        await _store.UpdateAsync(d, ct).ConfigureAwait(false);
        return checks;
    }

    /// <summary>
    /// API yöneticisinin profilini okuyup yazma yetkisi olup olmadığını denetler. Hiçbir şey yazılmaz.
    /// Profil okunamazsa (System okuma izni yoksa) uyarı verir.
    /// </summary>
    private static async Task CheckReadOnlyAsync(FortiGateClient c, Device d, Action<string, string, string, string> add, CancellationToken ct)
    {
        const string id = "readonly";
        const string name = "Salt okunur yetki testi";
        if (string.IsNullOrWhiteSpace(d.ApiUser))
        {
            add(id, name, Warn, "API kullanıcı adı girilmediği için profil doğrulanamadı. Kullanıcı adını girin.");
            return;
        }
        try
        {
            var u = await c.GetAsync($"api/v2/cmdb/system/api-user/{Uri.EscapeDataString(d.ApiUser.Trim())}", ct).ConfigureAwait(false);
            var user = (u["results"] as JsonArray)?.FirstOrDefault() ?? u["results"];
            var profile = MonitorParser.Str(user?["accprofile"]);
            if (profile is null)
            {
                add(id, name, Warn, "API kullanıcısının profili okunamadı.");
                return;
            }
            if (profile.Equals("super_admin", StringComparison.OrdinalIgnoreCase) || profile.Equals("prof_admin", StringComparison.OrdinalIgnoreCase))
            {
                add(id, name, Fail, $"API kullanıcısı '{profile}' profilinde (tam yetki). Şartname gereği yalnızca okuma yetkili özel bir profil kullanın.");
                return;
            }

            var trust = new List<string>();
            if (user?["trusthost"] is JsonArray th)
                foreach (var t in th) if (MonitorParser.Str(t?["ipv4-trusthost"]) is { } tip && tip != "0.0.0.0 0.0.0.0") trust.Add(tip);
            var trustText = trust.Count == 0 ? " Uyarı: Trusted Hosts tanımlı değil (her IP'den erişilebilir)." : "";

            var p = await c.GetAsync($"api/v2/cmdb/system/accprofile/{Uri.EscapeDataString(profile)}", ct).ConfigureAwait(false);
            var prof = (p["results"] as JsonArray)?.FirstOrDefault() ?? p["results"];
            var writable = FindWritable(prof, "").ToList();
            if (writable.Count > 0)
                add(id, name, Fail, $"'{profile}' profilinde yazma yetkisi var: {string.Join(", ", writable.Take(6))}. Tümünü 'Read' veya 'None' yapın.{trustText}");
            else
            {
                // İzleme için gereken okuma izinleri: eksikse ilgili sayfa boş kalır.
                var needed = new (string Key, string Label)[] { ("sysgrp", "System"), ("netgrp", "Network"), ("vpngrp", "VPN"), ("loggrp", "Log & Report") };
                var missing = needed.Where(n => string.Equals(MonitorParser.Str(prof?[n.Key]), "none", StringComparison.OrdinalIgnoreCase)).Select(n => n.Label).ToList();
                var missText = missing.Count == 0 ? "" : $" Eksik okuma izni: {string.Join(", ", missing)} (ilgili izleme sayfaları boş kalır; 'Read' yapın).";
                add(id, name, trust.Count == 0 || missing.Count > 0 ? Warn : Ok, $"'{profile}' profili yalnızca okuma yetkili.{missText}{trustText}");
            }
        }
        catch (FortiGateException ex) when (ex.Status is HttpStatusCode.Forbidden or HttpStatusCode.NotFound)
        {
            add(id, name, Warn, "Profil doğrulanamadı (API kullanıcısının 'System: Read' izni yok veya kullanıcı adı yanlış). Profilde yazma yetkisi olmadığını elle kontrol edin.");
        }
        catch (FortiGateException ex)
        {
            add(id, name, Warn, "Profil doğrulanamadı: " + ex.Message);
        }
    }

    /// <summary>accprofile JSON'unda "read-write" değerine sahip tüm alanları bulur (iç içe nesneler dahil).</summary>
    public static IEnumerable<string> FindWritable(JsonNode? node, string path)
    {
        switch (node)
        {
            case JsonObject o:
                foreach (var (k, v) in o)
                {
                    if (k is "name" or "q_origin_key" or "comments" or "scope") continue;
                    foreach (var w in FindWritable(v, path.Length == 0 ? k : $"{path}.{k}")) yield return w;
                }
                break;
            case JsonArray a:
                foreach (var v in a)
                    foreach (var w in FindWritable(v, path)) yield return w;
                break;
            case JsonValue v when v.TryGetValue<string>(out var s) && s.Equals("read-write", StringComparison.OrdinalIgnoreCase):
                yield return path;
                break;
        }
    }

    public static Version? ParseVersion(string? v)
    {
        if (string.IsNullOrWhiteSpace(v)) return null;
        var s = v.TrimStart('v', 'V');
        var end = s.IndexOfAny([' ', ',', '-']);
        if (end > 0) s = s[..end];
        return Version.TryParse(s, out var ver) ? ver : null;
    }

    private static string ModeText(CertificateMode m) => m switch
    {
        CertificateMode.System => "sistem güven deposu",
        CertificateMode.Pinned => "onaylı parmak izi",
        CertificateMode.CustomCa => "yüklenen CA",
        _ => "onaylanmadı",
    };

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

    /// <summary>Kullanıcının FortiGate'te kendisinin çalıştıracağı syslog komutları (Xenon yazmaz).</summary>
    public string SyslogCommands(Device d)
    {
        var server = DeviceServiceNet.LocalIpFor(d.Host) ?? "<XENON_SUNUCU_IP>";
        var tcp = _options.Syslog.TcpPorts.Contains(601);
        return $"""
            config log syslogd setting
                set status enable
                set server "{server}"
                set mode {(tcp ? "reliable" : "udp")}
                set port {(tcp ? 601 : _options.Syslog.UdpPort)}
                set facility local7
                set format default
            end
            config log syslogd filter
                set severity information
                set forward-traffic enable
                set local-traffic enable
            end
            config log setting
                set local-in-deny-unicast enable
            end
            """;
    }

    /// <summary>Önerilen salt okunur yönetici profili ve REST API yöneticisi (kullanıcı kendisi çalıştırır).</summary>
    public static string ReadOnlyProfileCommands(string xenonIp) => $"""
        config system accprofile
            edit "xenon-readonly"
                set secfabgrp none
                set ftviewgrp read
                set authgrp none
                set sysgrp read
                set netgrp read
                set loggrp read
                set fwgrp none
                set vpngrp read
                set utmgrp none
                set wanoptgrp none
                set wifi none
            next
        end
        config system api-user
            edit "xenon-api"
                set accprofile "xenon-readonly"
                set vdom "root"
                config trusthost
                    edit 1
                        set ipv4-trusthost {xenonIp} 255.255.255.255
                    next
                end
            next
        end
        execute api-user generate-key xenon-api
        """;
}

internal static class DeviceServiceNet
{
    /// <summary>FortiGate'e hangi yerel IP'den ulaşıldığını bulur.</summary>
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
