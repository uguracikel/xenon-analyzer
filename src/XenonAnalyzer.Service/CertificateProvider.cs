using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace XenonAnalyzer.Service;

/// <summary>
/// Web panel için HTTPS sertifikasını sağlar. Kullanıcı sertifikası verilmemişse
/// ilk çalıştırmada makine adı ve IP adresleri için kendinden imzalı bir sertifika üretir
/// ve veri klasörüne kaydeder (10 yıl geçerli).
/// </summary>
public static class CertificateProvider
{
    /// <summary>
    /// Windows'ta SChannel (TLS) bellek içi (ephemeral) anahtarlarla çalışmaz: el sıkışma hatası verir ve
    /// bağlantı kapanır. Bu yüzden Windows'ta anahtar makine anahtar deposuna yüklenir (sertifika nesnesi
    /// atılınca silinir); diğer platformlarda bellek içi anahtar kullanılır.
    /// </summary>
    private static X509KeyStorageFlags KeyFlags => OperatingSystem.IsWindows()
        ? X509KeyStorageFlags.MachineKeySet
        : X509KeyStorageFlags.EphemeralKeySet;

    /// <summary>
    /// Sertifikayı yükler ve genel (public) kısmını %ProgramData%\XenonAnalyzer\public\xenon.cer olarak yazar
    /// (veri klasörü başka bir diske taşınmış olsa bile sabit konum).
    /// Masaüstü uygulaması bu dosyayla, bağlandığı sunucunun gerçekten bu servis olduğunu doğrular.
    /// </summary>
    public static X509Certificate2 Load(WebOptions web, string dataDirectory, ILogger? logger = null)
    {
        var cert = LoadInternal(web, dataDirectory, logger);
        try
        {
            var pub = Path.Combine(AppOptions.DefaultDataDirectory(), "public");
            Directory.CreateDirectory(pub);
            File.WriteAllBytes(Path.Combine(pub, "xenon.cer"), cert.Export(X509ContentType.Cert));
            File.WriteAllText(Path.Combine(pub, "panel.json"), $"{{\"httpsPort\": {web.HttpsPort}}}");
        }
        catch (Exception ex)
        {
            logger?.LogWarning(ex, "Genel sertifika dosyası yazılamadı.");
        }
        return cert;
    }

    private static X509Certificate2 LoadInternal(WebOptions web, string dataDirectory, ILogger? logger)
    {
        if (!string.IsNullOrWhiteSpace(web.CertificatePath))
        {
            logger?.LogInformation("Kullanıcı sertifikası yükleniyor: {Path}", web.CertificatePath);
            return new X509Certificate2(web.CertificatePath, web.CertificatePassword, KeyFlags);
        }

        var path = Path.Combine(dataDirectory, "certs", "xenon-selfsigned.pfx");
        if (File.Exists(path))
        {
            var existing = new X509Certificate2(path, (string?)null, KeyFlags);
            if (existing.NotAfter > DateTime.Now.AddDays(30)) return existing;
            logger?.LogWarning("Kendinden imzalı sertifikanın süresi dolmak üzere, yenisi üretiliyor.");
        }

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var cert = CreateSelfSigned();
        File.WriteAllBytes(path, cert.Export(X509ContentType.Pfx));
        logger?.LogInformation("Kendinden imzalı sertifika üretildi: {Path}", path);
        return new X509Certificate2(path, (string?)null, KeyFlags);
    }

    private static X509Certificate2 CreateSelfSigned()
    {
        using var key = RSA.Create(2048);
        var host = Dns.GetHostName();
        var req = new CertificateRequest($"CN={host}, O=Xenon Analyzer", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName(host);
        san.AddDnsName("localhost");
        san.AddIpAddress(IPAddress.Loopback);
        foreach (var ip in LocalAddresses()) san.AddIpAddress(ip);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false)); // serverAuth

        return req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddYears(10));
    }

    private static IEnumerable<IPAddress> LocalAddresses()
    {
        IEnumerable<IPAddress> list;
        try
        {
            list = NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
                .SelectMany(n => n.GetIPProperties().UnicastAddresses)
                .Select(a => a.Address)
                .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                .Distinct()
                .ToList();
        }
        catch (NetworkInformationException)
        {
            list = [];
        }
        return list;
    }
}
