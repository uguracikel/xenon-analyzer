using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.ServiceProcess;
using System.Text.Json;

namespace XenonAnalyzer.Desktop;

/// <summary>Windows servisi ve panel bağlantı bilgileri.</summary>
internal static class ServiceInfo
{
    public const string ServiceName = "XenonAnalyzer";

    public static string DataDirectory =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XenonAnalyzer");

    /// <summary>Servisin yazdığı public\panel.json dosyasından HTTPS portunu okur (yoksa 8443).</summary>
    public static int GetPanelPort()
    {
        try
        {
            var path = Path.Combine(DataDirectory, "public", "panel.json");
            if (File.Exists(path))
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(path));
                if (doc.RootElement.TryGetProperty("httpsPort", out var p) && p.TryGetInt32(out var port)) return port;
            }
        }
        catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
        {
            // varsayılana düş
        }
        return 8443;
    }

    public static Uri PanelUri => new($"https://localhost:{GetPanelPort()}/");

    /// <summary>Servisin sunduğu sertifikanın parmak izi (public\xenon.cer). Bulunamazsa null.</summary>
    public static string? GetTrustedThumbprint()
    {
        try
        {
            var path = Path.Combine(DataDirectory, "public", "xenon.cer");
            if (!File.Exists(path)) return null;
            using var cert = new X509Certificate2(File.ReadAllBytes(path));
            return cert.Thumbprint;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            return null;
        }
    }

    /// <summary>PEM metnindeki ilk sertifikayı yükler.</summary>
    public static X509Certificate2 CertificateFromPem(string pem)
    {
        const string begin = "-----BEGIN CERTIFICATE-----";
        const string end = "-----END CERTIFICATE-----";
        var b = pem.IndexOf(begin, StringComparison.Ordinal);
        var e = pem.IndexOf(end, StringComparison.Ordinal);
        if (b < 0 || e <= b) throw new System.Security.Cryptography.CryptographicException("Geçersiz PEM");
        var base64 = pem[(b + begin.Length)..e].Replace("\r", "").Replace("\n", "").Trim();
        return new X509Certificate2(Convert.FromBase64String(base64));
    }

    public static ServiceControllerStatus? GetStatus()
    {
        try
        {
            using var sc = new ServiceController(ServiceName);
            return sc.Status;
        }
        catch (InvalidOperationException)
        {
            return null; // servis kurulu değil
        }
    }

    /// <summary>sc.exe'yi yönetici olarak çalıştırır (UAC onayı istenir).</summary>
    public static bool RunScElevated(string arguments)
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo("sc.exe", arguments)
            {
                UseShellExecute = true,
                Verb = "runas",
                WindowStyle = ProcessWindowStyle.Hidden,
            });
            p?.WaitForExit(30_000);
            return p?.ExitCode == 0;
        }
        catch (System.ComponentModel.Win32Exception)
        {
            return false; // kullanıcı UAC'yi reddetti
        }
    }

    public static string StatusText(ServiceControllerStatus? s) => s switch
    {
        null => "Servis kurulu değil",
        ServiceControllerStatus.Running => "Servis çalışıyor",
        ServiceControllerStatus.Stopped => "Servis durdu",
        ServiceControllerStatus.StartPending => "Servis başlatılıyor…",
        ServiceControllerStatus.StopPending => "Servis durduruluyor…",
        _ => "Servis durumu: " + s,
    };
}
