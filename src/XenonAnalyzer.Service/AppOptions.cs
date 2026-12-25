using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

/// <summary>Uygulama ayarları (appsettings.json + %ProgramData%\XenonAnalyzer\config.json).</summary>
public sealed class AppOptions
{
    public const string Section = "Xenon";

    /// <summary>Veritabanı, sertifika ve log dosyalarının tutulduğu klasör.</summary>
    public string DataDirectory { get; set; } = DefaultDataDirectory();

    public WebOptions Web { get; set; } = new();
    public SyslogReceiverOptions Syslog { get; set; } = new();
    public LogPipelineOptions Pipeline { get; set; } = new();
    public RetentionOptions Retention { get; set; } = new();

    /// <summary>Panelde gösterim ve "tz" alanı olmayan loglar için saat dilimi.</summary>
    public string TimeZone { get; set; } = "Europe/Istanbul";

    public static string DefaultDataDirectory()
        => OperatingSystem.IsWindows()
            ? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "XenonAnalyzer")
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "xenon-analyzer");
}

public sealed class WebOptions
{
    /// <summary>Web panelin dinleyeceği HTTPS portu.</summary>
    public int HttpsPort { get; set; } = 8443;

    /// <summary>Dinlenecek adres. "0.0.0.0" = tüm arayüzler (ağdaki diğer bilgisayarlardan erişim).</summary>
    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>Kullanıcının kendi sertifikası (PFX). Boşsa kendinden imzalı sertifika üretilir.</summary>
    public string? CertificatePath { get; set; }
    public string? CertificatePassword { get; set; }

    /// <summary>Oturum süresi (dakika). Kullanıcı aktif oldukça uzar.</summary>
    public int SessionMinutes { get; set; } = 60;
}
