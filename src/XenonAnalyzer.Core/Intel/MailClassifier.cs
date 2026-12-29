namespace XenonAnalyzer.Core.Intel;

/// <summary>FortiGate trafik/web loglarındaki e-posta bağlantılarını sağlayıcı ve protokole göre sınıflandırır (içerik okunmaz).</summary>
public static class MailClassifier
{
    public const string Other = "Diğer e-posta sunucusu";

    private static readonly (string Provider, string[] Domains)[] Providers =
    [
        ("Microsoft 365 / Outlook", ["outlook.office365.com", "outlook.office.com", "smtp.office365.com", "outlook.live.com", "outlook.com", "hotmail.com", "autodiscover-s.outlook.com", "attachments.office.net"]),
        ("Gmail / Google Workspace", ["mail.google.com", "gmail.com", "gmail-smtp-in.l.google.com", "mail-attachment.googleusercontent.com"]),
        ("Yandex Mail", ["mail.yandex.com", "mail.yandex.com.tr", "mail.yandex.ru", "smtp.yandex.com", "smtp.yandex.com.tr", "imap.yandex.com", "imap.yandex.com.tr", "pop.yandex.com", "pop.yandex.com.tr"]),
        ("Yahoo Mail", ["mail.yahoo.com"]),
        ("iCloud Mail", ["mail.me.com", "mail.icloud.com"]),
        ("Zoho Mail", ["mail.zoho.com", "mail.zoho.eu", "smtp.zoho.com", "smtp.zoho.eu", "imap.zoho.com", "imap.zoho.eu"]),
        ("Proton Mail", ["mail.proton.me", "protonmail.com"]),
        ("Mail.ru", ["e.mail.ru", "smtp.mail.ru", "imap.mail.ru"]),
    ];

    private static readonly (string Token, string Provider)[] Apps =
    [
        ("outlook", "Microsoft 365 / Outlook"), ("gmail", "Gmail / Google Workspace"), ("yandex.mail", "Yandex Mail"),
        ("yahoo.mail", "Yahoo Mail"), ("protonmail", "Proton Mail"), ("zoho.mail", "Zoho Mail"),
    ];

    /// <summary>Kurumların kendi sunucularında yaygın adlar (ör. mail.firma.com.tr).</summary>
    public static readonly string[] HostPrefixes = ["mail.", "webmail.", "smtp.", "imap.", "pop.", "pop3."];

    public static readonly IReadOnlyDictionary<int, string> Ports = new Dictionary<int, string>
    {
        [25] = "SMTP (25)", [465] = "SMTPS (465)", [587] = "SMTP gönderim (587)", [110] = "POP3 (110)", [995] = "POP3S (995)", [143] = "IMAP (143)", [993] = "IMAPS (993)",
    };

    public static IEnumerable<string> AllDomains => Providers.SelectMany(p => p.Domains);
    public static IEnumerable<string> AppTokens => Apps.Select(a => a.Token);

    public sealed record Mail(string Provider, string Protocol, bool MaybePlain);

    /// <summary>E-posta değilse null.</summary>
    public static Mail? Classify(string? host, string? app, int? port)
    {
        var h = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        string? provider = null;
        if (h.Length > 0)
        {
            foreach (var (name, domains) in Providers)
                if (domains.Any(d => h == d || h.EndsWith("." + d, StringComparison.Ordinal))) { provider = name; break; }
        }
        if (provider is null && !string.IsNullOrEmpty(app))
            provider = Apps.FirstOrDefault(a => app.Contains(a.Token, StringComparison.OrdinalIgnoreCase)).Provider;
        if (provider is null && HostPrefixes.Any(p => h.StartsWith(p, StringComparison.Ordinal))) provider = h;

        if (port is { } n && Ports.TryGetValue(n, out var proto)) return new Mail(provider ?? Other, proto, n is 110 or 143);
        return provider is null ? null : new Mail(provider, "Web / uygulama (HTTPS)", false);
    }
}
