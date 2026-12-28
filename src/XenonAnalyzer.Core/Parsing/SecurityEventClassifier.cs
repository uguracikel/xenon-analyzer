using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Core.Parsing;

/// <summary>Panelde ve alarmlarda kullanılan güvenlik olayı türleri.</summary>
public enum SecurityEventKind
{
    None = 0,
    AdminLoginFailed,
    AdminLoginSucceeded,
    VpnLoginFailed,
    VpnLoginSucceeded,
    VpnTunnelUp,
    VpnTunnelDown,
    ConfigChanged,
    IpsAttack,
    VirusDetected,
    WebBlocked,
    LocalDenied,
    /// <summary>Tehdit istihbaratı listesindeki IP/alan adıyla iletişim.</summary>
    IocMatch,
}

/// <summary>Olay önem derecesi (şartname: INFO, LOW, MEDIUM, HIGH, CRITICAL).</summary>
public enum EventImportance
{
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3,
    Critical = 4,
}

/// <summary>
/// Ayrıştırılmış bir logun hangi güvenlik olayı olduğunu belirler.
/// FortiOS sürümleri arasında logdesc metinleri az da olsa değişebildiği için
/// hem logid hem de logdesc/action/status birlikte değerlendirilir.
/// </summary>
public static class SecurityEventClassifier
{
    // FortiOS log ID'leri (Log Message Reference). Metin tabanlı kontroller her durumda
    // yedek olarak çalışır; ID'ler gerçek cihaz loglarıyla doğrulanmalıdır (TODO).
    private const string LogIdAdminLoginSuccess = "0100032001";
    private const string LogIdAdminLoginFailed = "0100032002";
    private const string LogIdConfigObjAttr = "0100044547";
    private const string LogIdConfigObjAdd = "0100044546";
    private const string LogIdConfigObjDel = "0100044545";

    public static SecurityEventKind Classify(LogEntry e)
    {
        if (e.Ioc is not null) return SecurityEventKind.IocMatch;
        switch (e.Category)
        {
            case LogCategory.Ips:
                return IsBlockingOrDetected(e.Action) ? SecurityEventKind.IpsAttack : SecurityEventKind.None;

            case LogCategory.Virus:
                return SecurityEventKind.VirusDetected;

            case LogCategory.WebFilter:
                return Eq(e.Action, "blocked") ? SecurityEventKind.WebBlocked : SecurityEventKind.None;

            case LogCategory.TrafficLocal:
                return Eq(e.Action, "deny") ? SecurityEventKind.LocalDenied : SecurityEventKind.None;

            case LogCategory.EventSystem:
                return ClassifySystem(e);

            case LogCategory.EventVpn:
            case LogCategory.EventUser:
                return ClassifyVpn(e);

            default:
                return SecurityEventKind.None;
        }
    }

    /// <summary>
    /// Önem derecesi. IPS için FortiGate'in verdiği şiddet kullanılır; diğer olaylar için olay türüne
    /// ve FortiGate log seviyesine (emergency…debug) göre belirlenir.
    /// </summary>
    public static EventImportance Importance(SecurityEventKind kind, string? severity, string? level) => kind switch
    {
        SecurityEventKind.IocMatch => EventImportance.Critical,
        SecurityEventKind.IpsAttack => FromSeverity(severity) ?? EventImportance.High,
        SecurityEventKind.VirusDetected => EventImportance.High,
        SecurityEventKind.AdminLoginFailed => EventImportance.Medium,
        SecurityEventKind.VpnLoginFailed => EventImportance.Medium,
        SecurityEventKind.ConfigChanged => EventImportance.Medium,
        SecurityEventKind.WebBlocked => EventImportance.Low,
        SecurityEventKind.LocalDenied => EventImportance.Low,
        SecurityEventKind.AdminLoginSucceeded => EventImportance.Low,
        SecurityEventKind.VpnTunnelDown => EventImportance.Low,
        _ => FromLevel(level),
    };

    private static EventImportance? FromSeverity(string? s) => s?.ToLowerInvariant() switch
    {
        "critical" => EventImportance.Critical,
        "high" => EventImportance.High,
        "medium" => EventImportance.Medium,
        "low" => EventImportance.Low,
        "info" or "information" => EventImportance.Info,
        _ => null,
    };

    private static EventImportance FromLevel(string? level) => level?.ToLowerInvariant() switch
    {
        "emergency" or "alert" or "critical" => EventImportance.Critical,
        "error" => EventImportance.High,
        "warning" => EventImportance.Medium,
        "notice" => EventImportance.Low,
        _ => EventImportance.Info,
    };

    private static SecurityEventKind ClassifySystem(LogEntry e)
    {
        var desc = e.LogDesc ?? string.Empty;
        var isLogin = Eq(e.Action, "login") || desc.Contains("login", StringComparison.OrdinalIgnoreCase);

        if (e.LogId == LogIdAdminLoginFailed || (isLogin && (Eq(e.Status, "failed") || desc.Contains("fail", StringComparison.OrdinalIgnoreCase))))
            return SecurityEventKind.AdminLoginFailed;

        if (e.LogId == LogIdAdminLoginSuccess || (isLogin && (Eq(e.Status, "success") || desc.Contains("successful", StringComparison.OrdinalIgnoreCase))))
            return SecurityEventKind.AdminLoginSucceeded;

        if (e.LogId is LogIdConfigObjAttr or LogIdConfigObjAdd or LogIdConfigObjDel
            || desc.Contains("Configuration changed", StringComparison.OrdinalIgnoreCase)
            || desc.Contains("Object attribute configured", StringComparison.OrdinalIgnoreCase))
            return SecurityEventKind.ConfigChanged;

        return SecurityEventKind.None;
    }

    private static SecurityEventKind ClassifyVpn(LogEntry e)
    {
        var desc = e.LogDesc ?? string.Empty;
        var action = e.Action ?? string.Empty;

        // SSL-VPN: action=ssl-login-fail / ssl-login-success (FortiOS 7.x)
        if (action.Contains("login-fail", StringComparison.OrdinalIgnoreCase))
            return SecurityEventKind.VpnLoginFailed;
        if (action.Contains("login-success", StringComparison.OrdinalIgnoreCase))
            return SecurityEventKind.VpnLoginSucceeded;

        // IPsec / XAuth / genel kimlik doğrulama
        if (desc.Contains("phase 1 error", StringComparison.OrdinalIgnoreCase)
            || desc.Contains("negotiation failure", StringComparison.OrdinalIgnoreCase)
            || (desc.Contains("auth", StringComparison.OrdinalIgnoreCase) && Eq(e.Status, "failure"))
            || (desc.Contains("xauth", StringComparison.OrdinalIgnoreCase) && Eq(e.Status, "failure"))
            || Eq(e.Status, "negotiate_error")
            || desc.Contains("authentication failed", StringComparison.OrdinalIgnoreCase))
            return SecurityEventKind.VpnLoginFailed;

        if (Eq(action, "tunnel-up"))
            return SecurityEventKind.VpnTunnelUp;
        if (Eq(action, "tunnel-down"))
            return SecurityEventKind.VpnTunnelDown;

        if ((desc.Contains("xauth", StringComparison.OrdinalIgnoreCase) || desc.Contains("auth", StringComparison.OrdinalIgnoreCase))
            && Eq(e.Status, "success"))
            return SecurityEventKind.VpnLoginSucceeded;

        return SecurityEventKind.None;
    }

    private static bool IsBlockingOrDetected(string? action)
        => action is not null && (Eq(action, "dropped") || Eq(action, "blocked") || Eq(action, "reset")
                                  || Eq(action, "detected") || Eq(action, "clear_session") || Eq(action, "pass_session"));

    private static bool Eq(string? a, string b) => string.Equals(a, b, StringComparison.OrdinalIgnoreCase);
}
