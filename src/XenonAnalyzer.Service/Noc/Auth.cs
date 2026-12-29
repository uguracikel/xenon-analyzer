using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using XenonAnalyzer.Core.FortiGate;
using XenonAnalyzer.Core.Net;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Noc;

/// <summary>LDAP / Active Directory ayarları. Yalnızca LDAPS (TLS) desteklenir: şifre ağda açık gönderilmez.</summary>
public sealed class LdapSettings
{
    public bool Enabled { get; set; }
    public string? Host { get; set; }
    public int Port { get; set; } = 636;
    /// <summary>system (Windows sertifika deposu) veya pinned (SHA-256 parmak izi).</summary>
    public string CertMode { get; set; } = "system";
    public string? CertSha256 { get; set; }
    /// <summary>Bağlanma adı biçimi: {user}@firma.local veya FIRMA\{user} ya da uid={user},ou=people,dc=firma,dc=local</summary>
    public string BindFormat { get; set; } = "{user}@firma.local";
    public string? BaseDn { get; set; }
    public string UserAttribute { get; set; } = "sAMAccountName";
    /// <summary>Bu grubun üyeleri yönetici olur (DN veya CN).</summary>
    public string? AdminGroup { get; set; }
    /// <summary>Bu grubun üyeleri izleyici olur. Boşsa ve DefaultViewer açıksa doğrulanan herkes izleyicidir.</summary>
    public string? ViewerGroup { get; set; }
    public bool DefaultViewer { get; set; }
}

public sealed class LdapAuthenticator
{
    private const string Key = "ldap.settings";
    private readonly AlertStore _store;
    private readonly ILogger<LdapAuthenticator> _logger;

    public LdapAuthenticator(AlertStore store, ILogger<LdapAuthenticator> logger)
    {
        _store = store;
        _logger = logger;
    }

    public async Task<LdapSettings> GetAsync(CancellationToken ct)
    {
        var json = await _store.GetSettingAsync(Key, ct).ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(json) ? new LdapSettings() : JsonSerializer.Deserialize<LdapSettings>(json, AlertStore.Json) ?? new LdapSettings();
    }

    public async Task SaveAsync(LdapSettings s, CancellationToken ct)
    {
        if (s.Enabled)
        {
            if (string.IsNullOrWhiteSpace(s.Host)) throw new ArgumentException("LDAP sunucu adresi gerekli.");
            if (!s.BindFormat.Contains("{user}", StringComparison.Ordinal)) throw new ArgumentException("Bağlanma biçimi {user} içermeli.");
            if (s.CertMode == "pinned" && CertificatePolicy.NormalizeFingerprint(s.CertSha256 ?? "").Length != 64) throw new ArgumentException("Geçerli bir SHA-256 parmak izi girin.");
            if (string.IsNullOrWhiteSpace(s.AdminGroup) && string.IsNullOrWhiteSpace(s.ViewerGroup) && !s.DefaultViewer)
                throw new ArgumentException("En az bir grup girin veya 'doğrulanan herkes izleyici olsun' seçeneğini açın.");
        }
        s.Port = Math.Clamp(s.Port, 1, 65535);
        await _store.SetSettingAsync(Key, JsonSerializer.Serialize(s, AlertStore.Json), ct).ConfigureAwait(false);
    }

    private static readonly System.Text.RegularExpressions.Regex SafeUser = new(@"^[A-Za-z0-9._\-@]{1,64}$");

    /// <summary>Kullanıcıyı LDAP'a bağlanarak doğrular; rolü grup üyeliğinden belirler. Yetkisizse null.</summary>
    public async Task<(string? Role, string? Error)> AuthenticateAsync(LdapSettings s, string username, string password, CancellationToken ct)
    {
        if (!s.Enabled) return (null, "LDAP kapalı.");
        // Boş şifre: LDAP "anonim bağlanma" olarak kabul edebilir; asla gönderilmez
        if (string.IsNullOrEmpty(password)) return (null, "Şifre boş.");
        if (!SafeUser.IsMatch(username)) return (null, "Geçersiz kullanıcı adı.");
        var bindName = s.BindFormat.Replace("{user}", username, StringComparison.Ordinal);
        try
        {
            using var tcp = new TcpClient();
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(TimeSpan.FromSeconds(10));
            await tcp.ConnectAsync(s.Host!, s.Port, cts.Token).ConfigureAwait(false);
            string? certError = null;
            using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, errors) =>
            {
                if (cert is null) { certError = "Sertifika yok."; return false; }
                using var c2 = new X509Certificate2(cert);
                var mode = s.CertMode == "pinned" ? CertificateMode.Pinned : CertificateMode.System;
                var d = CertificatePolicy.Evaluate(c2, errors, mode, s.CertSha256, null, false, DateTimeOffset.UtcNow);
                certError = d.Accepted ? null : $"LDAPS sunucu sertifikası doğrulanamadı ({errors}). Sertifika kurumsal CA ile imzalıysa CA'nın bu sunucuda güvenilir olduğundan emin olun veya 'sabit parmak izi' modunu seçin.";
                return d.Accepted;
            });
            try { await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = s.Host }, cts.Token).ConfigureAwait(false); }
            catch (System.Security.Authentication.AuthenticationException) { return (null, "TLS: " + (certError ?? "sertifika doğrulanamadı.")); }

            var conn = new LdapConnection(ssl);
            var bindCode = await conn.BindAsync(bindName, password, cts.Token).ConfigureAwait(false);
            if (bindCode != 0) return (null, bindCode == 49 ? "Kullanıcı adı veya şifre hatalı." : $"LDAP bağlanma hatası (kod {bindCode}).");

            var groups = new List<string>();
            if (!string.IsNullOrWhiteSpace(s.BaseDn))
                groups = await conn.SearchMemberOfAsync(s.BaseDn!, s.UserAttribute, username, cts.Token).ConfigureAwait(false);
            await conn.UnbindAsync(cts.Token).ConfigureAwait(false);

            if (InGroup(groups, s.AdminGroup)) return (UserStore.RoleAdmin, null);
            if (InGroup(groups, s.ViewerGroup)) return (UserStore.RoleViewer, null);
            if (string.IsNullOrWhiteSpace(s.AdminGroup) && string.IsNullOrWhiteSpace(s.ViewerGroup) || s.DefaultViewer) return (UserStore.RoleViewer, null);
            return (null, "Kullanıcı Xenon gruplarından birinde değil.");
        }
        catch (Exception ex) when (ex is SocketException or IOException or OperationCanceledException or InvalidDataException)
        {
            _logger.LogWarning("LDAP doğrulama hatası: {Message}", ex.Message);
            return (null, "LDAP sunucusuna ulaşılamadı: " + ex.Message);
        }
    }

    internal static bool InGroup(IEnumerable<string> memberOf, string? group)
    {
        if (string.IsNullOrWhiteSpace(group)) return false;
        var g = group.Trim();
        return memberOf.Any(dn => string.Equals(dn, g, StringComparison.OrdinalIgnoreCase)
            || dn.StartsWith("CN=" + g + ",", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>RFC 4515 filtre değeri kaçışı.</summary>
    internal static string EscapeFilter(string v)
    {
        var sb = new StringBuilder();
        foreach (var c in v)
            sb.Append(c switch { '*' => "\\2a", '(' => "\\28", ')' => "\\29", '\\' => "\\5c", '\0' => "\\00", _ => c.ToString() });
        return sb.ToString();
    }
}

/// <summary>Kullanıcıların TOTP anahtarlarını şifreleyerek saklar.</summary>
public sealed class TotpService
{
    private readonly UserStore _users;
    private readonly IDataProtector _protector;

    public TotpService(UserStore users, IDataProtectionProvider dp)
    {
        _users = users;
        _protector = dp.CreateProtector("Xenon.Totp.v1");
    }

    /// <summary>Yeni anahtar üretir (henüz etkin değil; kod doğrulanınca etkinleşir).</summary>
    public async Task<(string Secret, string Uri)> BeginAsync(string username, CancellationToken ct)
    {
        var secret = Totp.NewSecret();
        await _users.SetTotpAsync(username, _protector.Protect(secret), false, ct).ConfigureAwait(false);
        return (secret, Totp.Uri(secret, username));
    }

    public async Task<bool> EnableAsync(string username, string code, CancellationToken ct)
    {
        var (enc, _) = await _users.GetTotpAsync(username, ct).ConfigureAwait(false);
        var secret = Unprotect(enc);
        if (secret is null || Totp.Verify(secret, code, DateTimeOffset.UtcNow) is not { } step) return false;
        await _users.SetTotpAsync(username, enc, true, ct).ConfigureAwait(false);
        await _users.UseTotpStepAsync(username, step, ct).ConfigureAwait(false);
        return true;
    }

    public Task DisableAsync(string username, CancellationToken ct) => _users.SetTotpAsync(username, null, false, ct);

    // Şifre doğru girildiğinde başarısızlık sayacı sıfırlandığı için kod denemeleri ayrıca sınırlanır
    private readonly System.Collections.Concurrent.ConcurrentDictionary<string, (int Count, DateTimeOffset Until)> _fails = new(StringComparer.OrdinalIgnoreCase);

    public bool IsThrottled(string user) => _fails.TryGetValue(user, out var f) && f.Count >= 5 && f.Until > DateTimeOffset.UtcNow;

    public void Fail(string user) => _fails.AddOrUpdate(user, _ => (1, DateTimeOffset.UtcNow.AddMinutes(15)),
        (_, f) => f.Until < DateTimeOffset.UtcNow ? (1, DateTimeOffset.UtcNow.AddMinutes(15)) : (f.Count + 1, DateTimeOffset.UtcNow.AddMinutes(15)));

    public void Reset(string user) => _fails.TryRemove(user, out _);

    public async Task<bool> IsEnabledAsync(string username, CancellationToken ct) => (await _users.GetTotpAsync(username, ct).ConfigureAwait(false)).Enabled;

    public async Task<bool> VerifyAsync(string username, string? code, CancellationToken ct)
    {
        var (enc, enabled) = await _users.GetTotpAsync(username, ct).ConfigureAwait(false);
        if (!enabled) return true;
        var secret = Unprotect(enc);
        if (secret is null) return false;
        var step = Totp.Verify(secret, code, DateTimeOffset.UtcNow);
        return step is not null && await _users.UseTotpStepAsync(username, step.Value, ct).ConfigureAwait(false);
    }

    private string? Unprotect(string? v)
    {
        if (string.IsNullOrEmpty(v)) return null;
        try { return _protector.Unprotect(v); }
        catch (CryptographicException) { return null; }
    }
}
