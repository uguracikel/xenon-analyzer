using System.Net;
using System.Net.Mail;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.AspNetCore.DataProtection;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

/// <summary>Bildirim kanalı ayarları. Gizli alanlar (token, şifre) veritabanında şifreli saklanır.</summary>
public sealed class NotificationSettings
{
    public TelegramSettings Telegram { get; set; } = new();
    public EmailSettings Email { get; set; } = new();
    public WebhookSettings Webhook { get; set; } = new();

    /// <summary>Panelde gösterilecek sunucu adresi (bildirimlere bağlantı eklemek için), ör. https://xenon.firma.local:8443</summary>
    public string? PanelUrl { get; set; }
}

/// <summary>
/// Kanalın hangi alarmlarda gönderim yapacağı. <see cref="Rules"/> boşsa (null) seviyeye göre
/// (<c>MinLevel</c>), doluysa yalnızca listedeki kurallarda gönderilir.
/// </summary>
public abstract class ChannelSettings
{
    public bool Enabled { get; set; }
    public string[]? Rules { get; set; }

    public abstract AlertLevel MinLevel { get; set; }

    public bool Wants(Alert a) => Rules is null ? a.Level >= MinLevel : Rules.Contains(a.RuleId, StringComparer.Ordinal);
}

public sealed class TelegramSettings : ChannelSettings
{
    public string? BotToken { get; set; }
    public string? ChatId { get; set; }
    public override AlertLevel MinLevel { get; set; } = AlertLevel.Warning;
}

public sealed class EmailSettings : ChannelSettings
{
    public string? Host { get; set; }
    public int Port { get; set; } = 587;
    /// <summary>STARTTLS kullan (genelde 587). <see cref="Ssl"/> açıksa yok sayılır.</summary>
    public bool UseTls { get; set; } = true;
    /// <summary>Doğrudan SSL/TLS bağlantı (genelde 465).</summary>
    public bool Ssl { get; set; }
    public string? Username { get; set; }
    public string? Password { get; set; }
    public string? From { get; set; }
    public string? To { get; set; }
    public override AlertLevel MinLevel { get; set; } = AlertLevel.Critical;
}

public sealed class WebhookSettings : ChannelSettings
{
    public string? Url { get; set; }
    public override AlertLevel MinLevel { get; set; } = AlertLevel.Warning;
}

/// <summary>Bildirim ayarlarını okur/yazar; gizli alanları DataProtection ile şifreler.</summary>
public sealed class NotificationSettingsStore
{
    private const string Key = "notifications";
    private const string Masked = "••••••••";
    private readonly AlertStore _store;
    private readonly IDataProtector _protector;

    public NotificationSettingsStore(AlertStore store, IDataProtectionProvider dp)
    {
        _store = store;
        _protector = dp.CreateProtector("Xenon.Notifications.v1");
    }

    public async Task<NotificationSettings> GetAsync(CancellationToken ct)
    {
        var json = await _store.GetSettingAsync(Key, ct).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(json)) return new NotificationSettings();
        var s = JsonSerializer.Deserialize<NotificationSettings>(json, AlertStore.Json) ?? new NotificationSettings();
        s.Telegram.BotToken = Unprotect(s.Telegram.BotToken);
        s.Email.Password = Unprotect(s.Email.Password);
        return s;
    }

    /// <summary>Panelde gösterim için: gizli alanlar maskelenmiş kopya.</summary>
    public async Task<NotificationSettings> GetMaskedAsync(CancellationToken ct)
    {
        var s = await GetAsync(ct).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(s.Telegram.BotToken)) s.Telegram.BotToken = Masked;
        if (!string.IsNullOrEmpty(s.Email.Password)) s.Email.Password = Masked;
        return s;
    }

    /// <summary>Kaydeder. Gizli alan maskeli değerle gelirse mevcut değer korunur.</summary>
    public async Task SaveAsync(NotificationSettings incoming, CancellationToken ct)
    {
        var current = await GetAsync(ct).ConfigureAwait(false);
        if (incoming.Telegram.BotToken == Masked) incoming.Telegram.BotToken = current.Telegram.BotToken;
        if (incoming.Email.Password == Masked) incoming.Email.Password = current.Email.Password;

        if (incoming.Webhook.Url is { Length: > 0 } u && (!Uri.TryCreate(u, UriKind.Absolute, out var uri) || (uri.Scheme != "https" && uri.Scheme != "http")))
            throw new ArgumentException("Webhook adresi http(s) ile başlayan geçerli bir URL olmalı.");

        var toSave = JsonSerializer.Deserialize<NotificationSettings>(JsonSerializer.Serialize(incoming, AlertStore.Json), AlertStore.Json)!;
        toSave.Telegram.BotToken = Protect(toSave.Telegram.BotToken);
        toSave.Email.Password = Protect(toSave.Email.Password);
        await _store.SetSettingAsync(Key, JsonSerializer.Serialize(toSave, AlertStore.Json), ct).ConfigureAwait(false);
    }

    private string? Protect(string? v) => string.IsNullOrEmpty(v) ? v : _protector.Protect(v);

    private string? Unprotect(string? v)
    {
        if (string.IsNullOrEmpty(v)) return v;
        try { return _protector.Unprotect(v); }
        catch (System.Security.Cryptography.CryptographicException) { return null; } // anahtar değişmiş: yeniden girilmeli
    }
}

/// <summary>Alarm bildirimlerini arka planda kanallara gönderir (log hattını bekletmez).</summary>
public sealed class NotificationService : BackgroundService
{
    private readonly Channel<Alert> _queue = Channel.CreateBounded<Alert>(new BoundedChannelOptions(1000) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly NotificationSettingsStore _settings;
    private readonly AlertStore _alerts;
    private readonly IHttpClientFactory _http;
    private readonly ILogger<NotificationService> _logger;

    public NotificationService(NotificationSettingsStore settings, AlertStore alerts, IHttpClientFactory http, ILogger<NotificationService> logger)
    {
        _settings = settings;
        _alerts = alerts;
        _http = http;
        _logger = logger;
    }

    public void Enqueue(Alert a) => _queue.Writer.TryWrite(a);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await foreach (var alert in _queue.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                var s = await _settings.GetAsync(stoppingToken).ConfigureAwait(false);
                var result = await SendAllAsync(s, alert, stoppingToken).ConfigureAwait(false);
                if (alert.Id > 0 && result.Length > 0) await _alerts.SetNotifyResultAsync(alert.Id, result, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Bildirim gönderilemedi.");
            }
        }
    }

    /// <returns>Kanal bazında sonuç özeti, ör. "telegram:ok email:hata(...)".</returns>
    public async Task<string> SendAllAsync(NotificationSettings s, Alert a, CancellationToken ct, bool force = false)
    {
        var results = new List<string>();
        var text = Format(a, s.PanelUrl);

        if (s.Telegram.Enabled && (force || s.Telegram.Wants(a)))
            results.Add("telegram:" + await TryAsync(() => SendTelegramAsync(s.Telegram, text, ct)).ConfigureAwait(false));
        if (s.Email.Enabled && (force || s.Email.Wants(a)))
            results.Add("email:" + await TryAsync(() => SendEmailAsync(s.Email, a, text, s.PanelUrl, ct)).ConfigureAwait(false));
        if (s.Webhook.Enabled && (force || s.Webhook.Wants(a)))
            results.Add("webhook:" + await TryAsync(() => SendWebhookAsync(s.Webhook, a, text, ct)).ConfigureAwait(false));

        return string.Join(" ", results);
    }

    private async Task<string> TryAsync(Func<Task> send)
    {
        try
        {
            await send().ConfigureAwait(false);
            return "ok";
        }
        catch (Exception ex) when (ex is HttpRequestException or SmtpException or InvalidOperationException or TaskCanceledException or ArgumentException or FormatException or IOException or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException)
        {
            _logger.LogWarning("Bildirim hatası: {Message}", ex.Message);
            var m = ex.Message.Replace('\n', ' ');
            return "hata(" + (m.Length > 120 ? m[..120] : m) + ")";
        }
    }

    public static string Format(Alert a, string? panelUrl)
    {
        var icon = a.Level switch { AlertLevel.Critical => "🚨", AlertLevel.Warning => "⚠️", _ => "ℹ️" };
        var local = TimeZoneInfo.ConvertTime(a.Ts, TryTz("Europe/Istanbul"));
        var text = $"{icon} Xenon Analyzer – {a.RuleName}\n{a.Message}\nZaman: {local:dd.MM.yyyy HH:mm:ss}";
        if (!string.IsNullOrWhiteSpace(panelUrl)) text += $"\nPanel: {panelUrl.TrimEnd('/')}/#/alerts";
        return text;
    }

    private static TimeZoneInfo TryTz(string id)
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById(id); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Local; }
    }

    /// <summary>Otomasyon: tek kanal gönderimleri (sonuç özeti döner, hata fırlatmaz).</summary>
    public Task<string> EmailToAsync(NotificationSettings s, string? to, Alert a, CancellationToken ct)
    {
        var e = Clone(s.Email);
        if (!string.IsNullOrWhiteSpace(to)) e.To = to;
        return TryAsync(() => SendEmailAsync(e, a, Format(a, s.PanelUrl), s.PanelUrl, ct));
    }

    public Task<string> TelegramAsync(NotificationSettings s, Alert a, CancellationToken ct)
        => TryAsync(() => SendTelegramAsync(s.Telegram, Format(a, s.PanelUrl), ct));

    public Task<string> WebhookToAsync(string url, Alert a, string? panelUrl, CancellationToken ct)
        => TryAsync(() => SendWebhookAsync(new WebhookSettings { Enabled = true, Url = url }, a, Format(a, panelUrl), ct));

    /// <summary>Ekli e-posta (raporlar). Hata durumunda istisna fırlatır.</summary>
    public static async Task SendEmailWithAttachmentsAsync(EmailSettings e, string to, string subject, string text, string html,
        IReadOnlyList<string> attachments, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(e.Host) || string.IsNullOrWhiteSpace(e.From))
            throw new InvalidOperationException("E-posta ayarları eksik: FortiGate Alerts → Bildirimler bölümünden SMTP sunucusunu ve gönderen adresini girin.");
        var rcpt = to.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (rcpt.Length == 0) throw new InvalidOperationException("Alıcı adresi yok.");
        if (e.Ssl)
        {
            await ImplicitTlsSmtp.SendAsync(e.Host.Trim(), e.Port, e.Username, e.Password, e.From.Trim(), rcpt, subject, text, html, ct, attachments).ConfigureAwait(false);
            return;
        }
        using var msg = new MailMessage { From = new MailAddress(e.From.Trim()), Subject = subject, Body = text, SubjectEncoding = System.Text.Encoding.UTF8, BodyEncoding = System.Text.Encoding.UTF8 };
        msg.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(html, System.Text.Encoding.UTF8, "text/html"));
        foreach (var t in rcpt) msg.To.Add(t);
        foreach (var path in attachments) msg.Attachments.Add(new Attachment(path));
#pragma warning disable SYSLIB0014
        using var smtp = new SmtpClient(e.Host.Trim(), e.Port) { EnableSsl = e.UseTls, Timeout = 60_000 };
#pragma warning restore SYSLIB0014
        if (!string.IsNullOrEmpty(e.Username)) smtp.Credentials = new NetworkCredential(e.Username, e.Password);
        await smtp.SendMailAsync(msg, ct).ConfigureAwait(false);
    }

    private static EmailSettings Clone(EmailSettings e) => new()
    {
        Enabled = e.Enabled, Host = e.Host, Port = e.Port, UseTls = e.UseTls, Ssl = e.Ssl, Username = e.Username, Password = e.Password,
        From = e.From, To = e.To, MinLevel = e.MinLevel, Rules = e.Rules,
    };

    private async Task SendTelegramAsync(TelegramSettings t, string text, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(t.BotToken) || string.IsNullOrWhiteSpace(t.ChatId))
            throw new InvalidOperationException("Telegram bot token ve chat ID gerekli.");
        var client = _http.CreateClient("notify");
        using var res = await client.PostAsync($"https://api.telegram.org/bot{t.BotToken.Trim()}/sendMessage",
            JsonBody(new { chat_id = t.ChatId.Trim(), text, disable_web_page_preview = true }), ct).ConfigureAwait(false);
        if (!res.IsSuccessStatusCode)
        {
            var body = await res.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            throw new HttpRequestException($"Telegram {(int)res.StatusCode}: {body}");
        }
    }

    private static async Task SendEmailAsync(EmailSettings e, Alert a, string text, string? panelUrl, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(e.Host) || string.IsNullOrWhiteSpace(e.From) || string.IsNullOrWhiteSpace(e.To))
            throw new InvalidOperationException("SMTP sunucusu, gönderen ve alıcı adresleri gerekli.");
        var to = e.To.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        if (to.Length == 0) throw new InvalidOperationException("En az bir alıcı adresi gerekli.");
        var subject = EmailFormat.Subject(a);
        var html = EmailFormat.Html(a, panelUrl);

        if (e.Ssl)
        {
            await ImplicitTlsSmtp.SendAsync(e.Host.Trim(), e.Port, e.Username, e.Password, e.From.Trim(), to, subject, text, html, ct).ConfigureAwait(false);
            return;
        }

        using var msg = new MailMessage { From = new MailAddress(e.From.Trim()), Subject = subject, Body = text, SubjectEncoding = System.Text.Encoding.UTF8, BodyEncoding = System.Text.Encoding.UTF8 };
        msg.AlternateViews.Add(AlternateView.CreateAlternateViewFromString(html, System.Text.Encoding.UTF8, "text/html"));
        foreach (var t in to) msg.To.Add(t);
#pragma warning disable SYSLIB0014 // SmtpClient: basit STARTTLS gönderimi için yeterli
        using var smtp = new SmtpClient(e.Host.Trim(), e.Port) { EnableSsl = e.UseTls, Timeout = 20_000 };
#pragma warning restore SYSLIB0014
        if (!string.IsNullOrEmpty(e.Username)) smtp.Credentials = new NetworkCredential(e.Username, e.Password);
        await smtp.SendMailAsync(msg, ct).ConfigureAwait(false);
    }

    private async Task SendWebhookAsync(WebhookSettings w, Alert a, string text, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(w.Url)) throw new InvalidOperationException("Webhook adresi gerekli.");
        var client = _http.CreateClient("notify");
        // "text" alanı Slack/Teams/Mattermost uyumludur; "alert" yapılandırılmış veridir
        using var res = await client.PostAsync(w.Url, JsonBody(new
        {
            text,
            alert = new { a.Id, a.Ts, a.RuleId, a.RuleName, level = a.Level.ToString(), a.Key, a.Count, a.FirstSeen, a.LastSeen, a.Country, a.Message },
        }), ct).ConfigureAwait(false);
        res.EnsureSuccessStatusCode();
    }

    /// <summary>Content-Length'li JSON gövdesi (chunked gönderimi desteklemeyen sunucular için).</summary>
    private static StringContent JsonBody(object value)
        => new(JsonSerializer.Serialize(value), System.Text.Encoding.UTF8, "application/json");
}

/// <summary>Alarm motorunu kurallarla besler, alarmları kaydeder ve bildirime gönderir.</summary>
public sealed class AlertHostedService : BackgroundService
{
    private readonly AlertEngine _engine;
    private readonly AlertStore _store;
    private readonly NotificationService _notify;
    private readonly XenonAnalyzer.Service.Soc.PlaybookService _playbooks;
    private readonly XenonAnalyzer.Core.Ingest.IngestStats _stats;
    private readonly ILogger<AlertHostedService> _logger;
    private readonly Channel<Alert> _pending = Channel.CreateBounded<Alert>(new BoundedChannelOptions(5000) { FullMode = BoundedChannelFullMode.DropOldest });

    public AlertHostedService(AlertEngine engine, AlertStore store, NotificationService notify, XenonAnalyzer.Service.Soc.PlaybookService playbooks,
        XenonAnalyzer.Core.Ingest.IngestStats stats, ILogger<AlertHostedService> logger)
    {
        _playbooks = playbooks;
        _engine = engine;
        _store = store;
        _notify = notify;
        _stats = stats;
        _logger = logger;
        _engine.AlertRaised += a => _pending.Writer.TryWrite(a);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            _engine.SetRules(await _store.GetRulesAsync(stoppingToken).ConfigureAwait(false));
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Alarm kuralları yüklenemedi, varsayılanlar kullanılıyor.");
            _engine.SetRules(AlertEngine.DefaultRules());
        }

        var timer = Task.Run(() => TimerLoopAsync(stoppingToken), stoppingToken);

        await foreach (var a in _pending.Reader.ReadAllAsync(stoppingToken).ConfigureAwait(false))
        {
            try
            {
                a.Mitre ??= _engine.Rules.FirstOrDefault(r => r.Id == a.RuleId)?.Mitre is { Length: > 0 } m ? m : Mitre.ForRule(a.RuleId);
                a.Id = await _store.InsertAsync(a, stoppingToken).ConfigureAwait(false);
                _logger.LogWarning("ALARM [{Level}] {Rule}: {Message}", a.Level, a.RuleName, a.Message);
                _notify.Enqueue(a);
                _playbooks.Enqueue(a);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Alarm kaydedilemedi.");
            }
        }
        await timer.ConfigureAwait(false);
    }

    private async Task TimerLoopAsync(CancellationToken ct)
    {
        var n = 0;
        while (!ct.IsCancellationRequested)
        {
            try { await Task.Delay(TimeSpan.FromMinutes(1), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }

            _engine.CheckDevices(_stats.Devices);
            if (++n % 30 == 0)
            {
                _engine.Cleanup();
                try { await _store.PurgeAsync(DateTimeOffset.UtcNow.AddDays(-365), ct).ConfigureAwait(false); }
                catch (Exception ex) when (ex is not OperationCanceledException) { _logger.LogWarning(ex, "Eski alarmlar temizlenemedi."); }
            }
        }
    }
}
