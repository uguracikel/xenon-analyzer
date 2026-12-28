using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Text;
using XenonAnalyzer.Core.Alerts;

namespace XenonAnalyzer.Service;

/// <summary>Alarm e-postasının konu ve HTML gövdesi.</summary>
public static class EmailFormat
{
    public static string LevelLabel(AlertLevel l) => l switch
    {
        AlertLevel.Critical => "KRİTİK",
        AlertLevel.Warning => "UYARI",
        _ => "BİLGİ",
    };

    public static string Subject(Alert a) => $"[Xenon] {LevelLabel(a.Level)}: {a.RuleName}";

    public static string Html(Alert a, string? panelUrl)
    {
        var color = a.Level switch { AlertLevel.Critical => "#e11d48", AlertLevel.Warning => "#d97706", _ => "#2563eb" };
        var tz = TryTz("Europe/Istanbul");
        string T(DateTimeOffset t) => TimeZoneInfo.ConvertTime(t, tz).ToString("dd.MM.yyyy HH:mm:ss");
        var e = (string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.Append("<!DOCTYPE html><html><body style=\"margin:0;padding:24px;background:#f4f5f7;font-family:Segoe UI,Arial,sans-serif;color:#111\">");
        sb.Append("<table role=\"presentation\" style=\"max-width:600px;width:100%;margin:auto;background:#fff;border-radius:10px;border:1px solid #e5e7eb\" cellpadding=\"0\" cellspacing=\"0\">");
        sb.Append($"<tr><td style=\"background:{color};color:#fff;padding:14px 20px;border-radius:10px 10px 0 0;font-size:13px;font-weight:700;letter-spacing:.5px\">{LevelLabel(a.Level)} · XENON ANALYZER</td></tr>");
        sb.Append($"<tr><td style=\"padding:20px\"><div style=\"font-size:19px;font-weight:700;margin-bottom:10px\">{e(a.RuleName)}</div>");
        sb.Append($"<div style=\"font-size:15px;line-height:1.5;margin-bottom:16px\">{e(a.Message)}</div>");
        sb.Append("<table style=\"font-size:13px;color:#374151\" cellpadding=\"3\">");
        sb.Append($"<tr><td style=\"color:#6b7280\">Zaman</td><td>{T(a.Ts)}</td></tr>");
        if (a.Count > 1) sb.Append($"<tr><td style=\"color:#6b7280\">Olay sayısı</td><td>{a.Count}</td></tr>");
        if (!string.IsNullOrWhiteSpace(a.Key) && a.Key != "-") sb.Append($"<tr><td style=\"color:#6b7280\">Kaynak</td><td>{e(a.Key)}{(string.IsNullOrWhiteSpace(a.Country) ? "" : " (" + e(a.Country) + ")")}</td></tr>");
        sb.Append("</table>");
        if (!string.IsNullOrWhiteSpace(panelUrl))
            sb.Append($"<p style=\"margin-top:20px\"><a href=\"{e(panelUrl.TrimEnd('/'))}/#/alerts\" style=\"background:#0e7490;color:#fff;text-decoration:none;padding:9px 16px;border-radius:6px;font-size:14px\">Panelde aç</a></p>");
        sb.Append("</td></tr><tr><td style=\"padding:12px 20px;font-size:12px;color:#9ca3af;border-top:1px solid #f0f0f0\">Bu e-postayı hangi uyarılarda alacağınızı Xenon Analyzer → FortiGate Alerts → Bildirimler bölümünden seçebilirsiniz.</td></tr>");
        sb.Append("</table></body></html>");
        return sb.ToString();
    }

    private static TimeZoneInfo TryTz(string id)
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById(id); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Local; }
    }
}

/// <summary>
/// Doğrudan SSL/TLS ile (genelde 465) SMTP gönderimi. .NET SmtpClient yalnızca STARTTLS destekler;
/// cPanel, Yandex, bazı kurumsal sunucular 465 kullanır. Sertifika normal biçimde doğrulanır.
/// </summary>
public static class ImplicitTlsSmtp
{
    public static async Task SendAsync(string host, int port, string? user, string? pass, string from, IReadOnlyList<string> to,
        string subject, string text, string html, CancellationToken ct, IReadOnlyList<string>? attachments = null)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(TimeSpan.FromSeconds(30));
        var t = cts.Token;

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, t).ConfigureAwait(false);
        await using var ssl = new SslStream(tcp.GetStream(), false);
        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host }, t).ConfigureAwait(false);
        using var reader = new StreamReader(ssl, new UTF8Encoding(false), false, 4096, leaveOpen: true);

        async Task<string> Read(int expect)
        {
            string? line;
            var sb = new StringBuilder();
            do
            {
                line = await reader.ReadLineAsync(t).ConfigureAwait(false) ?? throw new IOException("SMTP sunucusu bağlantıyı kapattı.");
                sb.AppendLine(line);
            } while (line.Length > 3 && line[3] == '-');
            if (!line.StartsWith(expect.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal))
                throw new SmtpProtocolException(sb.ToString().Trim());
            return sb.ToString();
        }
        async Task Cmd(string c, int expect)
        {
            var b = Encoding.UTF8.GetBytes(c + "\r\n");
            await ssl.WriteAsync(b, t).ConfigureAwait(false);
            await ssl.FlushAsync(t).ConfigureAwait(false);
            await Read(expect).ConfigureAwait(false);
        }

        await Read(220).ConfigureAwait(false);
        await Cmd("EHLO " + Dns.GetHostName(), 250).ConfigureAwait(false);
        if (!string.IsNullOrEmpty(user))
        {
            await Cmd("AUTH LOGIN", 334).ConfigureAwait(false);
            await Cmd(Convert.ToBase64String(Encoding.UTF8.GetBytes(user)), 334).ConfigureAwait(false);
            await Cmd(Convert.ToBase64String(Encoding.UTF8.GetBytes(pass ?? "")), 235).ConfigureAwait(false);
        }
        await Cmd($"MAIL FROM:<{Addr(from)}>", 250).ConfigureAwait(false);
        foreach (var r in to) await Cmd($"RCPT TO:<{Addr(r)}>", 250).ConfigureAwait(false);
        await Cmd("DATA", 354).ConfigureAwait(false);
        await Cmd(BuildMime(from, to, subject, text, html, attachments) + "\r\n.", 250).ConfigureAwait(false);
        try { await Cmd("QUIT", 221).ConfigureAwait(false); } catch (Exception ex) when (ex is IOException or SmtpProtocolException) { /* gönderildi */ }
    }

    /// <summary>Adres doğrulama: CR/LF ve köşeli parantez kabul edilmez (komut enjeksiyonu olmasın).</summary>
    internal static string Addr(string a)
    {
        var addr = new System.Net.Mail.MailAddress(a.Trim()).Address;
        if (addr.IndexOfAny(['\r', '\n', '<', '>']) >= 0) throw new FormatException("Geçersiz e-posta adresi.");
        return addr;
    }

    internal static string BuildMime(string from, IReadOnlyList<string> to, string subject, string text, string html, IReadOnlyList<string>? attachments = null)
    {
        var boundary = "xenon_" + Guid.NewGuid().ToString("N");
        var mixed = "xenonmix_" + Guid.NewGuid().ToString("N");
        var hasAtt = attachments is { Count: > 0 };
        static string B64Lines(string s) => B64Bytes(Encoding.UTF8.GetBytes(s));
        static string B64Bytes(byte[] bytes)
        {
            var b = Convert.ToBase64String(bytes);
            var sb = new StringBuilder();
            for (var i = 0; i < b.Length; i += 76) sb.Append(b, i, Math.Min(76, b.Length - i)).Append("\r\n");
            return sb.ToString();
        }
        var sb = new StringBuilder();
        sb.Append($"From: {Addr(from)}\r\n");
        sb.Append($"To: {string.Join(", ", to.Select(Addr))}\r\n");
        sb.Append($"Subject: =?UTF-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(subject))}?=\r\n");
        sb.Append($"Date: {DateTimeOffset.UtcNow:r}\r\n");
        sb.Append($"Message-ID: <{Guid.NewGuid():N}@xenon-analyzer>\r\n");
        sb.Append("MIME-Version: 1.0\r\n");
        if (hasAtt) sb.Append($"Content-Type: multipart/mixed; boundary=\"{mixed}\"\r\n\r\n--{mixed}\r\n");
        sb.Append($"Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n");
        sb.Append($"--{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{B64Lines(text)}");
        sb.Append($"--{boundary}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{B64Lines(html)}");
        sb.Append($"--{boundary}--");
        if (hasAtt)
        {
            foreach (var path in attachments!)
            {
                var name = Path.GetFileName(path);
                var enc = $"=?UTF-8?B?{Convert.ToBase64String(Encoding.UTF8.GetBytes(name))}?=";
                var type = name.EndsWith(".pdf", StringComparison.OrdinalIgnoreCase) ? "application/pdf"
                    : name.EndsWith(".xlsx", StringComparison.OrdinalIgnoreCase) ? "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                    : name.EndsWith(".html", StringComparison.OrdinalIgnoreCase) ? "text/html" : "application/octet-stream";
                sb.Append($"\r\n--{mixed}\r\nContent-Type: {type}; name=\"{enc}\"\r\nContent-Transfer-Encoding: base64\r\nContent-Disposition: attachment; filename=\"{enc}\"\r\n\r\n");
                sb.Append(B64Bytes(File.ReadAllBytes(path)));
            }
            sb.Append($"\r\n--{mixed}--");
        }
        return sb.ToString();
    }
}

public sealed class SmtpProtocolException(string message) : InvalidOperationException("SMTP: " + message);
