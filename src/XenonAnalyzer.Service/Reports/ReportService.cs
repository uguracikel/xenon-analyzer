using System.Text.Json;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Reports;

public sealed class ReportSchedule
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];
    public string Name { get; set; } = "";
    public bool Enabled { get; set; } = true;
    public string[] Templates { get; set; } = ["executive"];
    /// <summary>daily, weekly, monthly</summary>
    public string Frequency { get; set; } = "daily";
    /// <summary>Gönderim saati (yerel saat, SS:dd).</summary>
    public string Time { get; set; } = "08:00";
    /// <summary>Haftalık: 1=Pazartesi ... 7=Pazar.</summary>
    public int Weekday { get; set; } = 1;
    /// <summary>Aylık: ayın günü (1-28).</summary>
    public int MonthDay { get; set; } = 1;
    public string[] Formats { get; set; } = ["pdf"];
    public string Lang { get; set; } = "tr";
    public long[]? DeviceIds { get; set; }
    public string Recipients { get; set; } = "";
    public DateTimeOffset? LastRun { get; set; }
    public string? LastResult { get; set; }
}

public sealed record GeneratedFile(long Id, string Name, string Format, long Size);

/// <summary>Rapor üretir, arşive kaydeder, e-postayla gönderir; zamanlanmış raporları çalıştırır.</summary>
public sealed class ReportService : BackgroundService
{
    private const string Key = "report.schedules";
    private readonly ReportBuilder _builder;
    private readonly ReportFileStore _files;
    private readonly AlertStore _store;
    private readonly NotificationSettingsStore _notify;
    private readonly ILogger<ReportService> _logger;
    private readonly string _dir;
    private readonly TimeZoneInfo _tz;
    private readonly SemaphoreSlim _gate = new(1, 1);

    public ReportService(ReportBuilder builder, ReportFileStore files, AlertStore store, NotificationSettingsStore notify, IOptions<AppOptions> opt, ILogger<ReportService> logger)
    {
        _builder = builder;
        _files = files;
        _store = store;
        _notify = notify;
        _logger = logger;
        _dir = Path.Combine(opt.Value.DataDirectory, "reports");
        try { _tz = TimeZoneInfo.FindSystemTimeZoneById(opt.Value.TimeZone); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { _tz = TimeZoneInfo.Local; }
    }

    public static bool PdfAvailable => PdfRenderer.FindBrowser() is not null;

    /// <summary>Raporu üretir; istenen biçimlerde dosyaları arşive yazar.</summary>
    public async Task<List<GeneratedFile>> GenerateAsync(ReportRequest req, IReadOnlyCollection<string> formats, string? scheduleId, string? user, CancellationToken ct)
    {
        await _gate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var doc = await _builder.BuildAsync(req, ct).ConfigureAwait(false);
            var local = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, _tz);
            var folder = Path.Combine(_dir, local.ToString("yyyy-MM"));
            Directory.CreateDirectory(folder);
            var baseName = $"{Slug(doc.Title)}_{local:yyyyMMdd_HHmm}_{Guid.NewGuid().ToString("N")[..4]}";
            var html = HtmlReportRenderer.Render(doc);
            var htmlPath = Path.Combine(folder, baseName + ".html");
            await File.WriteAllTextAsync(htmlPath, html, ct).ConfigureAwait(false);

            var result = new List<GeneratedFile>();
            var keepHtml = formats.Contains("html");
            foreach (var f in formats.Distinct())
            {
                string path;
                switch (f)
                {
                    case "html": path = htmlPath; break;
                    case "xlsx":
                        path = Path.Combine(folder, baseName + ".xlsx");
                        XlsxReportWriter.Write(doc, path);
                        break;
                    case "pdf":
                        path = Path.Combine(folder, baseName + ".pdf");
                        await PdfRenderer.RenderAsync(htmlPath, path, ct).ConfigureAwait(false);
                        break;
                    default: throw new ArgumentException("Bilinmeyen biçim: " + f);
                }
                var size = new FileInfo(path).Length;
                var id = await _files.AddAsync($"{doc.Title} ({local:dd.MM.yyyy HH:mm})", req.Template, f, path, size, scheduleId, user, ct).ConfigureAwait(false);
                result.Add(new GeneratedFile(id, Path.GetFileName(path), f, size));
            }
            if (!keepHtml) TryDelete(htmlPath);
            return result;
        }
        finally
        {
            _gate.Release();
        }
    }

    public async Task<List<ReportSchedule>> GetSchedulesAsync(CancellationToken ct)
    {
        var json = await _store.GetSettingAsync(Key, ct).ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(json) ? [] : JsonSerializer.Deserialize<List<ReportSchedule>>(json, AlertStore.Json) ?? [];
    }

    public async Task SaveSchedulesAsync(List<ReportSchedule> list, CancellationToken ct)
    {
        var existing = (await GetSchedulesAsync(ct).ConfigureAwait(false)).ToDictionary(s => s.Id);
        foreach (var s in list)
        {
            if (string.IsNullOrWhiteSpace(s.Name)) throw new ArgumentException("Zamanlanmış rapor adı boş olamaz.");
            if (string.IsNullOrWhiteSpace(s.Id)) s.Id = Guid.NewGuid().ToString("N")[..8];
            if (s.Templates.Length == 0 || s.Templates.Any(t => !t.StartsWith("custom:", StringComparison.Ordinal) && ReportBuilder.Templates.All(x => x.Id != t))) throw new ArgumentException($"'{s.Name}': geçerli bir rapor şablonu seçin.");
            if (s.Formats.Length == 0 || s.Formats.Any(f => f is not ("pdf" or "xlsx" or "html"))) throw new ArgumentException($"'{s.Name}': biçim pdf, xlsx veya html olmalı.");
            if (s.Frequency is not ("daily" or "weekly" or "monthly")) throw new ArgumentException("Sıklık daily, weekly veya monthly olmalı.");
            if (!TimeOnly.TryParseExact(s.Time, "HH:mm", out _)) throw new ArgumentException($"'{s.Name}': saat SS:dd biçiminde olmalı (ör. 08:00).");
            if (string.IsNullOrWhiteSpace(s.Recipients)) throw new ArgumentException($"'{s.Name}': en az bir alıcı e-posta adresi girin.");
            s.Weekday = Math.Clamp(s.Weekday, 1, 7);
            s.MonthDay = Math.Clamp(s.MonthDay, 1, 28);
            s.Lang = s.Lang == "en" ? "en" : "tr";
            if (existing.TryGetValue(s.Id, out var old)) { s.LastRun = old.LastRun; s.LastResult = old.LastResult; }
        }
        await _store.SetSettingAsync(Key, JsonSerializer.Serialize(list, AlertStore.Json), ct).ConfigureAwait(false);
    }

    /// <summary>Zamanlanmış raporu şimdi çalıştırır ve e-postayla gönderir.</summary>
    public async Task<string> RunScheduleAsync(ReportSchedule s, CancellationToken ct)
    {
        var to = DateTimeOffset.UtcNow;
        var from = s.Frequency switch { "weekly" => to.AddDays(-7), "monthly" => to.AddDays(-30), _ => to.AddDays(-1) };
        var files = new List<string>();
        var names = new List<string>();
        var errors = new List<string>();
        foreach (var t in s.Templates)
        {
            try
            {
                var gen = await GenerateAsync(new ReportRequest(t, from, to, s.DeviceIds, s.Lang), s.Formats, s.Id, null, ct).ConfigureAwait(false);
                foreach (var g in gen)
                {
                    var rec = await _files.GetAsync(g.Id, ct).ConfigureAwait(false);
                    if (rec is not null) { files.Add(rec.Path); names.Add(rec.Name); }
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or ArgumentException)
            {
                errors.Add($"{t}: {ex.Message}");
                // PDF başarısızsa en azından Excel gönder
                if (s.Formats.Contains("pdf") && !s.Formats.Contains("xlsx"))
                {
                    try
                    {
                        var gen = await GenerateAsync(new ReportRequest(t, from, to, s.DeviceIds, s.Lang), ["xlsx"], s.Id, null, ct).ConfigureAwait(false);
                        foreach (var g in gen) if (await _files.GetAsync(g.Id, ct).ConfigureAwait(false) is { } rec) { files.Add(rec.Path); names.Add(rec.Name); }
                    }
                    catch (Exception ex2) when (ex2 is InvalidOperationException or IOException) { errors.Add(ex2.Message); }
                }
            }
        }

        string result;
        if (files.Count == 0) result = "hata: " + string.Join("; ", errors);
        else
        {
            var ns = await _notify.GetAsync(ct).ConfigureAwait(false);
            var en = s.Lang == "en";
            var subject = $"[Xenon] {(en ? "Report" : "Rapor")}: {s.Name}";
            var text = (en ? "Attached: " : "Ekte: ") + string.Join(", ", names) + (errors.Count > 0 ? "\n\n" + (en ? "Errors: " : "Hatalar: ") + string.Join("; ", errors) : "");
            var html = $"<p style=\"font-family:Segoe UI,Arial\">{System.Net.WebUtility.HtmlEncode(s.Name)}</p><ul style=\"font-family:Segoe UI,Arial\">"
                + string.Concat(names.Select(n => $"<li>{System.Net.WebUtility.HtmlEncode(n)}</li>")) + "</ul>"
                + (errors.Count > 0 ? $"<p style=\"color:#b91c1c;font-family:Segoe UI,Arial\">{System.Net.WebUtility.HtmlEncode(string.Join("; ", errors))}</p>" : "");
            try
            {
                await NotificationService.SendEmailWithAttachmentsAsync(ns.Email, s.Recipients, subject, text, html, files, ct).ConfigureAwait(false);
                result = $"gönderildi ({files.Count} dosya){(errors.Count > 0 ? "; uyarı: " + string.Join("; ", errors) : "")}";
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.Net.Mail.SmtpException or IOException or FormatException or System.Net.Sockets.SocketException or System.Security.Authentication.AuthenticationException)
            {
                result = "e-posta gönderilemedi: " + ex.Message;
            }
        }

        var list = await GetSchedulesAsync(ct).ConfigureAwait(false);
        if (list.FirstOrDefault(x => x.Id == s.Id) is { } cur)
        {
            cur.LastRun = DateTimeOffset.UtcNow;
            cur.LastResult = result.Length > 400 ? result[..400] : result;
            await _store.SetSettingAsync(Key, JsonSerializer.Serialize(list, AlertStore.Json), ct).ConfigureAwait(false);
        }
        _logger.LogInformation("Zamanlanmış rapor '{Name}': {Result}", s.Name, result);
        return result;
    }

    /// <summary>Bu dakika çalışması gereken mi? (yerel saate göre; aynı gün/dönemde bir kez)</summary>
    public static bool IsDue(ReportSchedule s, DateTimeOffset localNow)
    {
        if (!s.Enabled || !TimeOnly.TryParseExact(s.Time, "HH:mm", out var at)) return false;
        if (localNow.Hour != at.Hour || localNow.Minute != at.Minute) return false;
        var dow = localNow.DayOfWeek == DayOfWeek.Sunday ? 7 : (int)localNow.DayOfWeek;
        if (s.Frequency == "weekly" && dow != s.Weekday) return false;
        if (s.Frequency == "monthly" && localNow.Day != s.MonthDay) return false;
        return s.LastRun is null || localNow - s.LastRun.Value > TimeSpan.FromMinutes(5);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            var now = DateTimeOffset.UtcNow;
            try { await Task.Delay(TimeSpan.FromSeconds(60 - now.Second + 1), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            try
            {
                var local = TimeZoneInfo.ConvertTime(DateTimeOffset.UtcNow, _tz);
                foreach (var s in (await GetSchedulesAsync(stoppingToken).ConfigureAwait(false)).Where(s => IsDue(s, local)))
                    await RunScheduleAsync(s, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _logger.LogError(ex, "Zamanlanmış rapor çalıştırılamadı."); }
        }
    }

    private static string Slug(string s)
    {
        var map = new Dictionary<char, char> { ['ç'] = 'c', ['ğ'] = 'g', ['ı'] = 'i', ['ö'] = 'o', ['ş'] = 's', ['ü'] = 'u', ['Ç'] = 'C', ['Ğ'] = 'G', ['İ'] = 'I', ['Ö'] = 'O', ['Ş'] = 'S', ['Ü'] = 'U', ['â'] = 'a' };
        var chars = s.Select(c => map.TryGetValue(c, out var r) ? r : c).Select(c => char.IsLetterOrDigit(c) ? c : '_').ToArray();
        var slug = new string(chars).Trim('_');
        while (slug.Contains("__", StringComparison.Ordinal)) slug = slug.Replace("__", "_", StringComparison.Ordinal);
        return slug.Length > 60 ? slug[..60] : slug;
    }

    private static void TryDelete(string p)
    {
        try { File.Delete(p); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
