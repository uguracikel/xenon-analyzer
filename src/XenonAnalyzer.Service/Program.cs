using System.Data.Common;
using System.Net;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Data;
using XenonAnalyzer.Service;

// ---------------------------------------------------------------------------
// Komut satırı yardımcıları (kurulum programı tarafından kullanılır):
//   XenonAnalyzer.Service.exe --create-admin <kullanıcı> <şifre>
//   XenonAnalyzer.Service.exe --create-admin <kullanıcı> --password-env <DEĞİŞKEN>   (şifre ortam değişkeninden)
//   XenonAnalyzer.Service.exe --reset-password <kullanıcı> <yeni şifre>
//   XenonAnalyzer.Service.exe --version
// ---------------------------------------------------------------------------
if (args.Length > 0 && args[0].StartsWith("--", StringComparison.Ordinal) && args[0] is "--create-admin" or "--reset-password" or "--version")
{
    return await Cli.RunAsync(args);
}

var builder = WebApplication.CreateBuilder(new WebApplicationOptions
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

// Kullanıcı ayarları: %ProgramData%\XenonAnalyzer\config.json (kurulum programı yazar, panel günceller)
var userConfig = Path.Combine(AppOptions.DefaultDataDirectory(), "config.json");
builder.Configuration.AddJsonFile(userConfig, optional: true, reloadOnChange: false);
builder.Configuration.AddEnvironmentVariables("XENON_");

#if !OFFLINE
builder.Host.UseWindowsService(o => o.ServiceName = "XenonAnalyzer");
#endif

builder.Services.Configure<AppOptions>(builder.Configuration.GetSection(AppOptions.Section));
var appOptions = builder.Configuration.GetSection(AppOptions.Section).Get<AppOptions>() ?? new AppOptions();
Directory.CreateDirectory(appOptions.DataDirectory);

// Dosyaya log (servis olarak çalışırken konsol görünmez)
builder.Logging.AddProvider(new FileLoggerProvider(Path.Combine(appOptions.DataDirectory, "logs")));

// ------------------------------------------------------------------ Kestrel / HTTPS
var certificate = CertificateProvider.Load(appOptions.Web, appOptions.DataDirectory);
builder.WebHost.ConfigureKestrel(k =>
{
    k.AddServerHeader = false;
    var bind = IPAddress.Parse(appOptions.Web.BindAddress);
    k.Listen(bind, appOptions.Web.HttpsPort, l => l.UseHttps(certificate));
});

// ------------------------------------------------------------------ servisler
builder.Services.AddSingleton(sp => new Database(DbProvider.Create(), Path.Combine(appOptions.DataDirectory, "xenon.db")));
builder.Services.AddSingleton<IngestStats>();
builder.Services.AddSingleton<LogWriter>();
builder.Services.AddSingleton<LogQuery>();
builder.Services.AddSingleton<UserStore>();
builder.Services.AddSingleton(sp => new RetentionService(sp.GetRequiredService<Database>(), appOptions.Retention));
builder.Services.AddSingleton<LiveFeed>();
builder.Services.AddSingleton<ILogObserver>(sp => sp.GetRequiredService<LiveFeed>());

// Alarm motoru ve bildirimler
builder.Services.AddHttpClient("notify", c => c.Timeout = TimeSpan.FromSeconds(20));
builder.Services.AddSingleton<AlertStore>();

// SOC: tehdit istihbaratı, servis sınıflandırma, varlıklar, anomali, vakalar, otomasyon, raporlar, yapay zekâ
builder.Services.AddHttpClient("intel", c => { c.Timeout = TimeSpan.FromSeconds(90); c.DefaultRequestHeaders.UserAgent.ParseAdd("XenonAnalyzer/1.0"); });
builder.Services.AddHttpClient("ai", c => c.Timeout = TimeSpan.FromSeconds(90));
builder.Services.AddSingleton<XenonAnalyzer.Core.Intel.ThreatIntelMatcher>();
builder.Services.AddSingleton<ILogEnricher>(sp => sp.GetRequiredService<XenonAnalyzer.Core.Intel.ThreatIntelMatcher>());
builder.Services.AddSingleton<ILogEnricher, XenonAnalyzer.Core.Intel.ServiceClassifier>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Soc.AssetTracker>();
builder.Services.AddSingleton<ILogObserver>(sp => sp.GetRequiredService<XenonAnalyzer.Service.Soc.AssetTracker>());
builder.Services.AddSingleton<IncidentStore>();
builder.Services.AddSingleton<AssetStore>();
builder.Services.AddSingleton<TrafficHourlyStore>();
builder.Services.AddSingleton<SocQuery>();
builder.Services.AddSingleton<ReportFileStore>();
builder.Services.AddSingleton<PlaybookRunStore>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Soc.AiAssistant>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Soc.ThreatIntelService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Soc.ThreatIntelService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Soc.SocBackgroundService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Soc.SocBackgroundService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Soc.PlaybookService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Soc.PlaybookService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Reports.ReportBuilder>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Reports.ReportService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Reports.ReportService>());
// NOC ve platform: cihaz izleme, zafiyetler, eskalasyon, bilgi bankası, log bütünlüğü, yedek, log iletme, 2FA/LDAP
builder.Services.AddSingleton<MonitorStore>();
builder.Services.AddSingleton<KbStore>();
builder.Services.AddSingleton<IntegrityStore>();
builder.Services.AddSingleton<AnalyticsQuery>();
builder.Services.AddSingleton<MailQuery>();
builder.Services.AddSingleton<BackupStore>();
builder.Services.AddSingleton<ConfigAuditStore>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.ConfigAuditService>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.MonitorService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Noc.MonitorService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.VulnService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Noc.VulnService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.EscalationService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Noc.EscalationService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.IntegrityService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Noc.IntegrityService>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.LogForwarder>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<XenonAnalyzer.Service.Noc.LogForwarder>());
builder.Services.AddSingleton<ILogObserver>(sp => sp.GetRequiredService<XenonAnalyzer.Service.Noc.LogForwarder>());
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.LdapAuthenticator>();
builder.Services.AddSingleton<XenonAnalyzer.Service.Noc.TotpService>();
builder.Services.AddSingleton(_ => new XenonAnalyzer.Core.Alerts.AlertEngine());
builder.Services.AddSingleton<ILogObserver>(sp => sp.GetRequiredService<XenonAnalyzer.Core.Alerts.AlertEngine>());
builder.Services.AddSingleton<NotificationSettingsStore>();
builder.Services.AddSingleton<NotificationService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<NotificationService>());
builder.Services.AddSingleton<AlertHostedService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<AlertHostedService>());

builder.Services.AddSingleton<IngestHostedService>();
builder.Services.AddSingleton<DeviceStore>();
builder.Services.AddSingleton<MetricStore>();
builder.Services.AddSingleton<TrafficQuery>();
builder.Services.AddSingleton<MonitoringService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<MonitoringService>());
builder.Services.AddSingleton<DeviceService>();
builder.Services.AddHostedService<DeviceStartupService>();
builder.Services.AddHostedService(sp => sp.GetRequiredService<IngestHostedService>());
builder.Services.AddHostedService<RetentionHostedService>();

// Oturum çerezlerini şifreleyen anahtarlar: veri klasöründe, Windows'ta DPAPI (makine) ile korunur
var dp = builder.Services.AddDataProtection()
    .SetApplicationName("XenonAnalyzer")
    .PersistKeysToFileSystem(new DirectoryInfo(Path.Combine(appOptions.DataDirectory, "keys")));
if (OperatingSystem.IsWindows()) dp.ProtectKeysWithDpapi(protectToLocalMachine: true);

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "xenon.auth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
        o.Cookie.SameSite = SameSiteMode.Strict;
        o.ExpireTimeSpan = TimeSpan.FromMinutes(appOptions.Web.SessionMinutes);
        o.SlidingExpiration = true;
        // API isteklerinde giriş sayfasına yönlendirme yerine 401/403 dön
        o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = 401; return Task.CompletedTask; };
        o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = 403; return Task.CompletedTask; };
    });
builder.Services.AddAuthorization(o =>
{
    o.AddPolicy("admin", p => p.RequireRole(UserStore.RoleAdmin));
});

builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = 429;
    o.AddPolicy("login", http => RateLimitPartition.GetFixedWindowLimiter(
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(1), QueueLimit = 0 }));
    // Ağır işlemler (rapor, yapay zekâ, liste güncelleme): kısa sürede çok istek gelirse sıraya al
    o.AddPolicy("heavy", http => RateLimitPartition.GetFixedWindowLimiter(
        http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 40, Window = TimeSpan.FromMinutes(1), QueueLimit = 10, QueueProcessingOrder = QueueProcessingOrder.OldestFirst }));
});

builder.Services.ConfigureHttpJsonOptions(o =>
{
    o.SerializerOptions.Converters.Add(new System.Text.Json.Serialization.JsonStringEnumConverter());
});

var app = builder.Build();

// ------------------------------------------------------------------ veritabanı
await app.Services.GetRequiredService<Database>().InitializeAsync();
await app.Services.GetRequiredService<KbStore>().SeedAsync(XenonAnalyzer.Service.Noc.KbDefaults.All(), app.Services.GetRequiredService<AlertStore>(), CancellationToken.None);

// ------------------------------------------------------------------ ara katmanlar
app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["X-Frame-Options"] = "DENY";
    h["Referrer-Policy"] = "no-referrer";
    h["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'";
    h["Strict-Transport-Security"] = "max-age=31536000";

    // Basit CSRF koruması: durum değiştiren API isteklerinde özel başlık zorunlu
    // (tarayıcılar başka sitelerden özel başlıklı istek gönderemez; SameSite=Strict ile birlikte)
    if (ctx.Request.Path.StartsWithSegments("/api")
        && !HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method)
        && !ctx.Request.Headers.ContainsKey("X-Xenon-Request"))
    {
        ctx.Response.StatusCode = 400;
        await ctx.Response.WriteAsync("Missing X-Xenon-Request header");
        return;
    }
    await next();
});

app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

// Denetim kaydı: oturum açmış kullanıcının yaptığı tüm değişiklik istekleri (gövde/şifre kaydedilmez)
app.Use(async (ctx, next) =>
{
    await next();
    var path = ctx.Request.Path.Value ?? "";
    if (!path.StartsWith("/api/", StringComparison.Ordinal) || HttpMethods.IsGet(ctx.Request.Method) || HttpMethods.IsHead(ctx.Request.Method)) return;
    if (ctx.User.Identity?.IsAuthenticated != true) return;
    // Kendi kaydını yazan uçlar
    if (path.StartsWith("/api/auth/", StringComparison.Ordinal) || path.StartsWith("/api/users", StringComparison.Ordinal)
        || path.StartsWith("/api/account", StringComparison.Ordinal) || path.StartsWith("/api/backup/restore", StringComparison.Ordinal)) return;
    try
    {
        await ctx.RequestServices.GetRequiredService<UserStore>().WriteAuditAsync(ctx.User.Identity.Name, ctx.Connection.RemoteIpAddress?.ToString(),
            $"{ctx.Request.Method} {path}", $"HTTP {ctx.Response.StatusCode}", CancellationToken.None);
    }
    catch (Exception ex) { app.Logger.LogWarning(ex, "Denetim kaydı yazılamadı."); }
});

app.UseDefaultFiles();
app.UseStaticFiles();

Api.Map(app);
SocApi.Map(app);
NocApi.Map(app);
ConfigAuditApi.Map(app);
app.MapFallbackToFile("index.html");

app.Logger.LogInformation("Xenon Analyzer başladı. Panel: https://{Host}:{Port}", Dns.GetHostName(), appOptions.Web.HttpsPort);
await app.RunAsync();
return 0;

// ---------------------------------------------------------------------------

internal static class Cli
{
    public static async Task<int> RunAsync(string[] args)
    {
        if (args[0] == "--version")
        {
            Console.WriteLine(typeof(Cli).Assembly.GetName().Version?.ToString(3));
            return 0;
        }

        if (args.Length < 3)
        {
            Console.Error.WriteLine("Kullanım: --create-admin <kullanıcı> <şifre> | --reset-password <kullanıcı> <şifre>");
            return 2;
        }

        var config = new ConfigurationBuilder()
            .SetBasePath(AppContext.BaseDirectory)
            .AddJsonFile("appsettings.json", optional: true)
            .AddJsonFile(Path.Combine(AppOptions.DefaultDataDirectory(), "config.json"), optional: true)
            .AddEnvironmentVariables("XENON_")
            .Build();
        var opts = config.GetSection(AppOptions.Section).Get<AppOptions>() ?? new AppOptions();

        var password = args[2];
        if (password == "--password-env")
        {
            password = args.Length > 3 ? Environment.GetEnvironmentVariable(args[3]) ?? "" : "";
            if (password.Length == 0)
            {
                Console.Error.WriteLine("Ortam değişkeninde şifre bulunamadı.");
                return 2;
            }
        }

        var db = new Database(DbProvider.Create(), Path.Combine(opts.DataDirectory, "xenon.db"));
        await db.InitializeAsync();
        var users = new UserStore(db);

        try
        {
            if (args[0] == "--create-admin")
            {
                await users.CreateAsync(args[1], password, UserStore.RoleAdmin, CancellationToken.None);
                await users.WriteAuditAsync(args[1], "cli", "create-admin", null, CancellationToken.None);
                Console.WriteLine("Yönetici oluşturuldu.");
            }
            else
            {
                await users.SetPasswordAsync(args[1], password, CancellationToken.None);
                await users.WriteAuditAsync(args[1], "cli", "reset-password", null, CancellationToken.None);
                Console.WriteLine("Şifre güncellendi.");
            }
            return 0;
        }
        catch (Exception ex) when (ex is ArgumentException or KeyNotFoundException or DbException)
        {
            Console.Error.WriteLine("Hata: " + ex.Message);
            return 1;
        }
    }
}
