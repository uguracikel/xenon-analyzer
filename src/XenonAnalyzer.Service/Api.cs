using System.Text.Json;
using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.Extensions.Options;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

public sealed record LoginRequest(string Username, string Password, string? Code = null);
public sealed record SetupRequest(string Username, string Password);
public sealed record DeviceRequest(string Name, string Host, int? Port, string? SyslogSource, string? ApiToken,
    string? ApiUser = null, string? Vdom = null, bool? MonitorEnabled = null, int? PollSeconds = null);
public sealed record DeviceCertificateRequest(string Mode, string? Sha256, string? CaPem, bool? AllowNameMismatch);

public static class Api
{
    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api");

        // ------------------------------------------------------------ açık uçlar
        api.MapGet("/health", () => Results.Ok(new { status = "ok", version = typeof(Api).Assembly.GetName().Version?.ToString(3) }));

        api.MapGet("/setup/status", async (UserStore users, CancellationToken ct)
            => Results.Ok(new { needsSetup = !await users.AnyUserAsync(ct) }));

        // İlk yönetici hesabı: yalnızca hiç kullanıcı yokken ve yalnızca bu bilgisayardan oluşturulabilir
        api.MapPost("/setup", async (SetupRequest req, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            if (!IsLocal(http)) return Results.Problem("İlk kurulum yalnızca sunucunun kendisinden yapılabilir.", statusCode: 403);
            if (await users.AnyUserAsync(ct)) return Results.Problem("Kurulum zaten tamamlanmış.", statusCode: 409);
            try
            {
                await users.CreateAsync(req.Username, req.Password, UserStore.RoleAdmin, ct);
            }
            catch (ArgumentException ex)
            {
                return Results.Problem(ex.Message, statusCode: 400);
            }
            await users.WriteAuditAsync(req.Username, ClientIp(http), "setup", "İlk yönetici oluşturuldu", ct);
            return Results.Ok();
        }).RequireRateLimiting("login");

        api.MapPost("/auth/login", async (LoginRequest req, HttpContext http, UserStore users, Noc.LdapAuthenticator ldap, Noc.TotpService totp, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrEmpty(req.Password))
                return Results.Problem("Kullanıcı adı ve şifre gerekli.", statusCode: 400);

            var ip = ClientIp(http);
            var source = await users.GetSourceAsync(req.Username, ct);
            AppUser? user = null;

            // Yerel tabloda olmayan veya LDAP kaynaklı kullanıcılar LDAP ile doğrulanır (yerel hesaplar asla LDAP'a gitmez)
            if (source is null or UserStore.SourceLdap)
            {
                var ls = await ldap.GetAsync(ct);
                if (ls.Enabled)
                {
                    if (source is not null && await users.IsLockedAsync(req.Username, ct))
                        return Results.Problem("Çok fazla başarısız deneme. Hesap 15 dakika kilitlendi.", statusCode: 429);
                    var (role, error) = await ldap.AuthenticateAsync(ls, req.Username.Trim(), req.Password, ct);
                    if (role is null)
                    {
                        if (source is not null) await users.RecordFailureAsync(req.Username, ct);
                        await users.WriteAuditAsync(req.Username, ip, "login-failed", "LDAP: " + error, ct);
                        return Results.Problem("Kullanıcı adı veya şifre hatalı.", statusCode: 401);
                    }
                    user = await users.EnsureExternalUserAsync(req.Username.Trim(), role, UserStore.SourceLdap, ct);
                }
                else if (source is not null)
                {
                    await users.WriteAuditAsync(req.Username, ip, "login-failed", "LDAP kapalı", ct);
                    return Results.Problem("Kullanıcı adı veya şifre hatalı.", statusCode: 401);
                }
            }

            if (user is null)
            {
                var (result, local) = await users.VerifyAsync(req.Username, req.Password, ct);
                switch (result)
                {
                    case LoginResult.LockedOut:
                        await users.WriteAuditAsync(req.Username, ip, "login-locked", null, ct);
                        return Results.Problem("Çok fazla başarısız deneme. Hesap 15 dakika kilitlendi.", statusCode: 429);
                    case LoginResult.InvalidCredentials:
                        await users.WriteAuditAsync(req.Username, ip, "login-failed", null, ct);
                        return Results.Problem("Kullanıcı adı veya şifre hatalı.", statusCode: 401);
                }
                user = local!;
            }

            // İki aşamalı doğrulama
            if (await totp.IsEnabledAsync(user.Username, ct))
            {
                if (totp.IsThrottled(user.Username))
                    return Results.Problem("Çok fazla hatalı doğrulama kodu. 15 dakika sonra tekrar deneyin.", statusCode: 429);
                if (string.IsNullOrWhiteSpace(req.Code)) return Results.Ok(new { totpRequired = true });
                if (!await totp.VerifyAsync(user.Username, req.Code, ct))
                {
                    totp.Fail(user.Username);
                    await users.WriteAuditAsync(user.Username, ip, "login-2fa-failed", null, ct);
                    return Results.Problem("Doğrulama kodu hatalı veya süresi geçmiş.", statusCode: 401);
                }
                totp.Reset(user.Username);
            }

            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, user.Id.ToString()),
                new(ClaimTypes.Name, user.Username),
                new(ClaimTypes.Role, user.Role),
            };
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
            await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
            await users.WriteAuditAsync(user.Username, ip, "login", source == UserStore.SourceLdap || (source is null) ? "LDAP" : null, ct);
            return Results.Ok(new { user.Username, user.Role, lastLogin = user.LastLogin });
        }).RequireRateLimiting("login");

        api.MapPost("/auth/logout", async (HttpContext http) =>
        {
            await http.SignOutAsync(CookieAuthenticationDefaults.AuthenticationScheme);
            return Results.Ok();
        });

        // ------------------------------------------------------------ korumalı uçlar
        var secured = api.MapGroup("").RequireAuthorization();

        secured.MapGet("/auth/me", (ClaimsPrincipal user) => Results.Ok(new
        {
            username = user.Identity?.Name,
            role = user.FindFirstValue(ClaimTypes.Role),
        }));

        secured.MapGet("/status", (IngestStats stats, Database db, IOptions<AppOptions> opt, IngestHostedService ingest) =>
        {
            var proc = Process.GetCurrentProcess();
            var o = opt.Value;
            return Results.Ok(new
            {
                version = typeof(Api).Assembly.GetName().Version?.ToString(3),
                uptimeSeconds = (long)(DateTime.Now - proc.StartTime).TotalSeconds,
                memoryMb = proc.WorkingSet64 / 1024 / 1024,
                databaseBytes = db.GetDatabaseSizeBytes(),
                dataDirectory = o.DataDirectory,
                freeDiskBytes = FreeDisk(o.DataDirectory),
                syslog = new
                {
                    udpPort = ingest.Receiver?.BoundUdpPort,
                    tcpPorts = ingest.Receiver?.BoundTcpPorts,
                    activeTcp = ingest.Receiver?.ActiveTcpConnections ?? 0,
                    allowAll = (ingest.Receiver?.AllowedSources ?? o.Syslog.AllowedSources).Count == 0,
                    allowedSources = ingest.Receiver?.AllowedSources ?? o.Syslog.AllowedSources,
                },
                ingest = new
                {
                    stats.Received, stats.Parsed, stats.Written, stats.ParseErrors,
                    stats.QueueDropped, stats.RejectedSource, stats.Oversized, stats.WriteErrors,
                },
                devices = stats.Devices.Select(d => new { ip = d.Key, count = d.Value.Count, lastSeen = d.Value.LastSeen }),
            });
        });

        secured.MapGet("/dashboard", async (int? hours, string? device, LogQuery q, CancellationToken ct) =>
        {
            var h = Math.Clamp(hours ?? 24, 1, 24 * 90);
            var to = DateTimeOffset.UtcNow;
            try
            {
                return Results.Ok(await q.GetDashboardAsync(to.AddHours(-h), to, ct, device));
            }
            catch (ArgumentException ex)
            {
                return Results.Problem(ex.Message, statusCode: 400);
            }
        });

        secured.MapGet("/logs", async ([AsParameters] LogSearchQuery s, LogQuery q, CancellationToken ct) =>
        {
            try
            {
                var (rows, total) = await q.SearchAsync(s.ToFilter(), ct);
                return Results.Ok(new { total, page = s.Page ?? 1, rows });
            }
            catch (ArgumentException ex)
            {
                return Results.Problem(ex.Message, statusCode: 400);
            }
        });

        secured.MapGet("/logs/{id:long}", async (long id, LogQuery q, CancellationToken ct) =>
        {
            var (rows, _) = await q.SearchAsync(new LogFilter { Id = id, IncludeFields = true, PageSize = 1 }, ct);
            return rows.Count == 0 ? Results.NotFound() : Results.Ok(rows[0]);
        });

        // Rota parametresi "groupBy": "field" adı, tıklanan alan filtresiyle (?field=&value=) çakışmasın
        secured.MapGet("/top/{groupBy}", async (string groupBy, [AsParameters] LogSearchQuery s, int? limit, LogQuery q, CancellationToken ct) =>
        {
            try
            {
                return Results.Ok(await q.GetTopAsync(groupBy, s.ToFilter(), limit ?? 20, ct));
            }
            catch (ArgumentException ex)
            {
                return Results.Problem(ex.Message, statusCode: 400);
            }
        });

        secured.MapGet("/live", (int? max, LiveFeed feed) => Results.Ok(feed.Snapshot(max ?? 100).Select(e => new
        {
            ts = e.Timestamp, e.SourceDevice, category = e.Category.ToString(), kind = SecurityEventClassifier.Classify(e).ToString(),
            e.Type, e.Subtype, e.Action, e.SrcIp, e.SrcCountry, e.DstIp, e.DstPort, e.User, e.Attack, e.Virus, e.Hostname, e.LogDesc, e.Msg,
        })));

        secured.MapGet("/parse-errors", async (int? limit, LogQuery q, CancellationToken ct)
            => Results.Ok((await q.GetParseErrorsAsync(limit ?? 100, ct)).Select(x => new { x.Received, x.Source, x.Error, x.Text })));

        // ------------------------------------------------------------ alarmlar
        secured.MapGet("/alerts", async (int? limit, bool? open, AlertStore store, CancellationToken ct) =>
        {
            var (rows, unack) = await store.ListAsync(limit ?? 200, open ?? false, ct);
            return Results.Ok(new { unacknowledged = unack, rows });
        });

        secured.MapPost("/alerts/{id:long}/ack", async (long id, ClaimsPrincipal user, AlertStore store, CancellationToken ct)
            => Results.Ok(new { updated = await store.AcknowledgeAsync(id, user.Identity?.Name ?? "?", ct) }));

        secured.MapPost("/alerts/ack-all", async (ClaimsPrincipal user, AlertStore store, CancellationToken ct)
            => Results.Ok(new { updated = await store.AcknowledgeAsync(null, user.Identity?.Name ?? "?", ct) }));

        secured.MapGet("/alert-rules", (XenonAnalyzer.Core.Alerts.AlertEngine engine) => Results.Ok(engine.Rules));

        secured.MapPut("/alert-rules", async (List<XenonAnalyzer.Core.Alerts.AlertRule> rules, ClaimsPrincipal user, HttpContext http,
            XenonAnalyzer.Core.Alerts.AlertEngine engine, AlertStore store, UserStore users, CancellationToken ct) =>
        {
            foreach (var r in rules)
            {
                if (string.IsNullOrWhiteSpace(r.Name)) return Results.Problem("Kural adı boş olamaz.", statusCode: 400);
                r.Threshold = Math.Clamp(r.Threshold, 1, 100_000);
                r.WindowMinutes = Math.Clamp(r.WindowMinutes, 1, 24 * 60);
                r.CooldownMinutes = Math.Clamp(r.CooldownMinutes, 0, 7 * 24 * 60);
                r.SilentMinutes = Math.Clamp(r.SilentMinutes, 1, 24 * 60);
                r.MetricThreshold = Math.Clamp(r.MetricThreshold, 0, 10_000_000);
                if (r.Steps is not null)
                {
                    if (r.Steps.Length is 0 or > 8) return Results.Problem($"'{r.Name}': korelasyon kuralında 1–8 adım olmalı.", statusCode: 400);
                    foreach (var st in r.Steps) st.Threshold = Math.Clamp(st.Threshold, 1, 100_000);
                }
            }
            await store.SaveRulesAsync(rules, ct);
            engine.SetRules(rules);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "alert-rules", $"{rules.Count} kural kaydedildi", ct);
            return Results.Ok(engine.Rules);
        }).RequireAuthorization("admin");

        secured.MapPost("/alert-rules/reset", async (ClaimsPrincipal user, HttpContext http, XenonAnalyzer.Core.Alerts.AlertEngine engine, AlertStore store, UserStore users, CancellationToken ct) =>
        {
            var rules = XenonAnalyzer.Core.Alerts.AlertEngine.DefaultRules();
            await store.SaveRulesAsync(rules, ct);
            engine.SetRules(rules);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "alert-rules-reset", null, ct);
            return Results.Ok(engine.Rules);
        }).RequireAuthorization("admin");

        secured.MapGet("/notifications", async (NotificationSettingsStore s, CancellationToken ct) => Results.Ok(await s.GetMaskedAsync(ct)))
            .RequireAuthorization("admin");

        secured.MapPut("/notifications", async (NotificationSettings body, ClaimsPrincipal user, HttpContext http, NotificationSettingsStore s, UserStore users, CancellationToken ct) =>
        {
            try
            {
                await s.SaveAsync(body, ct);
            }
            catch (ArgumentException ex)
            {
                return Results.Problem(ex.Message, statusCode: 400);
            }
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "notifications", null, ct);
            return Results.Ok(await s.GetMaskedAsync(ct));
        }).RequireAuthorization("admin");

        secured.MapPost("/notifications/test", async (NotificationSettingsStore s, NotificationService n, CancellationToken ct) =>
        {
            var settings = await s.GetAsync(ct);
            var alert = new XenonAnalyzer.Core.Alerts.Alert
            {
                Ts = DateTimeOffset.UtcNow, RuleId = "test", RuleName = "Test bildirimi", Level = XenonAnalyzer.Core.Alerts.AlertLevel.Info,
                Message = "Bu bir test bildirimidir. Bu mesajı görüyorsanız bildirim kanalı doğru çalışıyor.",
                FirstSeen = DateTimeOffset.UtcNow, LastSeen = DateTimeOffset.UtcNow,
            };
            var result = await n.SendAllAsync(settings, alert, ct, force: true);
            return Results.Ok(new { result = result.Length == 0 ? "Etkin bildirim kanalı yok." : result });
        }).RequireAuthorization("admin").RequireRateLimiting("login");

        // ------------------------------------------------------------ FortiGate cihazları (salt okunur)
        var devices = secured.MapGroup("/devices").RequireAuthorization("admin");

        devices.MapGet("", async (DeviceStore store, IngestStats stats, MonitoringService mon, CancellationToken ct) =>
        {
            var list = await store.ListAsync(ct);
            var seen = stats.Devices;
            return Results.Ok(list.Select(d => new
            {
                d.Id, d.Name, d.Host, d.Port, d.SyslogSource, d.ApiUser, d.Vdom, hasToken = !string.IsNullOrEmpty(d.ApiTokenProtected),
                certMode = d.CertMode.ToString(), d.CertSha256, hasCa = !string.IsNullOrEmpty(d.CaPem), d.AllowNameMismatch,
                d.Serial, d.Model, d.Version, d.Hostname, d.LastCheck, d.LastOk, d.LastStatus, d.MonitorEnabled, d.PollSeconds,
                notReady = DeviceService.NotReadyReason(d),
                checks = d.Checks is null ? null : JsonSerializer.Deserialize<List<ConnectionCheck>>(d.Checks, AlertStore.Json),
                online = mon.Get(d.Id)?.Online,
                xenonIp = DeviceServiceNet.LocalIpFor(d.Host),
                logs = seen.TryGetValue(d.EffectiveSyslogSource, out var s) ? new { s.Count, s.LastSeen } : null,
            }));
        });

        devices.MapPost("", async (DeviceRequest req, DeviceStore store, DeviceService svc, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            var err = Validate(req);
            if (err is not null) return Results.Problem(err, statusCode: 400);
            var id = await store.AddAsync(new Device
            {
                Name = req.Name.Trim(), Host = req.Host!.Trim(), Port = Math.Clamp(req.Port ?? 443, 1, 65535),
                SyslogSource = Clean(req.SyslogSource), ApiUser = Clean(req.ApiUser), Vdom = Clean(req.Vdom),
                ApiTokenProtected = svc.Protect(req.ApiToken), MonitorEnabled = req.MonitorEnabled ?? true,
                PollSeconds = Math.Clamp(req.PollSeconds ?? 60, 30, 3600),
            }, ct);
            await svc.ApplyAllowListAsync(ct);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "device-add", req.Host, ct);
            return Results.Ok(new { id });
        });

        devices.MapPut("/{id:long}", async (long id, DeviceRequest req, DeviceStore store, DeviceService svc, MonitoringService mon, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            var err = Validate(req);
            if (err is not null) return Results.Problem(err, statusCode: 400);
            var newPort = Math.Clamp(req.Port ?? d.Port, 1, 65535);
            if (d.Host != req.Host!.Trim() || d.Port != newPort)
            {
                // adres değişti: sertifika yeniden onaylanmalı
                d.CertMode = XenonAnalyzer.Core.FortiGate.CertificateMode.NotConfigured;
                d.CertSha256 = null;
            }
            d.Name = req.Name.Trim();
            d.Host = req.Host.Trim();
            d.Port = newPort;
            d.SyslogSource = Clean(req.SyslogSource);
            d.ApiUser = Clean(req.ApiUser);
            d.Vdom = Clean(req.Vdom);
            d.MonitorEnabled = req.MonitorEnabled ?? d.MonitorEnabled;
            d.PollSeconds = Math.Clamp(req.PollSeconds ?? d.PollSeconds, 30, 3600);
            if (!string.IsNullOrWhiteSpace(req.ApiToken)) d.ApiTokenProtected = svc.Protect(req.ApiToken);
            await store.UpdateAsync(d, ct);
            await svc.ApplyAllowListAsync(ct);
            mon.PollSoon(id);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "device-update", d.Host, ct);
            return Results.Ok();
        });

        devices.MapDelete("/{id:long}", async (long id, DeviceStore store, DeviceService svc, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            await store.DeleteAsync(id, ct);
            await svc.ApplyAllowListAsync(ct);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "device-delete", id.ToString(), ct);
            return Results.Ok();
        });

        // Sunulan sertifikayı GÜVENMEDEN okur (kullanıcı inceleyip onaylasın diye)
        devices.MapGet("/{id:long}/certificate", async (long id, DeviceStore store, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            try
            {
                var (info, errors, _) = await FortiGateClient.FetchCertificateAsync(d.Host, d.Port, ct);
                return Results.Ok(new { ok = true, info, systemErrors = errors.ToString(), trustedBySystem = errors == System.Net.Security.SslPolicyErrors.None, currentMode = d.CertMode.ToString(), d.CertSha256 });
            }
            catch (FortiGateException ex)
            {
                return Results.Ok(new { ok = false, message = ex.Message });
            }
        });

        // Kullanıcının sertifika kararı: System / Pinned (gösterilen parmak izi) / CustomCa (PEM)
        devices.MapPost("/{id:long}/certificate", async (long id, DeviceCertificateRequest req, DeviceStore store, MonitoringService mon, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            if (!Enum.TryParse<XenonAnalyzer.Core.FortiGate.CertificateMode>(req.Mode, true, out var mode))
                return Results.Problem("Geçersiz sertifika modu.", statusCode: 400);

            switch (mode)
            {
                case XenonAnalyzer.Core.FortiGate.CertificateMode.Pinned:
                    if (string.IsNullOrWhiteSpace(req.Sha256)) return Results.Problem("Onaylanacak parmak izi gerekli.", statusCode: 400);
                    // Kullanıcının gördüğü parmak izi, şu an sunulan sertifikayla aynı olmalı
                    var (info, _, _) = await FortiGateClient.FetchCertificateAsync(d.Host, d.Port, ct);
                    var fp = XenonAnalyzer.Core.FortiGate.CertificatePolicy.NormalizeFingerprint(req.Sha256);
                    if (fp != info.Sha256) return Results.Problem("Sunulan sertifika, onayladığınız parmak iziyle eşleşmiyor. Sayfayı yenileyip tekrar inceleyin.", statusCode: 409);
                    d.CertSha256 = fp;
                    d.CaPem = null;
                    break;
                case XenonAnalyzer.Core.FortiGate.CertificateMode.CustomCa:
                    if (string.IsNullOrWhiteSpace(req.CaPem) || !req.CaPem.Contains("BEGIN CERTIFICATE", StringComparison.Ordinal))
                        return Results.Problem("PEM biçiminde CA sertifikası gerekli.", statusCode: 400);
                    if (req.CaPem.Contains("PRIVATE KEY", StringComparison.OrdinalIgnoreCase))
                        return Results.Problem("Özel anahtar içeren PEM yüklemeyin; yalnızca sertifika gerekli.", statusCode: 400);
                    d.CaPem = req.CaPem.Trim();
                    d.CertSha256 = null;
                    break;
                case XenonAnalyzer.Core.FortiGate.CertificateMode.System:
                case XenonAnalyzer.Core.FortiGate.CertificateMode.NotConfigured:
                    d.CertSha256 = null;
                    d.CaPem = null;
                    break;
            }
            d.CertMode = mode;
            d.AllowNameMismatch = req.AllowNameMismatch ?? false;
            await store.UpdateAsync(d, ct);
            mon.PollSoon(id);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "device-certificate", $"{d.Host} {mode} {d.CertSha256}", ct);
            return Results.Ok();
        });

        devices.MapPost("/{id:long}/test", async (long id, DeviceStore store, DeviceService svc, MonitoringService mon, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            var checks = await svc.RunChecksAsync(d, ct);
            mon.PollSoon(id);
            return Results.Ok(checks);
        }).RequireRateLimiting("login");

        devices.MapGet("/{id:long}/commands", async (long id, DeviceStore store, DeviceService svc, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            var ip = DeviceServiceNet.LocalIpFor(d.Host) ?? "<XENON_SUNUCU_IP>";
            return Results.Ok(new { syslog = svc.SyslogCommands(d), readOnlyProfile = DeviceService.ReadOnlyProfileCommands(ip) });
        });

        // ------------------------------------------------------------ FortiGate izleme (tüm kullanıcılar okuyabilir)
        var monitoring = secured.MapGroup("/monitoring");

        monitoring.MapGet("/overview", async (DeviceStore store, MonitoringService mon, IngestStats stats, CancellationToken ct) =>
        {
            var list = await store.ListAsync(ct);
            var result = new List<object>();
            foreach (var d in list)
            {
                var st = await mon.LoadAsync(d.Id, ct);
                var wans = st?.Interfaces.Where(i => string.Equals(i.Role, "wan", StringComparison.OrdinalIgnoreCase) && i.AdminUp != false).ToList() ?? [];
                var staticVpn = st?.Ipsec.Where(t => !t.IsDialup).ToList() ?? [];
                result.Add(new
                {
                    d.Id, d.Name, d.Host, d.Model, d.Version, d.Serial, d.Hostname, syslogSource = d.EffectiveSyslogSource,
                    notReady = DeviceService.NotReadyReason(d), monitorEnabled = d.MonitorEnabled,
                    online = st?.Online, lastSuccess = st?.LastSuccess, lastError = st?.LastError ?? (d.LastStatus == "ok" ? null : d.LastStatus),
                    cpu = st?.System?.CpuPercent, mem = st?.System?.MemPercent, disk = st?.System?.DiskPercent,
                    sessions = st?.System?.Sessions, setupRate = st?.System?.SessionSetupRate, uptime = st?.System?.UptimeSeconds,
                    tempMax = st?.System?.Temperatures.Count > 0 ? st.System.Temperatures.Max(t => t.Value) : (double?)null,
                    haMode = st?.Ha?.Mode, haMembers = st?.Ha?.Members.Count,
                    wanUp = wans.Count(w => w.Link == true), wanTotal = wans.Count,
                    vpnUp = staticVpn.Count(t => t.Up), vpnTotal = staticVpn.Count,
                    dialupUp = st?.Ipsec.Count(t => t.IsDialup && t.Up),
                    sslUsers = st?.SslVpn.Count,
                    syslog = stats.Devices.TryGetValue(d.EffectiveSyslogSource, out var s) ? new { s.Count, s.LastSeen } : null,
                });
            }
            return Results.Ok(result);
        });

        monitoring.MapGet("/{id:long}/state", async (long id, DeviceStore store, MonitoringService mon, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            var st = await mon.LoadAsync(id, ct);
            return Results.Ok(new { device = new { d.Id, d.Name, d.Host, d.Model, d.Version, d.Serial, d.Hostname, d.PollSeconds, notReady = DeviceService.NotReadyReason(d) }, state = st });
        });

        monitoring.MapGet("/{id:long}/metrics", async (long id, string keys, int? hours, int? points, MetricStore metrics, CancellationToken ct) =>
        {
            var to = DateTimeOffset.UtcNow;
            var from = to.AddHours(-Math.Clamp(hours ?? 24, 1, 24 * 400));
            var list = keys.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            return Results.Ok(await metrics.QueryAsync(id, list, from, to, points ?? 300, ct));
        });

        monitoring.MapGet("/{id:long}/keys", async (long id, string prefix, MetricStore metrics, CancellationToken ct)
            => Results.Ok(await metrics.KeysAsync(id, prefix, DateTimeOffset.UtcNow.AddDays(-1), ct)));

        // Günlük / haftalık / aylık karşılaştırma (önceki dönemle)
        monitoring.MapGet("/{id:long}/compare", async (long id, string key, MetricStore metrics, CancellationToken ct) =>
        {
            var now = DateTimeOffset.UtcNow;
            async Task<object> Period(string label, TimeSpan len)
            {
                var cur = await metrics.StatsAsync(id, key, now - len, now, ct);
                var prev = await metrics.StatsAsync(id, key, now - len - len, now - len, ct);
                return new { label, current = new { avg = cur.Avg, min = cur.Min, max = cur.Max, samples = cur.Count }, previous = new { avg = prev.Avg, min = prev.Min, max = prev.Max, samples = prev.Count } };
            }
            return Results.Ok(new[]
            {
                await Period("Günlük (son 24 sa / önceki 24 sa)", TimeSpan.FromDays(1)),
                await Period("Haftalık (son 7 gün / önceki 7 gün)", TimeSpan.FromDays(7)),
                await Period("Aylık (son 30 gün / önceki 30 gün)", TimeSpan.FromDays(30)),
            });
        });

        // ------------------------------------------------------------ trafik analizi (syslog)
        secured.MapGet("/traffic", async (int? hours, string? device, TrafficQuery q, CancellationToken ct) =>
        {
            var to = DateTimeOffset.UtcNow;
            return Results.Ok(await q.GetAsync(to.AddHours(-Math.Clamp(hours ?? 24, 1, 24 * 90)), to, device, ct));
        });

        secured.MapGet("/fortigate-setup", (HttpContext http, IOptions<AppOptions> opt) =>
        {
            var o = opt.Value;
            var server = http.Connection.LocalIpAddress?.MapToIPv4().ToString() ?? "<XENON_SUNUCU_IP>";
            var tcp = o.Syslog.TcpPorts.Contains(601);
            return Results.Text($"""
                config log syslogd setting
                    set status enable
                    set server "{server}"
                    set mode {(tcp ? "reliable" : "udp")}
                    set port {(tcp ? 601 : o.Syslog.UdpPort)}
                    set facility local7
                    set format default
                end

                config log syslogd filter
                    set severity information
                    set forward-traffic enable
                    set local-traffic enable
                end

                config log setting
                    set local-in-deny-unicast enable
                end
                """, "text/plain; charset=utf-8");
        });
    }

    private static string? Validate(DeviceRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Name)) return "Cihaz adı gerekli.";
        if (!System.Net.IPAddress.TryParse(req.Host?.Trim(), out _)) return "Geçerli bir IP adresi gerekli.";
        if (!string.IsNullOrWhiteSpace(req.SyslogSource) && !System.Net.IPAddress.TryParse(req.SyslogSource.Trim(), out _)) return "Syslog kaynak IP'si geçersiz.";
        if (!string.IsNullOrWhiteSpace(req.Vdom) && !System.Text.RegularExpressions.Regex.IsMatch(req.Vdom.Trim(), "^[A-Za-z0-9_.-]{1,31}$")) return "VDOM adı geçersiz.";
        if (!string.IsNullOrWhiteSpace(req.ApiUser) && !System.Text.RegularExpressions.Regex.IsMatch(req.ApiUser.Trim(), "^[A-Za-z0-9_.@-]{1,64}$")) return "API kullanıcı adı geçersiz.";
        return null;
    }

    private static string? Clean(string? s) => string.IsNullOrWhiteSpace(s) ? null : s.Trim();

    private static bool IsLocal(HttpContext http)
    {
        var remote = http.Connection.RemoteIpAddress;
        return remote is not null && System.Net.IPAddress.IsLoopback(remote);
    }

    internal static string? ClientIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString();

    private static long? FreeDisk(string path)
    {
        try
        {
            var root = Path.GetPathRoot(Path.GetFullPath(path));
            return root is null ? null : new DriveInfo(root).AvailableFreeSpace;
        }
        catch
        {
            return null;
        }
    }
}

/// <summary>/api/logs ve /api/top sorgu parametreleri.</summary>
public sealed class LogSearchQuery
{
    public int? Hours { get; set; }
    public DateTimeOffset? From { get; set; }
    public DateTimeOffset? To { get; set; }
    public string? Category { get; set; }
    public string? Kind { get; set; }
    public string? SrcIp { get; set; }
    public string? DstIp { get; set; }
    public int? DstPort { get; set; }
    public string? User { get; set; }
    public string? Action { get; set; }
    public string? Country { get; set; }
    public string? Device { get; set; }
    public string? Q { get; set; }
    public string? Field { get; set; }
    public string? Value { get; set; }
    public bool? Ioc { get; set; }
    public bool? Shadow { get; set; }
    public int? Page { get; set; }
    public int? PageSize { get; set; }
    public bool? Fields { get; set; }

    public LogFilter ToFilter()
    {
        var to = To ?? DateTimeOffset.UtcNow;
        var from = From ?? (Hours is > 0 ? to.AddHours(-Hours.Value) : to.AddHours(-24));
        return new LogFilter
        {
            From = from,
            To = to,
            Categories = ParseEnums<LogCategory>(Category),
            EventKinds = ParseEnums<SecurityEventKind>(Kind),
            SrcIp = SrcIp, DstIp = DstIp, DstPort = DstPort, User = User, Action = Action, Country = Country, Device = Device,
            Field = string.IsNullOrWhiteSpace(Field) ? null : Field, Value = Value,
            OnlyIoc = Ioc == true, OnlyShadow = Shadow == true,
            Text = Q,
            Page = Page ?? 1,
            PageSize = PageSize ?? 100,
            IncludeFields = Fields ?? false,
        };
    }

    private static T[]? ParseEnums<T>(string? csv) where T : struct, Enum
    {
        if (string.IsNullOrWhiteSpace(csv)) return null;
        var list = new List<T>();
        foreach (var part in csv.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (Enum.TryParse<T>(part, ignoreCase: true, out var v)) list.Add(v);
        }
        return list.Count == 0 ? null : list.ToArray();
    }
}
