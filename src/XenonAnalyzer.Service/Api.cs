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

public sealed record LoginRequest(string Username, string Password);
public sealed record SetupRequest(string Username, string Password);
public sealed record DeviceRequest(string Name, string Host, int? Port, string? SyslogSource, string? ApiToken);
public sealed record ConfigureRequest(string? ServerIp, bool? Reliable, bool? Overwrite);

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

        api.MapPost("/auth/login", async (LoginRequest req, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Username) || string.IsNullOrEmpty(req.Password))
                return Results.Problem("Kullanıcı adı ve şifre gerekli.", statusCode: 400);

            var (result, user) = await users.VerifyAsync(req.Username, req.Password, ct);
            var ip = ClientIp(http);
            switch (result)
            {
                case LoginResult.LockedOut:
                    await users.WriteAuditAsync(req.Username, ip, "login-locked", null, ct);
                    return Results.Problem("Çok fazla başarısız deneme. Hesap 15 dakika kilitlendi.", statusCode: 429);
                case LoginResult.InvalidCredentials:
                    await users.WriteAuditAsync(req.Username, ip, "login-failed", null, ct);
                    return Results.Problem("Kullanıcı adı veya şifre hatalı.", statusCode: 401);
            }

            var claims = new List<Claim>
            {
                new(ClaimTypes.NameIdentifier, user!.Id.ToString()),
                new(ClaimTypes.Name, user.Username),
                new(ClaimTypes.Role, user.Role),
            };
            var principal = new ClaimsPrincipal(new ClaimsIdentity(claims, CookieAuthenticationDefaults.AuthenticationScheme));
            await http.SignInAsync(CookieAuthenticationDefaults.AuthenticationScheme, principal);
            await users.WriteAuditAsync(user.Username, ip, "login", null, ct);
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

        secured.MapGet("/dashboard", async (int? hours, LogQuery q, CancellationToken ct) =>
        {
            var h = Math.Clamp(hours ?? 24, 1, 24 * 90);
            var to = DateTimeOffset.UtcNow;
            return Results.Ok(await q.GetDashboardAsync(to.AddHours(-h), to, ct));
        });

        secured.MapGet("/logs", async ([AsParameters] LogSearchQuery s, LogQuery q, CancellationToken ct) =>
        {
            var (rows, total) = await q.SearchAsync(s.ToFilter(), ct);
            return Results.Ok(new { total, page = s.Page ?? 1, rows });
        });

        secured.MapGet("/logs/{id:long}", async (long id, LogQuery q, CancellationToken ct) =>
        {
            var (rows, _) = await q.SearchAsync(new LogFilter { Id = id, IncludeFields = true, PageSize = 1 }, ct);
            return rows.Count == 0 ? Results.NotFound() : Results.Ok(rows[0]);
        });

        secured.MapGet("/top/{field}", async (string field, [AsParameters] LogSearchQuery s, int? limit, LogQuery q, CancellationToken ct) =>
        {
            try
            {
                return Results.Ok(await q.GetTopAsync(field, s.ToFilter(), limit ?? 20, ct));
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

        // ------------------------------------------------------------ FortiGate cihazları
        var devices = secured.MapGroup("/devices").RequireAuthorization("admin");

        devices.MapGet("", async (DeviceStore store, IngestStats stats, CancellationToken ct) =>
        {
            var list = await store.ListAsync(ct);
            var seen = stats.Devices;
            return Results.Ok(list.Select(d => new
            {
                d.Id, d.Name, d.Host, d.Port, d.SyslogSource, hasToken = !string.IsNullOrEmpty(d.ApiTokenProtected),
                certPinned = d.CertThumbprint is not null, d.Serial, d.Model, d.Version, d.Hostname, d.LastCheck, d.LastStatus,
                suggestedServerIp = DeviceService.LocalIpFor(d.Host),
                logs = seen.TryGetValue(d.EffectiveSyslogSource, out var s) ? new { s.Count, s.LastSeen } : null,
            }));
        });

        devices.MapPost("", async (DeviceRequest req, DeviceStore store, DeviceService svc, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(req.Name) || !System.Net.IPAddress.TryParse(req.Host?.Trim(), out _))
                return Results.Problem("Ad ve geçerli bir IP adresi gerekli.", statusCode: 400);
            if (!string.IsNullOrWhiteSpace(req.SyslogSource) && !System.Net.IPAddress.TryParse(req.SyslogSource.Trim(), out _))
                return Results.Problem("Syslog kaynak IP'si geçersiz.", statusCode: 400);
            var id = await store.AddAsync(new Device
            {
                Name = req.Name.Trim(), Host = req.Host!.Trim(), Port = Math.Clamp(req.Port ?? 443, 1, 65535),
                SyslogSource = string.IsNullOrWhiteSpace(req.SyslogSource) ? null : req.SyslogSource.Trim(),
                ApiTokenProtected = svc.Protect(req.ApiToken),
            }, ct);
            await svc.ApplyAllowListAsync(ct);
            await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "device-add", req.Host, ct);
            return Results.Ok(new { id });
        });

        devices.MapPut("/{id:long}", async (long id, DeviceRequest req, DeviceStore store, DeviceService svc, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            if (string.IsNullOrWhiteSpace(req.Name) || !System.Net.IPAddress.TryParse(req.Host?.Trim(), out _))
                return Results.Problem("Ad ve geçerli bir IP adresi gerekli.", statusCode: 400);
            if (d.Host != req.Host!.Trim() || d.Port != (req.Port ?? d.Port)) d.CertThumbprint = null; // adres değişti: sertifikayı yeniden öğren
            d.Name = req.Name.Trim();
            d.Host = req.Host.Trim();
            d.Port = Math.Clamp(req.Port ?? d.Port, 1, 65535);
            d.SyslogSource = string.IsNullOrWhiteSpace(req.SyslogSource) ? null : req.SyslogSource.Trim();
            if (!string.IsNullOrWhiteSpace(req.ApiToken)) d.ApiTokenProtected = svc.Protect(req.ApiToken);
            await store.UpdateAsync(d, ct);
            await svc.ApplyAllowListAsync(ct);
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

        devices.MapPost("/{id:long}/reset-cert", async (long id, DeviceStore store, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            d.CertThumbprint = null;
            await store.UpdateAsync(d, ct);
            return Results.Ok();
        });

        devices.MapPost("/{id:long}/test", async (long id, DeviceStore store, DeviceService svc, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            try
            {
                var st = await svc.TestAsync(d, ct);
                return Results.Ok(new { ok = true, message = $"Bağlantı başarılı: {st.Hostname} ({st.Model}, {st.Version}, seri {st.Serial})" });
            }
            catch (FortiGateException ex)
            {
                return Results.Ok(new { ok = false, message = ex.Message });
            }
        });

        devices.MapPost("/{id:long}/configure-syslog", async (long id, ConfigureRequest req, DeviceStore store, DeviceService svc, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            var d = await store.GetAsync(id, ct);
            if (d is null) return Results.NotFound();
            var server = string.IsNullOrWhiteSpace(req.ServerIp) ? DeviceService.LocalIpFor(d.Host) : req.ServerIp.Trim();
            if (server is null || !System.Net.IPAddress.TryParse(server, out _))
                return Results.Problem("Xenon sunucusunun IP adresi belirlenemedi; elle girin.", statusCode: 400);
            try
            {
                var msg = await svc.ConfigureSyslogAsync(d, server, req.Reliable ?? true, req.Overwrite ?? false, ct);
                await users.WriteAuditAsync(user.Identity?.Name, ClientIp(http), "device-configure-syslog", $"{d.Host} → {server}", ct);
                return Results.Ok(new { ok = true, message = msg });
            }
            catch (FortiGateException ex)
            {
                return Results.Ok(new { ok = false, message = ex.Message });
            }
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

    private static bool IsLocal(HttpContext http)
    {
        var remote = http.Connection.RemoteIpAddress;
        return remote is not null && System.Net.IPAddress.IsLoopback(remote);
    }

    private static string? ClientIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString();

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
