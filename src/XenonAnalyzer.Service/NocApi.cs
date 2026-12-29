using System.Net;
using System.Security.Claims;
using System.Text.Json;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;
using XenonAnalyzer.Service.Noc;
using XenonAnalyzer.Service.Reports;

namespace XenonAnalyzer.Service;

public sealed record ScanRequest(string Cidr);
public sealed record BulkMonitor(string Name, string Host, string Kind, int? Port, string? DeviceType, string? Group, string? Parent);
public sealed record UserCreate(string Username, string Password, string Role);
public sealed record UserUpdate(string? Role, string? Password, bool? Unlock, bool? ResetTotp);
public sealed record PasswordChange(string Current, string New);
public sealed record CodeRequest(string Code);
public sealed record LdapTest(string Username, string Password);

/// <summary>NOC ve platform uçları: cihaz izleme, topoloji, SLA, eskalasyon, bilgi bankası, zafiyetler, harita, keşif,
/// davranış, e-posta, panolar, kullanıcılar/2FA/LDAP, denetim kaydı, yedekleme, log bütünlüğü, log iletme, özel raporlar.</summary>
public static class NocApi
{
    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization();
        static string? U(ClaimsPrincipal u) => u.Identity?.Name;
        static IResult Bad(Exception ex) => Results.Problem(ex.Message, statusCode: 400);
        static (DateTimeOffset From, DateTimeOffset To) Range(int? hours, int def = 24)
        {
            var to = DateTimeOffset.UtcNow;
            return (to.AddHours(-Math.Clamp(hours ?? def, 1, 24 * 90)), to);
        }

        // ============================================================ cihaz izleme
        api.MapGet("/noc/monitors", async (MonitorStore s, CancellationToken ct) =>
        {
            var rows = await s.ListAsync(ct);
            var now = DateTimeOffset.UtcNow;
            var u24 = await s.UptimeAsync(now.AddHours(-24), now, ct);
            var u7 = await s.UptimeAsync(now.AddDays(-7), now, ct);
            double? Pct(Dictionary<long, MonitorUptime> d, long id) => d.TryGetValue(id, out var u) && u.Checks > 0 ? Math.Round(100.0 * u.Up / u.Checks, 2) : null;
            return Results.Ok(new
            {
                up = rows.Count(r => r.Enabled && r.Status == "up"), down = rows.Count(r => r.Enabled && r.Status == "down"),
                unknown = rows.Count(r => r.Enabled && r.Status is null or "unknown"), disabled = rows.Count(r => !r.Enabled),
                rows = rows.Select(r => new { monitor = r, uptime24 = Pct(u24, r.Id), uptime7 = Pct(u7, r.Id), avgLatency = u24.TryGetValue(r.Id, out var x) ? x.AvgLatency : null }),
                kinds = MonitorStore.Kinds, deviceTypes = MonitorStore.DeviceTypes,
            });
        });

        api.MapGet("/noc/monitors/{id:long}", async (long id, int? hours, MonitorStore s, CancellationToken ct) =>
        {
            var m = await s.GetAsync(id, ct);
            if (m is null) return Results.NotFound();
            var (from, to) = Range(hours, 24);
            var bucket = (to - from).TotalHours <= 26 ? 5 * 60_000L : (to - from).TotalDays <= 8 ? 60 * 60_000L : 6 * 60 * 60_000L;
            var up = await s.UptimeAsync(from, to, ct);
            return Results.Ok(new
            {
                monitor = m, series = await s.SeriesAsync(id, from, to, bucket, ct),
                events = await s.EventsAsync(id, to.AddDays(-90), 100, ct),
                uptime = up.TryGetValue(id, out var u) && u.Checks > 0 ? Math.Round(100.0 * u.Up / u.Checks, 3) : (double?)null,
            });
        });

        api.MapPost("/noc/monitors", async (MonitorItem body, MonitorStore s, MonitorService svc, CancellationToken ct) =>
        {
            try
            {
                body.CommunityProtected = svc.Protect(body.Community);
                var id = await s.AddAsync(body, ct);
                svc.Reload();
                return Results.Ok(new { id });
            }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");

        api.MapPut("/noc/monitors/{id:long}", async (long id, MonitorItem body, MonitorStore s, MonitorService svc, CancellationToken ct) =>
        {
            var cur = await s.GetAsync(id, ct);
            if (cur is null) return Results.NotFound();
            body.Id = id;
            // null: değiştirme, "": sil, değer: yeni community
            body.CommunityProtected = body.Community is null ? cur.CommunityProtected : body.Community.Length == 0 ? null : svc.Protect(body.Community);
            try { await s.UpdateAsync(body, ct); svc.Reload(); return Results.Ok(); }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");

        api.MapDelete("/noc/monitors/{id:long}", async (long id, MonitorStore s, MonitorService svc, CancellationToken ct) =>
        {
            await s.DeleteAsync(id, ct);
            svc.Reload();
            return Results.Ok();
        }).RequireAuthorization("admin");

        api.MapPost("/noc/monitors/test", async (MonitorItem body, MonitorStore s, MonitorService svc, CancellationToken ct) =>
        {
            if (body.Id > 0 && body.Community is null && await s.GetAsync(body.Id, ct) is { } cur) body.CommunityProtected = cur.CommunityProtected;
            else body.CommunityProtected = svc.Protect(body.Community);
            if (!MonitorStore.Kinds.Contains(body.Kind) || string.IsNullOrWhiteSpace(body.Host)) return Results.Problem("Tür ve adres gerekli.", statusCode: 400);
            body.TimeoutMs = Math.Clamp(body.TimeoutMs, 200, 15000);
            return Results.Ok(await svc.CheckAsync(body, ct));
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");

        api.MapPost("/noc/monitors/bulk", async (List<BulkMonitor> body, MonitorStore s, MonitorService svc, CancellationToken ct) =>
        {
            var added = 0; var errors = new List<string>();
            foreach (var b in body.Take(256))
            {
                try
                {
                    await s.AddAsync(new MonitorItem { Name = b.Name, Host = b.Host, Kind = b.Kind, Port = b.Port, DeviceType = b.DeviceType, Group = b.Group, Parent = b.Parent }, ct);
                    added++;
                }
                catch (ArgumentException ex) { errors.Add($"{b.Host}: {ex.Message}"); }
            }
            svc.Reload();
            return Results.Ok(new { added, errors });
        }).RequireAuthorization("admin");

        api.MapPost("/noc/scan", async (ScanRequest body, MonitorService svc, CancellationToken ct) =>
        {
            try { return Results.Ok(new { hosts = await svc.ScanAsync(body.Cidr, ct) }); }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");

        api.MapGet("/noc/events", async (int? days, MonitorStore s, CancellationToken ct) =>
            Results.Ok(await s.EventsAsync(null, DateTimeOffset.UtcNow.AddDays(-Math.Clamp(days ?? 7, 1, 400)), 500, ct)));

        // ============================================================ topoloji
        api.MapGet("/noc/topology", async (DeviceStore devices, MonitoringService mon, MonitorStore monitors, CancellationToken ct) =>
        {
            var devs = await devices.ListAsync(ct);
            var nodes = new List<object>();
            var edges = new List<object>();
            var ipToFg = new Dictionary<string, long>();
            foreach (var d in devs)
            {
                var st = mon.Get(d.Id);
                nodes.Add(new { id = "fg:" + d.Id, name = d.Name, type = "fortigate", status = st is null ? "unknown" : st.Online ? "up" : "down", detail = $"{d.Model} {d.Version}".Trim(), host = d.Host });
                ipToFg[d.Host] = d.Id;
                foreach (var i in st?.Interfaces ?? []) if (i.Ip is { } ip) ipToFg[ip.Split('/')[0].Split(' ')[0]] = d.Id;
            }
            foreach (var d in devs)
            {
                var st = mon.Get(d.Id);
                foreach (var t in st?.Ipsec ?? [])
                {
                    if (t.RemoteGateway is null || !ipToFg.TryGetValue(t.RemoteGateway, out var other) || other == d.Id) continue;
                    if (d.Id > other && (mon.Get(other)?.Ipsec.Any(x => x.RemoteGateway is not null && ipToFg.GetValueOrDefault(x.RemoteGateway) == d.Id) ?? false)) continue;
                    edges.Add(new { source = "fg:" + d.Id, target = "fg:" + other, kind = "vpn", label = t.Name, up = t.Up });
                }
            }
            foreach (var m in await monitors.ListAsync(ct))
            {
                nodes.Add(new { id = "mon:" + m.Id, name = m.Name, type = m.DeviceType ?? "other", status = m.Enabled ? m.Status ?? "unknown" : "disabled", detail = $"{m.Host} · {MonitorService.KindLabel(m.Kind)}", host = m.Host, group = m.Group });
                if (m.Parent is { } p) edges.Add(new { source = p, target = "mon:" + m.Id, kind = "link", label = (string?)null, up = m.Status != "down" });
            }
            return Results.Ok(new { nodes, edges });
        });

        // ============================================================ SLA ve performans
        api.MapGet("/noc/sla", async (int? days, MonitorStore s, IncidentStore inc, AnalyticsQuery aq, CancellationToken ct) =>
        {
            var to = DateTimeOffset.UtcNow;
            var from = to.AddDays(-Math.Clamp(days ?? 30, 1, 365));
            var monitors = await s.ListAsync(ct);
            var up = await s.UptimeAsync(from, to, ct);
            var rows = new List<object>();
            foreach (var m in monitors)
            {
                var evs = (await s.EventsAsync(m.Id, from, 5000, ct)).OrderBy(e => e.Ts).ToList();
                var state = await s.StateBeforeAsync(m.Id, from, ct);
                DateTimeOffset? downSince = state == false ? from : null;
                var outages = new List<double>();
                foreach (var e in evs)
                {
                    if (!e.Up && downSince is null) downSince = e.Ts;
                    else if (e.Up && downSince is not null) { outages.Add((e.Ts - downSince.Value).TotalMinutes); downSince = null; }
                }
                var ongoing = downSince is not null ? (to - downSince.Value).TotalMinutes : 0;
                var u = up.GetValueOrDefault(m.Id);
                rows.Add(new
                {
                    m.Id, m.Name, m.Host, m.DeviceType, m.Group, m.Status,
                    uptime = u is { Checks: > 0 } ? Math.Round(100.0 * u.Up / u.Checks, 3) : (double?)null,
                    checks = u?.Checks ?? 0, avgLatency = u?.AvgLatency,
                    outages = outages.Count + (ongoing > 0 ? 1 : 0),
                    downtimeMinutes = Math.Round(outages.Sum() + ongoing, 1),
                    mttrMinutes = outages.Count == 0 ? (double?)null : Math.Round(outages.Average(), 1),
                    longestMinutes = outages.Count == 0 && ongoing == 0 ? (double?)null : Math.Round(Math.Max(outages.DefaultIfEmpty(0).Max(), ongoing), 1),
                });
            }
            var st = await inc.StatsAsync(from, to, ct);
            var vol = await aq.AlertVolumeAsync(from, to, ct);
            return Results.Ok(new
            {
                monitors = rows,
                incidents = new
                {
                    st.Total, st.Resolved, mttaMinutes = st.MttaMinutes is { } a ? Math.Round(a, 1) : (double?)null, mttrMinutes = st.MttrMinutes is { } r ? Math.Round(r, 1) : (double?)null,
                    st.Escalated, daily = st.Daily.Select(d => new { day = d.Day, opened = d.Opened, closed = d.Closed }),
                    bySeverity = st.BySeverity.Select(b => new { severity = (AlertLevel)b.Severity, count = b.Count, mttrMinutes = b.MttrMinutes is { } m ? Math.Round(m, 1) : (double?)null }),
                },
                alerts = new { total = vol.Total, acknowledged = vol.Acked, daily = vol.Daily.Select(d => new { day = d.Day, count = d.Count }), noisyRules = vol.Rules, noisyKeys = vol.Keys },
            });
        });

        // ============================================================ eskalasyon / otomatik kapatma
        api.MapGet("/noc/escalation", async (EscalationService e, CancellationToken ct) => Results.Ok(await e.GetAsync(ct)));
        api.MapPut("/noc/escalation", async (EscalationSettings body, EscalationService e, CancellationToken ct) =>
        {
            try { await e.SaveAsync(body, ct); return Results.Ok(await e.GetAsync(ct)); }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPost("/noc/escalation/run", async (EscalationService e, CancellationToken ct) => Results.Ok(new { fired = await e.RunOnceAsync(ct) }))
            .RequireAuthorization("admin").RequireRateLimiting("heavy");

        // ============================================================ bilgi bankası
        api.MapGet("/kb", async (string? q, string? rule, KbStore s, CancellationToken ct) => Results.Ok(await s.ListAsync(q, rule, ct)));
        api.MapPost("/kb", async (KbArticle body, ClaimsPrincipal user, KbStore s, CancellationToken ct) =>
        {
            body.Id = 0;
            try { return Results.Ok(new { id = await s.SaveAsync(body, U(user), ct) }); } catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPut("/kb/{id:long}", async (long id, KbArticle body, ClaimsPrincipal user, KbStore s, CancellationToken ct) =>
        {
            body.Id = id;
            try { await s.SaveAsync(body, U(user), ct); return Results.Ok(); } catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapDelete("/kb/{id:long}", async (long id, KbStore s, CancellationToken ct) => { await s.DeleteAsync(id, ct); return Results.Ok(); }).RequireAuthorization("admin");

        // ============================================================ zafiyetler
        api.MapGet("/vuln", async (VulnService v, DeviceStore devices, CancellationToken ct) =>
        {
            var st = await v.GetStateAsync(ct);
            var devs = (await devices.ListAsync(ct)).Select(d => new { d.Id, d.Name, d.Model, version = VulnService.NormalizeVersion(d.Version), rawVersion = d.Version });
            var allCves = st.Versions.Values.SelectMany(x => x.Cves.Select(c => c.Id)).ToHashSet();
            return Results.Ok(new
            {
                lastCheck = st.LastCheck, error = st.Error, kevCount = st.KevCount, devices = devs, versions = st.Versions,
                outbreaks = st.Outbreaks.Select(o => new { o.Title, o.Link, o.Date, o.Summary, o.Cves, affects = o.Cves.Where(allCves.Contains).ToArray() }),
                psirt = st.Psirt.Select(o => new { o.Title, o.Link, o.Date, o.Summary, o.Cves, affects = o.Cves.Where(allCves.Contains).ToArray() }),
                eol = await v.EolAssetsAsync(ct),
            });
        });
        api.MapPost("/vuln/check", async (VulnService v, CancellationToken ct) =>
        {
            var st = await v.CheckNowAsync(ct);
            return Results.Ok(new { st.LastCheck, st.Error });
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");

        // ============================================================ tehdit haritası
        api.MapGet("/threatmap", async (int? hours, string? device, int? recent, AnalyticsQuery q, CancellationToken ct) =>
        {
            var (from, to) = Range(hours, 24);
            try
            {
                var (countries, events) = await q.ThreatMapAsync(from, to, device, recent ?? 60, ct);
                return Results.Ok(new { countries, events });
            }
            catch (ArgumentException ex) { return Bad(ex); }
        });

        // ============================================================ keşif (explorer)
        api.MapGet("/explorer", async (HttpRequest req, int? hours, string? device, AnalyticsQuery q, LogQuery logs, AlertStore alerts, CancellationToken ct) =>
        {
            var (from, to) = Range(hours, 24);
            var filters = new Dictionary<string, string>();
            var search = new Dictionary<string, string?>();
            foreach (var k in AnalyticsQuery.FacetColumns.Keys)
            {
                if (req.Query.TryGetValue("f." + k, out var v) && !string.IsNullOrEmpty(v)) filters[k] = k == "kind" && Enum.TryParse<SecurityEventKind>(v, out var ek) ? ((int)ek).ToString(System.Globalization.CultureInfo.InvariantCulture) : v.ToString();
                if (req.Query.TryGetValue("s." + k, out var sv)) search[k] = sv;
            }
            try
            {
                var facets = await q.FacetsAsync(from, to, device, filters, search, 50, ct);
                // Olay türü sayısal saklanır: adına çevir
                facets["kind"] = facets["kind"].Select(f => new AnalyticsQuery.Facet(int.TryParse(f.Key, out var i) ? ((SecurityEventKind)i).ToString() : f.Key, f.Count)).ToList();
                var ids = await q.FacetLogIdsAsync(from, to, device, filters, 200, ct);
                var (rows, _) = await logs.SearchAsync(new LogFilter { Ids = ids.ToArray(), PageSize = 200 }, ct);
                var (alertRows, _) = await alerts.ListAsync(1000, new AlertStore.AlertFilter { From = from }, ct);
                var keys = new[] { filters.GetValueOrDefault("src"), filters.GetValueOrDefault("who") }.Where(x => x is not null).ToList();
                var related = keys.Count == 0 ? alertRows.Take(50) : alertRows.Where(a => keys.Any(k => a.Key == k || a.Message.Contains(k!, StringComparison.OrdinalIgnoreCase))).Take(50);
                return Results.Ok(new { facets, logs = rows, alerts = related });
            }
            catch (ArgumentException ex) { return Bad(ex); }
        });

        // ============================================================ davranış paneli
        api.MapGet("/behavior", async (string? who, string? ip, int? hours, string? device, AnalyticsQuery q, AlertStore alerts, AssetStore assets, CancellationToken ct) =>
        {
            var (from, to) = Range(hours, 24 * 7);
            try
            {
                var p = await q.BehaviorAsync(who, ip, from, to, device, ct);
                var (alertRows, _) = await alerts.ListAsync(2000, new AlertStore.AlertFilter { From = from }, ct);
                var subj = p.Subject;
                var related = alertRows.Where(a => a.Key == subj || a.Message.Contains(subj, StringComparison.OrdinalIgnoreCase)).Take(50).ToList();
                var asset = (await assets.ListAsync(subj, null, null, 5, ct)).FirstOrDefault(a => a.Ip == subj || string.Equals(a.Hostname, subj, StringComparison.OrdinalIgnoreCase) || string.Equals(a.Who, subj, StringComparison.OrdinalIgnoreCase));
                return Results.Ok(new { profile = p, patterns = Patterns(p, related), alerts = related, asset });
            }
            catch (ArgumentException ex) { return Bad(ex); }
        });

        // ============================================================ e-posta
        api.MapGet("/email", async (int? hours, string? device, AnalyticsQuery q, CancellationToken ct) =>
        {
            var (from, to) = Range(hours, 24);
            var bucket = (to - from).TotalHours <= 26 ? 60 * 60_000L : (to - from).TotalDays <= 8 ? 6 * 60 * 60_000L : 24 * 60 * 60_000L;
            try { return Results.Ok(await q.EmailAsync(from, to, device, bucket, ct)); }
            catch (ArgumentException ex) { return Bad(ex); }
        });

        api.MapGet("/email/traffic", async (int? hours, string? device, MailQuery q, CancellationToken ct) =>
        {
            var (from, to) = Range(hours, 24);
            var bucket = (to - from).TotalHours <= 26 ? 60 * 60_000L : (to - from).TotalDays <= 8 ? 6 * 60 * 60_000L : 24 * 60 * 60_000L;
            try { return Results.Ok(await q.TrafficAsync(from, to, device, bucket, ct)); }
            catch (ArgumentException ex) { return Bad(ex); }
        });
        api.MapGet("/email/messages", async (int? hours, string? device, string? q, bool? spam, MailQuery mail, CancellationToken ct) =>
        {
            var (from, to) = Range(hours, 24);
            try { return Results.Ok(await mail.MessagesAsync(from, to, device, q, spam ?? false, 200, ct)); }
            catch (ArgumentException ex) { return Bad(ex); }
        });

        // ============================================================ kişisel panolar
        api.MapGet("/dashboards", async (ClaimsPrincipal user, AlertStore s, CancellationToken ct) =>
            Results.Ok(await JsonSetting.GetAsync<DashboardList>(s, "dash." + U(user)!.ToLowerInvariant(), ct)));
        api.MapPut("/dashboards", async (DashboardList body, ClaimsPrincipal user, AlertStore s, CancellationToken ct) =>
        {
            if (body.Dashboards.Count > 20 || body.Dashboards.Any(d => d.Widgets.Count > 40)) return Results.Problem("En fazla 20 pano ve pano başına 40 kart.", statusCode: 400);
            foreach (var d in body.Dashboards)
            {
                d.Name = string.IsNullOrWhiteSpace(d.Name) ? "Panom" : d.Name.Trim()[..Math.Min(60, d.Name.Trim().Length)];
                foreach (var w in d.Widgets) w.Size = Math.Clamp(w.Size, 1, 3);
            }
            await JsonSetting.SetAsync(s, "dash." + U(user)!.ToLowerInvariant(), body, ct);
            return Results.Ok(body);
        });

        // ============================================================ kullanıcılar
        api.MapGet("/users", async (UserStore users, CancellationToken ct) => Results.Ok(await users.ListAsync(ct))).RequireAuthorization("admin");
        api.MapPost("/users", async (UserCreate body, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            try
            {
                await users.CreateAsync(body.Username, body.Password, body.Role, ct);
                await users.WriteAuditAsync(U(user), Api.ClientIp(http), "user-create", $"{body.Username} ({body.Role})", ct);
                return Results.Ok();
            }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPut("/users/{name}", async (string name, UserUpdate body, ClaimsPrincipal user, HttpContext http, UserStore users, TotpService totp, CancellationToken ct) =>
        {
            try
            {
                var info = await users.GetInfoAsync(name, ct);
                if (info is null) return Results.NotFound();
                var done = new List<string>();
                if (body.Role is not null && body.Role != info.Role) { await users.SetRoleAsync(name, body.Role, ct); done.Add("rol=" + body.Role); }
                if (!string.IsNullOrEmpty(body.Password))
                {
                    if (info.Source != UserStore.SourceLocal) return Results.Problem("LDAP kullanıcısının şifresi Active Directory'de değiştirilir.", statusCode: 400);
                    await users.SetPasswordAsync(name, body.Password, ct); done.Add("şifre sıfırlandı");
                }
                if (body.Unlock == true) { await users.UnlockAsync(name, ct); done.Add("kilit açıldı"); }
                if (body.ResetTotp == true) { await totp.DisableAsync(name, ct); done.Add("2FA sıfırlandı"); }
                if (done.Count > 0) await users.WriteAuditAsync(U(user), Api.ClientIp(http), "user-update", $"{name}: {string.Join(", ", done)}", ct);
                return Results.Ok();
            }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapDelete("/users/{name}", async (string name, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            if (string.Equals(name, U(user), StringComparison.OrdinalIgnoreCase)) return Results.Problem("Kendi hesabınızı silemezsiniz.", statusCode: 400);
            try
            {
                await users.DeleteAsync(name, ct);
                await users.WriteAuditAsync(U(user), Api.ClientIp(http), "user-delete", name, ct);
                return Results.Ok();
            }
            catch (Exception ex) when (ex is ArgumentException or KeyNotFoundException) { return Bad(ex); }
        }).RequireAuthorization("admin");

        // ============================================================ hesabım / 2FA
        api.MapGet("/account", async (ClaimsPrincipal user, UserStore users, CancellationToken ct) =>
        {
            var info = await users.GetInfoAsync(U(user)!, ct);
            return info is null ? Results.NotFound() : Results.Ok(new { info.Username, info.Role, info.Source, info.TotpEnabled, info.LastLogin });
        });
        api.MapPost("/account/password", async (PasswordChange body, ClaimsPrincipal user, HttpContext http, UserStore users, CancellationToken ct) =>
        {
            var name = U(user)!;
            if (await users.GetSourceAsync(name, ct) != UserStore.SourceLocal) return Results.Problem("LDAP kullanıcısının şifresi Active Directory'de değiştirilir.", statusCode: 400);
            var (res, _) = await users.VerifyAsync(name, body.Current ?? "", ct);
            if (res != LoginResult.Success) return Results.Problem("Mevcut şifre hatalı.", statusCode: 400);
            try { await users.SetPasswordAsync(name, body.New, ct); } catch (ArgumentException ex) { return Bad(ex); }
            await users.WriteAuditAsync(name, Api.ClientIp(http), "password-change", null, ct);
            return Results.Ok();
        }).RequireRateLimiting("login");
        api.MapPost("/account/2fa/begin", async (ClaimsPrincipal user, TotpService totp, CancellationToken ct) =>
        {
            if (await totp.IsEnabledAsync(U(user)!, ct)) return Results.Problem("İki aşamalı doğrulama zaten açık. Önce kapatın.", statusCode: 400);
            var (secret, uri) = await totp.BeginAsync(U(user)!, ct);
            return Results.Ok(new { secret, uri });
        });
        api.MapPost("/account/2fa/enable", async (CodeRequest body, ClaimsPrincipal user, HttpContext http, TotpService totp, UserStore users, CancellationToken ct) =>
        {
            if (!await totp.EnableAsync(U(user)!, body.Code, ct)) return Results.Problem("Kod doğrulanamadı. Telefonun saatinin doğru olduğundan emin olun.", statusCode: 400);
            await users.WriteAuditAsync(U(user), Api.ClientIp(http), "2fa-enable", null, ct);
            return Results.Ok();
        }).RequireRateLimiting("login");
        api.MapPost("/account/2fa/disable", async (CodeRequest body, ClaimsPrincipal user, HttpContext http, TotpService totp, UserStore users, CancellationToken ct) =>
        {
            if (!await totp.VerifyAsync(U(user)!, body.Code, ct)) return Results.Problem("Kod hatalı.", statusCode: 400);
            await totp.DisableAsync(U(user)!, ct);
            await users.WriteAuditAsync(U(user), Api.ClientIp(http), "2fa-disable", null, ct);
            return Results.Ok();
        }).RequireRateLimiting("login");

        // ============================================================ LDAP
        api.MapGet("/ldap", async (LdapAuthenticator l, CancellationToken ct) => Results.Ok(await l.GetAsync(ct))).RequireAuthorization("admin");
        api.MapPut("/ldap", async (LdapSettings body, LdapAuthenticator l, CancellationToken ct) =>
        {
            try { await l.SaveAsync(body, ct); return Results.Ok(); } catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPost("/ldap/test", async (LdapTest body, LdapAuthenticator l, CancellationToken ct) =>
        {
            var s = await l.GetAsync(ct);
            s.Enabled = true;
            var (role, error) = await l.AuthenticateAsync(s, body.Username ?? "", body.Password ?? "", ct);
            return Results.Ok(new { ok = role is not null, role, error });
        }).RequireAuthorization("admin").RequireRateLimiting("login");

        // ============================================================ denetim kaydı
        api.MapGet("/audit", async (string? user, string? q, int? days, int? limit, UserStore users, CancellationToken ct) =>
            Results.Ok(await users.ListAuditAsync(user, q, DateTimeOffset.UtcNow.AddDays(-Math.Clamp(days ?? 30, 1, 3650)), limit ?? 500, ct)))
            .RequireAuthorization("admin");

        // ============================================================ yedekleme
        api.MapGet("/backup", async (IntegrityService svc, AlertStore s, CancellationToken ct) => Results.Ok(new
        {
            auto = await s.GetSettingAsync("backup.auto", ct) != "0",
            folder = svc.BackupDir,
            files = svc.ListBackups().Select(f => new { name = f.Name, size = f.Size, modified = f.Modified }),
        })).RequireAuthorization("admin");
        api.MapPut("/backup/auto", async (bool enabled, AlertStore s, CancellationToken ct) =>
        {
            await s.SetSettingAsync("backup.auto", enabled ? "1" : "0", ct);
            return Results.Ok();
        }).RequireAuthorization("admin");
        api.MapGet("/backup/download", async (ClaimsPrincipal user, HttpContext http, IntegrityService svc, UserStore users, CancellationToken ct) =>
        {
            await users.WriteAuditAsync(U(user), Api.ClientIp(http), "backup-download", null, ct);
            return Results.File(await svc.CreateBackupAsync(ct), "application/json", $"xenon-backup-{DateTime.Now:yyyyMMdd-HHmm}.json");
        }).RequireAuthorization("admin");
        api.MapGet("/backup/files/{name}", (string name, IntegrityService svc) =>
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(name, @"^xenon-backup-\d{8}\.json$")) return Results.NotFound();
            var path = Path.Combine(svc.BackupDir, name);
            return File.Exists(path) ? Results.File(path, "application/json", name) : Results.NotFound();
        }).RequireAuthorization("admin");
        api.MapPost("/backup/restore", async (JsonElement body, ClaimsPrincipal user, HttpContext http, BackupStore store, UserStore users,
            AlertEngine engine, MonitorService mon, LogForwarder fwd, CancellationToken ct) =>
        {
            try
            {
                if (!body.TryGetProperty("product", out var p) || p.GetString() != "XenonAnalyzer" || !body.TryGetProperty("tables", out var tables))
                    return Results.Problem("Bu dosya bir Xenon Analyzer yedeği değil.", statusCode: 400);
                var data = JsonSerializer.Deserialize<Dictionary<string, List<Dictionary<string, JsonElement>>>>(tables.GetRawText())!;
                var counts = await store.ImportAsync(data, ct);
                engine.SetRules(await app.Services.GetRequiredService<AlertStore>().GetRulesAsync(ct));
                mon.Reload();
                await fwd.SaveAsync(await fwd.GetAsync(ct), ct);
                await users.WriteAuditAsync(U(user), Api.ClientIp(http), "backup-restore", string.Join(", ", counts.Select(c => $"{c.Key}:{c.Value}")), ct);
                return Results.Ok(new { counts, note = "Geri yüklendi. FortiGate cihaz bağlantıları için servisi yeniden başlatmanız önerilir." });
            }
            catch (Exception ex) when (ex is JsonException or InvalidOperationException or ArgumentException) { return Bad(ex); }
        }).RequireAuthorization("admin");

        // ============================================================ log bütünlüğü
        api.MapGet("/integrity", async (IntegrityStore s, CancellationToken ct) => Results.Ok(await s.ListAsync(120, ct)));
        api.MapPost("/integrity/seal", async (IntegrityService svc, CancellationToken ct) => Results.Ok(new { sealedDays = await svc.SealPendingAsync(ct) }))
            .RequireAuthorization("admin").RequireRateLimiting("heavy");
        api.MapPost("/integrity/verify/{day}", async (string day, IntegrityService svc, CancellationToken ct) =>
        {
            if (!System.Text.RegularExpressions.Regex.IsMatch(day, @"^\d{4}-\d{2}-\d{2}$")) return Results.Problem("Geçersiz gün.", statusCode: 400);
            try { return Results.Ok(await svc.VerifyAsync(day, ct)); } catch (KeyNotFoundException ex) { return Bad(ex); }
        }).RequireRateLimiting("heavy");

        // ============================================================ log iletme
        api.MapGet("/forward", async (LogForwarder f, CancellationToken ct) => Results.Ok(new
        {
            settings = await f.GetAsync(ct),
            stats = f.Stats.ToDictionary(k => k.Key, v => new { v.Value.Sent, v.Value.Dropped, v.Value.Errors, v.Value.LastError, v.Value.LastSent }),
            queueDropped = f.QueueDropped,
        })).RequireAuthorization("admin");
        api.MapPut("/forward", async (ForwardSettings body, LogForwarder f, CancellationToken ct) =>
        {
            try { await f.SaveAsync(body, ct); return Results.Ok(); } catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");

        // ============================================================ özel raporlar
        api.MapGet("/reports/custom", async (ReportBuilder b, CancellationToken ct) => Results.Ok(await b.GetCustomAsync(ct)));
        api.MapPut("/reports/custom", async (List<CustomReport> body, ReportBuilder b, CancellationToken ct) =>
        {
            try { await b.SaveCustomAsync(body, ct); return Results.Ok(await b.GetCustomAsync(ct)); } catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapGet("/reports/sections", async (string template, ReportBuilder b, CancellationToken ct) =>
        {
            try { return Results.Ok(await b.SectionTitlesAsync(template, "tr", ct)); } catch (ArgumentException ex) { return Bad(ex); }
        }).RequireRateLimiting("heavy");
    }

    /// <summary>Davranış profilinden yalnızca verilere dayanan gözlemler üretir (yorum/tahmin yok).</summary>
    private static List<string> Patterns(AnalyticsQuery.BehaviorProfile p, List<AlertStore.AlertRow> alerts)
    {
        var list = new List<string>();
        static string B(long b) => ReportBuilder.Bytes(b);
        if (p.Events == 0) { list.Add("Seçilen aralıkta bu kullanıcı/cihaz için log yok."); return list; }
        if (p.LoginFailed > 0) list.Add($"{p.LoginFailed} başarısız giriş denemesi" + (p.LoginOk > 0 ? $", {p.LoginOk} başarılı giriş." : "."));
        if (p.OffHoursLogins > 0) list.Add($"Mesai dışında (hafta sonu veya 08:00–19:00 dışı) {p.OffHoursLogins} başarılı giriş.");
        if (p.VpnLogins > 0) list.Add($"{p.VpnLogins} VPN girişi.");
        if (p.Sent > 0) list.Add($"Toplam {B(p.Sent)} veri gönderdi, {B(p.Rcvd)} indirdi.");
        if (p.Services.Count > 0) list.Add($"En çok kullandığı bulut servisi: {p.Services[0].Key} ({p.Services[0].Count} kayıt).");
        var night = p.Hours.Where(h => h.Hour < 6).Sum(h => h.Count);
        var total = p.Hours.Sum(h => h.Count);
        if (total > 0 && night * 100 / total >= 20) list.Add($"Kayıtların %{night * 100 / total}'i gece 00:00–06:00 arasında.");
        var foreign = p.Countries.Where(c => c.Key is not ("Turkey" or "Türkiye")).Take(3).Select(c => c.Key).ToList();
        if (foreign.Count > 0) list.Add($"En çok bağlandığı yurt dışı ülkeler: {string.Join(", ", foreign)}.");
        if (p.Threats.Count > 0) list.Add($"İlişkili tehditler: {string.Join(", ", p.Threats.Take(3).Select(t => t.Key))}.");
        if (p.SecurityKinds.FirstOrDefault(k => k.Key == ((int)SecurityEventKind.IocMatch).ToString(System.Globalization.CultureInfo.InvariantCulture)) is { } ioc)
            list.Add($"Tehdit listesindeki adreslerle {ioc.Count} kez iletişim.");
        if (p.Ips.Count > 1) list.Add($"{p.Ips.Count}+ farklı {(p.Ips.Any(i => IPAddress.TryParse(i.Key, out _)) ? "IP adresinden" : "kullanıcı/bilgisayar adıyla")} görüldü.");
        if (alerts.Count > 0) list.Add($"{alerts.Count} ilgili uyarı: {string.Join(", ", alerts.Select(a => a.RuleName).Distinct().Take(3))}.");
        return list;
    }
}
