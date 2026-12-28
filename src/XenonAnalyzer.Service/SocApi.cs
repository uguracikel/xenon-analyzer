using System.Security.Claims;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Data;
using XenonAnalyzer.Service.Reports;
using XenonAnalyzer.Service.Soc;

namespace XenonAnalyzer.Service;

public sealed record IncidentCreate(string Title, AlertLevel Severity, string? Description, string? Assignee, long[]? AlertIds);
public sealed record IncidentUpdate(string? Status, string? Assignee, AlertLevel? Severity, string? Title, string? Description);
public sealed record NoteRequest(string Text);
public sealed record AlertIdsRequest(long[] AlertIds);
public sealed record AssetNoteRequest(string? Note);
public sealed record ReportGenerateRequest(string Template, int? Hours, DateTimeOffset? From, DateTimeOffset? To, long[]? DeviceIds, string? Lang, string[]? Formats);

/// <summary>SOC uçları: vakalar, MITRE, tehdit istihbaratı, Shadow IT, varlıklar, otomasyon, raporlar, yapay zekâ.</summary>
public static class SocApi
{
    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api").RequireAuthorization();
        static string? U(ClaimsPrincipal u) => u.Identity?.Name;
        static IResult Bad(Exception ex) => Results.Problem(ex.Message, statusCode: 400);

        api.MapGet("/users/names", async (UserStore users, CancellationToken ct) => Results.Ok(await users.ListUsernamesAsync(ct)));

        // ------------------------------------------------------------ vakalar
        api.MapGet("/incidents", async (string? status, string? assignee, int? limit, IncidentStore s, CancellationToken ct) =>
        {
            var (open, inv, resolved) = await s.CountsAsync(ct);
            return Results.Ok(new { open, investigating = inv, resolvedToday = resolved, rows = await s.ListAsync(status, assignee, limit ?? 300, ct) });
        });

        api.MapPost("/incidents", async (IncidentCreate body, ClaimsPrincipal user, IncidentStore s, AlertStore alerts, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Title)) return Results.Problem("Başlık gerekli.", statusCode: 400);
            string? key = null, mitre = null;
            if (body.AlertIds is { Length: > 0 } ids)
            {
                var (rows, _) = await alerts.ListAsync(500, new AlertStore.AlertFilter { Ids = ids }, ct);
                key = rows.Select(r => r.Key).FirstOrDefault(k => k is not null);
                mitre = string.Join(",", rows.SelectMany(r => Mitre.Split(r.Mitre)).Distinct());
                if (mitre.Length == 0) mitre = null;
            }
            var id = await s.CreateAsync(body.Title, body.Severity, body.Description, body.Assignee, U(user), key, mitre, ct);
            if (body.AlertIds is { Length: > 0 } a2)
            {
                await alerts.SetIncidentAsync(a2, id, ct);
                await s.AddNoteAsync(id, U(user), "alert", $"{a2.Length} uyarı vakaya bağlandı.", ct);
            }
            return Results.Ok(new { id });
        });

        api.MapGet("/incidents/{id:long}", async (long id, IncidentStore s, AlertStore alerts, CancellationToken ct) =>
        {
            var inc = await s.GetAsync(id, ct);
            if (inc is null) return Results.NotFound();
            var (rows, _) = await alerts.ListAsync(500, new AlertStore.AlertFilter { IncidentId = id }, ct);
            return Results.Ok(new { incident = inc, notes = await s.NotesAsync(id, ct), alerts = rows });
        });

        api.MapPut("/incidents/{id:long}", async (long id, IncidentUpdate body, ClaimsPrincipal user, IncidentStore s, CancellationToken ct) =>
        {
            try { return await s.UpdateAsync(id, body.Status, body.Assignee, body.Severity, body.Title, body.Description, U(user), ct) ? Results.Ok() : Results.NotFound(); }
            catch (ArgumentException ex) { return Bad(ex); }
        });

        api.MapPost("/incidents/{id:long}/notes", async (long id, NoteRequest body, ClaimsPrincipal user, IncidentStore s, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Text)) return Results.Problem("Not boş olamaz.", statusCode: 400);
            if (await s.GetAsync(id, ct) is null) return Results.NotFound();
            await s.AddNoteAsync(id, U(user), "note", body.Text.Trim(), ct);
            return Results.Ok();
        });

        api.MapPost("/incidents/{id:long}/alerts", async (long id, AlertIdsRequest body, ClaimsPrincipal user, IncidentStore s, AlertStore alerts, CancellationToken ct) =>
        {
            if (await s.GetAsync(id, ct) is null) return Results.NotFound();
            var n = await alerts.SetIncidentAsync(body.AlertIds, id, ct);
            await s.AddNoteAsync(id, U(user), "alert", $"{n} uyarı vakaya bağlandı.", ct);
            return Results.Ok(new { linked = n });
        });

        api.MapPost("/incidents/{id:long}/alerts/remove", async (long id, AlertIdsRequest body, ClaimsPrincipal user, IncidentStore s, AlertStore alerts, CancellationToken ct) =>
        {
            var n = await alerts.SetIncidentAsync(body.AlertIds, null, ct);
            await s.AddNoteAsync(id, U(user), "alert", $"{n} uyarının vaka bağlantısı kaldırıldı.", ct);
            return Results.Ok(new { removed = n });
        });

        api.MapPost("/incidents/{id:long}/ai", async (long id, IncidentStore s, AlertStore alerts, AiAssistant ai, CancellationToken ct) =>
        {
            try
            {
                var (rows, _) = await alerts.ListAsync(100, new AlertStore.AlertFilter { IncidentId = id }, ct);
                var text = await ai.ExplainIncidentAsync(id, rows, ct);
                await s.AddNoteAsync(id, "Yapay zekâ", "ai", text, ct);
                return Results.Ok(new { text });
            }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or TaskCanceledException) { return Bad(ex); }
        }).RequireRateLimiting("heavy");

        // ------------------------------------------------------------ uyarılar (filtreli) + yapay zekâ açıklaması
        api.MapGet("/alerts/search", async (string? mitre, string? rule, long? incident, int? days, int? limit, AlertStore s, CancellationToken ct) =>
        {
            var f = new AlertStore.AlertFilter { Mitre = mitre, RuleId = rule, IncidentId = incident, From = days is > 0 ? DateTimeOffset.UtcNow.AddDays(-days.Value) : null };
            var (rows, open) = await s.ListAsync(limit ?? 300, f, ct);
            return Results.Ok(new { unacknowledged = open, rows });
        });

        api.MapPost("/alerts/{id:long}/ai", async (long id, AlertStore s, AiAssistant ai, CancellationToken ct) =>
        {
            var r = await s.GetAsync(id, ct);
            if (r is null) return Results.NotFound();
            var a = new Alert { Id = r.Id, Ts = r.Ts, RuleId = r.RuleId, RuleName = r.RuleName, Level = r.Level, Key = r.Key, Count = r.Count,
                FirstSeen = r.FirstSeen ?? r.Ts, LastSeen = r.LastSeen ?? r.Ts, Message = r.Message, Country = r.Country, Mitre = r.Mitre };
            try { return Results.Ok(new { text = await ai.ExplainAlertAsync(a, ct) }); }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or TaskCanceledException) { return Bad(ex); }
        }).RequireRateLimiting("heavy");

        // ------------------------------------------------------------ MITRE ATT&CK matrisi
        api.MapGet("/mitre", async (int? days, AlertStore s, CancellationToken ct) =>
        {
            var d = Math.Clamp(days ?? 30, 1, 365);
            var counts = await s.MitreCountsAsync(DateTimeOffset.UtcNow.AddDays(-d), ct);
            var tactics = Mitre.Tactics.Select(t => new
            {
                t.Id, t.Name, t.NameTr,
                techniques = Mitre.Techniques.Where(x => x.Tactic == t.Id).Select(x => new
                {
                    x.Id, x.Name, x.NameTr,
                    count = counts.TryGetValue(x.Id, out var c) ? c.Count : 0,
                    last = counts.TryGetValue(x.Id, out var c2) ? c2.Last : (DateTimeOffset?)null,
                }),
            });
            return Results.Ok(new { days = d, total = counts.Values.Sum(v => v.Count), tactics });
        });

        // ------------------------------------------------------------ tehdit istihbaratı
        api.MapGet("/intel", async (ThreatIntelService intel, CancellationToken ct) => Results.Ok(new
        {
            settings = await intel.GetSettingsAsync(ct),
            status = intel.Status,
            indicators = intel.IndicatorCount,
        }));
        api.MapPut("/intel", async (IntelSettings body, ThreatIntelService intel, CancellationToken ct) =>
        {
            try { await intel.SaveSettingsAsync(body, ct); return Results.Ok(new { indicators = intel.IndicatorCount }); }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPost("/intel/update", async (ThreatIntelService intel, CancellationToken ct) =>
        {
            await intel.UpdateNowAsync(ct);
            return Results.Ok(new { status = intel.Status, indicators = intel.IndicatorCount });
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");
        api.MapPost("/intel/retro", async (int? days, ThreatIntelService intel, CancellationToken ct) =>
        {
            var (ind, logs) = await intel.RetroScanAsync(days ?? 7, ct);
            return Results.Ok(new { indicators = ind, logs });
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");
        api.MapGet("/intel/summary", async (int? hours, string? device, SocQuery q, CancellationToken ct) =>
        {
            var h = Math.Clamp(hours ?? 24, 1, 24 * 90);
            var to = DateTimeOffset.UtcNow;
            var s = await q.IocAsync(to.AddHours(-h), to, device, ct);
            return Results.Ok(new { s.Hits, s.Hosts, s.Indicators, s.TopIndicators, s.TopHosts, s.TopFeeds, timeline = s.Timeline.Select(t => new { ts = t.Ts, count = t.Count }) });
        });
        api.MapGet("/intel/check", (string value, ThreatIntelService intel) => Results.Ok(new { value, feed = intel.Check(value) }));

        // ------------------------------------------------------------ Shadow IT / yapay zekâ
        api.MapGet("/shadow", async (int? hours, string? device, string? category, SocQuery q, CancellationToken ct) =>
        {
            var h = Math.Clamp(hours ?? 24, 1, 24 * 90);
            var to = DateTimeOffset.UtcNow;
            var s = await q.ShadowAsync(to.AddHours(-h), to, device, category, ct);
            return Results.Ok(new
            {
                labels = XenonAnalyzer.Core.Intel.ServiceCatalog.CategoryLabels,
                s.Categories, s.Services, s.Users,
                timeline = s.Timeline.Select(t => new { ts = t.Ts, category = t.Category, bytes = t.Bytes }),
            });
        });

        // ------------------------------------------------------------ varlıklar
        api.MapGet("/assets", async (string? q, int? newDays, string? device, int? limit, AssetStore s, SocBackgroundService soc, CancellationToken ct) =>
        {
            var (total, new7, active) = await s.CountsAsync(ct);
            return Results.Ok(new { total, new7, active24 = active, learningUntil = soc.LearningUntil, rows = await s.ListAsync(q, newDays, device, limit ?? 1000, ct) });
        });
        api.MapGet("/assets/{id:long}", async (long id, int? days, AssetStore s, TrafficHourlyStore h, AlertStore alerts, CancellationToken ct) =>
        {
            var a = await s.GetAsync(id, ct);
            if (a is null) return Results.NotFound();
            var d = Math.Clamp(days ?? 7, 1, 60);
            var now = TrafficHourlyStore.HourStart(DateTimeOffset.UtcNow);
            var series = a.Ip is null ? [] : await h.RangeAsync(now - d * 24 * TrafficHourlyStore.HourMs, now + TrafficHourlyStore.HourMs, a.Ip, ct);
            var (rows, _) = await alerts.ListAsync(1000, new AlertStore.AlertFilter { From = DateTimeOffset.UtcNow.AddDays(-30) }, ct);
            var related = rows.Where(r => r.Key == a.Ip || r.Key == a.Key || (a.Ip is not null && r.Message.Contains(a.Ip + " ", StringComparison.Ordinal))).Take(50);
            return Results.Ok(new
            {
                asset = a,
                hourly = series.GroupBy(x => x.Hour).Select(g => new { ts = g.Key, sent = g.Sum(x => x.Sent), rcvd = g.Sum(x => x.Rcvd), sessions = g.Sum(x => x.Sessions) }),
                alerts = related,
            });
        });
        api.MapPut("/assets/{id:long}/note", async (long id, AssetNoteRequest body, AssetStore s, CancellationToken ct) =>
        {
            await s.SetNoteAsync(id, body.Note, ct);
            return Results.Ok();
        });

        // ------------------------------------------------------------ otomasyon
        api.MapGet("/playbooks", async (PlaybookService p, PlaybookRunStore runs, CancellationToken ct) =>
            Results.Ok(new { playbooks = await p.GetAsync(ct), runs = await runs.ListAsync(100, ct) }));
        api.MapPut("/playbooks", async (List<Playbook> body, PlaybookService p, CancellationToken ct) =>
        {
            try { await p.SaveAsync(body, ct); return Results.Ok(await p.GetAsync(ct)); }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPost("/playbooks/{id}/test", async (string id, PlaybookService p, PlaybookRunStore runs, CancellationToken ct) =>
        {
            var pb = (await p.GetAsync(ct)).FirstOrDefault(x => x.Id == id);
            if (pb is null) return Results.NotFound();
            var test = new Alert
            {
                Ts = DateTimeOffset.UtcNow, RuleId = pb.RuleIds?.FirstOrDefault() ?? "test", RuleName = "Otomasyon testi", Level = AlertLevel.Info,
                Key = "test-" + DateTimeOffset.UtcNow.ToUnixTimeSeconds(), Message = $"'{pb.Name}' otomasyonunun test çalıştırması.", FirstSeen = DateTimeOffset.UtcNow, LastSeen = DateTimeOffset.UtcNow,
            };
            var result = await p.RunAsync(pb, test, ct);
            await runs.AddAsync(pb.Id, pb.Name + " (test)", null, result, ct);
            return Results.Ok(new { result });
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");

        // ------------------------------------------------------------ yapay zekâ ayarları
        api.MapGet("/ai", async (AiAssistant ai, CancellationToken ct) => Results.Ok(await ai.GetAsync(ct, masked: true))).RequireAuthorization("admin");
        api.MapPut("/ai", async (AiSettings body, AiAssistant ai, CancellationToken ct) =>
        {
            await ai.SaveAsync(body, ct);
            return Results.Ok(await ai.GetAsync(ct, masked: true));
        }).RequireAuthorization("admin");
        api.MapPost("/ai/test", async (AiAssistant ai, CancellationToken ct) =>
        {
            try { return Results.Ok(new { text = await ai.AskAsync("Bağlantı testi: tek cümleyle Türkçe olarak hazır olduğunu söyle.", ct) }); }
            catch (Exception ex) when (ex is InvalidOperationException or HttpRequestException or TaskCanceledException) { return Bad(ex); }
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");

        // ------------------------------------------------------------ raporlar
        api.MapGet("/reports/templates", () => Results.Ok(new { templates = ReportBuilder.Templates, pdfAvailable = ReportService.PdfAvailable }));
        api.MapPost("/reports/generate", async (ReportGenerateRequest body, ClaimsPrincipal user, ReportService r, CancellationToken ct) =>
        {
            var to = body.To ?? DateTimeOffset.UtcNow;
            var from = body.From ?? to.AddHours(-Math.Clamp(body.Hours ?? 24, 1, 24 * 366));
            if (from >= to) return Results.Problem("Başlangıç bitişten önce olmalı.", statusCode: 400);
            var formats = body.Formats is { Length: > 0 } f ? f : ["pdf"];
            try
            {
                var files = await r.GenerateAsync(new ReportRequest(body.Template, from, to, body.DeviceIds, body.Lang == "en" ? "en" : "tr"), formats, null, U(user), ct);
                return Results.Ok(new { files });
            }
            catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException) { return Bad(ex); }
        }).RequireRateLimiting("heavy");
        api.MapGet("/reports/files", async (ReportFileStore s, CancellationToken ct) => Results.Ok(await s.ListAsync(300, ct)));
        api.MapGet("/reports/files/{id:long}/download", async (long id, bool? inline, ReportFileStore s, CancellationToken ct) =>
        {
            var f = await s.GetAsync(id, ct);
            if (f is null || !File.Exists(f.Path)) return Results.NotFound();
            var type = f.Format switch { "pdf" => "application/pdf", "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", _ => "text/html; charset=utf-8" };
            var name = Path.GetFileName(f.Path);
            return inline == true && f.Format is "pdf" or "html"
                ? Results.File(f.Path, type, enableRangeProcessing: true)
                : Results.File(f.Path, type, name);
        });
        api.MapDelete("/reports/files/{id:long}", async (long id, ReportFileStore s, CancellationToken ct) =>
        {
            var f = await s.GetAsync(id, ct);
            if (f is null) return Results.NotFound();
            try { if (File.Exists(f.Path)) File.Delete(f.Path); } catch (IOException) { }
            await s.DeleteAsync(id, ct);
            return Results.Ok();
        }).RequireAuthorization("admin");
        api.MapGet("/reports/schedules", async (ReportService r, CancellationToken ct) => Results.Ok(await r.GetSchedulesAsync(ct)));
        api.MapPut("/reports/schedules", async (List<ReportSchedule> body, ReportService r, CancellationToken ct) =>
        {
            try { await r.SaveSchedulesAsync(body, ct); return Results.Ok(await r.GetSchedulesAsync(ct)); }
            catch (ArgumentException ex) { return Bad(ex); }
        }).RequireAuthorization("admin");
        api.MapPost("/reports/schedules/{id}/run", async (string id, ReportService r, CancellationToken ct) =>
        {
            var s = (await r.GetSchedulesAsync(ct)).FirstOrDefault(x => x.Id == id);
            if (s is null) return Results.NotFound();
            return Results.Ok(new { result = await r.RunScheduleAsync(s, ct) });
        }).RequireAuthorization("admin").RequireRateLimiting("heavy");
    }
}
