using System.Security.Claims;
using XenonAnalyzer.Core.Config;
using XenonAnalyzer.Data;
using XenonAnalyzer.Service.Noc;
using XenonAnalyzer.Service.Reports;

namespace XenonAnalyzer.Service;

public sealed record ConfigUpload(string? Device, string? FileName, string? Content);
public sealed record ConfigAcceptRequest(string? Device, string? Key, string? Note);

/// <summary>Yapılandırma denetimi uçları. Bulgular zayıf noktaları gösterdiği için tamamı yalnızca yöneticilere açıktır.</summary>
public static class ConfigAuditApi
{
    public static void Map(WebApplication app)
    {
        var api = app.MapGroup("/api/config-audit").RequireAuthorization("admin");

        api.MapGet("", async (ConfigAuditStore s, DeviceStore devices, CancellationToken ct) =>
        {
            var accepts = (await s.AcceptsAsync(ct)).ToLookup(a => a.Device, a => a.Key);
            var rows = (await s.ListAsync(ct)).Select(r =>
            {
                var x = ConfigAuditService.Result(r);
                var open = x.Findings.Where(f => !accepts[r.Device].Contains(f.Key)).ToList();
                return new
                {
                    r.Id, r.Device, r.Ts, r.By, r.FileName, x.Model, x.Version, score = ConfigAudit.Score(open),
                    critical = open.Count(f => f.Severity == AuditSeverity.Critical), high = open.Count(f => f.Severity == AuditSeverity.High),
                    medium = open.Count(f => f.Severity == AuditSeverity.Medium), low = open.Count(f => f.Severity == AuditSeverity.Low),
                };
            });
            return Results.Ok(new { rows, devices = (await devices.ListAsync(ct)).Select(d => d.Name) });
        });

        api.MapGet("/{id:long}", async (long id, ConfigAuditStore s, VulnService vuln, CancellationToken ct) =>
        {
            if (await s.GetAsync(id, ct) is not { } row) return Results.NotFound();
            var r = ConfigAuditService.Result(row);
            var accepts = (await s.AcceptsAsync(ct)).Where(a => a.Device == row.Device).ToDictionary(a => a.Key);
            var prev = (await s.ListAsync(ct)).FirstOrDefault(x => x.Device == row.Device && (x.Ts < row.Ts || (x.Ts == row.Ts && x.Id < row.Id)));
            var prevFindings = prev is null ? null : ConfigAuditService.Result(prev).Findings;
            var keys = r.Findings.Select(f => f.Key).ToHashSet();
            var ver = VulnService.NormalizeVersion(r.Version);
            var cves = ver is not null && (await vuln.GetStateAsync(ct)).Versions.TryGetValue(ver, out var v) ? v.Cves : null;
            return Results.Ok(new
            {
                row.Id, row.Device, row.Ts, row.By, row.FileName, row.Sha256, result = r,
                score = ConfigAudit.Score(r.Findings.Where(f => !accepts.ContainsKey(f.Key))),
                accepts = accepts.Values, previousId = prev?.Id, previousTs = prev?.Ts,
                newKeys = prevFindings is null ? [] : keys.Except(prevFindings.Select(f => f.Key)).ToArray(),
                resolved = prevFindings?.Where(f => !keys.Contains(f.Key)).Select(f => new { f.Title, f.Target, f.Severity }).ToArray() ?? [],
                cves = cves is null ? null : new { total = cves.Count, kev = cves.Count(c => c.Kev) },
            });
        });

        api.MapPost("", async (ConfigUpload body, ConfigAuditService svc, ClaimsPrincipal user, CancellationToken ct) =>
        {
            try { return Results.Ok(new { id = await svc.RunAsync(body.Device, body.FileName, body.Content ?? "", user.Identity?.Name, ct) }); }
            catch (FortiConfigException ex) { return Results.Problem(ex.Message, statusCode: 400); }
        }).RequireRateLimiting("heavy");

        api.MapDelete("/{id:long}", async (long id, ConfigAuditStore s, CancellationToken ct) => await s.DeleteAsync(id, ct) ? Results.Ok() : Results.NotFound());

        api.MapGet("/{id:long}/diff", async (long id, long with, ConfigAuditService svc, CancellationToken ct) =>
        {
            try { return await svc.DiffAsync(with, id, ct) is { } d ? Results.Ok(new { changes = d, truncated = d.Count >= ConfigDiff.Max }) : Results.NotFound(); }
            catch (ArgumentException ex) { return Results.Problem(ex.Message, statusCode: 400); }
        });

        api.MapPost("/accept", async (ConfigAcceptRequest body, ConfigAuditStore s, ClaimsPrincipal user, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(body.Device) || string.IsNullOrWhiteSpace(body.Key)) return Results.Problem("Cihaz ve bulgu gerekli.", statusCode: 400);
            try { await s.AcceptAsync(body.Device, body.Key, body.Note ?? "", user.Identity?.Name, ct); return Results.Ok(); }
            catch (ArgumentException ex) { return Results.Problem(ex.Message, statusCode: 400); }
        });
        api.MapPost("/unaccept", async (ConfigAcceptRequest body, ConfigAuditStore s, CancellationToken ct) =>
        {
            await s.UnacceptAsync(body.Device ?? "", body.Key ?? "", ct);
            return Results.Ok();
        });

        api.MapGet("/{id:long}/report", async (long id, string? format, ConfigAuditStore s, CancellationToken ct) =>
        {
            if (await s.GetAsync(id, ct) is not { } row) return Results.NotFound();
            var accepts = (await s.AcceptsAsync(ct)).Where(a => a.Device == row.Device).ToDictionary(a => a.Key);
            var html = HtmlReportRenderer.Render(ConfigAuditService.Report(row, accepts));
            var name = "xenon-yapilandirma-denetimi-" + row.Ts.ToLocalTime().ToString("yyyyMMdd-HHmm");
            if (format != "pdf") return Results.File(System.Text.Encoding.UTF8.GetBytes(html), "text/html; charset=utf-8", name + ".html");
            if (!ReportService.PdfAvailable) return Results.Problem("PDF için sunucuda Microsoft Edge gerekli. HTML raporu indirebilirsiniz.", statusCode: 400);
            var dir = Directory.CreateTempSubdirectory("xenon-ca-");
            try
            {
                var h = Path.Combine(dir.FullName, "r.html"); var p = Path.Combine(dir.FullName, "r.pdf");
                await File.WriteAllTextAsync(h, html, ct);
                await PdfRenderer.RenderAsync(h, p, ct);
                return Results.File(await File.ReadAllBytesAsync(p, ct), "application/pdf", name + ".pdf");
            }
            catch (InvalidOperationException ex) { return Results.Problem(ex.Message, statusCode: 500); }
            finally { try { dir.Delete(true); } catch (IOException) { /* tarayıcı dosyayı henüz bırakmadı */ } }
        }).RequireRateLimiting("heavy");
    }
}
