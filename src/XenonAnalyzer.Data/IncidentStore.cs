using XenonAnalyzer.Core.Alerts;

namespace XenonAnalyzer.Data;

/// <summary>Vaka (incident) durumları.</summary>
public static class IncidentStatus
{
    public const string Open = "open";
    public const string Investigating = "investigating";
    public const string Resolved = "resolved";
    public const string Closed = "closed";
    public static readonly string[] All = [Open, Investigating, Resolved, Closed];
    public static bool IsValid(string? s) => s is not null && All.Contains(s);
}

public sealed record Incident(long Id, DateTimeOffset Created, DateTimeOffset Updated, string Title, AlertLevel Severity, string Status,
    string? Assignee, string? Description, string? CreatedBy, string? Key, string? Mitre, DateTimeOffset? Closed, int AlertCount = 0);

public sealed record IncidentNote(long Id, long IncidentId, DateTimeOffset Ts, string? Author, string Kind, string Text);

/// <summary>Vakalar, notlar ve zaman çizelgesi.</summary>
public sealed class IncidentStore
{
    private readonly Database _db;
    public IncidentStore(Database db) => _db = db;

    public async Task<long> CreateAsync(string title, AlertLevel severity, string? description, string? assignee, string? createdBy,
        string? key, string? mitre, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        await Database.ExecAsync(conn, """
            INSERT INTO incidents (created, updated, title, severity, status, assignee, description, created_by, key, mitre)
            VALUES (@n, @n, @t, @s, 'open', @a, @d, @c, @k, @m);
            """, ct, null, ("@n", now), ("@t", Trim(title, 200)), ("@s", (int)severity), ("@a", Trim(assignee, 100)),
            ("@d", Trim(description, 8000)), ("@c", createdBy), ("@k", key), ("@m", mitre)).ConfigureAwait(false);
        var id = Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
        await AddNoteAsync(conn, id, createdBy, "system", $"Vaka açıldı{(createdBy is null ? " (otomatik)" : $" ({createdBy})")}.", ct).ConfigureAwait(false);
        return id;
    }

    public async Task<IReadOnlyList<Incident>> ListAsync(string? status, string? assignee, int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = new List<string>();
        if (status == "active") where.Add("i.status IN ('open','investigating')");
        else if (IncidentStatus.IsValid(status)) { where.Add("i.status = @st"); Database.AddParam(cmd, "@st", status); }
        if (!string.IsNullOrWhiteSpace(assignee)) { where.Add("i.assignee = @as"); Database.AddParam(cmd, "@as", assignee); }
        cmd.CommandText = $"""
            SELECT i.id, i.created, i.updated, i.title, i.severity, i.status, i.assignee, i.description, i.created_by, i.key, i.mitre, i.closed,
                   (SELECT COUNT(*) FROM alerts a WHERE a.incident_id = i.id)
            FROM incidents i {(where.Count == 0 ? "" : "WHERE " + string.Join(" AND ", where))}
            ORDER BY CASE i.status WHEN 'open' THEN 0 WHEN 'investigating' THEN 1 ELSE 2 END, i.updated DESC LIMIT @l;
            """;
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 1000));
        return await ReadAsync(cmd, ct).ConfigureAwait(false);
    }

    public async Task<Incident?> GetAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            SELECT i.id, i.created, i.updated, i.title, i.severity, i.status, i.assignee, i.description, i.created_by, i.key, i.mitre, i.closed,
                   (SELECT COUNT(*) FROM alerts a WHERE a.incident_id = i.id)
            FROM incidents i WHERE i.id = @id;
            """;
        Database.AddParam(cmd, "@id", id);
        var list = await ReadAsync(cmd, ct).ConfigureAwait(false);
        return list.Count == 0 ? null : list[0];
    }

    /// <summary>Aynı anahtar (ör. kaynak IP) için açık bir vaka varsa onu döndürür (otomasyonun aynı olaya yeni vaka açmaması için).</summary>
    public async Task<long?> FindActiveByKeyAsync(string key, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var v = await Database.ScalarAsync(conn, "SELECT id FROM incidents WHERE key = @k AND status IN ('open','investigating') ORDER BY id DESC LIMIT 1;", ct, null, ("@k", key)).ConfigureAwait(false);
        return v is null or DBNull ? null : Convert.ToInt64(v);
    }

    /// <summary>Alanları günceller; her değişiklik zaman çizelgesine yazılır.</summary>
    public async Task<bool> UpdateAsync(long id, string? status, string? assignee, AlertLevel? severity, string? title, string? description, string? user, CancellationToken ct)
    {
        var cur = await GetAsync(id, ct).ConfigureAwait(false);
        if (cur is null) return false;
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var changes = new List<string>();
        if (status is not null && status != cur.Status)
        {
            if (!IncidentStatus.IsValid(status)) throw new ArgumentException("Geçersiz durum.");
            var closed = status is IncidentStatus.Resolved or IncidentStatus.Closed ? (long?)now : null;
            await Database.ExecAsync(conn, "UPDATE incidents SET status = @s, closed = @c WHERE id = @id;", ct, null, ("@s", status), ("@c", closed), ("@id", id)).ConfigureAwait(false);
            changes.Add($"Durum: {StatusLabel(cur.Status)} → {StatusLabel(status)}");
        }
        if (assignee is not null && assignee != (cur.Assignee ?? ""))
        {
            await Database.ExecAsync(conn, "UPDATE incidents SET assignee = @a WHERE id = @id;", ct, null, ("@a", assignee.Length == 0 ? null : Trim(assignee, 100)), ("@id", id)).ConfigureAwait(false);
            changes.Add(assignee.Length == 0 ? "Atama kaldırıldı" : $"Atanan: {assignee}");
        }
        if (severity is { } sev && sev != cur.Severity)
        {
            await Database.ExecAsync(conn, "UPDATE incidents SET severity = @s WHERE id = @id;", ct, null, ("@s", (int)sev), ("@id", id)).ConfigureAwait(false);
            changes.Add($"Önem: {sev}");
        }
        if (!string.IsNullOrWhiteSpace(title) && title != cur.Title)
        {
            await Database.ExecAsync(conn, "UPDATE incidents SET title = @t WHERE id = @id;", ct, null, ("@t", Trim(title, 200)), ("@id", id)).ConfigureAwait(false);
            changes.Add("Başlık değişti");
        }
        if (description is not null && description != (cur.Description ?? ""))
        {
            await Database.ExecAsync(conn, "UPDATE incidents SET description = @d WHERE id = @id;", ct, null, ("@d", Trim(description, 8000)), ("@id", id)).ConfigureAwait(false);
            changes.Add("Açıklama güncellendi");
        }
        if (changes.Count == 0) return true;
        // İlk müdahale (MTTA): vaka "açık" durumundan çıktığında veya birine atandığında
        await Database.ExecAsync(conn, "UPDATE incidents SET updated = @n, ack_ts = COALESCE(ack_ts, CASE WHEN status <> 'open' OR assignee IS NOT NULL THEN @n END) WHERE id = @id;", ct, null, ("@n", now), ("@id", id)).ConfigureAwait(false);
        await AddNoteAsync(conn, id, user, "status", string.Join(". ", changes) + ".", ct).ConfigureAwait(false);
        return true;
    }

    public async Task AddNoteAsync(long incidentId, string? author, string kind, string text, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await AddNoteAsync(conn, incidentId, author, kind, text, ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE incidents SET updated = @n WHERE id = @id;", ct, null,
            ("@n", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@id", incidentId)).ConfigureAwait(false);
    }

    private static Task AddNoteAsync(System.Data.Common.DbConnection conn, long incidentId, string? author, string kind, string text, CancellationToken ct)
        => Database.ExecAsync(conn, "INSERT INTO incident_notes (incident_id, ts, author, kind, text) VALUES (@i, @t, @a, @k, @x);", ct, null,
            ("@i", incidentId), ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@a", author), ("@k", kind), ("@x", Trim(text, 20000)));

    public async Task<IReadOnlyList<IncidentNote>> NotesAsync(long incidentId, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, incident_id, ts, author, kind, text FROM incident_notes WHERE incident_id = @i ORDER BY ts, id;";
        Database.AddParam(cmd, "@i", incidentId);
        var list = new List<IncidentNote>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new IncidentNote(r.GetInt64(0), r.GetInt64(1), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(2)),
                r.IsDBNull(3) ? null : r.GetString(3), r.GetString(4), r.GetString(5)));
        return list;
    }

    public async Task<(int Open, int Investigating, int ResolvedToday)> CountsAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var today = DateTimeOffset.UtcNow.AddHours(-24).ToUnixTimeMilliseconds();
        var o = Convert.ToInt32(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM incidents WHERE status = 'open';", ct).ConfigureAwait(false));
        var i = Convert.ToInt32(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM incidents WHERE status = 'investigating';", ct).ConfigureAwait(false));
        var r = Convert.ToInt32(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM incidents WHERE closed >= @t;", ct, null, ("@t", today)).ConfigureAwait(false));
        return (o, i, r);
    }

    /// <summary>Eskalasyon için: henüz çözülmemiş vakalar ve eskalasyon durumları.</summary>
    public async Task<List<(Incident Inc, long? AckTs, int Level, long? EscTs)>> ActiveForEscalationAsync(CancellationToken ct)
    {
        var list = await ListAsync("active", null, 1000, ct).ConfigureAwait(false);
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var result = new List<(Incident, long?, int, long?)>();
        foreach (var i in list)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT ack_ts, esc_level, esc_ts FROM incidents WHERE id = @id;";
            Database.AddParam(cmd, "@id", i.Id);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            if (await r.ReadAsync(ct).ConfigureAwait(false))
                result.Add((i, r.IsDBNull(0) ? null : r.GetInt64(0), r.GetInt32(1), r.IsDBNull(2) ? null : r.GetInt64(2)));
        }
        return result;
    }

    public async Task SetEscalationAsync(long id, int level, string? text, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE incidents SET esc_level = @l, esc_ts = @t WHERE id = @id;", ct, null,
            ("@l", level), ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@id", id)).ConfigureAwait(false);
        if (text is not null) await AddNoteAsync(conn, id, null, "escalation", text, ct).ConfigureAwait(false);
    }

    /// <summary>Durum düzeldiğinde (ör. VPN tekrar açıldı) aynı anahtarlı açık vakaları çözüldü yapar.</summary>
    public async Task<List<long>> ResolveByKeyAsync(string key, string reason, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var ids = new List<long>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id FROM incidents WHERE key = @k AND status IN ('open','investigating');";
            Database.AddParam(cmd, "@k", key);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) ids.Add(r.GetInt64(0));
        }
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        foreach (var id in ids)
        {
            await Database.ExecAsync(conn, "UPDATE incidents SET status = 'resolved', closed = @n, updated = @n, ack_ts = COALESCE(ack_ts, @n) WHERE id = @id;", ct, null, ("@n", now), ("@id", id)).ConfigureAwait(false);
            await AddNoteAsync(conn, id, null, "status", "Durum: Otomatik çözüldü. " + reason, ct).ConfigureAwait(false);
        }
        return ids;
    }

    public sealed record IncidentStats(int Total, int Resolved, double? MttaMinutes, double? MttrMinutes, int Escalated,
        List<(string Day, int Opened, int Closed)> Daily, List<(int Severity, int Count, double? MttrMinutes)> BySeverity);

    /// <summary>MTTA (ilk müdahale) ve MTTR (çözüm) süreleri, belirtilen aralıkta açılan vakalar için.</summary>
    public async Task<IncidentStats> StatsAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT created, ack_ts, closed, severity, esc_level FROM incidents WHERE created >= @f AND created < @t;";
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
        var rows = new List<(long C, long? A, long? X, int S, int E)>();
        await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
            while (await r.ReadAsync(ct).ConfigureAwait(false))
                rows.Add((r.GetInt64(0), r.IsDBNull(1) ? null : r.GetInt64(1), r.IsDBNull(2) ? null : r.GetInt64(2), r.GetInt32(3), r.GetInt32(4)));
        static double? Avg(IEnumerable<double> v) { var l = v.ToList(); return l.Count == 0 ? null : l.Average(); }
        var tz = TryTz();
        string Day(long ms) => TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeMilliseconds(ms), tz).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
        var opened = rows.GroupBy(x => Day(x.C)).ToDictionary(g => g.Key, g => g.Count());
        var closed = rows.Where(x => x.X is not null).GroupBy(x => Day(x.X!.Value)).ToDictionary(g => g.Key, g => g.Count());
        var days = opened.Keys.Union(closed.Keys).OrderBy(d => d, StringComparer.Ordinal)
            .Select(d => (d, opened.GetValueOrDefault(d), closed.GetValueOrDefault(d))).ToList();
        return new IncidentStats(rows.Count, rows.Count(x => x.X is not null),
            Avg(rows.Where(x => x.A is not null).Select(x => (x.A!.Value - x.C) / 60000.0)),
            Avg(rows.Where(x => x.X is not null).Select(x => (x.X!.Value - x.C) / 60000.0)),
            rows.Count(x => x.E > 0), days,
            rows.GroupBy(x => x.S).OrderByDescending(g => g.Key)
                .Select(g => (g.Key, g.Count(), Avg(g.Where(x => x.X is not null).Select(x => (x.X!.Value - x.C) / 60000.0)))).ToList());
    }

    private static TimeZoneInfo TryTz()
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById("Europe/Istanbul"); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Local; }
    }

    public static string StatusLabel(string s) => s switch
    {
        IncidentStatus.Open => "Açık",
        IncidentStatus.Investigating => "İnceleniyor",
        IncidentStatus.Resolved => "Çözüldü",
        IncidentStatus.Closed => "Kapandı",
        _ => s,
    };

    private static async Task<List<Incident>> ReadAsync(System.Data.Common.DbCommand cmd, CancellationToken ct)
    {
        var list = new List<Incident>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            list.Add(new Incident(r.GetInt64(0), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(2)),
                r.GetString(3), (AlertLevel)r.GetInt32(4), r.GetString(5), S(6), S(7), S(8), S(9), S(10),
                r.IsDBNull(11) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(11)), r.GetInt32(12)));
        }
        return list;
    }

    private static string? Trim(string? s, int max) => s is null ? null : s.Length <= max ? s.Trim() : s[..max].Trim();
}
