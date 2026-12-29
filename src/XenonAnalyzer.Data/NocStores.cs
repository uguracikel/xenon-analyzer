using System.Data.Common;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;
using XenonAnalyzer.Core.Alerts;

namespace XenonAnalyzer.Data;

// ======================================================================= cihaz izleme

/// <summary>İzlenen cihaz (sunucu, switch, kamera, NVR, yazıcı...) ve son durumu.</summary>
public sealed class MonitorItem
{
    public long Id { get; set; }
    public string Name { get; set; } = "";
    /// <summary>ping, tcp, http, snmp, rtsp</summary>
    public string Kind { get; set; } = "ping";
    public string Host { get; set; } = "";
    public int? Port { get; set; }
    /// <summary>HTTP için yol (ör. /), SNMP için OID (boşsa sysUpTime).</summary>
    public string? Path { get; set; }
    /// <summary>Şifreli SNMP community. API yanıtlarında dönmez.</summary>
    [JsonIgnore] public string? CommunityProtected { get; set; }
    /// <summary>Panelden gelen düz community (yalnızca kaydederken).</summary>
    public string? Community { get; set; }
    public bool HasCommunity => !string.IsNullOrEmpty(CommunityProtected);
    /// <summary>camera, nvr, server, switch, router, ap, printer, ups, pc, other</summary>
    public string? DeviceType { get; set; }
    public string? Group { get; set; }
    /// <summary>Topolojide bağlı olduğu düğüm: "fg:{id}" veya "mon:{id}".</summary>
    public string? Parent { get; set; }
    public int IntervalSec { get; set; } = 60;
    public int TimeoutMs { get; set; } = 2000;
    public int FailThreshold { get; set; } = 2;
    public bool Enabled { get; set; } = true;
    /// <summary>HTTPS kontrolünde sertifika hatalarını yok say (yalnızca erişilebilirlik ölçülür; kullanıcı açıkça seçer).</summary>
    public bool TlsIgnore { get; set; }
    public string? Note { get; set; }
    public DateTimeOffset Created { get; set; }

    public string? Status { get; set; }
    public DateTimeOffset? LastChange { get; set; }
    public DateTimeOffset? LastCheck { get; set; }
    public double? LatencyMs { get; set; }
    public string? LastError { get; set; }
    public string? Info { get; set; }
}

public sealed record MonitorEvent(long Id, long MonitorId, DateTimeOffset Ts, bool Up, string? Message);
public sealed record MonitorUptime(long MonitorId, long Checks, long Up, double? AvgLatency);
public sealed record MonitorPoint(long Ts, double UpRatio, double? Latency);

public sealed class MonitorStore
{
    private readonly Database _db;
    public MonitorStore(Database db) => _db = db;

    private const string Cols = "id, name, kind, host, port, path, community, device_type, grp, parent, interval_sec, timeout_ms, fail_threshold, enabled, tls_ignore, note, created, status, last_change, last_check, latency, last_error, info";

    public async Task<List<MonitorItem>> ListAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {Cols} FROM monitors ORDER BY grp, name;";
        return await ReadAsync(cmd, ct).ConfigureAwait(false);
    }

    public async Task<MonitorItem?> GetAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {Cols} FROM monitors WHERE id = @id;";
        Database.AddParam(cmd, "@id", id);
        return (await ReadAsync(cmd, ct).ConfigureAwait(false)).FirstOrDefault();
    }

    public async Task<long> AddAsync(MonitorItem m, CancellationToken ct)
    {
        Validate(m);
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            INSERT INTO monitors (name, kind, host, port, path, community, device_type, grp, parent, interval_sec, timeout_ms, fail_threshold, enabled, tls_ignore, note, created, status)
            VALUES (@n, @k, @h, @p, @pa, @c, @dt, @g, @par, @i, @t, @f, @e, @tls, @no, @cr, 'unknown');
            """, ct, null, Params(m).Append(("@cr", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())).ToArray()).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
    }

    public async Task UpdateAsync(MonitorItem m, CancellationToken ct)
    {
        Validate(m);
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            UPDATE monitors SET name=@n, kind=@k, host=@h, port=@p, path=@pa, community=@c, device_type=@dt, grp=@g, parent=@par,
                interval_sec=@i, timeout_ms=@t, fail_threshold=@f, enabled=@e, tls_ignore=@tls, note=@no WHERE id=@id;
            """, ct, null, Params(m).Append(("@id", m.Id)).ToArray()).ConfigureAwait(false);
    }

    public async Task DeleteAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM monitor_checks WHERE monitor_id = @id; DELETE FROM monitor_events WHERE monitor_id = @id; DELETE FROM monitors WHERE id = @id;", ct, null, ("@id", id)).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE monitors SET parent = NULL WHERE parent = @p;", ct, null, ("@p", "mon:" + id)).ConfigureAwait(false);
    }

    public async Task SetStatusAsync(long id, string status, DateTimeOffset? lastChange, DateTimeOffset check, double? latency, string? error, string? info, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            UPDATE monitors SET status=@s, last_change=COALESCE(@lc, last_change), last_check=@ck, latency=@l, last_error=@e, info=COALESCE(@inf, info) WHERE id=@id;
            """, ct, null, ("@s", status), ("@lc", lastChange?.ToUnixTimeMilliseconds()), ("@ck", check.ToUnixTimeMilliseconds()),
            ("@l", latency), ("@e", error), ("@inf", info), ("@id", id)).ConfigureAwait(false);
    }

    public async Task AddChecksAsync(IReadOnlyList<(long Id, DateTimeOffset Ts, bool Up, double? Latency)> checks, CancellationToken ct)
    {
        if (checks.Count == 0) return;
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var c in checks)
            await Database.ExecAsync(conn, "INSERT INTO monitor_checks (monitor_id, ts, up, latency) VALUES (@m, @t, @u, @l);", ct, tx,
                ("@m", c.Id), ("@t", c.Ts.ToUnixTimeMilliseconds()), ("@u", c.Up ? 1 : 0), ("@l", c.Latency)).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task AddEventAsync(long id, bool up, string? message, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "INSERT INTO monitor_events (monitor_id, ts, up, message) VALUES (@m, @t, @u, @x);", ct, null,
            ("@m", id), ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@u", up ? 1 : 0), ("@x", message)).ConfigureAwait(false);
    }

    public async Task<List<MonitorEvent>> EventsAsync(long? id, DateTimeOffset from, int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT id, monitor_id, ts, up, message FROM monitor_events WHERE ts >= @f {(id is null ? "" : "AND monitor_id = @m")} ORDER BY ts DESC LIMIT @l;";
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        if (id is not null) Database.AddParam(cmd, "@m", id.Value);
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 10000));
        var list = new List<MonitorEvent>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new MonitorEvent(r.GetInt64(0), r.GetInt64(1), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(2)), r.GetInt64(3) != 0, r.IsDBNull(4) ? null : r.GetString(4)));
        return list;
    }

    /// <summary>Son olaydan önceki durum (aralık başındaki durum için).</summary>
    public async Task<bool?> StateBeforeAsync(long id, DateTimeOffset t, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var v = await Database.ScalarAsync(conn, "SELECT up FROM monitor_events WHERE monitor_id = @m AND ts < @t ORDER BY ts DESC LIMIT 1;", ct, null, ("@m", id), ("@t", t.ToUnixTimeMilliseconds())).ConfigureAwait(false);
        return v is null ? null : Convert.ToInt64(v) != 0;
    }

    public async Task<Dictionary<long, MonitorUptime>> UptimeAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT monitor_id, COUNT(*), SUM(up), AVG(CASE WHEN up = 1 THEN latency END) FROM monitor_checks WHERE ts >= @f AND ts < @t GROUP BY monitor_id;";
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
        var d = new Dictionary<long, MonitorUptime>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            d[r.GetInt64(0)] = new MonitorUptime(r.GetInt64(0), r.GetInt64(1), r.IsDBNull(2) ? 0 : Convert.ToInt64(r.GetValue(2)), r.IsDBNull(3) ? null : r.GetDouble(3));
        return d;
    }

    public async Task<List<MonitorPoint>> SeriesAsync(long id, DateTimeOffset from, DateTimeOffset to, long bucketMs, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT (ts / @b) * @b AS bk, AVG(up), AVG(CASE WHEN up = 1 THEN latency END) FROM monitor_checks WHERE monitor_id = @m AND ts >= @f AND ts < @t GROUP BY bk ORDER BY bk;";
        Database.AddParam(cmd, "@b", Math.Max(60_000, bucketMs));
        Database.AddParam(cmd, "@m", id);
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
        var list = new List<MonitorPoint>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new MonitorPoint(r.GetInt64(0), r.GetDouble(1), r.IsDBNull(2) ? null : r.GetDouble(2)));
        return list;
    }

    public async Task PurgeAsync(DateTimeOffset checksBefore, DateTimeOffset eventsBefore, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM monitor_checks WHERE ts < @t;", ct, null, ("@t", checksBefore.ToUnixTimeMilliseconds())).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM monitor_events WHERE ts < @t;", ct, null, ("@t", eventsBefore.ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    public static readonly string[] Kinds = ["ping", "tcp", "http", "https", "snmp", "rtsp"];
    public static readonly string[] DeviceTypes = ["camera", "nvr", "server", "switch", "router", "ap", "printer", "ups", "pc", "other"];

    private static readonly System.Text.RegularExpressions.Regex SafeHost = new(@"^[A-Za-z0-9._:\-\[\]]{1,253}$");

    private static void Validate(MonitorItem m)
    {
        if (string.IsNullOrWhiteSpace(m.Name) || m.Name.Length > 100) throw new ArgumentException("Ad gerekli (en fazla 100 karakter).");
        if (!Kinds.Contains(m.Kind)) throw new ArgumentException("Geçersiz kontrol türü.");
        m.Host = (m.Host ?? "").Trim();
        if (!SafeHost.IsMatch(m.Host)) throw new ArgumentException("Geçersiz adres (IP veya ad).");
        if (m.Port is < 1 or > 65535) throw new ArgumentException("Port 1-65535 olmalı.");
        if (m.Kind == "tcp" && m.Port is null) throw new ArgumentException("TCP kontrolü için port gerekli.");
        if (m.DeviceType is not null && !DeviceTypes.Contains(m.DeviceType)) m.DeviceType = "other";
        if (m.Path is { Length: > 300 }) throw new ArgumentException("Yol çok uzun.");
        if (m.Parent is { Length: > 0 } p && !System.Text.RegularExpressions.Regex.IsMatch(p, @"^(fg|mon):\d+$")) throw new ArgumentException("Geçersiz üst düğüm.");
        if (m.Parent == "mon:" + m.Id && m.Id != 0) throw new ArgumentException("Cihaz kendisine bağlanamaz.");
        m.IntervalSec = Math.Clamp(m.IntervalSec, 15, 3600);
        m.TimeoutMs = Math.Clamp(m.TimeoutMs, 200, 15000);
        m.FailThreshold = Math.Clamp(m.FailThreshold, 1, 10);
        m.Group = string.IsNullOrWhiteSpace(m.Group) ? null : m.Group.Trim()[..Math.Min(60, m.Group.Trim().Length)];
    }

    private static IEnumerable<(string, object?)> Params(MonitorItem m) =>
    [
        ("@n", m.Name.Trim()), ("@k", m.Kind), ("@h", m.Host), ("@p", m.Port), ("@pa", m.Path), ("@c", m.CommunityProtected),
        ("@dt", m.DeviceType), ("@g", m.Group), ("@par", string.IsNullOrEmpty(m.Parent) ? null : m.Parent), ("@i", m.IntervalSec),
        ("@t", m.TimeoutMs), ("@f", m.FailThreshold), ("@e", m.Enabled ? 1 : 0), ("@tls", m.TlsIgnore ? 1 : 0), ("@no", m.Note),
    ];

    private static async Task<List<MonitorItem>> ReadAsync(DbCommand cmd, CancellationToken ct)
    {
        var list = new List<MonitorItem>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            DateTimeOffset? T(int i) => r.IsDBNull(i) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(i));
            list.Add(new MonitorItem
            {
                Id = r.GetInt64(0), Name = r.GetString(1), Kind = r.GetString(2), Host = r.GetString(3), Port = r.IsDBNull(4) ? null : r.GetInt32(4),
                Path = S(5), CommunityProtected = S(6), DeviceType = S(7), Group = S(8), Parent = S(9), IntervalSec = r.GetInt32(10),
                TimeoutMs = r.GetInt32(11), FailThreshold = r.GetInt32(12), Enabled = r.GetInt64(13) != 0, TlsIgnore = r.GetInt64(14) != 0,
                Note = S(15), Created = T(16) ?? DateTimeOffset.UnixEpoch, Status = S(17), LastChange = T(18), LastCheck = T(19),
                LatencyMs = r.IsDBNull(20) ? null : r.GetDouble(20), LastError = S(21), Info = S(22),
            });
        }
        return list;
    }
}

// ======================================================================= bilgi bankası

public sealed class KbArticle
{
    public long Id { get; set; }
    public string Title { get; set; } = "";
    public string Body { get; set; } = "";
    /// <summary>İlgili alarm kuralları (virgülle).</summary>
    public string? RuleIds { get; set; }
    public string? Tags { get; set; }
    public bool BuiltIn { get; set; }
    public DateTimeOffset Created { get; set; }
    public DateTimeOffset Updated { get; set; }
    public string? Author { get; set; }
}

public sealed class KbStore
{
    private readonly Database _db;
    public KbStore(Database db) => _db = db;

    public async Task<List<KbArticle>> ListAsync(string? q, string? ruleId, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(q))
        {
            where.Add("(title LIKE @q ESCAPE '\\' OR body LIKE @q ESCAPE '\\' OR tags LIKE @q ESCAPE '\\')");
            Database.AddParam(cmd, "@q", "%" + LogQuery.EscapeLike(q.Trim()) + "%");
        }
        if (!string.IsNullOrWhiteSpace(ruleId))
        {
            where.Add("(',' || REPLACE(COALESCE(rule_ids, ''), ' ', '') || ',') LIKE @r ESCAPE '\\'");
            Database.AddParam(cmd, "@r", "%," + LogQuery.EscapeLike(ruleId.Trim()) + ",%");
        }
        cmd.CommandText = $"SELECT id, title, body, rule_ids, tags, builtin, created, updated, author FROM kb_articles {(where.Count == 0 ? "" : "WHERE " + string.Join(" AND ", where))} ORDER BY title;";
        var list = new List<KbArticle>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new KbArticle
            {
                Id = r.GetInt64(0), Title = r.GetString(1), Body = r.GetString(2), RuleIds = r.IsDBNull(3) ? null : r.GetString(3),
                Tags = r.IsDBNull(4) ? null : r.GetString(4), BuiltIn = r.GetInt64(5) != 0,
                Created = DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(6)), Updated = DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(7)),
                Author = r.IsDBNull(8) ? null : r.GetString(8),
            });
        return list;
    }

    public async Task<long> SaveAsync(KbArticle a, string? user, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(a.Title) || a.Title.Length > 200) throw new ArgumentException("Başlık gerekli (en fazla 200 karakter).");
        if (string.IsNullOrWhiteSpace(a.Body) || a.Body.Length > 50_000) throw new ArgumentException("İçerik gerekli (en fazla 50.000 karakter).");
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (a.Id > 0)
        {
            await Database.ExecAsync(conn, "UPDATE kb_articles SET title=@t, body=@b, rule_ids=@r, tags=@g, updated=@n, author=@a WHERE id=@id;", ct, null,
                ("@t", a.Title.Trim()), ("@b", a.Body), ("@r", a.RuleIds), ("@g", a.Tags), ("@n", now), ("@a", user), ("@id", a.Id)).ConfigureAwait(false);
            return a.Id;
        }
        await Database.ExecAsync(conn, "INSERT INTO kb_articles (title, body, rule_ids, tags, builtin, created, updated, author) VALUES (@t, @b, @r, @g, @bi, @n, @n, @a);", ct, null,
            ("@t", a.Title.Trim()), ("@b", a.Body), ("@r", a.RuleIds), ("@g", a.Tags), ("@bi", a.BuiltIn ? 1 : 0), ("@n", now), ("@a", user)).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
    }

    public async Task DeleteAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM kb_articles WHERE id = @id;", ct, null, ("@id", id)).ConfigureAwait(false);
    }

    /// <summary>Hazır makaleleri bir kez ekler (kullanıcı silerse tekrar eklenmez).</summary>
    public async Task SeedAsync(IEnumerable<KbArticle> defaults, AlertStore settings, CancellationToken ct)
    {
        if (await settings.GetSettingAsync("kb.seeded", ct).ConfigureAwait(false) == "1") return;
        foreach (var a in defaults) { a.BuiltIn = true; await SaveAsync(a, "Xenon", ct).ConfigureAwait(false); }
        await settings.SetSettingAsync("kb.seeded", "1", ct).ConfigureAwait(false);
    }
}

// ======================================================================= log bütünlüğü

public sealed record LogDigest(string Day, long? FirstId, long? LastId, long Count, string Hash, string? PrevHash, DateTimeOffset Created);

/// <summary>
/// Her gün için logların SHA-256 özeti, bir önceki günün özetiyle zincirlenir. Sonradan bir kayıt değiştirilir,
/// silinir veya eklenirse o günün (ve zincirin) doğrulaması başarısız olur.
/// </summary>
public sealed class IntegrityStore
{
    private readonly Database _db;
    public IntegrityStore(Database db) => _db = db;

    public async Task<List<LogDigest>> ListAsync(int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT day, first_id, last_id, count, hash, prev_hash, created FROM log_digests ORDER BY day DESC LIMIT @l;";
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 3650));
        var list = new List<LogDigest>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new LogDigest(r.GetString(0), r.IsDBNull(1) ? null : r.GetInt64(1), r.IsDBNull(2) ? null : r.GetInt64(2), r.GetInt64(3),
                r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(6))));
        return list;
    }

    public async Task<LogDigest?> GetAsync(string day, CancellationToken ct) => (await ListAsync(3650, ct).ConfigureAwait(false)).FirstOrDefault(d => d.Day == day);

    public async Task<string?> PreviousHashAsync(string day, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return (string?)await Database.ScalarAsync(conn, "SELECT hash FROM log_digests WHERE day < @d ORDER BY day DESC LIMIT 1;", ct, null, ("@d", day)).ConfigureAwait(false);
    }

    public async Task SaveAsync(LogDigest d, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "INSERT OR REPLACE INTO log_digests (day, first_id, last_id, count, hash, prev_hash, created) VALUES (@d, @f, @l, @c, @h, @p, @n);", ct, null,
            ("@d", d.Day), ("@f", d.FirstId), ("@l", d.LastId), ("@c", d.Count), ("@h", d.Hash), ("@p", d.PrevHash), ("@n", d.Created.ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    /// <summary>Günün loglarını (id sırasıyla, tüm kolonlar) özetler. Zincir: SHA256(önceki özet + günün özeti).</summary>
    public async Task<(long Count, long? FirstId, long? LastId, string DayHash)> ComputeAsync(DateTimeOffset start, DateTimeOffset end, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT id, {string.Join(", ", Schema.LogColumns)} FROM logs WHERE ts >= @f AND ts < @t ORDER BY id;";
        Database.AddParam(cmd, "@f", start.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", end.ToUnixTimeMilliseconds());
        using var h = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        long count = 0; long? first = null, last = null;
        var sb = new StringBuilder(1024);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            sb.Clear();
            for (var i = 0; i < r.FieldCount; i++)
            {
                if (i > 0) sb.Append('\u001f');
                if (!r.IsDBNull(i)) sb.Append(Convert.ToString(r.GetValue(i), System.Globalization.CultureInfo.InvariantCulture));
            }
            sb.Append('\u001e');
            h.AppendData(Encoding.UTF8.GetBytes(sb.ToString()));
            var id = r.GetInt64(0);
            first ??= id; last = id; count++;
        }
        return (count, first, last, Convert.ToHexString(h.GetHashAndReset()));
    }

    public static string Chain(string? prev, string dayHash)
        => Convert.ToHexString(SHA256.HashData(Encoding.ASCII.GetBytes((prev ?? "GENESIS") + ":" + dayHash)));

    public async Task<DateTimeOffset?> OldestLogAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var v = await Database.ScalarAsync(conn, "SELECT MIN(ts) FROM logs;", ct).ConfigureAwait(false);
        return v is null ? null : DateTimeOffset.FromUnixTimeMilliseconds(Convert.ToInt64(v));
    }
}

// ======================================================================= analiz sorguları (keşif, davranış, harita, e-posta)

public sealed class AnalyticsQuery
{
    private readonly Database _db;
    public AnalyticsQuery(Database db) => _db = db;

    public sealed record Facet(string Key, long Count);

    /// <summary>Güvenlik olaylarında (event_kind &lt;&gt; 0) birden fazla alana göre süzme ve her alanın değer dağılımı.</summary>
    public async Task<Dictionary<string, List<Facet>>> FacetsAsync(DateTimeOffset from, DateTimeOffset to, string? device,
        IReadOnlyDictionary<string, string> filters, IReadOnlyDictionary<string, string?> search, int limit, CancellationToken ct)
    {
        var result = new Dictionary<string, List<Facet>>();
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        foreach (var (facet, expr) in FacetColumns)
        {
            await using var cmd = conn.CreateCommand();
            var where = BaseWhere(cmd, from, to, device, filters, exclude: facet);
            if (search.TryGetValue(facet, out var q) && !string.IsNullOrWhiteSpace(q))
            {
                where += $" AND CAST({expr} AS TEXT) LIKE @s ESCAPE '\\'";
                Database.AddParam(cmd, "@s", "%" + LogQuery.EscapeLike(q.Trim()) + "%");
            }
            cmd.CommandText = $"SELECT {expr} AS k, COUNT(*) FROM logs WHERE {where} AND {expr} IS NOT NULL AND CAST({expr} AS TEXT) <> '' GROUP BY k ORDER BY 2 DESC LIMIT @l;";
            Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 500));
            var list = new List<Facet>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(new Facet(Convert.ToString(r.GetValue(0), System.Globalization.CultureInfo.InvariantCulture) ?? "", r.GetInt64(1)));
            result[facet] = list;
        }
        return result;
    }

    public async Task<List<long>> FacetLogIdsAsync(DateTimeOffset from, DateTimeOffset to, string? device, IReadOnlyDictionary<string, string> filters, int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = BaseWhere(cmd, from, to, device, filters, exclude: null);
        cmd.CommandText = $"SELECT id FROM logs WHERE {where} ORDER BY ts DESC LIMIT @l;";
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 500));
        var ids = new List<long>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false)) ids.Add(r.GetInt64(0));
        return ids;
    }

    /// <summary>Keşif ekranındaki sütunlar ve SQL ifadeleri (beyaz liste).</summary>
    public static readonly IReadOnlyDictionary<string, string> FacetColumns = new Dictionary<string, string>
    {
        ["kind"] = "event_kind",
        ["src"] = "COALESCE(srcip, remip)",
        ["target"] = "COALESCE(NULLIF(hostname, ''), dstip)",
        ["who"] = "COALESCE(NULLIF(usr, ''), srcname)",
        ["threat"] = "COALESCE(NULLIF(attack, ''), NULLIF(virus, ''), ioc)",
        ["country"] = "srccountry",
        ["device"] = "COALESCE(devname, device)",
    };

    private static string BaseWhere(DbCommand cmd, DateTimeOffset from, DateTimeOffset to, string? device, IReadOnlyDictionary<string, string> filters, string? exclude)
    {
        var w = "ts >= @f AND ts < @t AND event_kind <> 0";
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
        w += LogQuery.DeviceClause(device);
        var i = 0;
        foreach (var (k, v) in filters)
        {
            if (k == exclude || !FacetColumns.TryGetValue(k, out var expr)) continue;
            w += $" AND CAST({expr} AS TEXT) = @fv{i}";
            Database.AddParam(cmd, "@fv" + i, v);
            i++;
        }
        return w;
    }

    public sealed record BehaviorProfile(
        string Subject, long Events, long Sessions, long Sent, long Rcvd, DateTimeOffset? First, DateTimeOffset? Last,
        long LoginOk, long LoginFailed, long OffHoursLogins, long VpnLogins,
        List<Facet> Apps, List<Facet> Sites, List<Facet> Services, List<Facet> Countries, List<Facet> Ips, List<Facet> SecurityKinds,
        List<Facet> Threats, List<HourCount> Hours);

    public sealed record HourCount(int Hour, long Count);
    public sealed record EmailPoint(long Ts, long Spam, long Other);

    /// <summary>Bir kullanıcı/bilgisayar adı veya iç IP için davranış özeti (yalnızca loglarda olan veriler).</summary>
    public async Task<BehaviorProfile> BehaviorAsync(string? who, string? ip, DateTimeOffset from, DateTimeOffset to, string? device, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(who) && string.IsNullOrWhiteSpace(ip)) throw new ArgumentException("Kullanıcı veya IP gerekli.");
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var subj = !string.IsNullOrWhiteSpace(who) ? "(usr = @w OR srcname = @w)" : "(srcip = @w OR remip = @w)";
        var subjVal = (!string.IsNullOrWhiteSpace(who) ? who : ip)!.Trim();
        var dev = LogQuery.DeviceClause(device);
        var baseW = $"ts >= @f AND ts < @t AND {subj}{dev}";

        DbCommand C(string sql)
        {
            var c = conn.CreateCommand();
            c.CommandText = sql;
            Database.AddParam(c, "@f", from.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@t", to.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@w", subjVal);
            return c;
        }
        async Task<List<Facet>> Top(string expr, string extra, int n = 10)
        {
            await using var c = C($"SELECT {expr} AS k, COUNT(*) FROM logs WHERE {baseW} {extra} AND {expr} IS NOT NULL AND CAST({expr} AS TEXT) <> '' GROUP BY k ORDER BY 2 DESC LIMIT {n};");
            var l = new List<Facet>();
            await using var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) l.Add(new Facet(Convert.ToString(r.GetValue(0), System.Globalization.CultureInfo.InvariantCulture) ?? "", r.GetInt64(1)));
            return l;
        }

        long events, sessions, sent, rcvd; DateTimeOffset? first = null, last = null;
        await using (var c = C($"SELECT COUNT(*), SUM(CASE WHEN category = 1 THEN 1 ELSE 0 END), COALESCE(SUM(sentbyte), 0), COALESCE(SUM(rcvdbyte), 0), MIN(ts), MAX(ts) FROM logs WHERE {baseW};"))
        await using (var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            await r.ReadAsync(ct).ConfigureAwait(false);
            events = r.GetInt64(0); sessions = r.IsDBNull(1) ? 0 : Convert.ToInt64(r.GetValue(1));
            sent = Convert.ToInt64(r.GetValue(2)); rcvd = Convert.ToInt64(r.GetValue(3));
            if (!r.IsDBNull(4)) first = DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(4));
            if (!r.IsDBNull(5)) last = DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(5));
        }

        // Girişler: yönetici ve VPN (başarılı/başarısız). Mesai dışı: hafta sonu veya 08:00-19:00 dışı (İstanbul saati)
        var ok = (int)Core.Parsing.SecurityEventKind.AdminLoginSucceeded;
        var vok = (int)Core.Parsing.SecurityEventKind.VpnLoginSucceeded;
        var fail = (int)Core.Parsing.SecurityEventKind.AdminLoginFailed;
        var vfail = (int)Core.Parsing.SecurityEventKind.VpnLoginFailed;
        long loginOk = 0, loginFailed = 0, offHours = 0, vpn = 0;
        var tz = TryTz();
        var hours = new long[24];
        await using (var c = C($"SELECT event_kind, ts FROM logs WHERE {baseW} AND event_kind IN ({ok},{vok},{fail},{vfail}) LIMIT 50000;"))
        await using (var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var k = r.GetInt32(0);
                if (k == ok || k == vok)
                {
                    loginOk++;
                    if (k == vok) vpn++;
                    var local = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), tz);
                    if (local.DayOfWeek is DayOfWeek.Saturday or DayOfWeek.Sunday || local.Hour < 8 || local.Hour >= 19) offHours++;
                }
                else loginFailed++;
            }
        }
        await using (var c = C($"SELECT ts FROM logs WHERE {baseW} ORDER BY id DESC LIMIT 20000;"))
        await using (var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false))
            while (await r.ReadAsync(ct).ConfigureAwait(false))
                hours[TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)), tz).Hour]++;

        return new BehaviorProfile(subjVal, events, sessions, sent, rcvd, first, last, loginOk, loginFailed, offHours, vpn,
            await Top("app", "").ConfigureAwait(false),
            await Top("hostname", "").ConfigureAwait(false),
            await Top("svc", "").ConfigureAwait(false),
            await Top("dstcountry", "AND category = 1").ConfigureAwait(false),
            await Top(!string.IsNullOrWhiteSpace(who) ? "srcip" : "COALESCE(NULLIF(usr, ''), srcname)", "").ConfigureAwait(false),
            await Top("event_kind", "AND event_kind <> 0").ConfigureAwait(false),
            await Top("COALESCE(NULLIF(attack, ''), NULLIF(virus, ''), ioc)", "AND event_kind <> 0").ConfigureAwait(false),
            hours.Select((v, i) => new HourCount(i, v)).ToList());
    }

    public sealed record MapEvent(DateTimeOffset Ts, int Kind, string? Country, string? Ip, string? Target, string? Name, string? Severity, string Direction);
    public sealed record MapCountry(string Country, string Direction, long Count, long Critical);

    /// <summary>Tehdit haritası: dışarıdan gelen saldırılar (kaynak ülke) ve içeriden zararlı adrese gidenler (hedef ülke).</summary>
    public async Task<(List<MapCountry> Countries, List<MapEvent> Recent)> ThreatMapAsync(DateTimeOffset from, DateTimeOffset to, string? device, int recent, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var kinds = string.Join(",", new[]
        {
            Core.Parsing.SecurityEventKind.IpsAttack, Core.Parsing.SecurityEventKind.LocalDenied, Core.Parsing.SecurityEventKind.AdminLoginFailed,
            Core.Parsing.SecurityEventKind.VpnLoginFailed, Core.Parsing.SecurityEventKind.VirusDetected,
        }.Select(k => (int)k));
        var ioc = (int)Core.Parsing.SecurityEventKind.IocMatch;
        var dev = LogQuery.DeviceClause(device);
        // Gelen: kaynak ülkesi belli ve özel ağ değil; giden: tehdit listesi eşleşmesi (hedef ülke)
        var inSql = $"""
            SELECT srccountry, 'in', COUNT(*), SUM(CASE WHEN severity IN ('critical','high') THEN 1 ELSE 0 END) FROM logs
            WHERE ts >= @f AND ts < @t AND event_kind IN ({kinds}) AND srccountry IS NOT NULL AND srccountry NOT IN ('', 'Reserved'){dev}
            GROUP BY srccountry
            UNION ALL
            SELECT dstcountry, 'out', COUNT(*), COUNT(*) FROM logs
            WHERE ts >= @f AND ts < @t AND ioc IS NOT NULL AND dstcountry IS NOT NULL AND dstcountry NOT IN ('', 'Reserved'){dev}
            GROUP BY dstcountry;
            """;
        var countries = new List<MapCountry>();
        await using (var c = conn.CreateCommand())
        {
            c.CommandText = inSql;
            Database.AddParam(c, "@f", from.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@t", to.ToUnixTimeMilliseconds());
            await using var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
                countries.Add(new MapCountry(r.GetString(0), r.GetString(1), r.GetInt64(2), r.IsDBNull(3) ? 0 : Convert.ToInt64(r.GetValue(3))));
        }
        var events = new List<MapEvent>();
        await using (var c = conn.CreateCommand())
        {
            c.CommandText = $"""
                SELECT ts, event_kind, CASE WHEN event_kind = {ioc} THEN dstcountry ELSE srccountry END, COALESCE(srcip, remip),
                       COALESCE(NULLIF(hostname, ''), dstip), COALESCE(NULLIF(attack, ''), NULLIF(virus, ''), ioc, logdesc), severity,
                       CASE WHEN event_kind = {ioc} THEN 'out' ELSE 'in' END
                FROM logs WHERE ts >= @f AND ts < @t AND ((event_kind IN ({kinds}) AND srccountry IS NOT NULL AND srccountry NOT IN ('', 'Reserved'))
                    OR (ioc IS NOT NULL AND dstcountry IS NOT NULL AND dstcountry NOT IN ('', 'Reserved'))){dev}
                ORDER BY ts DESC LIMIT @l;
                """;
            Database.AddParam(c, "@f", from.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@t", to.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@l", Math.Clamp(recent, 1, 500));
            await using var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                string? S(int i) => r.IsDBNull(i) ? null : Convert.ToString(r.GetValue(i), System.Globalization.CultureInfo.InvariantCulture);
                events.Add(new MapEvent(DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)), r.GetInt32(1), S(2), S(3), S(4), S(5), S(6), r.GetString(7)));
            }
        }
        return (countries, events);
    }

    public sealed record EmailStats(long Total, long Spam, long Blocked, long Viruses, long MailTraffic, List<Facet> Senders, List<Facet> Recipients,
        List<Facet> Actions, List<EmailPoint> Timeline, List<Facet> VirusNames);

    internal const string SpamExpr = "(lower(COALESCE(json_extract(fields, '$.eventtype'), '')) LIKE '%spam%' OR lower(COALESCE(msg, '')) LIKE '%spam%' OR action IN ('blocked','tagged','discard','reject'))";

    /// <summary>FortiGate e-posta filtresi (subtype=emailfilter) ve e-posta protokollerinde yakalanan virüs logları.</summary>
    public async Task<EmailStats> EmailAsync(DateTimeOffset from, DateTimeOffset to, string? device, long bucketMs, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var dev = LogQuery.DeviceClause(device);
        var w = $"ts >= @f AND ts < @t AND subtype = 'emailfilter'{dev}";
        const string spamExpr = SpamExpr;
        DbCommand C(string sql)
        {
            var c = conn.CreateCommand();
            c.CommandText = sql;
            Database.AddParam(c, "@f", from.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@t", to.ToUnixTimeMilliseconds());
            Database.AddParam(c, "@b", Math.Max(60_000, bucketMs));
            return c;
        }
        async Task<List<Facet>> Top(string expr, string where)
        {
            await using var c = C($"SELECT {expr} AS k, COUNT(*) FROM logs WHERE {where} AND {expr} IS NOT NULL AND {expr} <> '' GROUP BY k ORDER BY 2 DESC LIMIT 10;");
            var l = new List<Facet>();
            await using var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) l.Add(new Facet(r.GetString(0), r.GetInt64(1)));
            return l;
        }
        long total, spam, blocked;
        await using (var c = C($"SELECT COUNT(*), SUM(CASE WHEN {spamExpr} THEN 1 ELSE 0 END), SUM(CASE WHEN action IN ('blocked','discard','reject') THEN 1 ELSE 0 END) FROM logs WHERE {w};"))
        await using (var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            await r.ReadAsync(ct).ConfigureAwait(false);
            total = r.GetInt64(0); spam = r.IsDBNull(1) ? 0 : Convert.ToInt64(r.GetValue(1)); blocked = r.IsDBNull(2) ? 0 : Convert.ToInt64(r.GetValue(2));
        }
        const string mailSvc = "lower(COALESCE(service, '')) IN ('smtp','smtps','pop3','pop3s','imap','imaps')";
        var virusW = $"ts >= @f AND ts < @t AND category = {(int)Core.Models.LogCategory.Virus} AND {mailSvc}{dev}";
        long viruses, mailTraffic;
        await using (var c = C($"SELECT COUNT(*) FROM logs WHERE {virusW};")) viruses = Convert.ToInt64(await c.ExecuteScalarAsync(ct).ConfigureAwait(false));
        await using (var c = C($"SELECT COUNT(*) FROM logs WHERE ts >= @f AND ts < @t AND category = 1 AND {mailSvc}{dev};")) mailTraffic = Convert.ToInt64(await c.ExecuteScalarAsync(ct).ConfigureAwait(false));

        var timeline = new List<EmailPoint>();
        await using (var c = C($"SELECT (ts / @b) * @b AS bk, SUM(CASE WHEN {spamExpr} THEN 1 ELSE 0 END), SUM(CASE WHEN {spamExpr} THEN 0 ELSE 1 END) FROM logs WHERE {w} GROUP BY bk ORDER BY bk;"))
        await using (var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false))
            while (await r.ReadAsync(ct).ConfigureAwait(false)) timeline.Add(new EmailPoint(r.GetInt64(0), Convert.ToInt64(r.GetValue(1)), Convert.ToInt64(r.GetValue(2))));

        return new EmailStats(total, spam, blocked, viruses, mailTraffic,
            await Top("COALESCE(json_extract(fields, '$.from'), json_extract(fields, '$.sender'))", w).ConfigureAwait(false),
            await Top("COALESCE(json_extract(fields, '$.to'), json_extract(fields, '$.recipient'))", w).ConfigureAwait(false),
            await Top("action", w).ConfigureAwait(false), timeline,
            await Top("virus", virusW).ConfigureAwait(false));
    }

    /// <summary>Uyarı hacmi: günlük sayılar ve en gürültülü kurallar/anahtarlar.</summary>
    public async Task<(List<(string Day, long Count)> Daily, List<Facet> Rules, List<Facet> Keys, long Total, long Acked)> AlertVolumeAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var tz = TryTz();
        var daily = new SortedDictionary<string, long>(StringComparer.Ordinal);
        var rules = new Dictionary<string, long>();
        var keys = new Dictionary<string, long>();
        long total = 0, acked = 0;
        await using var c = conn.CreateCommand();
        c.CommandText = "SELECT ts, rule_name, key, acknowledged FROM alerts WHERE ts >= @f AND ts < @t;";
        Database.AddParam(c, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(c, "@t", to.ToUnixTimeMilliseconds());
        await using var r = await c.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            total++;
            if (r.GetInt64(3) != 0) acked++;
            var d = TimeZoneInfo.ConvertTime(DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)), tz).ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);
            daily[d] = daily.GetValueOrDefault(d) + 1;
            var rn = r.GetString(1);
            rules[rn] = rules.GetValueOrDefault(rn) + 1;
            if (!r.IsDBNull(2)) { var k = r.GetString(2); keys[k] = keys.GetValueOrDefault(k) + 1; }
        }
        return (daily.Select(x => (x.Key, x.Value)).ToList(),
            rules.OrderByDescending(x => x.Value).Take(10).Select(x => new Facet(x.Key, x.Value)).ToList(),
            keys.OrderByDescending(x => x.Value).Take(10).Select(x => new Facet(x.Key, x.Value)).ToList(), total, acked);
    }

    /// <summary>Otomatik kapatma: kuralın bu anahtarla açık (onaylanmamış) uyarılarını onaylar.</summary>
    public async Task<int> AckByRuleKeyAsync(string ruleId, string key, string by, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return await Database.ExecAsync(conn, "UPDATE alerts SET acknowledged = 1, ack_by = @b, ack_ts = @t WHERE rule_id = @r AND key = @k AND acknowledged = 0;", ct, null,
            ("@b", by), ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@r", ruleId), ("@k", key)).ConfigureAwait(false);
    }

    private static TimeZoneInfo TryTz()
    {
        try { return TimeZoneInfo.FindSystemTimeZoneById("Europe/Istanbul"); }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException) { return TimeZoneInfo.Local; }
    }
}

/// <summary>Yedekleme: ayarlar ve yapılandırma tablolarının dışa/içe aktarımı.</summary>
public sealed class BackupStore
{
    private readonly Database _db;
    public BackupStore(Database db) => _db = db;

    /// <summary>Yedeklenen tablolar. Loglar, kullanıcı şifreleri ve oturum anahtarları dahil değildir.</summary>
    public static readonly string[] Tables = ["settings", "devices", "monitors", "kb_articles"];

    public async Task<Dictionary<string, List<Dictionary<string, object?>>>> ExportAsync(CancellationToken ct)
    {
        var result = new Dictionary<string, List<Dictionary<string, object?>>>();
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        foreach (var t in Tables)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"SELECT * FROM {t};";
            var rows = new List<Dictionary<string, object?>>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var row = new Dictionary<string, object?>();
                for (var i = 0; i < r.FieldCount; i++)
                {
                    var name = r.GetName(i);
                    // İzleme durumu yedeklenmez (geri yüklemede yeniden ölçülür)
                    if (t == "monitors" && name is "status" or "last_change" or "last_check" or "latency" or "last_error") continue;
                    if (t == "settings" && i == 0 && r.GetValue(0) is string k && (k.StartsWith("maint.", StringComparison.Ordinal) || k == "intel.status")) { row = null; break; }
                    row[name] = r.IsDBNull(i) ? null : r.GetValue(i);
                }
                if (row is not null) rows.Add(row);
            }
            result[t] = rows;
        }
        return result;
    }

    /// <summary>Yedekten geri yükler: tablolardaki kayıtlar yedektekilerle değiştirilir (tek işlemde).</summary>
    public async Task<Dictionary<string, int>> ImportAsync(Dictionary<string, List<Dictionary<string, System.Text.Json.JsonElement>>> data, CancellationToken ct)
    {
        var counts = new Dictionary<string, int>();
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        // Geçerli kolon adları (beyaz liste)
        var columns = new Dictionary<string, HashSet<string>>();
        foreach (var t in Tables)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"PRAGMA table_info({t});";
            var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) set.Add(r.GetString(1));
            columns[t] = set;
        }
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var t in Tables)
        {
            if (!data.TryGetValue(t, out var rows)) continue;
            await Database.ExecAsync(conn, $"DELETE FROM {t};", ct, tx).ConfigureAwait(false);
            var n = 0;
            foreach (var row in rows)
            {
                var cols = row.Keys.Where(k => columns[t].Contains(k)).ToList();
                if (cols.Count == 0) continue;
                var ps = cols.Select((c, i) => ("@p" + i, (object?)ToValue(row[c]))).ToArray();
                await Database.ExecAsync(conn, $"INSERT INTO {t} ({string.Join(",", cols)}) VALUES ({string.Join(",", ps.Select(p => p.Item1))});", ct, tx, ps).ConfigureAwait(false);
                n++;
            }
            counts[t] = n;
        }
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return counts;
    }

    private static object? ToValue(System.Text.Json.JsonElement e) => e.ValueKind switch
    {
        System.Text.Json.JsonValueKind.Null or System.Text.Json.JsonValueKind.Undefined => null,
        System.Text.Json.JsonValueKind.Number => e.TryGetInt64(out var l) ? l : e.GetDouble(),
        System.Text.Json.JsonValueKind.True => 1L,
        System.Text.Json.JsonValueKind.False => 0L,
        System.Text.Json.JsonValueKind.String => e.GetString(),
        _ => e.GetRawText(),
    };
}
