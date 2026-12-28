using System.Data.Common;
using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Data;

// =====================================================================================
// Saatlik trafik özeti + anomali tespiti
// =====================================================================================

public sealed record HourlyRow(long Hour, string SrcIp, string Device, string? Who, long Sent, long Rcvd, long Sessions, long ShadowSent);

public sealed record Anomaly(string Metric, string SrcIp, string Device, string? Who, double Value, double Baseline, long Hour);

/// <summary>Anomali eşikleri (kurallardan gelir).</summary>
public sealed record AnomalyThresholds(double UploadMinMb, double UploadFactor, double DownloadMinMb, double DownloadFactor,
    double SessionsMin, double SessionsFactor, bool Upload = true, bool Download = true, bool Sessions = true);

public static class AnomalyDetector
{
    /// <summary>Taban çizgisi için gereken en az geçmiş saat sayısı (öğrenme süresi).</summary>
    public const int MinHistoryHours = 24;

    /// <summary>
    /// Son saatin değerlerini her cihazın kendi geçmişiyle karşılaştırır. Taban çizgisi: geçmiş saatlik
    /// değerlerin 95. yüzdeliği. Anomali: değer hem mutlak alt sınırı hem de taban × kat sayısını aşarsa.
    /// </summary>
    public static List<Anomaly> Evaluate(IReadOnlyList<HourlyRow> current, IReadOnlyList<HourlyRow> history, AnomalyThresholds th)
    {
        const double Mb = 1024 * 1024;
        var hist = history.GroupBy(h => (h.SrcIp, h.Device)).ToDictionary(g => g.Key, g => g.ToList());
        var result = new List<Anomaly>();
        foreach (var c in current)
        {
            if (!hist.TryGetValue((c.SrcIp, c.Device), out var h) || h.Count < MinHistoryHours) continue;
            void Check(string metric, bool on, double value, Func<HourlyRow, double> sel, double min, double factor)
            {
                if (!on || value < min) return;
                var p95 = Percentile(h.Select(sel).ToList(), 0.95);
                var baseline = Math.Max(p95, min / Math.Max(1, factor));
                if (value >= baseline * factor) result.Add(new Anomaly(metric, c.SrcIp, c.Device, c.Who, value, p95, c.Hour));
            }
            Check("upload", th.Upload, c.Sent, x => x.Sent, th.UploadMinMb * Mb, th.UploadFactor);
            Check("download", th.Download, c.Rcvd, x => x.Rcvd, th.DownloadMinMb * Mb, th.DownloadFactor);
            Check("sessions", th.Sessions, c.Sessions, x => x.Sessions, th.SessionsMin, th.SessionsFactor);
        }
        return result;
    }

    public static double Percentile(List<double> values, double p)
    {
        if (values.Count == 0) return 0;
        values.Sort();
        var idx = (values.Count - 1) * p;
        var lo = (int)Math.Floor(idx);
        var hi = (int)Math.Ceiling(idx);
        return lo == hi ? values[lo] : values[lo] + (values[hi] - values[lo]) * (idx - lo);
    }
}

public sealed class TrafficHourlyStore
{
    public const long HourMs = 3_600_000;
    private readonly Database _db;
    public TrafficHourlyStore(Database db) => _db = db;

    // Yalnızca iç ağ adresleri (RFC1918) özetlenir; içeri gelen dış bağlantılar tabloyu şişirmesin.
    private const string PrivateSrc = "(srcip LIKE '10.%' OR srcip LIKE '192.168.%' OR srcip LIKE '172.16.%' OR srcip LIKE '172.17.%' OR srcip LIKE '172.18.%' OR srcip LIKE '172.19.%' OR srcip LIKE '172.2_.%' OR srcip LIKE '172.30.%' OR srcip LIKE '172.31.%')";

    /// <summary>Bir saatlik dilimi loglardan özetler (tekrar çalıştırılabilir).</summary>
    public async Task<int> AggregateHourAsync(long hourStartMs, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return await Database.ExecAsync(conn, $"""
            INSERT OR REPLACE INTO traffic_hourly (hour, srcip, device, who, sent, rcvd, sessions, shadow_sent)
            SELECT @h, srcip, device, MAX(COALESCE(NULLIF(usr, ''), srcname)), COALESCE(SUM(sentbyte), 0), COALESCE(SUM(rcvdbyte), 0), COUNT(*),
                   COALESCE(SUM(CASE WHEN svccat IN ('ai', 'storage') THEN sentbyte ELSE 0 END), 0)
            FROM logs
            WHERE category = {(int)LogCategory.TrafficForward} AND ts >= @h AND ts < @e AND srcip IS NOT NULL AND {PrivateSrc}
            GROUP BY srcip, device;
            """, ct, null, ("@h", hourStartMs), ("@e", hourStartMs + HourMs)).ConfigureAwait(false);
    }

    public async Task<bool> HasHourAsync(long hourStartMs, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return await Database.ScalarAsync(conn, "SELECT 1 FROM traffic_hourly WHERE hour = @h LIMIT 1;", ct, null, ("@h", hourStartMs)).ConfigureAwait(false) is not null;
    }

    public async Task<List<HourlyRow>> RangeAsync(long fromHour, long toHourExclusive, string? srcip, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT hour, srcip, device, who, sent, rcvd, sessions, shadow_sent FROM traffic_hourly WHERE hour >= @f AND hour < @t"
            + (srcip is null ? "" : " AND srcip = @s") + " ORDER BY hour;";
        Database.AddParam(cmd, "@f", fromHour);
        Database.AddParam(cmd, "@t", toHourExclusive);
        if (srcip is not null) Database.AddParam(cmd, "@s", srcip);
        var list = new List<HourlyRow>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new HourlyRow(r.GetInt64(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3),
                r.GetInt64(4), r.GetInt64(5), r.GetInt64(6), r.GetInt64(7)));
        return list;
    }

    public async Task PurgeAsync(DateTimeOffset before, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM traffic_hourly WHERE hour < @h;", ct, null, ("@h", before.ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    public static long HourStart(DateTimeOffset t) => t.ToUnixTimeMilliseconds() / HourMs * HourMs;
}

// =====================================================================================
// Varlık envanteri
// =====================================================================================

public sealed record AssetSeen(string Key, string? Mac, string? Ip, string? Hostname, string? Os, string? DevType, string? Vendor,
    string? Who, string? Device, string? Intf, DateTimeOffset Ts);

public sealed record Asset(long Id, string Key, string? Mac, string? Ip, string? Hostname, string? Os, string? DevType, string? Vendor,
    string? Who, string? Device, string? Intf, DateTimeOffset FirstSeen, DateTimeOffset LastSeen, string? Note);

public sealed class AssetStore
{
    private readonly Database _db;
    public AssetStore(Database db) => _db = db;

    /// <summary>Görülen cihazları ekler/günceller; daha önce hiç görülmemiş olanları döndürür.</summary>
    public async Task<List<AssetSeen>> UpsertAsync(IReadOnlyCollection<AssetSeen> seen, CancellationToken ct)
    {
        var created = new List<AssetSeen>();
        if (seen.Count == 0) return created;
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var a in seen)
        {
            var exists = await Database.ScalarAsync(conn, "SELECT id FROM assets WHERE akey = @k;", ct, tx, ("@k", a.Key)).ConfigureAwait(false);
            var ts = a.Ts.ToUnixTimeMilliseconds();
            if (exists is null or DBNull)
            {
                await Database.ExecAsync(conn, """
                    INSERT INTO assets (akey, mac, ip, hostname, os, devtype, vendor, who, device, intf, first_seen, last_seen)
                    VALUES (@k, @m, @i, @h, @o, @d, @v, @w, @dev, @if, @t, @t);
                    """, ct, tx, ("@k", a.Key), ("@m", a.Mac), ("@i", a.Ip), ("@h", a.Hostname), ("@o", a.Os), ("@d", a.DevType),
                    ("@v", a.Vendor), ("@w", a.Who), ("@dev", a.Device), ("@if", a.Intf), ("@t", ts)).ConfigureAwait(false);
                created.Add(a);
            }
            else
            {
                await Database.ExecAsync(conn, """
                    UPDATE assets SET last_seen = MAX(last_seen, @t), ip = COALESCE(@i, ip), mac = COALESCE(@m, mac), hostname = COALESCE(@h, hostname),
                        os = COALESCE(@o, os), devtype = COALESCE(@d, devtype), vendor = COALESCE(@v, vendor), who = COALESCE(@w, who),
                        device = COALESCE(@dev, device), intf = COALESCE(@if, intf)
                    WHERE akey = @k;
                    """, ct, tx, ("@k", a.Key), ("@m", a.Mac), ("@i", a.Ip), ("@h", a.Hostname), ("@o", a.Os), ("@d", a.DevType),
                    ("@v", a.Vendor), ("@w", a.Who), ("@dev", a.Device), ("@if", a.Intf), ("@t", ts)).ConfigureAwait(false);
            }
        }
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return created;
    }

    public async Task<List<Asset>> ListAsync(string? search, int? newDays, string? device, int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(search))
        {
            where.Add("(ip LIKE @q ESCAPE '\\' OR mac LIKE @q ESCAPE '\\' OR hostname LIKE @q ESCAPE '\\' OR os LIKE @q ESCAPE '\\' OR who LIKE @q ESCAPE '\\' OR vendor LIKE @q ESCAPE '\\' OR note LIKE @q ESCAPE '\\')");
            Database.AddParam(cmd, "@q", "%" + LogQuery.EscapeLike(search.Trim()) + "%");
        }
        if (newDays is > 0) { where.Add("first_seen >= @nd"); Database.AddParam(cmd, "@nd", DateTimeOffset.UtcNow.AddDays(-newDays.Value).ToUnixTimeMilliseconds()); }
        if (!string.IsNullOrWhiteSpace(device))
        {
            var devs = device.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Take(50).ToArray();
            var names = devs.Select((d, i) => { Database.AddParam(cmd, "@dv" + i, d); return "@dv" + i; }).ToList();
            if (names.Count > 0) where.Add($"device IN ({string.Join(",", names)})");
        }
        cmd.CommandText = $"""
            SELECT id, akey, mac, ip, hostname, os, devtype, vendor, who, device, intf, first_seen, last_seen, note
            FROM assets {(where.Count == 0 ? "" : "WHERE " + string.Join(" AND ", where))} ORDER BY last_seen DESC LIMIT @l;
            """;
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 5000));
        return await ReadAsync(cmd, ct).ConfigureAwait(false);
    }

    public async Task<Asset?> GetAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, akey, mac, ip, hostname, os, devtype, vendor, who, device, intf, first_seen, last_seen, note FROM assets WHERE id = @id;";
        Database.AddParam(cmd, "@id", id);
        var l = await ReadAsync(cmd, ct).ConfigureAwait(false);
        return l.Count == 0 ? null : l[0];
    }

    public async Task SetNoteAsync(long id, string? note, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE assets SET note = @n WHERE id = @id;", ct, null, ("@n", string.IsNullOrWhiteSpace(note) ? null : note.Trim()[..Math.Min(500, note.Trim().Length)]), ("@id", id)).ConfigureAwait(false);
    }

    public async Task<(long Total, long New7, long Active24)> CountsAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow;
        var total = Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM assets;", ct).ConfigureAwait(false));
        var n7 = Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM assets WHERE first_seen >= @t;", ct, null, ("@t", now.AddDays(-7).ToUnixTimeMilliseconds())).ConfigureAwait(false));
        var a24 = Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM assets WHERE last_seen >= @t;", ct, null, ("@t", now.AddHours(-24).ToUnixTimeMilliseconds())).ConfigureAwait(false));
        return (total, n7, a24);
    }

    private static async Task<List<Asset>> ReadAsync(DbCommand cmd, CancellationToken ct)
    {
        var list = new List<Asset>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            list.Add(new Asset(r.GetInt64(0), r.GetString(1), S(2), S(3), S(4), S(5), S(6), S(7), S(8), S(9), S(10),
                DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(11)), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(12)), S(13)));
        }
        return list;
    }
}

// =====================================================================================
// Shadow IT ve tehdit istihbaratı özetleri
// =====================================================================================

public sealed record ShadowService(string Service, string Category, long Sent, long Rcvd, long Sessions, long Users);
public sealed record ShadowUser(string Who, string Category, string Services, long Sent, long Rcvd, long Sessions);
public sealed record ShadowCategory(string Category, long Sent, long Rcvd, long Sessions, long Users, long Services);
public sealed record ShadowSummary(IReadOnlyList<ShadowCategory> Categories, IReadOnlyList<ShadowService> Services, IReadOnlyList<ShadowUser> Users,
    IReadOnlyList<(long Ts, string Category, long Bytes)> Timeline);

public sealed record IocTop(string Key, long Count, string? Extra = null);
public sealed record IocSummary(long Hits, long Hosts, long Indicators, IReadOnlyList<IocTop> TopIndicators, IReadOnlyList<IocTop> TopHosts,
    IReadOnlyList<IocTop> TopFeeds, IReadOnlyList<(long Ts, long Count)> Timeline);

public sealed class SocQuery
{
    private readonly Database _db;
    public SocQuery(Database db) => _db = db;

    private static (string Sql, List<(string, object?)> Pars) DevClause(string? device)
    {
        var devs = (device ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().Take(50).ToArray();
        if (devs.Length == 0) return ("", []);
        var pars = devs.Select((d, i) => ("@dev" + i, (object?)d)).ToList();
        var list = string.Join(",", pars.Select(p => p.Item1));
        return ($" AND (device IN ({list}) OR devname IN ({list}))", pars);
    }

    private static string WhoExpr => "COALESCE(NULLIF(usr, ''), srcname, srcip)";

    public async Task<ShadowSummary> ShadowAsync(DateTimeOffset from, DateTimeOffset to, string? device, string? category, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var (dev, devPars) = DevClause(device);
        var catFilter = string.IsNullOrWhiteSpace(category) ? "" : " AND svccat = @cat";
        var where = $"svccat IS NOT NULL AND ts >= @f AND ts < @t{dev}{catFilter}";
        var span = to - from;
        var bucket = span.TotalHours <= 26 ? 3_600_000L : span.TotalDays <= 8 ? 3 * 3_600_000L : 86_400_000L;

        async Task<List<T>> Q<T>(string sql, Func<DbDataReader, T> map)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = sql;
            Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
            Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
            Database.AddParam(cmd, "@b", bucket);
            if (catFilter.Length > 0) Database.AddParam(cmd, "@cat", category!);
            foreach (var (n, v) in devPars) Database.AddParam(cmd, n, v);
            var list = new List<T>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(map(r));
            return list;
        }
        static long L(DbDataReader r, int i) => r.IsDBNull(i) ? 0 : r.GetInt64(i);

        var cats = await Q($"""
            SELECT svccat, SUM(COALESCE(sentbyte,0)), SUM(COALESCE(rcvdbyte,0)), COUNT(*), COUNT(DISTINCT {WhoExpr}), COUNT(DISTINCT svc)
            FROM logs WHERE {where} GROUP BY svccat ORDER BY 2 DESC;
            """, r => new ShadowCategory(r.GetString(0), L(r, 1), L(r, 2), L(r, 3), L(r, 4), L(r, 5))).ConfigureAwait(false);
        var services = await Q($"""
            SELECT svc, svccat, SUM(COALESCE(sentbyte,0)) s, SUM(COALESCE(rcvdbyte,0)), COUNT(*), COUNT(DISTINCT {WhoExpr})
            FROM logs WHERE {where} GROUP BY svc, svccat ORDER BY s DESC, 5 DESC LIMIT 50;
            """, r => new ShadowService(r.IsDBNull(0) ? "?" : r.GetString(0), r.GetString(1), L(r, 2), L(r, 3), L(r, 4), L(r, 5))).ConfigureAwait(false);
        var users = await Q($"""
            SELECT {WhoExpr} w, svccat, GROUP_CONCAT(DISTINCT svc), SUM(COALESCE(sentbyte,0)) s, SUM(COALESCE(rcvdbyte,0)), COUNT(*)
            FROM logs WHERE {where} GROUP BY w, svccat ORDER BY s DESC, 6 DESC LIMIT 100;
            """, r => new ShadowUser(r.IsDBNull(0) ? "?" : r.GetString(0), r.GetString(1), r.IsDBNull(2) ? "" : r.GetString(2), L(r, 3), L(r, 4), L(r, 5))).ConfigureAwait(false);
        var timeline = await Q($"""
            SELECT (ts / @b) * @b, svccat, SUM(COALESCE(sentbyte,0) + COALESCE(rcvdbyte,0))
            FROM logs WHERE {where} GROUP BY 1, 2 ORDER BY 1;
            """, r => (r.GetInt64(0), r.GetString(1), L(r, 2))).ConfigureAwait(false);
        return new ShadowSummary(cats, services, users, timeline);
    }

    public async Task<IocSummary> IocAsync(DateTimeOffset from, DateTimeOffset to, string? device, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var (dev, devPars) = DevClause(device);
        var where = $"ioc IS NOT NULL AND ts >= @f AND ts < @t{dev}";
        var bucket = (to - from).TotalHours <= 26 ? 3_600_000L : 86_400_000L;

        async Task<List<T>> Q<T>(string sql, Func<DbDataReader, T> map)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = sql;
            Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
            Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
            Database.AddParam(cmd, "@b", bucket);
            foreach (var (n, v) in devPars) Database.AddParam(cmd, n, v);
            var list = new List<T>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(map(r));
            return list;
        }

        var totals = await Q($"SELECT COUNT(*), COUNT(DISTINCT srcip), COUNT(DISTINCT ioc) FROM logs WHERE {where};",
            r => (r.GetInt64(0), r.GetInt64(1), r.GetInt64(2))).ConfigureAwait(false);
        var topInd = await Q($"SELECT ioc, COUNT(*), COUNT(DISTINCT srcip) FROM logs WHERE {where} GROUP BY ioc ORDER BY 2 DESC LIMIT 20;",
            r => new IocTop(r.GetString(0), r.GetInt64(1), r.GetInt64(2) + " cihaz")).ConfigureAwait(false);
        var topHosts = await Q($"SELECT srcip, COUNT(*), MAX(COALESCE(NULLIF(usr,''), srcname)) FROM logs WHERE {where} AND srcip IS NOT NULL GROUP BY srcip ORDER BY 2 DESC LIMIT 20;",
            r => new IocTop(r.GetString(0), r.GetInt64(1), r.IsDBNull(2) ? null : r.GetString(2))).ConfigureAwait(false);
        var topFeeds = await Q($"SELECT substr(ioc, 1, instr(ioc, ':') - 1), COUNT(*) FROM logs WHERE {where} GROUP BY 1 ORDER BY 2 DESC LIMIT 20;",
            r => new IocTop(r.IsDBNull(0) ? "?" : r.GetString(0), r.GetInt64(1))).ConfigureAwait(false);
        var timeline = await Q($"SELECT (ts / @b) * @b, COUNT(*) FROM logs WHERE {where} GROUP BY 1 ORDER BY 1;",
            r => (r.GetInt64(0), r.GetInt64(1))).ConfigureAwait(false);
        var t0 = totals.Count == 0 ? (0L, 0L, 0L) : totals[0];
        return new IocSummary(t0.Item1, t0.Item2, t0.Item3, topInd, topHosts, topFeeds, timeline);
    }

    /// <summary>Geçmiş loglarda görülen farklı hedef IP ve alan adları (geriye dönük tarama için).</summary>
    public async Task<(List<string> Ips, List<string> Hosts)> DistinctDestinationsAsync(DateTimeOffset from, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var ips = new List<string>();
        var hosts = new List<string>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT DISTINCT dstip FROM logs WHERE ts >= @f AND dstip IS NOT NULL LIMIT 500000;";
            Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) ips.Add(r.GetString(0));
        }
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT DISTINCT hostname FROM logs WHERE ts >= @f AND hostname IS NOT NULL LIMIT 500000;";
            Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false)) hosts.Add(r.GetString(0));
        }
        return (ips, hosts);
    }

    /// <summary>Geriye dönük tarama: eşleşen hedefe sahip loglara ioc yazar.</summary>
    public async Task<int> MarkIocAsync(DateTimeOffset from, IReadOnlyDictionary<string, string> ipHits, IReadOnlyDictionary<string, string> hostHits, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var n = 0;
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var (ip, label) in ipHits)
            n += await Database.ExecAsync(conn, "UPDATE logs SET ioc = @l WHERE ts >= @f AND dstip = @v AND ioc IS NULL;", ct, tx,
                ("@l", label), ("@f", from.ToUnixTimeMilliseconds()), ("@v", ip)).ConfigureAwait(false);
        foreach (var (h, label) in hostHits)
            n += await Database.ExecAsync(conn, "UPDATE logs SET ioc = @l WHERE ts >= @f AND hostname = @v AND ioc IS NULL;", ct, tx,
                ("@l", label), ("@f", from.ToUnixTimeMilliseconds()), ("@v", h)).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return n;
    }

    /// <summary>Eski kayıtlarda servis sınıflandırmasını parça parça doldurur. Kalan iş varsa true.</summary>
    public async Task<bool> BackfillServiceStepAsync(int batch, Func<string?, string?, (string Cat, string Name)?> classify, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var v = await Database.ScalarAsync(conn, "SELECT value FROM maintenance WHERE key = 'backfill_svc_upto';", ct).ConfigureAwait(false);
        if (v is null or DBNull) return false;
        var upto = Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture);
        if (upto <= 0)
        {
            await Database.ExecAsync(conn, "DELETE FROM maintenance WHERE key = 'backfill_svc_upto';", ct).ConfigureAwait(false);
            return false;
        }
        var from = Math.Max(0, upto - batch);
        var updates = new List<(long Id, string Cat, string Name)>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = "SELECT id, hostname, app FROM logs WHERE id > @f AND id <= @u AND svccat IS NULL AND (hostname IS NOT NULL OR app IS NOT NULL);";
            Database.AddParam(cmd, "@f", from);
            Database.AddParam(cmd, "@u", upto);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var c = classify(r.IsDBNull(1) ? null : r.GetString(1), r.IsDBNull(2) ? null : r.GetString(2));
                if (c is { } x) updates.Add((r.GetInt64(0), x.Cat, x.Name));
            }
        }
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        foreach (var (id, cat, name) in updates)
            await Database.ExecAsync(conn, "UPDATE logs SET svccat = @c, svc = @n WHERE id = @id;", ct, tx, ("@c", cat), ("@n", name), ("@id", id)).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE maintenance SET value = @v WHERE key = 'backfill_svc_upto';", ct, tx,
            ("@v", from.ToString(System.Globalization.CultureInfo.InvariantCulture))).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return from > 0;
    }
}

// =====================================================================================
// Rapor arşivi ve otomasyon çalışma geçmişi
// =====================================================================================

public sealed record ReportFile(long Id, DateTimeOffset Ts, string Name, string Template, string Format, string Path, long Size, string? ScheduleId, string? CreatedBy);
public sealed record PlaybookRun(long Id, DateTimeOffset Ts, string PlaybookId, string PlaybookName, long? AlertId, string Result);

public sealed class ReportFileStore
{
    private readonly Database _db;
    public ReportFileStore(Database db) => _db = db;

    public async Task<long> AddAsync(string name, string template, string format, string path, long size, string? scheduleId, string? createdBy, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            INSERT INTO report_files (ts, name, template, format, path, size, schedule_id, created_by) VALUES (@t, @n, @tp, @f, @p, @s, @sc, @c);
            """, ct, null, ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@n", name), ("@tp", template), ("@f", format), ("@p", path),
            ("@s", size), ("@sc", scheduleId), ("@c", createdBy)).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
    }

    public async Task<List<ReportFile>> ListAsync(int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, name, template, format, path, size, schedule_id, created_by FROM report_files ORDER BY id DESC LIMIT @l;";
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 1000));
        return await ReadAsync(cmd, ct).ConfigureAwait(false);
    }

    public async Task<ReportFile?> GetAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, name, template, format, path, size, schedule_id, created_by FROM report_files WHERE id = @id;";
        Database.AddParam(cmd, "@id", id);
        var l = await ReadAsync(cmd, ct).ConfigureAwait(false);
        return l.Count == 0 ? null : l[0];
    }

    public async Task DeleteAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM report_files WHERE id = @id;", ct, null, ("@id", id)).ConfigureAwait(false);
    }

    public async Task<List<ReportFile>> OlderThanAsync(DateTimeOffset before, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, name, template, format, path, size, schedule_id, created_by FROM report_files WHERE ts < @t;";
        Database.AddParam(cmd, "@t", before.ToUnixTimeMilliseconds());
        return await ReadAsync(cmd, ct).ConfigureAwait(false);
    }

    private static async Task<List<ReportFile>> ReadAsync(DbCommand cmd, CancellationToken ct)
    {
        var list = new List<ReportFile>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new ReportFile(r.GetInt64(0), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), r.GetString(2), r.GetString(3), r.GetString(4),
                r.GetString(5), r.GetInt64(6), r.IsDBNull(7) ? null : r.GetString(7), r.IsDBNull(8) ? null : r.GetString(8)));
        return list;
    }
}

public sealed class PlaybookRunStore
{
    private readonly Database _db;
    public PlaybookRunStore(Database db) => _db = db;

    public async Task AddAsync(string playbookId, string name, long? alertId, string result, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "INSERT INTO playbook_runs (ts, playbook_id, playbook_name, alert_id, result) VALUES (@t, @p, @n, @a, @r);", ct, null,
            ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@p", playbookId), ("@n", name), ("@a", alertId), ("@r", result)).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM playbook_runs WHERE ts < @t;", ct, null, ("@t", DateTimeOffset.UtcNow.AddDays(-90).ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    public async Task<List<PlaybookRun>> ListAsync(int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, ts, playbook_id, playbook_name, alert_id, result FROM playbook_runs ORDER BY id DESC LIMIT @l;";
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 1000));
        var list = new List<PlaybookRun>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new PlaybookRun(r.GetInt64(0), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), r.GetString(2), r.GetString(3),
                r.IsDBNull(4) ? null : r.GetInt64(4), r.GetString(5)));
        return list;
    }
}
