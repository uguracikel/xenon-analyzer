using System.Data.Common;

namespace XenonAnalyzer.Data;

public sealed record MetricPoint(long Ts, double Value);

/// <summary>FortiGate izleme metrikleri (zaman serisi) ve son anlık görüntüler.</summary>
public sealed class MetricStore
{
    private readonly Database _db;

    public MetricStore(Database db) => _db = db;

    public async Task WriteAsync(long deviceId, DateTimeOffset ts, IReadOnlyDictionary<string, double> values, CancellationToken ct)
    {
        if (values.Count == 0) return;
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.Transaction = tx;
        cmd.CommandText = "INSERT INTO metrics (device_id, ts, key, value) VALUES (@d, @t, @k, @v);";
        Database.AddParam(cmd, "@d", deviceId);
        Database.AddParam(cmd, "@t", ts.ToUnixTimeMilliseconds());
        var pk = Database.AddParam(cmd, "@k", null);
        var pv = Database.AddParam(cmd, "@v", null);
        foreach (var (k, v) in values)
        {
            if (double.IsNaN(v) || double.IsInfinity(v)) continue;
            pk.Value = k;
            pv.Value = v;
            await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
        }
        await tx.CommitAsync(ct).ConfigureAwait(false);
    }

    public async Task SaveSnapshotAsync(long deviceId, string kind, DateTimeOffset ts, string json, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn,
            "INSERT INTO snapshots (device_id, kind, ts, json) VALUES (@d, @k, @t, @j) ON CONFLICT(device_id, kind) DO UPDATE SET ts = excluded.ts, json = excluded.json;",
            ct, null, ("@d", deviceId), ("@k", kind), ("@t", ts.ToUnixTimeMilliseconds()), ("@j", json)).ConfigureAwait(false);
    }

    public async Task<Dictionary<string, (DateTimeOffset Ts, string Json)>> GetSnapshotsAsync(long deviceId, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT kind, ts, json FROM snapshots WHERE device_id = @d;";
        Database.AddParam(cmd, "@d", deviceId);
        var result = new Dictionary<string, (DateTimeOffset, string)>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            result[r.GetString(0)] = (DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), r.GetString(2));
        }
        return result;
    }

    /// <summary>
    /// Zaman serisini, aralık uzunluğuna göre ortalaması alınmış kovalar halinde döndürür
    /// (ör. 30 günlük grafikte 2 saatlik ortalamalar).
    /// </summary>
    public async Task<Dictionary<string, List<MetricPoint>>> QueryAsync(long deviceId, IEnumerable<string> keys, DateTimeOffset from, DateTimeOffset to, int maxPoints, CancellationToken ct)
    {
        var keyList = keys.Distinct().Take(50).ToList();
        var result = keyList.ToDictionary(k => k, _ => new List<MetricPoint>());
        if (keyList.Count == 0) return result;

        var f = from.ToUnixTimeMilliseconds();
        var t = to.ToUnixTimeMilliseconds();
        var bucket = Math.Max(60_000L, (t - f) / Math.Clamp(maxPoints, 10, 2000));
        bucket = (bucket + 59_999) / 60_000 * 60_000; // dakikaya yuvarla

        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var names = new List<string>();
        for (var i = 0; i < keyList.Count; i++)
        {
            names.Add("@k" + i);
            Database.AddParam(cmd, "@k" + i, keyList[i]);
        }
        cmd.CommandText = $"""
            SELECT key, (ts / @b) * @b AS bucket, AVG(value)
            FROM metrics
            WHERE device_id = @d AND key IN ({string.Join(",", names)}) AND ts >= @f AND ts < @t
            GROUP BY key, bucket ORDER BY bucket;
            """;
        Database.AddParam(cmd, "@b", bucket);
        Database.AddParam(cmd, "@d", deviceId);
        Database.AddParam(cmd, "@f", f);
        Database.AddParam(cmd, "@t", t);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            result[r.GetString(0)].Add(new MetricPoint(r.GetInt64(1), r.GetDouble(2)));
        }
        return result;
    }

    /// <summary>Bir anahtarın aralıktaki ortalama, en düşük ve en yüksek değeri (dönem karşılaştırması için).</summary>
    public async Task<(double? Avg, double? Min, double? Max, long Count)> StatsAsync(long deviceId, string key, DateTimeOffset from, DateTimeOffset to, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT AVG(value), MIN(value), MAX(value), COUNT(*) FROM metrics WHERE device_id = @d AND key = @k AND ts >= @f AND ts < @t;";
        Database.AddParam(cmd, "@d", deviceId);
        Database.AddParam(cmd, "@k", key);
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await r.ReadAsync(ct).ConfigureAwait(false)) return (null, null, null, 0);
        double? D(int i) => r.IsDBNull(i) ? null : Convert.ToDouble(r.GetValue(i));
        return (D(0), D(1), D(2), Convert.ToInt64(r.GetValue(3)));
    }

    public async Task<IReadOnlyList<string>> KeysAsync(long deviceId, string prefix, DateTimeOffset since, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT DISTINCT key FROM metrics WHERE device_id = @d AND ts >= @s AND key LIKE @p ESCAPE '\\';";
        Database.AddParam(cmd, "@d", deviceId);
        Database.AddParam(cmd, "@s", since.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@p", prefix.Replace("\\", "\\\\").Replace("%", "\\%").Replace("_", "\\_") + "%");
        var list = new List<string>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(r.GetString(0));
        return list;
    }

    public async Task<long> PurgeAsync(DateTimeOffset before, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        long total = 0;
        while (true)
        {
            var n = await Database.ExecAsync(conn,
                "DELETE FROM metrics WHERE rowid IN (SELECT rowid FROM metrics WHERE ts < @t LIMIT 20000);", ct, null,
                ("@t", before.ToUnixTimeMilliseconds())).ConfigureAwait(false);
            total += n;
            if (n < 20000) break;
        }
        return total;
    }
}
