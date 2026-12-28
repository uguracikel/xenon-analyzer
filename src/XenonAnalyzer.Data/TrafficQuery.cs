using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Data;

public sealed record TrafficTop(string Key, long Sent, long Received, long Sessions, string? Extra = null)
{
    public long Total => Sent + Received;
}

public sealed record TrafficBucket(long Ts, long Sent, long Received, long Sessions);

public sealed record TrafficSummary(
    long Sessions,
    long Sent,
    long Received,
    IReadOnlyList<TrafficBucket> Timeline,
    IReadOnlyList<TrafficTop> TopSources,
    IReadOnlyList<TrafficTop> TopDestinations,
    IReadOnlyList<TrafficTop> TopPorts,
    IReadOnlyList<TrafficTop> TopProtocols,
    IReadOnlyList<TrafficTop> TopApps,
    IReadOnlyList<TrafficTop> TopInterfaces,
    IReadOnlyList<TrafficTop> TopUsers);

/// <summary>
/// Trafik analizi: yalnızca FortiGate'in gönderdiği "traffic/forward" syslog kayıtlarındaki
/// sentbyte/rcvdbyte değerlerinden hesaplanır (oturum kapanışında raporlanan değerler).
/// "Gönderilen": kaynağın gönderdiği bayt (iç ağdan dışarı = upload).
/// </summary>
public sealed class TrafficQuery
{
    private readonly Database _db;

    public TrafficQuery(Database db) => _db = db;

    public async Task<TrafficSummary> GetAsync(DateTimeOffset from, DateTimeOffset to, string? device, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var f = from.ToUnixTimeMilliseconds();
        var t = to.ToUnixTimeMilliseconds();
        var cat = (int)LogCategory.TrafficForward;
        var devs = (device ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().Take(50).ToArray();
        var devList = string.Join(",", devs.Select((_, i) => "@dev" + i));
        var devFilter = devs.Length == 0 ? "" : $" AND (device IN ({devList}) OR devname IN ({devList}))";
        var where = $"category = {cat} AND ts >= @f AND ts < @t{devFilter}";

        async Task<List<TrafficTop>> Top(string keyExpr, string? extraExpr = null, int limit = 15)
        {
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = $"""
                SELECT {keyExpr} AS k, COALESCE(SUM(sentbyte),0), COALESCE(SUM(rcvdbyte),0), COUNT(*), {extraExpr ?? "NULL"}
                FROM logs WHERE {where} AND {keyExpr} IS NOT NULL
                GROUP BY k ORDER BY COALESCE(SUM(sentbyte),0) + COALESCE(SUM(rcvdbyte),0) DESC LIMIT {limit};
                """;
            Params(cmd);
            var list = new List<TrafficTop>();
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                list.Add(new TrafficTop(Convert.ToString(r.GetValue(0))!, Convert.ToInt64(r.GetValue(1)), Convert.ToInt64(r.GetValue(2)),
                    Convert.ToInt64(r.GetValue(3)), r.IsDBNull(4) ? null : Convert.ToString(r.GetValue(4))));
            }
            return list;
        }

        void Params(System.Data.Common.DbCommand cmd)
        {
            Database.AddParam(cmd, "@f", f);
            Database.AddParam(cmd, "@t", t);
            for (var i = 0; i < devs.Length; i++) Database.AddParam(cmd, "@dev" + i, devs[i]);
        }

        long sessions, sent, rcvd;
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT COUNT(*), COALESCE(SUM(sentbyte),0), COALESCE(SUM(rcvdbyte),0) FROM logs WHERE {where};";
            Params(cmd);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            await r.ReadAsync(ct).ConfigureAwait(false);
            sessions = Convert.ToInt64(r.GetValue(0));
            sent = Convert.ToInt64(r.GetValue(1));
            rcvd = Convert.ToInt64(r.GetValue(2));
        }

        var range = to - from;
        long bucket = range.TotalHours <= 26 ? 3_600_000L : range.TotalDays <= 8 ? 3 * 3_600_000L : 24 * 3_600_000L;
        var found = new Dictionary<long, TrafficBucket>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT (ts / {bucket}) * {bucket} AS b, COALESCE(SUM(sentbyte),0), COALESCE(SUM(rcvdbyte),0), COUNT(*) FROM logs WHERE {where} GROUP BY b ORDER BY b;";
            Params(cmd);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                var b = r.GetInt64(0);
                found[b] = new TrafficBucket(b, Convert.ToInt64(r.GetValue(1)), Convert.ToInt64(r.GetValue(2)), Convert.ToInt64(r.GetValue(3)));
            }
        }
        var timeline = new List<TrafficBucket>();
        for (var b = f / bucket * bucket; b < t; b += bucket) timeline.Add(found.GetValueOrDefault(b) ?? new TrafficBucket(b, 0, 0, 0));

        return new TrafficSummary(
            sessions, sent, rcvd, timeline,
            await Top("srcip", "COALESCE(MAX(usr), MAX(srcname))").ConfigureAwait(false),
            await Top("COALESCE(hostname, dstip)", "MAX(dstcountry)").ConfigureAwait(false),
            await Top("CAST(dstport AS TEXT)", "MAX(service)").ConfigureAwait(false),
            await Top("CASE proto WHEN 6 THEN 'TCP' WHEN 17 THEN 'UDP' WHEN 1 THEN 'ICMP' ELSE 'IP/' || proto END").ConfigureAwait(false),
            await Top("app", "MAX(appcat)").ConfigureAwait(false),
            await Top("srcintf || ' → ' || dstintf").ConfigureAwait(false),
            // Kimlik doğrulama yoksa kullanıcı yerine bilgisayar adı; "extra" sütunu hangisi olduğunu söyler
            await Top("COALESCE(NULLIF(usr, ''), srcname)", "CASE WHEN MAX(usr) IS NOT NULL THEN 'Kullanıcı' ELSE 'Bilgisayar' END").ConfigureAwait(false));
    }
}
