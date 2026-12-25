using System.Text.Json;
using System.Text.Json.Serialization;
using XenonAnalyzer.Core.Alerts;

namespace XenonAnalyzer.Data;

/// <summary>Alarm kayıtları, alarm kuralları ve genel ayarlar (settings tablosu).</summary>
public sealed class AlertStore
{
    private const string RulesKey = "alert.rules";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter() },
    };

    private readonly Database _db;

    public AlertStore(Database db) => _db = db;

    public async Task<long> InsertAsync(Alert a, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            INSERT INTO alerts (ts, rule_id, rule_name, level, key, count, first_seen, last_seen, country, message)
            VALUES (@ts, @rid, @rn, @lv, @k, @c, @fs, @ls, @co, @m);
            """, ct, null,
            ("@ts", a.Ts.ToUnixTimeMilliseconds()), ("@rid", a.RuleId), ("@rn", a.RuleName), ("@lv", (int)a.Level),
            ("@k", a.Key), ("@c", a.Count), ("@fs", a.FirstSeen.ToUnixTimeMilliseconds()), ("@ls", a.LastSeen.ToUnixTimeMilliseconds()),
            ("@co", a.Country), ("@m", a.Message)).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
    }

    public async Task SetNotifyResultAsync(long id, string result, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE alerts SET notify_result = @r WHERE id = @id;", ct, null, ("@r", result), ("@id", id)).ConfigureAwait(false);
    }

    public async Task<int> AcknowledgeAsync(long? id, string user, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        return id is null
            ? await Database.ExecAsync(conn, "UPDATE alerts SET acknowledged = 1, ack_by = @u, ack_ts = @t WHERE acknowledged = 0;", ct, null, ("@u", user), ("@t", now)).ConfigureAwait(false)
            : await Database.ExecAsync(conn, "UPDATE alerts SET acknowledged = 1, ack_by = @u, ack_ts = @t WHERE id = @id;", ct, null, ("@u", user), ("@t", now), ("@id", id)).ConfigureAwait(false);
    }

    public sealed record AlertRow(long Id, DateTimeOffset Ts, string RuleId, string RuleName, AlertLevel Level, string? Key, int Count,
        DateTimeOffset? FirstSeen, DateTimeOffset? LastSeen, string? Country, string Message, bool Acknowledged, string? AckBy, string? NotifyResult);

    public async Task<(IReadOnlyList<AlertRow> Rows, long Unacknowledged)> ListAsync(int limit, bool onlyOpen, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var open = Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0;", ct).ConfigureAwait(false));

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"""
            SELECT id, ts, rule_id, rule_name, level, key, count, first_seen, last_seen, country, message, acknowledged, ack_by, notify_result
            FROM alerts {(onlyOpen ? "WHERE acknowledged = 0" : "")} ORDER BY id DESC LIMIT @l;
            """;
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 1000));
        var list = new List<AlertRow>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            DateTimeOffset? T(int i) => r.IsDBNull(i) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(i));
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            list.Add(new AlertRow(r.GetInt64(0), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), r.GetString(2), r.GetString(3),
                (AlertLevel)r.GetInt32(4), S(5), r.GetInt32(6), T(7), T(8), S(9), r.GetString(10), r.GetInt64(11) != 0, S(12), S(13)));
        }
        return (list, open);
    }

    public async Task PurgeAsync(DateTimeOffset before, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM alerts WHERE ts < @t;", ct, null, ("@t", before.ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------ kurallar

    /// <summary>
    /// Kayıtlı kuralları döndürür. Hiç kayıt yoksa varsayılan kurallar. Yeni sürümle gelen
    /// yerleşik kurallar mevcut listede yoksa eklenir.
    /// </summary>
    public async Task<List<AlertRule>> GetRulesAsync(CancellationToken ct)
    {
        var json = await GetSettingAsync(RulesKey, ct).ConfigureAwait(false);
        var defaults = AlertEngine.DefaultRules();
        if (string.IsNullOrWhiteSpace(json)) return defaults;

        List<AlertRule> rules;
        try
        {
            rules = JsonSerializer.Deserialize<List<AlertRule>>(json, Json) ?? defaults;
        }
        catch (JsonException)
        {
            return defaults;
        }

        foreach (var d in defaults.Where(d => rules.All(r => r.Id != d.Id))) rules.Add(d);
        return rules;
    }

    public Task SaveRulesAsync(IEnumerable<AlertRule> rules, CancellationToken ct)
        => SetSettingAsync(RulesKey, JsonSerializer.Serialize(rules, Json), ct);

    // ------------------------------------------------------------------ ayarlar

    public async Task<string?> GetSettingAsync(string key, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return (string?)await Database.ScalarAsync(conn, "SELECT value FROM settings WHERE key = @k;", ct, null, ("@k", key)).ConfigureAwait(false);
    }

    public async Task SetSettingAsync(string key, string? value, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn,
            "INSERT INTO settings (key, value) VALUES (@k, @v) ON CONFLICT(key) DO UPDATE SET value = excluded.value;", ct, null,
            ("@k", key), ("@v", value)).ConfigureAwait(false);
    }
}
