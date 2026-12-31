using System.Data.Common;

namespace XenonAnalyzer.Data;

public sealed record ConfigAuditRow(long Id, string Device, DateTimeOffset Ts, string? By, string? FileName, string Sha256, string Result);
public sealed record ConfigAccept(string Device, string Key, string Note, string? By, DateTimeOffset Ts);

/// <summary>Yapılandırma denetimi sonuçları ve kabul edilen riskler. Ham yedek hiçbir zaman yazılmaz.</summary>
public sealed class ConfigAuditStore
{
    /// <summary>Cihaz başına saklanan en fazla denetim.</summary>
    public const int KeepPerDevice = 30;
    private const string Cols = "id, device, ts, by_user, file_name, sha256, result";
    private readonly Database _db;
    public ConfigAuditStore(Database db) => _db = db;

    private static ConfigAuditRow Read(DbDataReader r) => new(r.GetInt64(0), r.GetString(1), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(2)),
        r.IsDBNull(3) ? null : r.GetString(3), r.IsDBNull(4) ? null : r.GetString(4), r.GetString(5), r.GetString(6));

    public async Task<long> AddAsync(string device, DateTimeOffset ts, string? by, string? fileName, string sha256, string result, string snapshot, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        var id = Convert.ToInt64(await Database.ScalarAsync(conn,
            "INSERT INTO config_audits (device, ts, by_user, file_name, sha256, result, snapshot) VALUES (@d,@t,@b,@f,@h,@r,@s); SELECT last_insert_rowid();", ct, tx,
            ("@d", device), ("@t", ts.ToUnixTimeMilliseconds()), ("@b", by), ("@f", fileName), ("@h", sha256), ("@r", result), ("@s", snapshot)).ConfigureAwait(false));
        await Database.ExecAsync(conn, "DELETE FROM config_audits WHERE device = @d AND id NOT IN (SELECT id FROM config_audits WHERE device = @d ORDER BY ts DESC, id DESC LIMIT @n);", ct, tx,
            ("@d", device), ("@n", KeepPerDevice)).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return id;
    }

    public async Task<List<ConfigAuditRow>> ListAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {Cols} FROM config_audits ORDER BY ts DESC, id DESC LIMIT 500;";
        var list = new List<ConfigAuditRow>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(Read(r));
        return list;
    }

    public async Task<ConfigAuditRow?> GetAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {Cols} FROM config_audits WHERE id = @i;";
        Database.AddParam(cmd, "@i", id);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        return await r.ReadAsync(ct).ConfigureAwait(false) ? Read(r) : null;
    }

    public async Task<string?> SnapshotAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return await Database.ScalarAsync(conn, "SELECT snapshot FROM config_audits WHERE id = @i;", ct, null, ("@i", id)).ConfigureAwait(false) as string;
    }

    public async Task<bool> DeleteAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return await Database.ExecAsync(conn, "DELETE FROM config_audits WHERE id = @i;", ct, null, ("@i", id)).ConfigureAwait(false) > 0;
    }

    public async Task<List<ConfigAccept>> AcceptsAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT device, key, note, by_user, ts FROM config_accepts;";
        var list = new List<ConfigAccept>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new(r.GetString(0), r.GetString(1), r.GetString(2), r.IsDBNull(3) ? null : r.GetString(3), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(4))));
        return list;
    }

    public async Task AcceptAsync(string device, string key, string note, string? by, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(note)) throw new ArgumentException("Kabul gerekçesi yazın.");
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "INSERT INTO config_accepts (device, key, note, by_user, ts) VALUES (@d,@k,@n,@b,@t) ON CONFLICT(device, key) DO UPDATE SET note = @n, by_user = @b, ts = @t;", ct, null,
            ("@d", device), ("@k", key), ("@n", note.Trim()[..Math.Min(500, note.Trim().Length)]), ("@b", by), ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    public async Task UnacceptAsync(string device, string key, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM config_accepts WHERE device = @d AND key = @k;", ct, null, ("@d", device), ("@k", key)).ConfigureAwait(false);
    }
}
