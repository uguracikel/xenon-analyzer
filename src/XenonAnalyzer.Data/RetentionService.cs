using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Data;

public sealed class RetentionOptions
{
    /// <summary>Trafik logları (forward/local) için saklama süresi (gün).</summary>
    public int TrafficDays { get; set; } = 30;

    /// <summary>Güvenlik olayları (IPS, virüs, web filtre, uygulama, DNS) için saklama süresi (gün).</summary>
    public int SecurityDays { get; set; } = 365;

    /// <summary>Sistem / VPN / kullanıcı olayları için saklama süresi (gün).</summary>
    public int EventDays { get; set; } = 180;

    /// <summary>Ayrıştırma hataları için saklama süresi (gün).</summary>
    public int ParseErrorDays { get; set; } = 14;

    /// <summary>Tek seferde silinecek en fazla kayıt (veritabanını uzun süre kilitlememek için).</summary>
    public int DeleteChunk { get; set; } = 20_000;
}

/// <summary>Süresi dolan logları parça parça siler ve boşalan alanı geri kazanır.</summary>
public sealed class RetentionService
{
    private readonly Database _db;
    private readonly RetentionOptions _options;

    public RetentionService(Database db, RetentionOptions options)
    {
        _db = db;
        _options = options;
    }

    private static readonly LogCategory[] Traffic = [LogCategory.TrafficForward, LogCategory.TrafficLocal, LogCategory.TrafficOther, LogCategory.Unknown];
    private static readonly LogCategory[] Security = [LogCategory.Ips, LogCategory.Virus, LogCategory.WebFilter, LogCategory.AppControl, LogCategory.DnsFilter, LogCategory.Ssl, LogCategory.UtmOther];
    private static readonly LogCategory[] Events = [LogCategory.EventSystem, LogCategory.EventVpn, LogCategory.EventUser, LogCategory.EventOther];

    /// <summary>
    /// v5 öncesi kayıtlarda bilgisayar adını ve pasif kullanıcı adını JSON'dan kolonlara taşır.
    /// Her çağrı en fazla <paramref name="batch"/> satırlık bir id aralığını işler (yazıcıyı uzun süre bekletmez).
    /// </summary>
    /// <returns>Kalan iş varsa true.</returns>
    public async Task<bool> BackfillSrcNameStepAsync(int batch, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var get = conn.CreateCommand();
        get.CommandText = "SELECT value FROM maintenance WHERE key = 'backfill_srcname_upto';";
        var v = await get.ExecuteScalarAsync(ct).ConfigureAwait(false);
        if (v is null || v is DBNull) return false;
        var upto = Convert.ToInt64(v, System.Globalization.CultureInfo.InvariantCulture);
        if (upto <= 0)
        {
            await Database.ExecAsync(conn, "DELETE FROM maintenance WHERE key = 'backfill_srcname_upto';", ct).ConfigureAwait(false);
            return false;
        }
        var from = Math.Max(0, upto - batch);
        await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            UPDATE logs SET
                srcname = COALESCE(srcname, json_extract(fields, '$.srcname')),
                usr = COALESCE(usr, json_extract(fields, '$.unauthuser'))
            WHERE id > @from AND id <= @upto
              AND (fields LIKE '%"srcname"%' OR fields LIKE '%"unauthuser"%');
            """, ct, tx, ("@from", from), ("@upto", upto)).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE maintenance SET value = @v WHERE key = 'backfill_srcname_upto';", ct, tx, ("@v", from.ToString(System.Globalization.CultureInfo.InvariantCulture))).ConfigureAwait(false);
        await tx.CommitAsync(ct).ConfigureAwait(false);
        return from > 0;
    }

    /// <returns>Silinen toplam kayıt sayısı.</returns>
    public async Task<long> RunAsync(DateTimeOffset now, CancellationToken ct)
    {
        long deleted = 0;
        deleted += await PurgeAsync(Traffic, now.AddDays(-_options.TrafficDays), ct).ConfigureAwait(false);
        deleted += await PurgeAsync(Security, now.AddDays(-_options.SecurityDays), ct).ConfigureAwait(false);
        deleted += await PurgeAsync(Events, now.AddDays(-_options.EventDays), ct).ConfigureAwait(false);

        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM parse_errors WHERE received < @c;", ct, null,
            ("@c", now.AddDays(-_options.ParseErrorDays).ToUnixTimeMilliseconds())).ConfigureAwait(false);

        if (deleted > 0)
        {
            // auto_vacuum=INCREMENTAL: boş sayfaları dosyadan geri ver
            await Database.ExecAsync(conn, "PRAGMA incremental_vacuum(5000);", ct).ConfigureAwait(false);
            await Database.ExecAsync(conn, "PRAGMA wal_checkpoint(TRUNCATE);", ct).ConfigureAwait(false);
        }
        return deleted;
    }

    private async Task<long> PurgeAsync(LogCategory[] categories, DateTimeOffset cutoff, CancellationToken ct)
    {
        var cats = string.Join(",", categories.Select(c => (int)c));
        var cutoffMs = cutoff.ToUnixTimeMilliseconds();
        long total = 0;

        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        while (!ct.IsCancellationRequested)
        {
            var n = await Database.ExecAsync(conn,
                $"DELETE FROM logs WHERE id IN (SELECT id FROM logs WHERE category IN ({cats}) AND ts < @c LIMIT @n);",
                ct, null, ("@c", cutoffMs), ("@n", _options.DeleteChunk)).ConfigureAwait(false);
            total += n;
            if (n < _options.DeleteChunk) break;
            await Task.Delay(50, ct).ConfigureAwait(false); // yazara nefes aldır
        }
        return total;
    }
}
