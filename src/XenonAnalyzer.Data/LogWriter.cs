using System.Data.Common;
using System.Text;
using System.Text.Json;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;

namespace XenonAnalyzer.Data;

/// <summary>
/// Logları toplu olarak veritabanına yazar. <see cref="LogPipeline"/> tek okuyucu olduğundan
/// yazma işlemleri tek bir bağlantı üzerinden sırayla yapılır.
/// </summary>
public sealed class LogWriter : ILogSink, IParseErrorSink, IAsyncDisposable
{
    private readonly Database _db;
    private readonly SemaphoreSlim _lock = new(1, 1);
    private DbConnection? _conn;

    private static readonly string InsertSql = BuildInsertSql();

    public LogWriter(Database db) => _db = db;

    public async Task WriteBatchAsync(IReadOnlyList<LogEntry> entries, CancellationToken ct)
    {
        if (entries.Count == 0) return;

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var conn = await GetConnectionAsync(ct).ConfigureAwait(false);
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = InsertSql;
            cmd.Transaction = tx;

            var p = new DbParameter[Schema.LogColumns.Length];
            for (var i = 0; i < p.Length; i++)
            {
                p[i] = Database.AddParam(cmd, "@p" + i, null);
            }
            cmd.Prepare();

            foreach (var e in entries)
            {
                var values = ToRow(e);
                for (var i = 0; i < values.Length; i++)
                {
                    p[i].Value = values[i] ?? DBNull.Value;
                }
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }

            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            // Bağlantı bozulmuş olabilir; bir sonraki denemede yeniden açılsın
            await ResetConnectionAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            _lock.Release();
        }
    }

    public async Task WriteParseErrorsAsync(IReadOnlyList<(SyslogMessage Message, string Error)> errors, CancellationToken ct)
    {
        if (errors.Count == 0) return;

        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var conn = await GetConnectionAsync(ct).ConfigureAwait(false);
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = "INSERT INTO parse_errors (received, source, error, text) VALUES (@r, @s, @e, @t);";
            cmd.Transaction = tx;
            var pr = Database.AddParam(cmd, "@r", null);
            var ps = Database.AddParam(cmd, "@s", null);
            var pe = Database.AddParam(cmd, "@e", null);
            var pt = Database.AddParam(cmd, "@t", null);

            foreach (var (msg, error) in errors)
            {
                pr.Value = msg.ReceivedAt.ToUnixTimeMilliseconds();
                ps.Value = msg.Source.ToString();
                pe.Value = error;
                pt.Value = msg.Text.Length > 4000 ? msg.Text[..4000] : msg.Text;
                await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
            }
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
        catch
        {
            await ResetConnectionAsync().ConfigureAwait(false);
            throw;
        }
        finally
        {
            _lock.Release();
        }
    }

    internal static object?[] ToRow(LogEntry e) =>
    [
        e.Timestamp.ToUnixTimeMilliseconds(),
        e.ReceivedAt.ToUnixTimeMilliseconds(),
        e.SourceDevice,
        (int)e.Category,
        (int)SecurityEventClassifier.Classify(e),
        e.DevId, e.DevName, e.Vd, e.LogId, e.Type, e.Subtype, e.EventType, e.Level, e.Action,
        e.SrcIp, e.SrcPort, e.SrcIntf, e.SrcCountry, e.DstIp, e.DstPort, e.DstIntf, e.DstCountry,
        e.PolicyId, e.Service, e.Proto, e.App, e.AppCat, e.User, e.Group, e.SentByte, e.RcvdByte, e.Duration,
        e.Attack, e.AttackId, e.Severity, e.Virus, e.Url, e.Hostname, e.CatDesc, e.Msg, e.LogDesc,
        e.RemIp, e.TunnelType, e.TunnelId, e.Status, e.Reason,
        SerializeExtraFields(e),
        e.SrcName,
        e.Svc,
        e.SvcCat,
        e.Ioc,
    ];

    /// <summary>
    /// Kolonlarda birebir saklanan alanları JSON'a tekrar yazmaz (veritabanını ~%40 küçültür).
    /// Hangi anahtarların çıkarıldığı "_x" anahtarında tutulur; okurken <see cref="LogQuery"/>
    /// bunları kolonlardan geri ekler, böylece orijinal alanlar eksiksiz elde edilir.
    /// </summary>
    internal static string SerializeExtraFields(LogEntry e)
    {
        var row = new Dictionary<string, string>(e.Fields.Count, StringComparer.OrdinalIgnoreCase);
        var excluded = new List<string>();
        var colValues = ColumnValuesByFieldKey(e);

        foreach (var (key, value) in e.Fields)
        {
            if (colValues.TryGetValue(key, out var colValue) && colValue == value)
            {
                excluded.Add(key);
                continue;
            }
            row[key] = value;
        }
        if (excluded.Count > 0) row[ExcludedKeysField] = string.Join(',', excluded);
        return JsonSerializer.Serialize(row);
    }

    internal const string ExcludedKeysField = "_x";

    private static Dictionary<string, string?> ColumnValuesByFieldKey(LogEntry e)
    {
        static string? N(long? v) => v?.ToString(System.Globalization.CultureInfo.InvariantCulture);
        return new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase)
        {
            ["devid"] = e.DevId, ["devname"] = e.DevName, ["vd"] = e.Vd, ["logid"] = e.LogId, ["type"] = e.Type,
            ["subtype"] = e.Subtype, ["eventtype"] = e.EventType, ["level"] = e.Level, ["action"] = e.Action,
            ["srcip"] = e.SrcIp, ["srcport"] = N(e.SrcPort), ["srcintf"] = e.SrcIntf, ["srccountry"] = e.SrcCountry,
            ["dstip"] = e.DstIp, ["dstport"] = N(e.DstPort), ["dstintf"] = e.DstIntf, ["dstcountry"] = e.DstCountry,
            ["policyid"] = N(e.PolicyId), ["service"] = e.Service, ["proto"] = N(e.Proto), ["app"] = e.App, ["appcat"] = e.AppCat,
            ["user"] = e.User, ["group"] = e.Group, ["sentbyte"] = N(e.SentByte), ["rcvdbyte"] = N(e.RcvdByte), ["duration"] = N(e.Duration),
            ["attack"] = e.Attack, ["attackid"] = N(e.AttackId), ["severity"] = e.Severity, ["virus"] = e.Virus, ["url"] = e.Url,
            ["hostname"] = e.Hostname, ["catdesc"] = e.CatDesc, ["msg"] = e.Msg, ["logdesc"] = e.LogDesc, ["remip"] = e.RemIp,
            ["tunneltype"] = e.TunnelType, ["tunnelid"] = e.TunnelId, ["status"] = e.Status, ["reason"] = e.Reason,
        };
    }

    private static string BuildInsertSql()
    {
        var sb = new StringBuilder("INSERT INTO logs (");
        sb.AppendJoin(", ", Schema.LogColumns);
        sb.Append(") VALUES (");
        sb.AppendJoin(", ", Enumerable.Range(0, Schema.LogColumns.Length).Select(i => "@p" + i));
        sb.Append(");");
        return sb.ToString();
    }

    private async Task<DbConnection> GetConnectionAsync(CancellationToken ct)
        => _conn ??= await _db.OpenAsync(ct).ConfigureAwait(false);

    private async Task ResetConnectionAsync()
    {
        if (_conn is not null)
        {
            try { await _conn.DisposeAsync().ConfigureAwait(false); } catch { }
            _conn = null;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await ResetConnectionAsync().ConfigureAwait(false);
        _lock.Dispose();
    }
}
