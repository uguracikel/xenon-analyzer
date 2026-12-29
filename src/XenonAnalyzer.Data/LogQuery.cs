using System.Data.Common;
using System.Text;
using System.Text.Json;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;

namespace XenonAnalyzer.Data;

public sealed record TimeBucket(long Ts, long Count);
public sealed record TopItem(string Key, long Count, string? Extra = null);

public sealed record DashboardSummary(
    long TotalLogs,
    long IpsAttacks,
    long Viruses,
    long AdminLoginFailed,
    long VpnLoginFailed,
    long LocalDenied,
    long WebBlocked,
    long ConfigChanged,
    IReadOnlyList<TimeBucket> Timeline,
    IReadOnlyList<TimeBucket> AttackTimeline,
    IReadOnlyList<TopItem> TopAttackers,
    IReadOnlyList<TopItem> TopCountries,
    IReadOnlyList<TopItem> TopAttacks,
    IReadOnlyList<TopItem> TopScannedPorts);

public sealed class LogRow
{
    public long Id { get; init; }
    public DateTimeOffset Ts { get; init; }
    public string? Device { get; init; }
    public LogCategory Category { get; init; }
    public SecurityEventKind EventKind { get; init; }
    public EventImportance Importance => SecurityEventClassifier.Importance(EventKind, Severity, Level);
    public string? DevName { get; init; }
    public string? Type { get; init; }
    public string? Subtype { get; init; }
    public string? Level { get; init; }
    public string? Action { get; init; }
    public string? SrcIp { get; init; }
    public int? SrcPort { get; init; }
    public string? SrcCountry { get; init; }
    public string? DstIp { get; init; }
    public int? DstPort { get; init; }
    public string? User { get; init; }
    public string? SrcName { get; init; }
    public string? App { get; init; }
    public string? Svc { get; init; }
    public string? SvcCat { get; init; }
    public string? Ioc { get; init; }
    public string? Service { get; init; }
    public string? Attack { get; init; }
    public string? Severity { get; init; }
    public string? Virus { get; init; }
    public string? Hostname { get; init; }
    public string? CatDesc { get; init; }
    public string? Msg { get; init; }
    public string? LogDesc { get; init; }
    public string? RemIp { get; init; }
    public string? Status { get; init; }
    public string? Reason { get; init; }
    public long? SentByte { get; init; }
    public long? RcvdByte { get; init; }
    public Dictionary<string, string>? Fields { get; init; }

    internal LogRow WithFields(Dictionary<string, string> fields) => new()
    {
        Id = Id, Ts = Ts, Device = Device, Category = Category, EventKind = EventKind, DevName = DevName, Type = Type,
        Subtype = Subtype, Level = Level, Action = Action, SrcIp = SrcIp, SrcPort = SrcPort, SrcCountry = SrcCountry,
        DstIp = DstIp, DstPort = DstPort, User = User, SrcName = SrcName, App = App, Svc = Svc, SvcCat = SvcCat, Ioc = Ioc, Service = Service, Attack = Attack, Severity = Severity, Virus = Virus,
        Hostname = Hostname, CatDesc = CatDesc, Msg = Msg, LogDesc = LogDesc, RemIp = RemIp, Status = Status, Reason = Reason,
        SentByte = SentByte, RcvdByte = RcvdByte, Fields = fields,
    };
}

/// <summary>Log arama filtresi. Tüm alanlar isteğe bağlıdır ve parametreli sorguya çevrilir.</summary>
public sealed class LogFilter
{
    public long? Id { get; set; }
    /// <summary>Belirli kayıtlar (en fazla 500).</summary>
    public long[]? Ids { get; set; }
    public DateTimeOffset? From { get; set; }
    public DateTimeOffset? To { get; set; }
    public LogCategory[]? Categories { get; set; }
    public SecurityEventKind[]? EventKinds { get; set; }
    public string? SrcIp { get; set; }
    public string? DstIp { get; set; }
    public int? DstPort { get; set; }
    public string? User { get; set; }
    public string? Action { get; set; }
    public string? Country { get; set; }
    /// <summary>Virgülle ayrılmış cihaz listesi (syslog kaynak IP'si, cihaz adı veya seri no).</summary>
    public string? Device { get; set; }

    /// <summary>Tıklanan alana göre birebir filtre: <see cref="Field"/> beyaz listedeki bir alan olmalı.</summary>
    public string? Field { get; set; }
    public string? Value { get; set; }

    /// <summary>msg, logdesc, attack, virus, hostname, url, usr alanlarında serbest metin araması.</summary>
    public string? Text { get; set; }

    /// <summary>Yalnızca tehdit istihbaratı eşleşmeli kayıtlar.</summary>
    public bool OnlyIoc { get; set; }

    /// <summary>Yalnızca tanınan Shadow IT / yapay zekâ servisi kayıtları.</summary>
    public bool OnlyShadow { get; set; }

    public int Page { get; set; } = 1;
    public int PageSize { get; set; } = 100;
    public bool IncludeFields { get; set; }
}

/// <summary>Panel ve API için okuma sorguları. Her çağrı kendi bağlantısını açar (WAL: okuyucular yazarı engellemez).</summary>
public sealed class LogQuery
{
    private readonly Database _db;

    public LogQuery(Database db) => _db = db;

    /// <summary>Gruplanabilecek kolonlar (SQL enjeksiyonuna karşı beyaz liste).</summary>
    private static readonly Dictionary<string, string> GroupableColumns = new(StringComparer.OrdinalIgnoreCase)
    {
        ["srcip"] = "srcip", ["dstip"] = "dstip", ["srccountry"] = "srccountry", ["dstcountry"] = "dstcountry",
        ["dstport"] = "dstport", ["attack"] = "attack", ["virus"] = "virus", ["hostname"] = "hostname",
        ["catdesc"] = "catdesc", ["user"] = "usr", ["app"] = "app", ["action"] = "action", ["service"] = "service",
        ["severity"] = "severity", ["device"] = "device", ["devname"] = "devname", ["remip"] = "remip",
        ["srcname"] = "srcname", ["appcat"] = "appcat", ["srcintf"] = "srcintf", ["dstintf"] = "dstintf",
        ["policyid"] = "policyid", ["subtype"] = "subtype", ["level"] = "level",
        ["svc"] = "svc", ["svccat"] = "svccat", ["ioc"] = "ioc", ["tunnelid"] = "tunnelid", ["tunneltype"] = "tunneltype",
        // Kullanıcı adı yoksa bilgisayar adı (kimlik doğrulamasız ağlar için)
        ["who"] = "COALESCE(NULLIF(usr, ''), srcname)",
    };

    private static readonly System.Text.RegularExpressions.Regex SafeDevice = new(@"^[A-Za-z0-9._:\-]{1,64}$");

    /// <summary>
    /// Özet sorguları için cihaz koşulu. Değerler sıkı biçimde doğrulanır (IP, cihaz adı, seri no karakterleri);
    /// başka karakter içeren değer reddedilir, bu yüzden metne güvenle gömülebilir.
    /// </summary>
    internal static string DeviceClause(string? device)
    {
        var devs = (device ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().Take(50).ToArray();
        if (devs.Length == 0) return "";
        if (devs.Any(d => !SafeDevice.IsMatch(d))) throw new ArgumentException("Geçersiz cihaz değeri.");
        var list = string.Join(",", devs.Select(d => "'" + d + "'"));
        return $" AND (device IN ({list}) OR devname IN ({list}))";
    }

    /// <summary>Beyaz listedeki alanın SQL ifadesi (yoksa null).</summary>
    public static string? FieldExpression(string field) => GroupableColumns.TryGetValue(field, out var c) ? c : null;

    public async Task<DashboardSummary> GetDashboardAsync(DateTimeOffset from, DateTimeOffset to, CancellationToken ct, string? device = null)
    {
        var dev = DeviceClause(device);
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var f = from.ToUnixTimeMilliseconds();
        var t = to.ToUnixTimeMilliseconds();

        var total = await CountAsync(conn, $"SELECT COUNT(*) FROM logs WHERE ts >= @f AND ts < @t{dev};", f, t, ct).ConfigureAwait(false);

        var kinds = new Dictionary<SecurityEventKind, long>();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = $"SELECT event_kind, COUNT(*) FROM logs WHERE event_kind <> 0 AND ts >= @f AND ts < @t{dev} GROUP BY event_kind;";
            Database.AddParam(cmd, "@f", f);
            Database.AddParam(cmd, "@t", t);
            await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                kinds[(SecurityEventKind)r.GetInt32(0)] = r.GetInt64(1);
            }
        }

        var bucketMs = ChooseBucket(to - from);
        var timeline = await TimelineAsync(conn, f, t, bucketMs, null, ct, dev).ConfigureAwait(false);
        var attackKinds = new[] { SecurityEventKind.IpsAttack, SecurityEventKind.AdminLoginFailed, SecurityEventKind.VpnLoginFailed, SecurityEventKind.VirusDetected };
        var attackTimeline = await TimelineAsync(conn, f, t, bucketMs, attackKinds, ct, dev).ConfigureAwait(false);

        var hostile = "event_kind IN (" + string.Join(",", new[]
        {
            SecurityEventKind.IpsAttack, SecurityEventKind.AdminLoginFailed, SecurityEventKind.VpnLoginFailed, SecurityEventKind.LocalDenied,
        }.Select(k => (int)k)) + ")";

        var topAttackers = await TopAsync(conn, $"SELECT COALESCE(srcip, remip) AS k, COUNT(*) c, MAX(srccountry) FROM logs WHERE {hostile} AND ts >= @f AND ts < @t{dev} AND COALESCE(srcip, remip) IS NOT NULL GROUP BY k ORDER BY c DESC LIMIT 10;", f, t, ct).ConfigureAwait(false);
        var topCountries = await TopAsync(conn, $"SELECT srccountry, COUNT(*) c, NULL FROM logs WHERE {hostile} AND ts >= @f AND ts < @t{dev} AND srccountry IS NOT NULL AND srccountry <> 'Reserved' GROUP BY srccountry ORDER BY c DESC LIMIT 15;", f, t, ct).ConfigureAwait(false);
        var topAttacks = await TopAsync(conn, $"SELECT attack, COUNT(*) c, MAX(severity) FROM logs WHERE event_kind = {(int)SecurityEventKind.IpsAttack} AND ts >= @f AND ts < @t{dev} AND attack IS NOT NULL GROUP BY attack ORDER BY c DESC LIMIT 10;", f, t, ct).ConfigureAwait(false);
        var topPorts = await TopAsync(conn, $"SELECT CAST(dstport AS TEXT), COUNT(*) c, MAX(service) FROM logs WHERE event_kind = {(int)SecurityEventKind.LocalDenied} AND ts >= @f AND ts < @t{dev} AND dstport IS NOT NULL GROUP BY dstport ORDER BY c DESC LIMIT 10;", f, t, ct).ConfigureAwait(false);

        long K(SecurityEventKind k) => kinds.GetValueOrDefault(k);

        return new DashboardSummary(
            total,
            K(SecurityEventKind.IpsAttack),
            K(SecurityEventKind.VirusDetected),
            K(SecurityEventKind.AdminLoginFailed),
            K(SecurityEventKind.VpnLoginFailed),
            K(SecurityEventKind.LocalDenied),
            K(SecurityEventKind.WebBlocked),
            K(SecurityEventKind.ConfigChanged),
            timeline, attackTimeline, topAttackers, topCountries, topAttacks, topPorts);
    }

    /// <summary>Belirli bir kolona göre en sık değerler (ör. en çok saldıran IP'ler).</summary>
    public async Task<IReadOnlyList<TopItem>> GetTopAsync(string column, LogFilter filter, int limit, CancellationToken ct)
    {
        if (!GroupableColumns.TryGetValue(column, out var col))
            throw new ArgumentException($"Gruplanamayan alan: {column}", nameof(column));

        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = BuildWhere(cmd, filter);
        cmd.CommandText = $"SELECT {col}, COUNT(*) c FROM logs {where} {(where.Length == 0 ? "WHERE" : "AND")} {col} IS NOT NULL GROUP BY {col} ORDER BY c DESC LIMIT @limit;";
        Database.AddParam(cmd, "@limit", Math.Clamp(limit, 1, 1000));

        var list = new List<TopItem>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add(new TopItem(Convert.ToString(r.GetValue(0)) ?? "", r.GetInt64(1)));
        }
        return list;
    }

    public async Task<(IReadOnlyList<LogRow> Rows, long Total)> SearchAsync(LogFilter filter, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);

        long total;
        await using (var countCmd = conn.CreateCommand())
        {
            var w = BuildWhere(countCmd, filter);
            // Büyük tablolarda tam sayım pahalı olabilir: en fazla 100.000'e kadar say
            countCmd.CommandText = $"SELECT COUNT(*) FROM (SELECT 1 FROM logs {w} LIMIT 100000);";
            total = Convert.ToInt64(await countCmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
        }

        await using var cmd = conn.CreateCommand();
        var where = BuildWhere(cmd, filter);
        var pageSize = Math.Clamp(filter.PageSize, 1, 1000);
        var offset = (Math.Max(filter.Page, 1) - 1) * pageSize;
        cmd.CommandText = $"""
            SELECT id, ts, device, category, event_kind, devname, type, subtype, level, action,
                   srcip, srcport, srccountry, dstip, dstport, usr, service, attack, severity, virus,
                   hostname, catdesc, msg, logdesc, remip, status, reason, sentbyte, rcvdbyte, srcname, app, svc, svccat, ioc
            FROM logs {where}
            ORDER BY ts DESC, id DESC
            LIMIT @limit OFFSET @offset;
            """;
        Database.AddParam(cmd, "@limit", pageSize);
        Database.AddParam(cmd, "@offset", offset);

        var rows = new List<LogRow>(pageSize);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            rows.Add(new LogRow
            {
                Id = r.GetInt64(0),
                Ts = DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)),
                Device = S(r, 2),
                Category = (LogCategory)r.GetInt32(3),
                EventKind = (SecurityEventKind)r.GetInt32(4),
                DevName = S(r, 5), Type = S(r, 6), Subtype = S(r, 7), Level = S(r, 8), Action = S(r, 9),
                SrcIp = S(r, 10), SrcPort = I(r, 11), SrcCountry = S(r, 12), DstIp = S(r, 13), DstPort = I(r, 14),
                User = S(r, 15), Service = S(r, 16), Attack = S(r, 17), Severity = S(r, 18), Virus = S(r, 19),
                Hostname = S(r, 20), CatDesc = S(r, 21), Msg = S(r, 22), LogDesc = S(r, 23), RemIp = S(r, 24),
                Status = S(r, 25), Reason = S(r, 26), SentByte = L(r, 27), RcvdByte = L(r, 28),
                SrcName = S(r, 29), App = S(r, 30), Svc = S(r, 31), SvcCat = S(r, 32), Ioc = S(r, 33),
            });
        }
        await r.DisposeAsync().ConfigureAwait(false);

        if (filter.IncludeFields)
        {
            for (var i = 0; i < rows.Count; i++)
            {
                rows[i] = rows[i].WithFields(await LoadFieldsAsync(conn, rows[i].Id, ct).ConfigureAwait(false));
            }
        }
        return (rows, total);
    }

    /// <summary>
    /// Logun tüm orijinal alanlarını döndürür: JSON'daki ek alanlar + kolonlardan geri eklenen
    /// ("_x" listesindeki) alanlar. Kolon adı ile alan adı farklı olanlar: usr→user, grp→group.
    /// </summary>
    private static async Task<Dictionary<string, string>> LoadFieldsAsync(DbConnection conn, long id, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {string.Join(", ", Schema.LogColumns)} FROM logs WHERE id = @id;";
        Database.AddParam(cmd, "@id", id);
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        var result = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!await r.ReadAsync(ct).ConfigureAwait(false)) return result;

        var fieldsIndex = Array.IndexOf(Schema.LogColumns, "fields");
        var stored = r.IsDBNull(fieldsIndex) ? null : JsonSerializer.Deserialize<Dictionary<string, string>>(r.GetString(fieldsIndex));
        var excluded = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (stored is not null)
        {
            if (stored.Remove(LogWriter.ExcludedKeysField, out var x))
            {
                foreach (var k in x.Split(',', StringSplitOptions.RemoveEmptyEntries)) excluded.Add(k);
            }
            foreach (var (k, v) in stored) result[k] = v;
        }

        for (var i = 0; i < Schema.LogColumns.Length; i++)
        {
            var col = Schema.LogColumns[i];
            var key = col switch { "usr" => "user", "grp" => "group", _ => col };
            if (col is "srcname" or "svc" or "svccat" or "ioc") continue;
            if (excluded.Contains(key) && !r.IsDBNull(i))
            {
                result[key] = Convert.ToString(r.GetValue(i), System.Globalization.CultureInfo.InvariantCulture)!;
            }
        }
        return result;
    }

    public async Task<IReadOnlyList<(DateTimeOffset Received, string? Source, string? Error, string? Text)>> GetParseErrorsAsync(int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT received, source, error, text FROM parse_errors ORDER BY id DESC LIMIT @l;";
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 1000));
        var list = new List<(DateTimeOffset, string?, string?, string?)>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            list.Add((DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(0)), S(r, 1), S(r, 2), S(r, 3)));
        }
        return list;
    }

    // ------------------------------------------------------------------ yardımcılar

    internal static string BuildWhere(DbCommand cmd, LogFilter f)
    {
        var parts = new List<string>();
        if (f.Id is not null) { parts.Add("id = @id"); Database.AddParam(cmd, "@id", f.Id.Value); }
        if (f.Ids is not null) parts.Add(f.Ids.Length == 0 ? "0 = 1" : $"id IN ({string.Join(",", f.Ids.Take(500).Select(i => i.ToString(System.Globalization.CultureInfo.InvariantCulture)))})");
        if (f.From is not null) { parts.Add("ts >= @from"); Database.AddParam(cmd, "@from", f.From.Value.ToUnixTimeMilliseconds()); }
        if (f.To is not null) { parts.Add("ts < @to"); Database.AddParam(cmd, "@to", f.To.Value.ToUnixTimeMilliseconds()); }

        if (f.Categories is { Length: > 0 })
        {
            var names = new List<string>();
            for (var i = 0; i < f.Categories.Length; i++)
            {
                names.Add("@cat" + i);
                Database.AddParam(cmd, "@cat" + i, (int)f.Categories[i]);
            }
            parts.Add($"category IN ({string.Join(",", names)})");
        }
        if (f.EventKinds is { Length: > 0 })
        {
            var names = new List<string>();
            for (var i = 0; i < f.EventKinds.Length; i++)
            {
                names.Add("@ek" + i);
                Database.AddParam(cmd, "@ek" + i, (int)f.EventKinds[i]);
            }
            parts.Add($"event_kind IN ({string.Join(",", names)})");
        }

        if (!string.IsNullOrWhiteSpace(f.SrcIp)) { parts.Add("(srcip = @srcip OR remip = @srcip)"); Database.AddParam(cmd, "@srcip", f.SrcIp.Trim()); }
        if (!string.IsNullOrWhiteSpace(f.DstIp)) { parts.Add("dstip = @dstip"); Database.AddParam(cmd, "@dstip", f.DstIp.Trim()); }
        if (f.DstPort is not null) { parts.Add("dstport = @dstport"); Database.AddParam(cmd, "@dstport", f.DstPort); }
        if (!string.IsNullOrWhiteSpace(f.User)) { parts.Add("usr = @usr"); Database.AddParam(cmd, "@usr", f.User.Trim()); }
        if (!string.IsNullOrWhiteSpace(f.Action)) { parts.Add("action = @action"); Database.AddParam(cmd, "@action", f.Action.Trim()); }
        if (!string.IsNullOrWhiteSpace(f.Country)) { parts.Add("srccountry = @country"); Database.AddParam(cmd, "@country", f.Country.Trim()); }
        if (!string.IsNullOrWhiteSpace(f.Device))
        {
            var devs = f.Device.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct().Take(50).ToArray();
            if (devs.Length > 0)
            {
                var names = new List<string>();
                for (var i = 0; i < devs.Length; i++) { names.Add("@dev" + i); Database.AddParam(cmd, "@dev" + i, devs[i]); }
                var list = string.Join(",", names);
                parts.Add($"(device IN ({list}) OR devname IN ({list}) OR devid IN ({list}))");
            }
        }
        if (f.OnlyIoc) parts.Add("ioc IS NOT NULL");
        if (f.OnlyShadow) parts.Add("svccat IS NOT NULL");
        if (!string.IsNullOrWhiteSpace(f.Field) && f.Value is not null)
        {
            if (!GroupableColumns.TryGetValue(f.Field, out var fcol)) throw new ArgumentException($"Filtrelenemeyen alan: {f.Field}");
            parts.Add($"{fcol} = @fv");
            Database.AddParam(cmd, "@fv", f.Value);
        }

        if (!string.IsNullOrWhiteSpace(f.Text))
        {
            var like = "%" + EscapeLike(f.Text.Trim()) + "%";
            parts.Add("(msg LIKE @q ESCAPE '\\' OR logdesc LIKE @q ESCAPE '\\' OR attack LIKE @q ESCAPE '\\' OR virus LIKE @q ESCAPE '\\' OR hostname LIKE @q ESCAPE '\\' OR url LIKE @q ESCAPE '\\' OR usr LIKE @q ESCAPE '\\' OR catdesc LIKE @q ESCAPE '\\' OR app LIKE @q ESCAPE '\\' OR srcname LIKE @q ESCAPE '\\')");
            Database.AddParam(cmd, "@q", like);
        }

        return parts.Count == 0 ? "" : "WHERE " + string.Join(" AND ", parts);
    }

    internal static string EscapeLike(string s)
    {
        var sb = new StringBuilder(s.Length);
        foreach (var c in s)
        {
            if (c is '%' or '_' or '\\') sb.Append('\\');
            sb.Append(c);
        }
        return sb.ToString();
    }

    private static long ChooseBucket(TimeSpan range) => range.TotalHours switch
    {
        <= 2 => 60_000L,                // 1 dk
        <= 26 => 15 * 60_000L,          // 15 dk
        <= 24 * 8 => 60 * 60_000L,      // 1 saat
        <= 24 * 32 => 6 * 60 * 60_000L, // 6 saat
        _ => 24 * 60 * 60_000L,         // 1 gün
    };

    private static async Task<IReadOnlyList<TimeBucket>> TimelineAsync(DbConnection conn, long f, long t, long bucket, SecurityEventKind[]? kinds, CancellationToken ct, string dev = "")
    {
        await using var cmd = conn.CreateCommand();
        var kindFilter = kinds is null ? "" : $" AND event_kind IN ({string.Join(",", kinds.Select(k => (int)k))})";
        cmd.CommandText = $"SELECT (ts / @b) * @b AS bucket, COUNT(*) FROM logs WHERE ts >= @f AND ts < @t{kindFilter}{dev} GROUP BY bucket ORDER BY bucket;";
        Database.AddParam(cmd, "@b", bucket);
        Database.AddParam(cmd, "@f", f);
        Database.AddParam(cmd, "@t", t);

        var found = new Dictionary<long, long>();
        await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                found[r.GetInt64(0)] = r.GetInt64(1);
            }
        }

        // boş aralıkları sıfırla doldur (grafikte kopukluk olmasın)
        var list = new List<TimeBucket>();
        for (var b = f / bucket * bucket; b < t; b += bucket)
        {
            list.Add(new TimeBucket(b, found.GetValueOrDefault(b)));
        }
        return list;
    }

    private static async Task<IReadOnlyList<TopItem>> TopAsync(DbConnection conn, string sql, long f, long t, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        Database.AddParam(cmd, "@f", f);
        Database.AddParam(cmd, "@t", t);
        var list = new List<TopItem>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            if (r.IsDBNull(0)) continue;
            list.Add(new TopItem(Convert.ToString(r.GetValue(0))!, r.GetInt64(1), r.IsDBNull(2) ? null : Convert.ToString(r.GetValue(2))));
        }
        return list;
    }

    private static async Task<long> CountAsync(DbConnection conn, string sql, long f, long t, CancellationToken ct)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        Database.AddParam(cmd, "@f", f);
        Database.AddParam(cmd, "@t", t);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false));
    }

    private static string? S(DbDataReader r, int i) => r.IsDBNull(i) ? null : r.GetString(i);
    private static int? I(DbDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToInt32(r.GetValue(i));
    private static long? L(DbDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToInt64(r.GetValue(i));
}
