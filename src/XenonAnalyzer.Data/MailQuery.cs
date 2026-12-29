using System.Data.Common;
using System.Net;
using XenonAnalyzer.Core.Intel;
using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Data;

public sealed record MailCount(string Key, long Sessions, long Sent, long Rcvd, int Users);
public sealed record MailUser(string Who, string? Ip, string[] Providers, long Sessions, long Sent, long Rcvd, DateTimeOffset Last);
public sealed record MailDirect(string Who, string? Ip, long Sessions, int Servers, long Denied, DateTimeOffset Last);
public sealed record MailTraffic(long Sessions, int Users, long Sent, long Rcvd, long Denied, long Inbound, bool Truncated,
    List<MailCount> Providers, List<MailCount> Protocols, List<MailUser> TopUsers, List<MailDirect> DirectSmtp, List<MailUser> PlainUsers, List<MailBucket> Timeline);
public sealed record MailBucket(long Ts, long Sent, long Rcvd, long Sessions);
public sealed record FilteredMail(long Id, DateTimeOffset Ts, string? From, string? To, string? Subject, string? Action, string? Size, string? Attachment, string? SrcIp, string? Reason);

/// <summary>E-posta trafiği (kim, hangi sunucu, ne kadar) ve FortiGate e-posta filtresinin gördüğü iletiler.</summary>
public sealed class MailQuery
{
    private const int MaxRows = 300_000;
    private readonly Database _db;
    public MailQuery(Database db) => _db = db;

    private sealed class Session
    {
        public long Ts; public string? Src, Who, Dst; public int? Port; public bool Denied, Forward;
        public long Sent, Rcvd; public required MailClassifier.Mail Mail;
    }

    public async Task<MailTraffic> TrafficAsync(DateTimeOffset from, DateTimeOffset to, string? device, long bucketMs, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        // Aday satırlar SQL'de kabaca süzülür; kesin sınıflandırma MailClassifier'dadır. Değerler sabit listeden gelir.
        var hosts = string.Join(" OR ", MailClassifier.AllDomains.Select(d => $"hostname LIKE '%{d}'").Concat(MailClassifier.HostPrefixes.Select(p => $"hostname LIKE '{p}%'")));
        var apps = string.Join(" OR ", MailClassifier.AppTokens.Select(a => $"app LIKE '%{a}%'"));
        cmd.CommandText = $"""
            SELECT id, ts, device, category, srcip, COALESCE(NULLIF(usr, ''), NULLIF(srcname, ''), srcip), dstip, dstport, hostname, app, action,
                   COALESCE(sentbyte, 0), COALESCE(rcvdbyte, 0), json_extract(fields, '$.sessionid')
            FROM logs WHERE ts >= @f AND ts < @t{LogQuery.DeviceClause(device)} AND (
                (category = {(int)LogCategory.TrafficForward} AND (dstport IN ({string.Join(",", MailClassifier.Ports.Keys)}) OR {apps} OR {hosts}))
                OR (category = {(int)LogCategory.WebFilter} AND ({hosts})))
            ORDER BY ts DESC LIMIT {MaxRows + 1};
            """;
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());

        // Aynı oturum hem web filtresi hem trafik loguyla gelir: oturum numarasıyla tekilleştirilir
        var sessions = new Dictionary<string, Session>();
        var rows = 0;
        await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            while (await r.ReadAsync(ct).ConfigureAwait(false))
            {
                if (++rows > MaxRows) break;
                int? port = r.IsDBNull(7) ? null : r.GetInt32(7);
                if (MailClassifier.Classify(S(r, 8), S(r, 9), port) is not { } mail) continue;
                var fwd = r.GetInt32(3) == (int)LogCategory.TrafficForward;
                var sid = S(r, 13);
                var src = S(r, 4);
                var key = string.IsNullOrEmpty(sid) ? "id:" + r.GetInt64(0) : $"{S(r, 2)}|{sid}|{src}|{port}";
                long sent = r.GetInt64(11), rcvd = r.GetInt64(12);
                var denied = S(r, 10) is "deny" or "blocked";
                if (!sessions.TryGetValue(key, out var s))
                {
                    sessions[key] = new Session { Ts = r.GetInt64(1), Src = src, Who = S(r, 5), Dst = S(r, 6), Port = port, Denied = denied, Forward = fwd, Sent = sent, Rcvd = rcvd, Mail = mail };
                    continue;
                }
                if (s.Mail.Provider == MailClassifier.Other && mail.Provider != MailClassifier.Other) s.Mail = mail;
                s.Denied |= denied;
                if (fwd && !s.Forward) { s.Forward = true; s.Sent = sent; s.Rcvd = rcvd; }          // trafik logu oturumun toplamını verir
                else { s.Sent = Math.Max(s.Sent, sent); s.Rcvd = Math.Max(s.Rcvd, rcvd); }
            }
        }

        var outbound = sessions.Values.Where(s => IsPrivate(s.Src)).ToList();
        var ok = outbound.Where(s => !s.Denied).ToList();
        List<MailCount> Group(Func<Session, string> f) => ok.GroupBy(f)
            .Select(g => new MailCount(g.Key, g.LongCount(), g.Sum(s => s.Sent), g.Sum(s => s.Rcvd), g.Select(s => s.Who).Distinct().Count()))
            .OrderByDescending(x => x.Sessions).Take(20).ToList();
        List<MailUser> Users(IEnumerable<Session> list) => list.GroupBy(s => s.Who ?? "?")
            .Select(g => new MailUser(g.Key, g.MaxBy(s => s.Ts)!.Src, g.GroupBy(s => s.Mail.Provider).OrderByDescending(x => x.Count()).Select(x => x.Key).Take(4).ToArray(),
                g.LongCount(), g.Sum(s => s.Sent), g.Sum(s => s.Rcvd), Time(g.Max(s => s.Ts))))
            .OrderByDescending(u => u.Sent).ThenByDescending(u => u.Sessions).Take(50).ToList();

        // Port 25 normalde yalnızca e-posta sunucusundan çıkar; bir bilgisayardan çıkıyorsa incelenmelidir
        var direct = outbound.Where(s => s.Port == 25 && !IsPrivate(s.Dst)).GroupBy(s => s.Who ?? "?")
            .Select(g => new MailDirect(g.Key, g.MaxBy(s => s.Ts)!.Src, g.LongCount(), g.Select(s => s.Dst).Distinct().Count(), g.LongCount(s => s.Denied), Time(g.Max(s => s.Ts))))
            .OrderByDescending(d => d.Servers).ThenByDescending(d => d.Sessions).Take(30).ToList();

        var b = Math.Max(60_000, bucketMs);
        return new MailTraffic(ok.Count, ok.Select(s => s.Who).Distinct().Count(), ok.Sum(s => s.Sent), ok.Sum(s => s.Rcvd), outbound.LongCount(s => s.Denied),
            sessions.Values.LongCount(s => !IsPrivate(s.Src) && !s.Denied), rows > MaxRows, Group(s => s.Mail.Provider), Group(s => s.Mail.Protocol), Users(ok), direct,
            Users(ok.Where(s => s.Mail.MaybePlain && !IsPrivate(s.Dst))),
            ok.GroupBy(s => s.Ts / b * b).OrderBy(g => g.Key).Select(g => new MailBucket(g.Key, g.Sum(s => s.Sent), g.Sum(s => s.Rcvd), g.LongCount())).ToList());
    }

    /// <summary>E-posta filtresi loglarındaki son iletiler; q gönderen, alıcı veya konuda aranır.</summary>
    public async Task<List<FilteredMail>> MessagesAsync(DateTimeOffset from, DateTimeOffset to, string? device, string? q, bool onlySpam, int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        const string f = "COALESCE(NULLIF(json_extract(fields, '$.from'), ''), json_extract(fields, '$.sender'))";
        const string t = "COALESCE(NULLIF(json_extract(fields, '$.to'), ''), json_extract(fields, '$.recipient'))";
        const string sub = "json_extract(fields, '$.subject')";
        var where = $"ts >= @f AND ts < @t AND subtype = 'emailfilter'{LogQuery.DeviceClause(device)}";
        if (onlySpam) where += " AND " + AnalyticsQuery.SpamExpr;
        if (!string.IsNullOrWhiteSpace(q))
        {
            where += $" AND ({f} LIKE @q ESCAPE '\\' OR {t} LIKE @q ESCAPE '\\' OR {sub} LIKE @q ESCAPE '\\')";
            Database.AddParam(cmd, "@q", "%" + LogQuery.EscapeLike(q.Trim()) + "%");
        }
        cmd.CommandText = $"SELECT id, ts, {f}, {t}, {sub}, action, json_extract(fields, '$.size'), json_extract(fields, '$.attachment'), srcip, msg FROM logs WHERE {where} ORDER BY ts DESC LIMIT @l;";
        Database.AddParam(cmd, "@f", from.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@t", to.ToUnixTimeMilliseconds());
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 500));
        var list = new List<FilteredMail>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new FilteredMail(r.GetInt64(0), Time(r.GetInt64(1)), S(r, 2), S(r, 3), S(r, 4), S(r, 5), S(r, 6), S(r, 7), S(r, 8), S(r, 9)));
        return list;
    }

    private static string? S(DbDataReader r, int i) => r.IsDBNull(i) ? null : Convert.ToString(r.GetValue(i), System.Globalization.CultureInfo.InvariantCulture);
    private static DateTimeOffset Time(long ms) => DateTimeOffset.FromUnixTimeMilliseconds(ms);

    private static bool IsPrivate(string? ip)
    {
        if (!IPAddress.TryParse(ip, out var a)) return false;
        var b = a.GetAddressBytes();
        if (b.Length != 4) return a.IsIPv6LinkLocal || a.IsIPv6UniqueLocal;
        return b[0] == 10 || (b[0] == 172 && b[1] is >= 16 and <= 31) || (b[0] == 192 && b[1] == 168);
    }
}
