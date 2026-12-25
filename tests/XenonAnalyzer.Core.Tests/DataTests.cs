using FortiLogSimulator;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using XenonAnalyzer.Data;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class DataTests
{
    private static List<LogEntry> Generate(int count, DateTimeOffset ts, int seed = 7)
    {
        var gen = new LogGenerator("FortiGate-80F", "FGT1", "+0300", seed);
        var parser = new FortiLogParser();
        var list = new List<LogEntry>(count);
        for (var i = 0; i < count; i++)
        {
            Assert.True(parser.TryParse(gen.Next(ts), ts, "192.168.100.200", out var e, out _));
            list.Add(e);
        }
        return list;
    }

    [Fact]
    public void RowLength_MatchesColumns() => Assert.Equal(Schema.LogColumns.Length, LogWriter.ToRow(new LogEntry()).Length);

    [Fact]
    public async Task WriteAndQuery_Dashboard_Search_Top()
    {
        await using var t = await TestDb.CreateAsync();
        await using var writer = new LogWriter(t.Db);
        var now = DateTimeOffset.UtcNow;
        var entries = Generate(3000, now);
        await writer.WriteBatchAsync(entries, default);

        var q = new LogQuery(t.Db);
        var d = await q.GetDashboardAsync(now.AddHours(-1), now.AddMinutes(1), default);
        Assert.Equal(3000, d.TotalLogs);

        var expectedIps = entries.Count(e => SecurityEventClassifier.Classify(e) == SecurityEventKind.IpsAttack);
        Assert.Equal(expectedIps, d.IpsAttacks);
        Assert.NotEmpty(d.TopAttackers);
        Assert.NotEmpty(d.TopCountries);
        Assert.All(d.Timeline, b => Assert.True(b.Count >= 0));
        Assert.Equal(3000, d.Timeline.Sum(b => b.Count));

        var (rows, total) = await q.SearchAsync(new LogFilter
        {
            From = now.AddHours(-1), To = now.AddMinutes(1),
            EventKinds = [SecurityEventKind.AdminLoginFailed], PageSize = 10, IncludeFields = true,
        }, default);
        Assert.True(total > 0);
        Assert.All(rows, r => Assert.Equal(SecurityEventKind.AdminLoginFailed, r.EventKind));
        Assert.NotNull(rows[0].Fields);

        var top = await q.GetTopAsync("srcip", new LogFilter { From = now.AddHours(-1), To = now.AddMinutes(1), EventKinds = [SecurityEventKind.IpsAttack] }, 5, default);
        Assert.InRange(top.Count, 1, 5);
        await Assert.ThrowsAsync<ArgumentException>(() => q.GetTopAsync("password_hash", new LogFilter(), 5, default));

        var byId = await q.SearchAsync(new LogFilter { Id = rows[0].Id, IncludeFields = true }, default);
        Assert.Single(byId.Rows);
    }

    [Fact]
    public async Task Fields_RoundTrip_Exactly_EvenThoughDuplicatesAreNotStoredTwice()
    {
        await using var t = await TestDb.CreateAsync();
        await using var writer = new LogWriter(t.Db);
        var entries = Generate(300, DateTimeOffset.UtcNow, seed: 11);
        await writer.WriteBatchAsync(entries, default);
        var q = new LogQuery(t.Db);

        var (rows, _) = await q.SearchAsync(new LogFilter { PageSize = 300, IncludeFields = true }, default);
        Assert.Equal(300, rows.Count);
        // Sorgu ts DESC sıralı döner; eşleştirmeyi eventtime + logid + sessionid ile yap
        string Key(IReadOnlyDictionary<string, string> f) => string.Join("|", f.OrderBy(k => k.Key, StringComparer.Ordinal).Select(k => k.Key + "=" + k.Value));
        var expected = entries.Select(e => Key(e.Fields)).OrderBy(x => x, StringComparer.Ordinal).ToList();
        var actual = rows.Select(r => Key(r.Fields!)).OrderBy(x => x, StringComparer.Ordinal).ToList();
        Assert.Equal(expected, actual);

        // JSON'da kolonlarla aynı alanlar tekrar edilmemeli
        var json = LogWriter.SerializeExtraFields(entries[0]);
        Assert.DoesNotContain("\"devname\":", json);
    }

    [Fact]
    public async Task Search_IsSafeAgainstSqlInjection()
    {
        await using var t = await TestDb.CreateAsync();
        await using var writer = new LogWriter(t.Db);
        await writer.WriteBatchAsync(Generate(200, DateTimeOffset.UtcNow), default);
        var q = new LogQuery(t.Db);

        var (_, total) = await q.SearchAsync(new LogFilter { SrcIp = "1' OR '1'='1", Text = "%' OR 1=1 --" }, default);
        Assert.Equal(0, total);
        var (_, all) = await q.SearchAsync(new LogFilter(), default);
        Assert.Equal(200, all);
    }

    [Fact]
    public async Task Retention_DeletesPerCategory()
    {
        await using var t = await TestDb.CreateAsync();
        await using var writer = new LogWriter(t.Db);
        var now = DateTimeOffset.UtcNow;
        var entries = Generate(1000, now);
        await writer.WriteBatchAsync(entries, default);
        var q = new LogQuery(t.Db);

        async Task<long> Count() => (await q.SearchAsync(new LogFilter { PageSize = 1 }, default)).Total;
        long Expected(params LogCategory[] cats) => entries.Count(e => cats.Contains(e.Category));

        var r = new RetentionService(t.Db, new RetentionOptions { TrafficDays = 30, SecurityDays = 365, EventDays = 180, DeleteChunk = 100 });

        var traffic = Expected(LogCategory.TrafficForward, LogCategory.TrafficLocal, LogCategory.TrafficOther, LogCategory.Unknown);
        Assert.Equal(traffic, await r.RunAsync(now.AddDays(31), default));
        Assert.Equal(1000 - traffic, await Count());

        var events = Expected(LogCategory.EventSystem, LogCategory.EventVpn, LogCategory.EventUser, LogCategory.EventOther);
        Assert.Equal(events, await r.RunAsync(now.AddDays(181), default));

        await r.RunAsync(now.AddDays(366), default);
        Assert.Equal(0, await Count());
    }

    [Fact]
    public async Task Users_CreateVerifyLockout()
    {
        await using var t = await TestDb.CreateAsync();
        var users = new UserStore(t.Db);
        Assert.False(await users.AnyUserAsync(default));

        Assert.Throws<ArgumentException>(() => UserStore.ValidatePassword("short"));
        Assert.Throws<ArgumentException>(() => UserStore.ValidatePassword("alllowercaseletters"));
        await users.CreateAsync("admin", "Xenon-Test-2026!", UserStore.RoleAdmin, default);
        Assert.True(await users.AnyUserAsync(default));
        await Assert.ThrowsAsync<ArgumentException>(() => users.CreateAsync("ADMIN", "Xenon-Test-2026!", UserStore.RoleAdmin, default));

        var (ok, user) = await users.VerifyAsync("admin", "Xenon-Test-2026!", default);
        Assert.Equal(LoginResult.Success, ok);
        Assert.Equal("admin", user!.Username);

        Assert.Equal(LoginResult.InvalidCredentials, (await users.VerifyAsync("nobody", "x", default)).Result);
        for (var i = 0; i < 4; i++) Assert.Equal(LoginResult.InvalidCredentials, (await users.VerifyAsync("admin", "wrong", default)).Result);
        Assert.Equal(LoginResult.LockedOut, (await users.VerifyAsync("admin", "wrong", default)).Result);
        // kilitliyken doğru şifre de reddedilir
        Assert.Equal(LoginResult.LockedOut, (await users.VerifyAsync("admin", "Xenon-Test-2026!", default)).Result);

        // şifre sıfırlama kilidi kaldırır
        await users.SetPasswordAsync("admin", "Yeni-Sifre-2027!", default);
        Assert.Equal(LoginResult.Success, (await users.VerifyAsync("admin", "Yeni-Sifre-2027!", default)).Result);
    }

    [Fact]
    public void PasswordHash_RoundTrip()
    {
        var h = UserStore.HashPassword("abc");
        Assert.StartsWith("pbkdf2-sha256$", h);
        Assert.True(UserStore.VerifyHash("abc", h));
        Assert.False(UserStore.VerifyHash("abd", h));
        Assert.False(UserStore.VerifyHash("abc", "garbage"));
    }
}
