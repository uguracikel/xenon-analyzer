using XenonAnalyzer.Data;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class ConfigAuditStoreTests
{
    [Fact]
    public async Task Audits_and_accepts_roundtrip_and_prune()
    {
        await using var t = await TestDb.CreateAsync();
        var s = new ConfigAuditStore(t.Db);
        var now = DateTimeOffset.UtcNow;
        long id = 0;
        for (var i = 0; i < ConfigAuditStore.KeepPerDevice + 3; i++)
            id = await s.AddAsync("Merkez", now.AddMinutes(i), "ugur", "yedek.conf", "abc", "{}", "ozet" + i, default);
        await s.AddAsync("Sube", now, null, null, "def", "{}", "x", default);

        var list = await s.ListAsync(default);
        Assert.Equal(ConfigAuditStore.KeepPerDevice, list.Count(r => r.Device == "Merkez"));
        Assert.Equal(1, list.Count(r => r.Device == "Sube"));
        Assert.Equal(id, list[0].Id);
        Assert.Equal("ugur", (await s.GetAsync(id, default))!.By);
        Assert.Equal("ozet" + (ConfigAuditStore.KeepPerDevice + 2), await s.SnapshotAsync(id, default));

        await Assert.ThrowsAsync<ArgumentException>(() => s.AcceptAsync("Merkez", "k1", " ", "ugur", default));
        await s.AcceptAsync("Merkez", "k1", "ilk", "ugur", default);
        await s.AcceptAsync("Merkez", "k1", "ikinci", "ugur", default);
        Assert.Equal("ikinci", Assert.Single(await s.AcceptsAsync(default)).Note);
        await s.UnacceptAsync("Merkez", "k1", default);
        Assert.Empty(await s.AcceptsAsync(default));

        Assert.True(await s.DeleteAsync(id, default));
        Assert.Null(await s.GetAsync(id, default));
        Assert.Null(await s.SnapshotAsync(id, default));
    }
}
