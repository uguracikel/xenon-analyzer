using System.Data.Common;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Core.Tests;

/// <summary>Her test için geçici bir SQLite veritabanı oluşturur.</summary>
internal sealed class TestDb : IAsyncDisposable
{
    public static DbProviderFactory Factory => Microsoft.Data.Sqlite.SqliteFactory.Instance;

    private readonly string _dir = Path.Combine(Path.GetTempPath(), "xenon-tests-" + Guid.NewGuid().ToString("N"));

    public Database Db { get; }

    private TestDb()
    {
        Directory.CreateDirectory(_dir);
        Db = new Database(Factory, Path.Combine(_dir, "test.db"));
    }

    public static async Task<TestDb> CreateAsync()
    {
        var t = new TestDb();
        await t.Db.InitializeAsync();
        return t;
    }

    public ValueTask DisposeAsync()
    {
        try
        {
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            Directory.Delete(_dir, recursive: true);
        }
        catch (IOException) { }
        return ValueTask.CompletedTask;
    }
}
