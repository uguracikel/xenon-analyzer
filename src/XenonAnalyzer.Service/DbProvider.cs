using System.Data.Common;

namespace XenonAnalyzer.Service;

/// <summary>Veritabanı sağlayıcısını döndürür (şu an SQLite; ileride ayara göre PostgreSQL).</summary>
internal static class DbProvider
{
    public static DbProviderFactory Create()
    {
#if OFFLINE
        throw new PlatformNotSupportedException("OFFLINE derlemesinde veritabanı sağlayıcısı yoktur.");
#else
        return Microsoft.Data.Sqlite.SqliteFactory.Instance;
#endif
    }
}
