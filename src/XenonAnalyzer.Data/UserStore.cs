using System.Security.Cryptography;

namespace XenonAnalyzer.Data;

public sealed record AppUser(long Id, string Username, string Role, DateTimeOffset? LastLogin);

public enum LoginResult
{
    Success,
    InvalidCredentials,
    LockedOut,
}

/// <summary>
/// Panel kullanıcıları. Şifreler PBKDF2-SHA256 (210.000 tur, OWASP 2023 önerisi) ile saklanır.
/// 5 başarısız denemeden sonra hesap 15 dakika kilitlenir.
/// </summary>
public sealed class UserStore
{
    public const string RoleAdmin = "admin";
    public const string RoleViewer = "viewer";

    private const int Iterations = 210_000;
    private const int SaltBytes = 16;
    private const int HashBytes = 32;
    private const int MaxFailures = 5;
    private static readonly TimeSpan LockDuration = TimeSpan.FromMinutes(15);

    private readonly Database _db;

    public UserStore(Database db) => _db = db;

    public async Task<List<string>> ListUsernamesAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT username FROM users ORDER BY username;";
        var list = new List<string>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false)) list.Add(r.GetString(0));
        return list;
    }

    public async Task<bool> AnyUserAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM users;", ct).ConfigureAwait(false)) > 0;
    }

    public async Task CreateAsync(string username, string password, string role, CancellationToken ct)
    {
        ValidateUsername(username);
        ValidatePassword(password);
        if (role is not (RoleAdmin or RoleViewer)) throw new ArgumentException("Geçersiz rol", nameof(role));

        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var exists = Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM users WHERE username = @u;", ct, null, ("@u", username.Trim())).ConfigureAwait(false));
        if (exists > 0) throw new ArgumentException("Bu kullanıcı adı zaten var.");

        await Database.ExecAsync(conn,
            "INSERT INTO users (username, password_hash, role, created) VALUES (@u, @h, @r, @c);", ct, null,
            ("@u", username.Trim()), ("@h", HashPassword(password)), ("@r", role), ("@c", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())).ConfigureAwait(false);
    }

    public async Task SetPasswordAsync(string username, string password, CancellationToken ct)
    {
        ValidatePassword(password);
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var n = await Database.ExecAsync(conn,
            "UPDATE users SET password_hash = @h, failed_count = 0, locked_until = NULL WHERE username = @u;", ct, null,
            ("@h", HashPassword(password)), ("@u", username.Trim())).ConfigureAwait(false);
        if (n == 0) throw new KeyNotFoundException("Kullanıcı bulunamadı");
    }

    public async Task<(LoginResult Result, AppUser? User)> VerifyAsync(string username, string password, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, username, password_hash, role, last_login, failed_count, locked_until FROM users WHERE username = @u;";
        Database.AddParam(cmd, "@u", username.Trim());

        long id; string name, hash, role; long? lastLogin, lockedUntil; int failed;
        await using (var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false))
        {
            if (!await r.ReadAsync(ct).ConfigureAwait(false))
            {
                // Kullanıcı yoksa da aynı süreyi harca (kullanıcı adı tahminini zorlaştırır)
                VerifyHash(password, DummyHash);
                return (LoginResult.InvalidCredentials, null);
            }
            id = r.GetInt64(0); name = r.GetString(1); hash = r.GetString(2); role = r.GetString(3);
            lastLogin = r.IsDBNull(4) ? null : r.GetInt64(4);
            failed = r.GetInt32(5);
            lockedUntil = r.IsDBNull(6) ? null : r.GetInt64(6);
        }

        var nowMs = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        if (lockedUntil is not null && lockedUntil > nowMs)
        {
            return (LoginResult.LockedOut, null);
        }

        if (!VerifyHash(password, hash))
        {
            failed++;
            long? lockUntil = failed >= MaxFailures ? nowMs + (long)LockDuration.TotalMilliseconds : null;
            await Database.ExecAsync(conn, "UPDATE users SET failed_count = @f, locked_until = @l WHERE id = @id;", ct, null,
                ("@f", lockUntil is null ? failed : 0), ("@l", lockUntil), ("@id", id)).ConfigureAwait(false);
            return (lockUntil is null ? LoginResult.InvalidCredentials : LoginResult.LockedOut, null);
        }

        await Database.ExecAsync(conn, "UPDATE users SET failed_count = 0, locked_until = NULL, last_login = @n WHERE id = @id;", ct, null,
            ("@n", nowMs), ("@id", id)).ConfigureAwait(false);

        return (LoginResult.Success, new AppUser(id, name, role, lastLogin is null ? null : DateTimeOffset.FromUnixTimeMilliseconds(lastLogin.Value)));
    }

    public async Task WriteAuditAsync(string? username, string? ip, string action, string? detail, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "INSERT INTO audit_log (ts, username, ip, action, detail) VALUES (@t, @u, @i, @a, @d);", ct, null,
            ("@t", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds()), ("@u", username), ("@i", ip), ("@a", action), ("@d", detail)).ConfigureAwait(false);
    }

    // ------------------------------------------------------------------ şifre

    private static readonly string DummyHash = HashPassword("xenon-dummy-password-for-timing");

    internal static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltBytes);
        var hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashBytes);
        return $"pbkdf2-sha256${Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(hash)}";
    }

    internal static bool VerifyHash(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256" || !int.TryParse(parts[1], out var iter)) return false;
        byte[] salt, expected;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }
        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iter, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    private static void ValidateUsername(string username)
    {
        if (string.IsNullOrWhiteSpace(username) || username.Trim().Length is < 3 or > 64)
            throw new ArgumentException("Kullanıcı adı 3-64 karakter olmalı.");
    }

    public static void ValidatePassword(string password)
    {
        if (password is null || password.Length < 10)
            throw new ArgumentException("Şifre en az 10 karakter olmalı.");
        var classes = 0;
        if (password.Any(char.IsLower)) classes++;
        if (password.Any(char.IsUpper)) classes++;
        if (password.Any(char.IsDigit)) classes++;
        if (password.Any(c => !char.IsLetterOrDigit(c))) classes++;
        if (classes < 3)
            throw new ArgumentException("Şifre büyük harf, küçük harf, rakam ve sembolden en az üçünü içermeli.");
    }
}
