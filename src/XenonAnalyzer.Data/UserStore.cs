using System.Security.Cryptography;

namespace XenonAnalyzer.Data;

public sealed record AppUser(long Id, string Username, string Role, DateTimeOffset? LastLogin);

public sealed record UserInfo(long Id, string Username, string Role, string Source, bool TotpEnabled, DateTimeOffset Created, DateTimeOffset? LastLogin, DateTimeOffset? LockedUntil);

public sealed record AuditRow(long Id, DateTimeOffset Ts, string? Username, string? Ip, string Action, string? Detail);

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

    // ------------------------------------------------------------------ yönetim

    public const string SourceLocal = "local";
    public const string SourceLdap = "ldap";

    public async Task<List<UserInfo>> ListAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, username, role, auth_source, totp_enabled, created, last_login, locked_until FROM users ORDER BY username;";
        var list = new List<UserInfo>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            var locked = r.IsDBNull(7) ? (long?)null : r.GetInt64(7);
            list.Add(new UserInfo(r.GetInt64(0), r.GetString(1), r.GetString(2), r.GetString(3), r.GetInt64(4) != 0,
                DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(5)), r.IsDBNull(6) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(6)),
                locked is { } l && l > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() ? DateTimeOffset.FromUnixTimeMilliseconds(l) : null));
        }
        return list;
    }

    public async Task<UserInfo?> GetInfoAsync(string username, CancellationToken ct)
        => (await ListAsync(ct).ConfigureAwait(false)).FirstOrDefault(u => string.Equals(u.Username, username.Trim(), StringComparison.OrdinalIgnoreCase));

    public async Task SetRoleAsync(string username, string role, CancellationToken ct)
    {
        if (role is not (RoleAdmin or RoleViewer)) throw new ArgumentException("Geçersiz rol.");
        var u = await GetInfoAsync(username, ct).ConfigureAwait(false) ?? throw new KeyNotFoundException("Kullanıcı bulunamadı.");
        if (u.Role == RoleAdmin && role != RoleAdmin && await CountAdminsAsync(ct).ConfigureAwait(false) <= 1)
            throw new ArgumentException("Son yönetici hesabının rolü değiştirilemez.");
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE users SET role = @r WHERE id = @id;", ct, null, ("@r", role), ("@id", u.Id)).ConfigureAwait(false);
    }

    public async Task DeleteAsync(string username, CancellationToken ct)
    {
        var u = await GetInfoAsync(username, ct).ConfigureAwait(false) ?? throw new KeyNotFoundException("Kullanıcı bulunamadı.");
        if (u.Role == RoleAdmin && await CountAdminsAsync(ct).ConfigureAwait(false) <= 1)
            throw new ArgumentException("Son yönetici hesabı silinemez.");
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM users WHERE id = @id;", ct, null, ("@id", u.Id)).ConfigureAwait(false);
    }

    public async Task UnlockAsync(string username, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE users SET failed_count = 0, locked_until = NULL WHERE username = @u;", ct, null, ("@u", username.Trim())).ConfigureAwait(false);
    }

    public async Task<long> CountAdminsAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT COUNT(*) FROM users WHERE role = 'admin';", ct).ConfigureAwait(false));
    }

    /// <summary>Kullanıcının kimlik kaynağı (local/ldap); kullanıcı yoksa null.</summary>
    public async Task<string?> GetSourceAsync(string username, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return (string?)await Database.ScalarAsync(conn, "SELECT auth_source FROM users WHERE username = @u;", ct, null, ("@u", username.Trim())).ConfigureAwait(false);
    }

    /// <summary>Hesap kilitli mi (dış kimlik doğrulamada da kilit uygulanır).</summary>
    public async Task<bool> IsLockedAsync(string username, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var v = await Database.ScalarAsync(conn, "SELECT locked_until FROM users WHERE username = @u;", ct, null, ("@u", username.Trim())).ConfigureAwait(false);
        return v is not null && Convert.ToInt64(v) > DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
    }

    /// <summary>Başarısız denemeyi sayar (yanlış 2FA kodu, LDAP reddi); eşikte hesabı kilitler.</summary>
    public async Task<LoginResult> RecordFailureAsync(string username, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var v = await Database.ScalarAsync(conn, "SELECT failed_count FROM users WHERE username = @u;", ct, null, ("@u", username.Trim())).ConfigureAwait(false);
        if (v is null) return LoginResult.InvalidCredentials;
        var failed = Convert.ToInt32(v) + 1;
        long? lockUntil = failed >= MaxFailures ? DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() + (long)LockDuration.TotalMilliseconds : null;
        await Database.ExecAsync(conn, "UPDATE users SET failed_count = @f, locked_until = @l WHERE username = @u;", ct, null,
            ("@f", lockUntil is null ? failed : 0), ("@l", lockUntil), ("@u", username.Trim())).ConfigureAwait(false);
        return lockUntil is null ? LoginResult.InvalidCredentials : LoginResult.LockedOut;
    }

    /// <summary>LDAP ile doğrulanan kullanıcıyı yerel tabloda oluşturur/günceller (rol her girişte gruptan yenilenir).</summary>
    public async Task<AppUser> EnsureExternalUserAsync(string username, string role, string source, CancellationToken ct)
    {
        ValidateUsername(username);
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
        var existing = await Database.ScalarAsync(conn, "SELECT id FROM users WHERE username = @u;", ct, null, ("@u", username.Trim())).ConfigureAwait(false);
        if (existing is null)
        {
            // Yerel şifre ile giriş yapılamasın: geçersiz biçimli hash
            await Database.ExecAsync(conn, "INSERT INTO users (username, password_hash, role, created, auth_source, last_login) VALUES (@u, @h, @r, @c, @s, @c);", ct, null,
                ("@u", username.Trim()), ("@h", source + "$external"), ("@r", role), ("@c", now), ("@s", source)).ConfigureAwait(false);
            existing = await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false);
        }
        else
        {
            await Database.ExecAsync(conn, "UPDATE users SET role = @r, last_login = @c, failed_count = 0, locked_until = NULL WHERE id = @id;", ct, null,
                ("@r", role), ("@c", now), ("@id", existing)).ConfigureAwait(false);
        }
        return new AppUser(Convert.ToInt64(existing), username.Trim(), role, DateTimeOffset.FromUnixTimeMilliseconds(now));
    }

    public async Task<(string? SecretProtected, bool Enabled)> GetTotpAsync(string username, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT totp_secret, totp_enabled FROM users WHERE username = @u;";
        Database.AddParam(cmd, "@u", username.Trim());
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        if (!await r.ReadAsync(ct).ConfigureAwait(false)) return (null, false);
        return (r.IsDBNull(0) ? null : r.GetString(0), r.GetInt64(1) != 0);
    }

    public async Task SetTotpAsync(string username, string? secretProtected, bool enabled, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "UPDATE users SET totp_secret = @s, totp_enabled = @e, totp_last = NULL WHERE username = @u;", ct, null,
            ("@s", secretProtected), ("@e", enabled ? 1 : 0), ("@u", username.Trim())).ConfigureAwait(false);
    }

    /// <summary>TOTP adımını kullanılmış olarak işaretler; aynı veya eski adım tekrar kabul edilmez (tekrar oynatma koruması).</summary>
    public async Task<bool> UseTotpStepAsync(string username, long step, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        return await Database.ExecAsync(conn, "UPDATE users SET totp_last = @s WHERE username = @u AND (totp_last IS NULL OR totp_last < @s);", ct, null,
            ("@s", step), ("@u", username.Trim())).ConfigureAwait(false) > 0;
    }

    public async Task<List<AuditRow>> ListAuditAsync(string? username, string? action, DateTimeOffset? from, int limit, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        var where = new List<string>();
        if (!string.IsNullOrWhiteSpace(username)) { where.Add("username = @u"); Database.AddParam(cmd, "@u", username.Trim()); }
        if (!string.IsNullOrWhiteSpace(action)) { where.Add("(action LIKE @a ESCAPE '\\' OR detail LIKE @a ESCAPE '\\')"); Database.AddParam(cmd, "@a", "%" + LogQuery.EscapeLike(action.Trim()) + "%"); }
        if (from is not null) { where.Add("ts >= @f"); Database.AddParam(cmd, "@f", from.Value.ToUnixTimeMilliseconds()); }
        cmd.CommandText = $"SELECT id, ts, username, ip, action, detail FROM audit_log {(where.Count == 0 ? "" : "WHERE " + string.Join(" AND ", where))} ORDER BY id DESC LIMIT @l;";
        Database.AddParam(cmd, "@l", Math.Clamp(limit, 1, 5000));
        var list = new List<AuditRow>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
            list.Add(new AuditRow(r.GetInt64(0), DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(1)), r.IsDBNull(2) ? null : r.GetString(2),
                r.IsDBNull(3) ? null : r.GetString(3), r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5)));
        return list;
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
