using XenonAnalyzer.Core.FortiGate;

namespace XenonAnalyzer.Data;

public sealed class Device
{
    public long Id { get; set; }
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
    public string? SyslogSource { get; set; }
    public string? ApiUser { get; set; }
    /// <summary>Şifreli API token (Service katmanı çözer). API yanıtlarında asla dönmez.</summary>
    public string? ApiTokenProtected { get; set; }
    public string? Vdom { get; set; }

    public CertificateMode CertMode { get; set; } = CertificateMode.NotConfigured;
    public string? CertSha256 { get; set; }
    public string? CaPem { get; set; }
    public bool AllowNameMismatch { get; set; }

    public string? Serial { get; set; }
    public string? Model { get; set; }
    public string? Version { get; set; }
    public string? Hostname { get; set; }
    public DateTimeOffset? LastCheck { get; set; }
    public DateTimeOffset? LastOk { get; set; }
    public string? LastStatus { get; set; }

    public bool MonitorEnabled { get; set; } = true;
    public int PollSeconds { get; set; } = 60;

    /// <summary>Son bağlantı testi sonuçları (JSON).</summary>
    public string? Checks { get; set; }

    /// <summary>Bu cihazdan syslog'un geleceği IP.</summary>
    public string EffectiveSyslogSource => string.IsNullOrWhiteSpace(SyslogSource) ? Host : SyslogSource!;
}

/// <summary>FortiGate cihaz kayıtları.</summary>
public sealed class DeviceStore
{
    private const string Columns =
        "id, name, host, port, syslog_source, api_token, serial, model, version, hostname, last_check, last_status, " +
        "api_user, vdom, cert_mode, cert_sha256, ca_pem, allow_name_mismatch, last_ok, monitor_enabled, poll_seconds, checks";

    private readonly Database _db;

    public DeviceStore(Database db) => _db = db;

    public async Task<List<Device>> ListAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = $"SELECT {Columns} FROM devices ORDER BY name;";
        var list = new List<Device>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            DateTimeOffset? T(int i) => r.IsDBNull(i) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(i));
            list.Add(new Device
            {
                Id = r.GetInt64(0), Name = r.GetString(1), Host = r.GetString(2), Port = r.GetInt32(3), SyslogSource = S(4),
                ApiTokenProtected = S(5), Serial = S(6), Model = S(7), Version = S(8), Hostname = S(9),
                LastCheck = T(10), LastStatus = S(11), ApiUser = S(12), Vdom = S(13),
                CertMode = (CertificateMode)r.GetInt32(14), CertSha256 = S(15), CaPem = S(16), AllowNameMismatch = r.GetInt32(17) != 0,
                LastOk = T(18), MonitorEnabled = r.GetInt32(19) != 0, PollSeconds = r.GetInt32(20), Checks = S(21),
            });
        }
        return list;
    }

    public async Task<Device?> GetAsync(long id, CancellationToken ct)
        => (await ListAsync(ct).ConfigureAwait(false)).FirstOrDefault(d => d.Id == id);

    public async Task<long> AddAsync(Device d, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn,
            "INSERT INTO devices (name, host, port, syslog_source, api_token, api_user, vdom, monitor_enabled, poll_seconds, created) " +
            "VALUES (@n, @h, @p, @s, @t, @u, @v, @m, @ps, @c);", ct, null,
            ("@n", d.Name), ("@h", d.Host), ("@p", d.Port), ("@s", d.SyslogSource), ("@t", d.ApiTokenProtected),
            ("@u", d.ApiUser), ("@v", d.Vdom), ("@m", d.MonitorEnabled ? 1 : 0), ("@ps", d.PollSeconds),
            ("@c", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
    }

    public async Task UpdateAsync(Device d, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            UPDATE devices SET name = @n, host = @h, port = @p, syslog_source = @s, api_token = @t,
                serial = @se, model = @m, version = @v, hostname = @hn, last_check = @lc, last_status = @ls,
                api_user = @u, vdom = @vd, cert_mode = @cm, cert_sha256 = @cs, ca_pem = @ca, allow_name_mismatch = @an,
                last_ok = @lo, monitor_enabled = @me, poll_seconds = @ps, checks = @ck
            WHERE id = @id;
            """, ct, null,
            ("@n", d.Name), ("@h", d.Host), ("@p", d.Port), ("@s", d.SyslogSource), ("@t", d.ApiTokenProtected),
            ("@se", d.Serial), ("@m", d.Model), ("@v", d.Version), ("@hn", d.Hostname),
            ("@lc", d.LastCheck?.ToUnixTimeMilliseconds()), ("@ls", d.LastStatus),
            ("@u", d.ApiUser), ("@vd", d.Vdom), ("@cm", (int)d.CertMode), ("@cs", d.CertSha256), ("@ca", d.CaPem),
            ("@an", d.AllowNameMismatch ? 1 : 0), ("@lo", d.LastOk?.ToUnixTimeMilliseconds()), ("@me", d.MonitorEnabled ? 1 : 0),
            ("@ps", d.PollSeconds), ("@ck", d.Checks), ("@id", d.Id)).ConfigureAwait(false);
    }

    public async Task DeleteAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM devices WHERE id = @id; DELETE FROM metrics WHERE device_id = @id; DELETE FROM snapshots WHERE device_id = @id;",
            ct, null, ("@id", id)).ConfigureAwait(false);
    }
}
