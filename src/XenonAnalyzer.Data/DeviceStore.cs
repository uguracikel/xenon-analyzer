namespace XenonAnalyzer.Data;

public sealed class Device
{
    public long Id { get; set; }
    public string Name { get; set; } = "";
    public string Host { get; set; } = "";
    public int Port { get; set; } = 443;
    public string? SyslogSource { get; set; }
    /// <summary>Şifreli API token (Service katmanı çözer). API yanıtlarında asla dönmez.</summary>
    public string? ApiTokenProtected { get; set; }
    public string? CertThumbprint { get; set; }
    public string? Serial { get; set; }
    public string? Model { get; set; }
    public string? Version { get; set; }
    public string? Hostname { get; set; }
    public DateTimeOffset? LastCheck { get; set; }
    public string? LastStatus { get; set; }

    /// <summary>Bu cihazdan syslog'un geleceği IP.</summary>
    public string EffectiveSyslogSource => string.IsNullOrWhiteSpace(SyslogSource) ? Host : SyslogSource!;
}

/// <summary>FortiGate cihaz kayıtları.</summary>
public sealed class DeviceStore
{
    private readonly Database _db;

    public DeviceStore(Database db) => _db = db;

    public async Task<List<Device>> ListAsync(CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT id, name, host, port, syslog_source, api_token, cert_thumbprint, serial, model, version, hostname, last_check, last_status FROM devices ORDER BY name;";
        var list = new List<Device>();
        await using var r = await cmd.ExecuteReaderAsync(ct).ConfigureAwait(false);
        while (await r.ReadAsync(ct).ConfigureAwait(false))
        {
            string? S(int i) => r.IsDBNull(i) ? null : r.GetString(i);
            list.Add(new Device
            {
                Id = r.GetInt64(0), Name = r.GetString(1), Host = r.GetString(2), Port = r.GetInt32(3), SyslogSource = S(4),
                ApiTokenProtected = S(5), CertThumbprint = S(6), Serial = S(7), Model = S(8), Version = S(9), Hostname = S(10),
                LastCheck = r.IsDBNull(11) ? null : DateTimeOffset.FromUnixTimeMilliseconds(r.GetInt64(11)), LastStatus = S(12),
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
            "INSERT INTO devices (name, host, port, syslog_source, api_token, created) VALUES (@n, @h, @p, @s, @t, @c);", ct, null,
            ("@n", d.Name), ("@h", d.Host), ("@p", d.Port), ("@s", d.SyslogSource), ("@t", d.ApiTokenProtected),
            ("@c", DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())).ConfigureAwait(false);
        return Convert.ToInt64(await Database.ScalarAsync(conn, "SELECT last_insert_rowid();", ct).ConfigureAwait(false));
    }

    public async Task UpdateAsync(Device d, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, """
            UPDATE devices SET name = @n, host = @h, port = @p, syslog_source = @s, api_token = @t, cert_thumbprint = @ct,
                serial = @se, model = @m, version = @v, hostname = @hn, last_check = @lc, last_status = @ls
            WHERE id = @id;
            """, ct, null,
            ("@n", d.Name), ("@h", d.Host), ("@p", d.Port), ("@s", d.SyslogSource), ("@t", d.ApiTokenProtected), ("@ct", d.CertThumbprint),
            ("@se", d.Serial), ("@m", d.Model), ("@v", d.Version), ("@hn", d.Hostname),
            ("@lc", d.LastCheck?.ToUnixTimeMilliseconds()), ("@ls", d.LastStatus), ("@id", d.Id)).ConfigureAwait(false);
    }

    public async Task DeleteAsync(long id, CancellationToken ct)
    {
        await using var conn = await _db.OpenAsync(ct).ConfigureAwait(false);
        await Database.ExecAsync(conn, "DELETE FROM devices WHERE id = @id;", ct, null, ("@id", id)).ConfigureAwait(false);
    }
}
