using System.Data;
using System.Data.Common;

namespace XenonAnalyzer.Data;

/// <summary>
/// Veritabanı bağlantı fabrikası ve şema yönetimi (SQLite).
/// Tek yazar bağlantısı + gerektiğinde açılan okuyucu bağlantılar kullanılır (WAL modu).
/// </summary>
public sealed class Database
{
    public const int SchemaVersion = 8;

    private readonly DbProviderFactory _factory;
    private readonly string _connectionString;

    public Database(DbProviderFactory factory, string databasePath)
    {
        _factory = factory;
        DatabasePath = databasePath;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);

        var csb = _factory.CreateConnectionStringBuilder() ?? new DbConnectionStringBuilder();
        csb["Data Source"] = databasePath;
        csb["Pooling"] = true;
        _connectionString = csb.ConnectionString;
    }

    public string DatabasePath { get; }

    public async Task<DbConnection> OpenAsync(CancellationToken ct = default)
    {
        var conn = _factory.CreateConnection() ?? throw new InvalidOperationException("Veritabanı sağlayıcısı bağlantı oluşturamadı.");
        conn.ConnectionString = _connectionString;
        await conn.OpenAsync(ct).ConfigureAwait(false);
        await ExecAsync(conn, "PRAGMA busy_timeout=10000; PRAGMA foreign_keys=ON;", ct).ConfigureAwait(false);
        return conn;
    }

    /// <summary>Şemayı oluşturur veya günceller. Uygulama açılışında bir kez çağrılır.</summary>
    public async Task InitializeAsync(CancellationToken ct = default)
    {
        await using var conn = await OpenAsync(ct).ConfigureAwait(false);
        await ExecAsync(conn, "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA auto_vacuum=INCREMENTAL;", ct).ConfigureAwait(false);

        await ExecAsync(conn, "CREATE TABLE IF NOT EXISTS schema_info (version INTEGER NOT NULL);", ct).ConfigureAwait(false);
        var current = Convert.ToInt32(await ScalarAsync(conn, "SELECT COALESCE(MAX(version), 0) FROM schema_info;", ct).ConfigureAwait(false));

        if (current < 1)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V1)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (1);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 2)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V2)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (2);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 3)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V3)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (3);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 4)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V4)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (4);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 5)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V5)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (5);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 6)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V6)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (6);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 7)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V7)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (7);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }

        if (current < 8)
        {
            await using var tx = await conn.BeginTransactionAsync(ct).ConfigureAwait(false);
            foreach (var sql in Schema.V8)
            {
                await ExecAsync(conn, sql, ct, tx).ConfigureAwait(false);
            }
            await ExecAsync(conn, "INSERT INTO schema_info (version) VALUES (8);", ct, tx).ConfigureAwait(false);
            await tx.CommitAsync(ct).ConfigureAwait(false);
        }
    }

    public long GetDatabaseSizeBytes()
    {
        long size = 0;
        foreach (var suffix in new[] { "", "-wal", "-shm" })
        {
            var f = new FileInfo(DatabasePath + suffix);
            if (f.Exists) size += f.Length;
        }
        return size;
    }

    // ------------------------------------------------------------------ yardımcılar

    internal static async Task<int> ExecAsync(DbConnection conn, string sql, CancellationToken ct, DbTransaction? tx = null, params (string Name, object? Value)[] parameters)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        foreach (var (name, value) in parameters) AddParam(cmd, name, value);
        return await cmd.ExecuteNonQueryAsync(ct).ConfigureAwait(false);
    }

    internal static async Task<object?> ScalarAsync(DbConnection conn, string sql, CancellationToken ct, DbTransaction? tx = null, params (string Name, object? Value)[] parameters)
    {
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = sql;
        cmd.Transaction = tx;
        foreach (var (name, value) in parameters) AddParam(cmd, name, value);
        var r = await cmd.ExecuteScalarAsync(ct).ConfigureAwait(false);
        return r is DBNull ? null : r;
    }

    internal static DbParameter AddParam(DbCommand cmd, string name, object? value)
    {
        var p = cmd.CreateParameter();
        p.ParameterName = name;
        p.Value = value ?? DBNull.Value;
        cmd.Parameters.Add(p);
        return p;
    }
}

internal static class Schema
{
    /// <summary>Logs tablosundaki kolonlar (id hariç), sırasıyla. LogWriter ve LogQuery bu listeyi kullanır.</summary>
    public static readonly string[] LogColumns =
    [
        "ts", "received", "device", "category", "event_kind",
        "devid", "devname", "vd", "logid", "type", "subtype", "eventtype", "level", "action",
        "srcip", "srcport", "srcintf", "srccountry", "dstip", "dstport", "dstintf", "dstcountry",
        "policyid", "service", "proto", "app", "appcat", "usr", "grp", "sentbyte", "rcvdbyte", "duration",
        "attack", "attackid", "severity", "virus", "url", "hostname", "catdesc", "msg", "logdesc",
        "remip", "tunneltype", "tunnelid", "status", "reason", "fields", "srcname", "svc", "svccat", "ioc",
    ];

    public static readonly string[] V1 =
    [
        """
        CREATE TABLE logs (
            id          INTEGER PRIMARY KEY,
            ts          INTEGER NOT NULL,   -- olay zamanı, Unix ms (UTC)
            received    INTEGER NOT NULL,   -- alınma zamanı, Unix ms (UTC)
            device      TEXT,               -- logu gönderen IP
            category    INTEGER NOT NULL,   -- LogCategory
            event_kind  INTEGER NOT NULL,   -- SecurityEventKind
            devid TEXT, devname TEXT, vd TEXT, logid TEXT, type TEXT, subtype TEXT, eventtype TEXT, level TEXT, action TEXT,
            srcip TEXT, srcport INTEGER, srcintf TEXT, srccountry TEXT,
            dstip TEXT, dstport INTEGER, dstintf TEXT, dstcountry TEXT,
            policyid INTEGER, service TEXT, proto INTEGER, app TEXT, appcat TEXT, usr TEXT, grp TEXT,
            sentbyte INTEGER, rcvdbyte INTEGER, duration INTEGER,
            attack TEXT, attackid INTEGER, severity TEXT, virus TEXT, url TEXT, hostname TEXT, catdesc TEXT,
            msg TEXT, logdesc TEXT, remip TEXT, tunneltype TEXT, tunnelid TEXT, status TEXT, reason TEXT,
            fields TEXT                     -- tüm alanlar (JSON)
        );
        """,
        "CREATE INDEX ix_logs_ts ON logs (ts);",
        "CREATE INDEX ix_logs_cat_ts ON logs (category, ts);",
        "CREATE INDEX ix_logs_kind_ts ON logs (event_kind, ts) WHERE event_kind <> 0;",
        "CREATE INDEX ix_logs_srcip_ts ON logs (srcip, ts);",
        """
        CREATE TABLE parse_errors (
            id INTEGER PRIMARY KEY,
            received INTEGER NOT NULL,
            source TEXT,
            error TEXT,
            text TEXT
        );
        """,
        "CREATE INDEX ix_parse_errors_received ON parse_errors (received);",
        """
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL UNIQUE COLLATE NOCASE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'admin',
            created INTEGER NOT NULL,
            last_login INTEGER,
            failed_count INTEGER NOT NULL DEFAULT 0,
            locked_until INTEGER
        );
        """,
        """
        CREATE TABLE audit_log (
            id INTEGER PRIMARY KEY,
            ts INTEGER NOT NULL,
            username TEXT,
            ip TEXT,
            action TEXT NOT NULL,
            detail TEXT
        );
        """,
        """
        CREATE TABLE settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        """,
    ];

    public static readonly string[] V2 =
    [
        """
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY,
            ts INTEGER NOT NULL,
            rule_id TEXT NOT NULL,
            rule_name TEXT NOT NULL,
            level INTEGER NOT NULL,
            key TEXT,
            count INTEGER NOT NULL,
            first_seen INTEGER,
            last_seen INTEGER,
            country TEXT,
            message TEXT NOT NULL,
            acknowledged INTEGER NOT NULL DEFAULT 0,
            ack_by TEXT,
            ack_ts INTEGER,
            notify_result TEXT
        );
        """,
        "CREATE INDEX ix_alerts_ts ON alerts (ts);",
    ];

    public static readonly string[] V3 =
    [
        """
        CREATE TABLE devices (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER NOT NULL DEFAULT 443,
            syslog_source TEXT,             -- logların geldiği IP (boşsa host)
            api_token TEXT,                 -- şifreli (DataProtection)
            cert_thumbprint TEXT,           -- ilk bağlantıda sabitlenen sertifika (TOFU)
            serial TEXT,
            model TEXT,
            version TEXT,
            hostname TEXT,
            last_check INTEGER,
            last_status TEXT,
            created INTEGER NOT NULL
        );
        """,
    ];

    public static readonly string[] V8 =
    [
        // Yapılandırma denetimi: ham yedek saklanmaz; yalnızca bulgular ve gizli değerleri çıkarılmış, şifreli karşılaştırma özeti
        """
        CREATE TABLE config_audits (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device TEXT NOT NULL,
            ts INTEGER NOT NULL,
            by_user TEXT,
            file_name TEXT,
            sha256 TEXT NOT NULL,
            result TEXT NOT NULL,          -- AuditResult (JSON)
            snapshot TEXT NOT NULL         -- ConfigSnapshot (gzip + DataProtection)
        );
        """,
        "CREATE INDEX ix_config_audits_dev ON config_audits (device, ts);",
        """
        CREATE TABLE config_accepts (
            device TEXT NOT NULL,
            key TEXT NOT NULL,
            note TEXT NOT NULL,
            by_user TEXT,
            ts INTEGER NOT NULL,
            PRIMARY KEY (device, key)
        );
        """,
    ];

    public static readonly string[] V7 =
    [
        // Kullanıcı: iki aşamalı doğrulama (TOTP) ve kimlik kaynağı (yerel / LDAP)
        "ALTER TABLE users ADD COLUMN totp_secret TEXT;",
        "ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE users ADD COLUMN totp_last INTEGER;",
        "ALTER TABLE users ADD COLUMN auth_source TEXT NOT NULL DEFAULT 'local';",
        "CREATE INDEX ix_audit_ts ON audit_log (ts);",

        // Vaka: ilk müdahale zamanı (MTTA) ve eskalasyon
        "ALTER TABLE incidents ADD COLUMN ack_ts INTEGER;",
        "ALTER TABLE incidents ADD COLUMN esc_level INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE incidents ADD COLUMN esc_ts INTEGER;",
        "UPDATE incidents SET ack_ts = (SELECT MIN(n.ts) FROM incident_notes n WHERE n.incident_id = incidents.id AND n.kind = 'status') WHERE status <> 'open';",

        // Cihaz izleme (ping / port / HTTP / SNMP / RTSP)
        """
        CREATE TABLE monitors (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            host TEXT NOT NULL,
            port INTEGER,
            path TEXT,
            community TEXT,
            device_type TEXT,
            grp TEXT,
            parent TEXT,
            interval_sec INTEGER NOT NULL DEFAULT 60,
            timeout_ms INTEGER NOT NULL DEFAULT 2000,
            fail_threshold INTEGER NOT NULL DEFAULT 2,
            enabled INTEGER NOT NULL DEFAULT 1,
            tls_ignore INTEGER NOT NULL DEFAULT 0,
            note TEXT,
            created INTEGER NOT NULL,
            status TEXT,
            last_change INTEGER,
            last_check INTEGER,
            latency REAL,
            last_error TEXT,
            info TEXT
        );
        """,
        "CREATE TABLE monitor_checks (monitor_id INTEGER NOT NULL, ts INTEGER NOT NULL, up INTEGER NOT NULL, latency REAL);",
        "CREATE INDEX ix_monitor_checks ON monitor_checks (monitor_id, ts);",
        "CREATE INDEX ix_monitor_checks_ts ON monitor_checks (ts);",
        "CREATE TABLE monitor_events (id INTEGER PRIMARY KEY, monitor_id INTEGER NOT NULL, ts INTEGER NOT NULL, up INTEGER NOT NULL, message TEXT);",
        "CREATE INDEX ix_monitor_events ON monitor_events (monitor_id, ts);",

        // Bilgi bankası
        """
        CREATE TABLE kb_articles (
            id INTEGER PRIMARY KEY,
            title TEXT NOT NULL,
            body TEXT NOT NULL,
            rule_ids TEXT,
            tags TEXT,
            builtin INTEGER NOT NULL DEFAULT 0,
            created INTEGER NOT NULL,
            updated INTEGER NOT NULL,
            author TEXT
        );
        """,

        // Log bütünlüğü: günlük SHA-256 zinciri
        "CREATE TABLE log_digests (day TEXT PRIMARY KEY, first_id INTEGER, last_id INTEGER, count INTEGER NOT NULL, hash TEXT NOT NULL, prev_hash TEXT, created INTEGER NOT NULL);",
    ];

    public static readonly string[] V6 =
    [
        // Shadow IT / yapay zekâ servis sınıflandırması ve tehdit istihbaratı eşleşmesi
        "ALTER TABLE logs ADD COLUMN svc TEXT;",
        "ALTER TABLE logs ADD COLUMN svccat TEXT;",
        "ALTER TABLE logs ADD COLUMN ioc TEXT;",
        "CREATE INDEX ix_logs_svccat_ts ON logs (svccat, ts) WHERE svccat IS NOT NULL;",
        "CREATE INDEX ix_logs_ioc_ts ON logs (ts) WHERE ioc IS NOT NULL;",
        "INSERT INTO maintenance (key, value) SELECT 'backfill_svc_upto', COALESCE(MAX(id), 0) FROM logs;",

        // MITRE ve vaka bağlantısı
        "ALTER TABLE alerts ADD COLUMN mitre TEXT;",
        "ALTER TABLE alerts ADD COLUMN incident_id INTEGER;",
        "CREATE INDEX ix_alerts_incident ON alerts (incident_id) WHERE incident_id IS NOT NULL;",

        """
        CREATE TABLE incidents (
            id INTEGER PRIMARY KEY,
            created INTEGER NOT NULL,
            updated INTEGER NOT NULL,
            title TEXT NOT NULL,
            severity INTEGER NOT NULL,
            status TEXT NOT NULL,
            assignee TEXT,
            description TEXT,
            created_by TEXT,
            key TEXT,
            mitre TEXT,
            closed INTEGER
        );
        """,
        "CREATE INDEX ix_incidents_status ON incidents (status, updated);",
        """
        CREATE TABLE incident_notes (
            id INTEGER PRIMARY KEY,
            incident_id INTEGER NOT NULL,
            ts INTEGER NOT NULL,
            author TEXT,
            kind TEXT NOT NULL,
            text TEXT NOT NULL
        );
        """,
        "CREATE INDEX ix_incident_notes ON incident_notes (incident_id, ts);",

        """
        CREATE TABLE playbook_runs (
            id INTEGER PRIMARY KEY,
            ts INTEGER NOT NULL,
            playbook_id TEXT NOT NULL,
            playbook_name TEXT NOT NULL,
            alert_id INTEGER,
            result TEXT NOT NULL
        );
        """,
        "CREATE INDEX ix_playbook_runs_ts ON playbook_runs (ts);",

        """
        CREATE TABLE report_files (
            id INTEGER PRIMARY KEY,
            ts INTEGER NOT NULL,
            name TEXT NOT NULL,
            template TEXT NOT NULL,
            format TEXT NOT NULL,
            path TEXT NOT NULL,
            size INTEGER NOT NULL,
            schedule_id TEXT,
            created_by TEXT
        );
        """,

        // Saatlik trafik özeti (anomali taban çizgisi ve varlık grafikleri için)
        """
        CREATE TABLE traffic_hourly (
            hour INTEGER NOT NULL,
            srcip TEXT NOT NULL,
            device TEXT NOT NULL,
            who TEXT,
            sent INTEGER NOT NULL,
            rcvd INTEGER NOT NULL,
            sessions INTEGER NOT NULL,
            shadow_sent INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (hour, srcip, device)
        );
        """,
        "CREATE INDEX ix_traffic_hourly_src ON traffic_hourly (srcip, hour);",

        """
        CREATE TABLE assets (
            id INTEGER PRIMARY KEY,
            akey TEXT NOT NULL UNIQUE,
            mac TEXT,
            ip TEXT,
            hostname TEXT,
            os TEXT,
            devtype TEXT,
            vendor TEXT,
            who TEXT,
            device TEXT,
            intf TEXT,
            first_seen INTEGER NOT NULL,
            last_seen INTEGER NOT NULL,
            note TEXT
        );
        """,
        "CREATE INDEX ix_assets_last ON assets (last_seen);",
    ];

    public static readonly string[] V5 =
    [
        // Kullanıcı adı olmayan ağlarda bilgisayar adı ("srcname") gösterilir
        "ALTER TABLE logs ADD COLUMN srcname TEXT;",
        "CREATE TABLE maintenance (key TEXT PRIMARY KEY, value TEXT);",
        // Eski kayıtlar arka planda parça parça doldurulur (servis açılışını bekletmez)
        "INSERT INTO maintenance (key, value) SELECT 'backfill_srcname_upto', COALESCE(MAX(id), 0) FROM logs;",
    ];

    public static readonly string[] V4 =
    [
        // Salt okunur API bağlantısı için ek alanlar
        "ALTER TABLE devices ADD COLUMN api_user TEXT;",
        "ALTER TABLE devices ADD COLUMN vdom TEXT;",
        "ALTER TABLE devices ADD COLUMN cert_mode INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE devices ADD COLUMN cert_sha256 TEXT;",
        "ALTER TABLE devices ADD COLUMN ca_pem TEXT;",
        "ALTER TABLE devices ADD COLUMN allow_name_mismatch INTEGER NOT NULL DEFAULT 0;",
        "ALTER TABLE devices ADD COLUMN last_ok INTEGER;",
        "ALTER TABLE devices ADD COLUMN monitor_enabled INTEGER NOT NULL DEFAULT 1;",
        "ALTER TABLE devices ADD COLUMN poll_seconds INTEGER NOT NULL DEFAULT 60;",
        "ALTER TABLE devices ADD COLUMN checks TEXT;",
        // Eski sürümün otomatik (TOFU, SHA-1) sabitlemesi geçersiz: kullanıcının onayı gerekir
        "UPDATE devices SET cert_thumbprint = NULL;",
        """
        CREATE TABLE metrics (
            device_id INTEGER NOT NULL,
            ts INTEGER NOT NULL,           -- Unix ms
            key TEXT NOT NULL,             -- cpu, mem, disk, sessions, setuprate, if.<ad>.rx_bps, vpn.<ad>.up ...
            value REAL NOT NULL
        );
        """,
        "CREATE INDEX ix_metrics_dev_key_ts ON metrics (device_id, key, ts);",
        "CREATE INDEX ix_metrics_ts ON metrics (ts);",
        """
        CREATE TABLE snapshots (
            device_id INTEGER NOT NULL,
            kind TEXT NOT NULL,            -- system, interfaces, ipsec, sslvpn, ha
            ts INTEGER NOT NULL,
            json TEXT NOT NULL,
            PRIMARY KEY (device_id, kind)
        );
        """,
    ];
}
