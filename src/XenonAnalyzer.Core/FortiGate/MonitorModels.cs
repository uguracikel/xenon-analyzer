using System.Globalization;
using System.Text.Json.Nodes;

namespace XenonAnalyzer.Core.FortiGate;

/// <summary>Bir ölçümün kaynakta bulunup bulunmadığı. Desteklenmeyen değerler asla sıfır gösterilmez.</summary>
public sealed record SystemMetrics(
    double? CpuPercent,
    double? MemPercent,
    double? DiskPercent,
    long? Sessions,
    long? SessionSetupRate,
    long? UptimeSeconds,
    IReadOnlyList<SensorReading> Temperatures);

public sealed record SensorReading(string Name, double Value, string? Unit, bool Alarm);

public sealed record InterfaceStat(
    string Name,
    string? Alias,
    string? Ip,
    string? Role,
    string? Type,
    bool? AdminUp,
    bool? Link,
    long? SpeedMbps,
    long? RxBytes,
    long? TxBytes,
    long? RxPackets,
    long? TxPackets,
    long? RxErrors,
    long? TxErrors);

public sealed record IpsecTunnel(
    string Name,
    string? RemoteGateway,
    string? Type,
    bool Up,
    int SelectorsUp,
    int SelectorsTotal,
    long? RxBytes,
    long? TxBytes,
    long? UptimeSeconds,
    string? User,
    string? Parent = null)
{
    /// <summary>Dial-up (uzak kullanıcı) tüneli mi? Bunlar bağlanıp ayrıldıkça açılıp kapanır; alarm üretmez.</summary>
    public bool IsDialup => Parent is not null || RemoteGateway is null || RemoteGateway == "0.0.0.0"
                            || string.Equals(Type, "dialup", StringComparison.OrdinalIgnoreCase);
}

public sealed record SslVpnUser(string User, string? RemoteHost, DateTimeOffset? LoginTime, long? DurationSeconds, long? RxBytes, long? TxBytes);

public sealed record HaStatus(string? Mode, IReadOnlyList<HaMember> Members);

public sealed record HaMember(string? Hostname, string? Serial, string? Role, double? CpuPercent, double? MemPercent, long? Sessions);

/// <summary>
/// FortiOS REST API (7.0–7.6) monitor yanıtlarını ayrıştırır. Alan bulunmazsa null döner;
/// hiçbir değer uydurulmaz.
/// </summary>
public static class MonitorParser
{
    /// <summary>/api/v2/monitor/system/resource/usage</summary>
    public static SystemMetrics ParseResourceUsage(JsonNode? root, JsonNode? sensors = null, long? uptime = null)
    {
        var r = root?["results"];
        return new SystemMetrics(
            Current(r?["cpu"]),
            Current(r?["mem"]),
            Current(r?["disk"]),
            (long?)Current(r?["session"]),
            (long?)Current(r?["setuprate"]),
            uptime,
            ParseSensors(sensors));
    }

    /// <summary>Kaynak kullanımı dizilerinden "current" değerini okur: [{ "current": 12, ... }] veya { "current": 12 }.</summary>
    internal static double? Current(JsonNode? n)
    {
        if (n is JsonArray a) n = a.Count > 0 ? a[0] : null;
        return Num(n?["current"]);
    }

    /// <summary>/api/v2/monitor/system/sensor-info (yalnızca sıcaklık sensörleri)</summary>
    public static IReadOnlyList<SensorReading> ParseSensors(JsonNode? root)
    {
        var list = new List<SensorReading>();
        if (root?["results"] is not JsonArray arr) return list;
        foreach (var s in arr)
        {
            var type = Str(s?["type"]);
            if (type is not null && !type.Contains("temp", StringComparison.OrdinalIgnoreCase)) continue;
            var v = Num(s?["value"]);
            var name = Str(s?["name"]);
            if (v is null || name is null) continue;
            list.Add(new SensorReading(name, v.Value, Str(s?["unit"]) ?? "°C", Bool(s?["alarm"]) ?? false));
        }
        return list;
    }

    /// <summary>
    /// /api/v2/monitor/system/interface (+ isteğe bağlı /api/v2/cmdb/system/interface rol/tip/ip bilgisi).
    /// </summary>
    public static List<InterfaceStat> ParseInterfaces(JsonNode? monitor, JsonNode? cmdb)
    {
        var config = new Dictionary<string, JsonNode?>(StringComparer.OrdinalIgnoreCase);
        if (cmdb?["results"] is JsonArray ca)
        {
            foreach (var c in ca)
            {
                var n = Str(c?["name"]);
                if (n is not null) config[n] = c;
            }
        }

        var list = new List<InterfaceStat>();
        if (monitor?["results"] is not JsonObject mo) return list;
        foreach (var (name, i) in mo)
        {
            if (i is null) continue;
            config.TryGetValue(name, out var c);
            var ip = Str(i["ip"]);
            var mask = Num(i["mask"]);
            if (ip is "0.0.0.0") ip = null;
            if (ip is not null && mask is > 0 and <= 32) ip += "/" + mask.Value.ToString(CultureInfo.InvariantCulture);
            ip ??= CmdbIp(c);

            list.Add(new InterfaceStat(
                name,
                Str(i["alias"]) ?? Str(c?["alias"]),
                ip,
                Str(c?["role"]),
                Str(c?["type"]),
                Str(c?["status"]) is { } st ? st == "up" : null,
                Bool(i["link"]),
                (long?)Num(i["speed"]),
                (long?)Num(i["rx_bytes"]),
                (long?)Num(i["tx_bytes"]),
                (long?)Num(i["rx_packets"]),
                (long?)Num(i["tx_packets"]),
                (long?)Num(i["rx_errors"]),
                (long?)Num(i["tx_errors"])));
        }
        return list.OrderBy(x => x.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static string? CmdbIp(JsonNode? c)
    {
        // cmdb "ip": "192.168.1.99 255.255.255.0"
        var v = Str(c?["ip"]);
        if (v is null) return null;
        var parts = v.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts[0] == "0.0.0.0") return null;
        if (parts.Length == 2 && System.Net.IPAddress.TryParse(parts[1], out var m))
        {
            var bits = m.GetAddressBytes().Sum(b => System.Numerics.BitOperations.PopCount(b));
            return $"{parts[0]}/{bits}";
        }
        return parts[0];
    }

    /// <summary>/api/v2/monitor/vpn/ipsec</summary>
    public static List<IpsecTunnel> ParseIpsec(JsonNode? root)
    {
        var list = new List<IpsecTunnel>();
        if (root?["results"] is not JsonArray arr) return list;
        foreach (var t in arr)
        {
            if (t is null) continue;
            var proxies = t["proxyid"] as JsonArray;
            var total = proxies?.Count ?? 0;
            var up = proxies?.Count(p => string.Equals(Str(p?["status"]), "up", StringComparison.OrdinalIgnoreCase)) ?? 0;
            long? rx = (long?)Num(t["incoming_bytes"]);
            long? tx = (long?)Num(t["outgoing_bytes"]);
            if (rx is null && proxies is not null) rx = proxies.Sum(p => (long?)Num(p?["incoming_bytes"]) ?? 0);
            if (tx is null && proxies is not null) tx = proxies.Sum(p => (long?)Num(p?["outgoing_bytes"]) ?? 0);
            var expire = proxies?.Select(p => Num(p?["expire"])).FirstOrDefault(x => x is not null);

            list.Add(new IpsecTunnel(
                Str(t["name"]) ?? "?",
                Str(t["rgwy"]),
                Str(t["type"]) ?? Str(t["wizard-type"]),
                up > 0,
                up,
                total,
                rx,
                tx,
                (long?)Num(t["creation_time"]),
                Str(t["xauth_user"]) ?? Str(t["username"]),
                Str(t["parent"])));
        }
        return list;
    }

    /// <summary>/api/v2/monitor/vpn/ssl</summary>
    public static List<SslVpnUser> ParseSslVpn(JsonNode? root, DateTimeOffset now)
    {
        var list = new List<SslVpnUser>();
        if (root?["results"] is not JsonArray arr) return list;
        foreach (var u in arr)
        {
            if (u is null) continue;
            var login = Num(u["last_login_time"]);
            DateTimeOffset? loginTs = login is > 0 ? DateTimeOffset.FromUnixTimeSeconds((long)login.Value) : null;
            long? rx = null, tx = null;
            if (u["subsessions"] is JsonArray subs && subs.Count > 0)
            {
                rx = subs.Sum(s => (long?)Num(s?["in_bytes"]) ?? 0);
                tx = subs.Sum(s => (long?)Num(s?["out_bytes"]) ?? 0);
            }
            list.Add(new SslVpnUser(
                Str(u["user_name"]) ?? "?",
                Str(u["remote_host"]),
                loginTs,
                loginTs is null ? (long?)Num(u["duration"]) : (long)(now - loginTs.Value).TotalSeconds,
                rx,
                tx));
        }
        return list;
    }

    /// <summary>/api/v2/monitor/system/ha-statistics + /api/v2/cmdb/system/ha (mod)</summary>
    public static HaStatus ParseHa(JsonNode? stats, JsonNode? cmdb)
    {
        var mode = Str(cmdb?["results"]?["mode"]);
        var members = new List<HaMember>();
        if (stats?["results"] is JsonArray arr)
        {
            foreach (var m in arr)
            {
                members.Add(new HaMember(
                    Str(m?["hostname"]),
                    Str(m?["serial_no"]) ?? Str(m?["serial"]),
                    Str(m?["role"]) ?? (m?["is_master"] is { } im ? (Bool(im) == true ? "primary" : "secondary") : null),
                    Num(m?["cpu_usage"]),
                    Num(m?["mem_usage"]),
                    (long?)Num(m?["sessions"])));
            }
        }
        return new HaStatus(mode, members);
    }

    // ------------------------------------------------------------------ yardımcılar

    public static double? Num(JsonNode? n)
    {
        if (n is not JsonValue v) return null;
        if (v.TryGetValue<double>(out var d)) return d;
        if (v.TryGetValue<long>(out var l)) return l;
        if (v.TryGetValue<int>(out var i)) return i;
        if (v.TryGetValue<string>(out var s) && double.TryParse(s, NumberStyles.Float, CultureInfo.InvariantCulture, out var p)) return p;
        return null;
    }

    public static string? Str(JsonNode? n)
    {
        if (n is not JsonValue v) return null;
        if (v.TryGetValue<string>(out var s)) return string.IsNullOrEmpty(s) ? null : s;
        return v.ToJsonString().Trim('"');
    }

    public static bool? Bool(JsonNode? n)
    {
        if (n is not JsonValue v) return null;
        if (v.TryGetValue<bool>(out var b)) return b;
        if (v.TryGetValue<string>(out var s)) return s is "up" or "true" or "enable" ? true : s is "down" or "false" or "disable" ? false : null;
        if (v.TryGetValue<int>(out var i)) return i != 0;
        return null;
    }
}
