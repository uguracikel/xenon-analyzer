using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.Json.Nodes;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.FortiGate;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

/// <summary>Arayüz için hesaplanmış anlık durum (bayt/sn oranları dahil).</summary>
public sealed record InterfaceView(
    string Name, string? Alias, string? Ip, string? Role, string? Type, bool? AdminUp, bool? Link, long? SpeedMbps,
    double? RxBps, double? TxBps, double? RxPps, double? TxPps, long? RxBytes, long? TxBytes, long? RxPackets, long? TxPackets,
    long? RxErrors, long? TxErrors, double? UtilizationPercent, DateTimeOffset? LastChange);

public sealed record SdwanMember(string Sla, string Member, string? Status, double? LatencyMs, double? JitterMs, double? PacketLossPercent);

/// <summary>Bir cihazın en son toplanan durumu (bellekte ve snapshots tablosunda).</summary>
public sealed class DeviceLiveState
{
    public long DeviceId { get; init; }
    public DateTimeOffset? LastPoll { get; set; }
    public DateTimeOffset? LastSuccess { get; set; }
    public string? LastError { get; set; }
    public int ConsecutiveFailures { get; set; }
    public SystemMetrics? System { get; set; }
    public List<InterfaceView> Interfaces { get; set; } = [];
    public List<IpsecTunnel> Ipsec { get; set; } = [];
    public List<SslVpnUser> SslVpn { get; set; } = [];
    public HaStatus? Ha { get; set; }
    public List<SdwanMember> Sdwan { get; set; } = [];
    /// <summary>Kaynakta bulunamayan (desteklenmeyen/yetkisiz) uç noktalar ve nedenleri.</summary>
    public Dictionary<string, string> Unsupported { get; set; } = [];
    public bool Online => LastSuccess is not null && ConsecutiveFailures == 0;
}

/// <summary>
/// FortiGate'leri salt okunur REST API ile yoklar (varsayılan dakikada bir): sistem kaynakları, sensörler,
/// arayüzler, SD-WAN, IPsec/SSL VPN ve HA. Metrikleri zaman serisine yazar, durum değişikliklerinde
/// alarm motorunu tetikler. Hiçbir koşulda FortiGate'e yazmaz.
/// </summary>
public sealed class MonitoringService : BackgroundService
{
    private readonly DeviceStore _devices;
    private readonly DeviceService _deviceService;
    private readonly MetricStore _metrics;
    private readonly AlertEngine _alerts;
    private readonly ILogger<MonitoringService> _logger;
    private readonly ConcurrentDictionary<long, DeviceLiveState> _state = new();
    private readonly ConcurrentDictionary<long, DateTimeOffset> _nextPoll = new();
    private readonly ConcurrentDictionary<(long, string), (long Rx, long Tx, long RxP, long TxP, long RxE, long TxE, DateTimeOffset Ts)> _counters = new();
    private readonly ConcurrentDictionary<(long, string), int> _breach = new();
    private readonly ConcurrentDictionary<(long, string), bool> _lastUp = new();
    private readonly ConcurrentDictionary<(long, string), DateTimeOffset> _linkChange = new();
    private readonly ConcurrentDictionary<long, string> _haSignature = new();

    public MonitoringService(DeviceStore devices, DeviceService deviceService, MetricStore metrics, AlertEngine alerts, ILogger<MonitoringService> logger)
    {
        _devices = devices;
        _deviceService = deviceService;
        _metrics = metrics;
        _alerts = alerts;
        _logger = logger;
    }

    public DeviceLiveState? Get(long id) => _state.TryGetValue(id, out var s) ? s : null;

    /// <summary>Cihazın hemen yoklanmasını ister (ayar değişince).</summary>
    public void PollSoon(long id) => _nextPoll[id] = DateTimeOffset.MinValue;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false);
        var lastPurge = DateTimeOffset.MinValue;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                var now = DateTimeOffset.UtcNow;
                var devices = await _devices.ListAsync(stoppingToken).ConfigureAwait(false);
                var due = devices.Where(d => d.MonitorEnabled && DeviceService.NotReadyReason(d) is null
                                            && (!_nextPoll.TryGetValue(d.Id, out var n) || n <= now)).ToList();

                await Parallel.ForEachAsync(due, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = stoppingToken },
                    async (d, ct) =>
                    {
                        _nextPoll[d.Id] = now.AddSeconds(Math.Clamp(d.PollSeconds, 30, 3600));
                        await PollAsync(d, ct).ConfigureAwait(false);
                    }).ConfigureAwait(false);

                foreach (var id in _state.Keys.Except(devices.Select(d => d.Id)).ToList()) _state.TryRemove(id, out _);

                if (now - lastPurge > TimeSpan.FromHours(6))
                {
                    lastPurge = now;
                    var n = await _metrics.PurgeAsync(now.AddDays(-400), stoppingToken).ConfigureAwait(false);
                    if (n > 0) _logger.LogInformation("{Count} eski metrik silindi.", n);
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "İzleme döngüsü hatası.");
            }

            try { await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
        }
    }

    public async Task PollAsync(Device d, CancellationToken ct)
    {
        var st = _state.GetOrAdd(d.Id, id => new DeviceLiveState { DeviceId = id });
        var now = DateTimeOffset.UtcNow;
        st.LastPoll = now;
        var token = _deviceService.TryUnprotect(d);
        if (token is null)
        {
            st.LastError = "API anahtarı çözülemedi; yeniden girin.";
            return;
        }

        using var c = new FortiGateClient(d, token);
        var values = new Dictionary<string, double>();
        var unsupported = new Dictionary<string, string>();

        async Task<JsonNode?> Try(string key, string path, params (string, string)[] q)
        {
            try { return await c.GetAsync(path, ct, q).ConfigureAwait(false); }
            catch (FortiGateException ex) when (ex.Status is HttpStatusCode.NotFound or HttpStatusCode.Forbidden or HttpStatusCode.BadRequest or HttpStatusCode.MethodNotAllowed)
            {
                unsupported[key] = ex.Message;
                return null;
            }
        }

        try
        {
            // Bağlantı kontrolü (zorunlu uç nokta): başarısızsa cihaz "ulaşılamıyor" sayılır
            var usage = await c.GetAsync("api/v2/monitor/system/resource/usage", ct, ("interval", "1-min")).ConfigureAwait(false);
            var sensors = await Try("sensors", "api/v2/monitor/system/sensor-info").ConfigureAwait(false);
            var perf = await Try("uptime", "api/v2/monitor/system/performance/status").ConfigureAwait(false);
            long? uptime = (long?)MonitorParser.Num(perf?["results"]?["uptime"]);
            if (uptime is null) unsupported.TryAdd("uptime", "Bu FortiOS sürümü çalışma süresini API'de vermiyor.");

            var sys = MonitorParser.ParseResourceUsage(usage, sensors, uptime);
            st.System = sys;
            Put(values, "cpu", sys.CpuPercent);
            Put(values, "mem", sys.MemPercent);
            Put(values, "disk", sys.DiskPercent);
            Put(values, "sessions", sys.Sessions);
            Put(values, "setuprate", sys.SessionSetupRate);
            if (sys.Temperatures.Count > 0) values["temp.max"] = sys.Temperatures.Max(x => x.Value);
            else unsupported.TryAdd("sensors", "Sıcaklık sensörü verisi yok (model desteklemiyor olabilir).");

            // Arayüzler
            var ifMon = await Try("interfaces", "api/v2/monitor/system/interface", ("include_vlan", "true"), ("include_aggregate", "true")).ConfigureAwait(false);
            var ifCfg = await Try("interfaces-config", "api/v2/cmdb/system/interface", ("format", "name|alias|role|type|status|ip")).ConfigureAwait(false);
            if (ifMon is not null)
            {
                var list = MonitorParser.ParseInterfaces(ifMon, ifCfg);
                st.Interfaces = list.Select(i => Rates(d.Id, i, now, values)).ToList();
            }

            // SD-WAN sağlık kontrolü (varsa: gecikme, jitter, paket kaybı)
            var sd = await Try("sdwan", "api/v2/monitor/virtual-wan/health-check").ConfigureAwait(false);
            st.Sdwan = ParseSdwan(sd);
            foreach (var m in st.Sdwan)
            {
                Put(values, $"wan.{m.Member}.latency", m.LatencyMs);
                Put(values, $"wan.{m.Member}.loss", m.PacketLossPercent);
                Put(values, $"wan.{m.Member}.jitter", m.JitterMs);
            }

            // VPN
            var ipsec = await Try("ipsec", "api/v2/monitor/vpn/ipsec").ConfigureAwait(false);
            if (ipsec is not null)
            {
                st.Ipsec = MonitorParser.ParseIpsec(ipsec);
                foreach (var t in st.Ipsec)
                {
                    values[$"vpn.{t.Name}.up"] = t.Up ? 1 : 0;
                    VpnRate(d.Id, t, now, values);
                }
                values["vpn.ipsec.up"] = st.Ipsec.Count(t => t.Up);
            }
            var ssl = await Try("sslvpn", "api/v2/monitor/vpn/ssl").ConfigureAwait(false);
            if (ssl is not null)
            {
                st.SslVpn = MonitorParser.ParseSslVpn(ssl, now);
                values["vpn.ssl.users"] = st.SslVpn.Count;
            }

            // HA
            var haStats = await Try("ha", "api/v2/monitor/system/ha-statistics").ConfigureAwait(false);
            var haCfg = await Try("ha-config", "api/v2/cmdb/system/ha", ("format", "mode")).ConfigureAwait(false);
            st.Ha = MonitorParser.ParseHa(haStats, haCfg);

            st.Unsupported = unsupported;
            st.LastSuccess = now;
            st.LastError = null;
            var wasDown = st.ConsecutiveFailures >= 3;
            st.ConsecutiveFailures = 0;
            if (wasDown)
            {
                _logger.LogInformation("{Device} yeniden erişilebilir.", d.Name);
                _alerts.RaiseExternal("fg-reachable", $"{d.Id}", $"{d.Name} ({d.Host}) FortiGate'ine API ile yeniden ulaşılıyor.", device: d.Name);
            }

            await _metrics.WriteAsync(d.Id, now, values, ct).ConfigureAwait(false);
            await SaveSnapshotsAsync(d.Id, st, now, ct).ConfigureAwait(false);

            d.LastOk = now;
            d.LastStatus = "ok";
            await _devices.UpdateAsync(d, ct).ConfigureAwait(false);

            EvaluateAlerts(d, st, values);
        }
        catch (FortiGateException ex)
        {
            st.ConsecutiveFailures++;
            st.LastError = ex.Message;
            d.LastStatus = ex.Message;
            await _devices.UpdateAsync(d, ct).ConfigureAwait(false);
            await _metrics.WriteAsync(d.Id, now, new Dictionary<string, double> { ["reachable"] = 0 }, ct).ConfigureAwait(false);
            if (st.ConsecutiveFailures == 3)
            {
                _alerts.RaiseExternal("fg-unreachable", $"{d.Id}", $"{d.Name} ({d.Host}) FortiGate'ine API ile 3 yoklamadır ulaşılamıyor: {ex.Message}", device: d.Name);
            }
        }
    }

    private static void Put(Dictionary<string, double> v, string key, double? value)
    {
        if (value is not null) v[key] = value.Value;
    }

    private InterfaceView Rates(long deviceId, InterfaceStat i, DateTimeOffset now, Dictionary<string, double> values)
    {
        double? rxBps = null, txBps = null, rxPps = null, txPps = null;
        var key = (deviceId, i.Name);
        if (i.RxBytes is not null && i.TxBytes is not null)
        {
            if (_counters.TryGetValue(key, out var prev))
            {
                var dt = (now - prev.Ts).TotalSeconds;
                // sayaç sıfırlanmışsa (cihaz yeniden başladı) oran hesaplanmaz
                if (dt > 1 && i.RxBytes >= prev.Rx && i.TxBytes >= prev.Tx)
                {
                    rxBps = (i.RxBytes.Value - prev.Rx) * 8 / dt;
                    txBps = (i.TxBytes.Value - prev.Tx) * 8 / dt;
                    if (i.RxPackets is not null && i.TxPackets is not null && i.RxPackets >= prev.RxP && i.TxPackets >= prev.TxP)
                    {
                        rxPps = (i.RxPackets.Value - prev.RxP) / dt;
                        txPps = (i.TxPackets.Value - prev.TxP) / dt;
                    }
                    if (i.RxErrors is not null && i.TxErrors is not null && i.RxErrors >= prev.RxE && i.TxErrors >= prev.TxE)
                        values[$"if.{i.Name}.errors"] = (i.RxErrors.Value - prev.RxE) + (i.TxErrors.Value - prev.TxE);
                }
            }
            _counters[key] = (i.RxBytes.Value, i.TxBytes.Value, i.RxPackets ?? 0, i.TxPackets ?? 0, i.RxErrors ?? 0, i.TxErrors ?? 0, now);
        }

        Put(values, $"if.{i.Name}.rx_bps", rxBps);
        Put(values, $"if.{i.Name}.tx_bps", txBps);
        if (i.Link is not null) values[$"if.{i.Name}.link"] = i.Link.Value ? 1 : 0;

        double? util = null;
        if (i.SpeedMbps is > 0 && rxBps is not null && txBps is not null)
            util = Math.Round(Math.Max(rxBps.Value, txBps.Value) / (i.SpeedMbps.Value * 1_000_000d) * 100, 2);

        if (i.Link is not null)
        {
            if (!_lastUp.TryGetValue((deviceId, "if:" + i.Name), out var was) || was != i.Link.Value) _linkChange[key] = now;
        }
        _linkChange.TryGetValue(key, out var changed);

        return new InterfaceView(i.Name, i.Alias, i.Ip, i.Role, i.Type, i.AdminUp, i.Link, i.SpeedMbps, rxBps, txBps, rxPps, txPps,
            i.RxBytes, i.TxBytes, i.RxPackets, i.TxPackets, i.RxErrors, i.TxErrors, util, changed == default ? null : changed);
    }

    private void VpnRate(long deviceId, IpsecTunnel t, DateTimeOffset now, Dictionary<string, double> values)
    {
        if (t.RxBytes is null || t.TxBytes is null) return;
        var key = (deviceId, "vpn:" + t.Name);
        if (_counters.TryGetValue(key, out var prev))
        {
            var dt = (now - prev.Ts).TotalSeconds;
            if (dt > 1 && t.RxBytes >= prev.Rx && t.TxBytes >= prev.Tx)
            {
                values[$"vpn.{t.Name}.rx_bps"] = (t.RxBytes.Value - prev.Rx) * 8 / dt;
                values[$"vpn.{t.Name}.tx_bps"] = (t.TxBytes.Value - prev.Tx) * 8 / dt;
            }
        }
        _counters[key] = (t.RxBytes.Value, t.TxBytes.Value, 0, 0, 0, 0, now);
    }

    internal static List<SdwanMember> ParseSdwan(JsonNode? root)
    {
        var list = new List<SdwanMember>();
        if (root?["results"] is not JsonObject slas) return list;
        foreach (var (sla, members) in slas)
        {
            if (members is not JsonObject mo) continue;
            foreach (var (member, m) in mo)
            {
                list.Add(new SdwanMember(sla, member, MonitorParser.Str(m?["status"]), MonitorParser.Num(m?["latency"]),
                    MonitorParser.Num(m?["jitter"]), MonitorParser.Num(m?["packet_loss"])));
            }
        }
        return list;
    }

    private async Task SaveSnapshotsAsync(long id, DeviceLiveState st, DateTimeOffset now, CancellationToken ct)
    {
        var o = AlertStore.Json;
        await _metrics.SaveSnapshotAsync(id, "state", now, JsonSerializer.Serialize(new
        {
            st.System, st.Interfaces, st.Ipsec, st.SslVpn, st.Ha, st.Sdwan, st.Unsupported, st.LastSuccess,
        }, o), ct).ConfigureAwait(false);
    }

    /// <summary>Kayıtlı son durumu yükler (servis yeniden başladıysa bellekte yoktur).</summary>
    public async Task<DeviceLiveState?> LoadAsync(long id, CancellationToken ct)
    {
        if (_state.TryGetValue(id, out var s) && s.LastSuccess is not null) return s;
        var snaps = await _metrics.GetSnapshotsAsync(id, ct).ConfigureAwait(false);
        if (!snaps.TryGetValue("state", out var snap)) return s;
        try
        {
            var loaded = JsonSerializer.Deserialize<DeviceLiveState>(snap.Json, AlertStore.Json);
            if (loaded is null) return s;
            var result = s ?? new DeviceLiveState { DeviceId = id };
            result.System ??= loaded.System;
            if (result.Interfaces.Count == 0) result.Interfaces = loaded.Interfaces;
            if (result.Ipsec.Count == 0) result.Ipsec = loaded.Ipsec;
            if (result.SslVpn.Count == 0) result.SslVpn = loaded.SslVpn;
            result.Ha ??= loaded.Ha;
            if (result.Sdwan.Count == 0) result.Sdwan = loaded.Sdwan;
            if (result.Unsupported.Count == 0) result.Unsupported = loaded.Unsupported;
            result.LastSuccess ??= snap.Ts;
            return result;
        }
        catch (JsonException)
        {
            return s;
        }
    }

    // ------------------------------------------------------------------ uyarılar

    private void EvaluateAlerts(Device d, DeviceLiveState st, Dictionary<string, double> values)
    {
        // Eşik + süre (dakika) kuralları
        foreach (var (ruleId, metric) in new[] { ("fg-cpu", "cpu"), ("fg-mem", "mem"), ("fg-sessions", "sessions") })
        {
            var rule = _alerts.EnabledRule(ruleId);
            if (rule is null || !values.TryGetValue(metric, out var v)) continue;
            var key = (d.Id, metric);
            var polls = Math.Max(1, (int)Math.Ceiling(rule.WindowMinutes * 60.0 / Math.Clamp(d.PollSeconds, 30, 3600)));
            var n = v >= rule.MetricThreshold ? _breach.AddOrUpdate(key, 1, (_, x) => x + 1) : _breach[key] = 0;
            if (n >= polls)
            {
                var label = metric switch { "cpu" => "CPU", "mem" => "RAM", _ => "Oturum sayısı" };
                var unit = metric == "sessions" ? "" : "%";
                _alerts.RaiseExternal(ruleId, $"{d.Id}:{metric}",
                    $"{d.Name}: {label} {rule.WindowMinutes} dakikadır eşiğin üzerinde (şu an {v:N0}{unit}, eşik {rule.MetricThreshold:N0}{unit}).", n, d.Name);
            }
        }

        // WAN: rolü "wan" olan arayüzün linki düştüyse ya da SD-WAN üyesi "down"
        foreach (var i in st.Interfaces.Where(i => string.Equals(i.Role, "wan", StringComparison.OrdinalIgnoreCase) && i.AdminUp != false && i.Link is not null))
        {
            var key = (d.Id, "wan:" + i.Name);
            var had = _lastUp.TryGetValue(key, out var wasUp);
            _lastUp[key] = i.Link!.Value;
            _lastUp[(d.Id, "if:" + i.Name)] = i.Link.Value;
            if (had && wasUp && !i.Link.Value)
                _alerts.RaiseExternal("fg-wan-down", $"{d.Id}:{i.Name}", $"{d.Name}: WAN arayüzü {i.Name}{(i.Alias is null ? "" : $" ({i.Alias})")} bağlantısı koptu.", device: d.Name);
            else if (had && !wasUp && i.Link.Value)
                _alerts.RaiseExternal("fg-wan-up", $"{d.Id}:{i.Name}", $"{d.Name}: WAN arayüzü {i.Name}{(i.Alias is null ? "" : $" ({i.Alias})")} bağlantısı geri geldi.", device: d.Name);
        }
        foreach (var i in st.Interfaces.Where(i => i.Link is not null)) _lastUp[(d.Id, "if:" + i.Name)] = i.Link!.Value;
        foreach (var m in st.Sdwan)
        {
            var key = (d.Id, $"sdwan:{m.Sla}:{m.Member}");
            var up = !string.Equals(m.Status, "down", StringComparison.OrdinalIgnoreCase);
            var had = _lastUp.TryGetValue(key, out var wasUp);
            _lastUp[key] = up;
            if (had && wasUp && !up)
                _alerts.RaiseExternal("fg-wan-down", $"{d.Id}:{m.Member}", $"{d.Name}: SD-WAN üyesi {m.Member} '{m.Sla}' sağlık kontrolünde DOWN.", device: d.Name);
            else if (had && !wasUp && up)
                _alerts.RaiseExternal("fg-wan-up", $"{d.Id}:{m.Member}", $"{d.Name}: SD-WAN üyesi {m.Member} '{m.Sla}' sağlık kontrolünde tekrar UP.", device: d.Name);
        }

        // VPN: daha önce açık olan statik tünel kapandıysa
        foreach (var t in st.Ipsec.Where(t => !t.IsDialup))
        {
            var key = (d.Id, "vpn:" + t.Name);
            var had = _lastUp.TryGetValue(key, out var wasUp);
            _lastUp[key] = t.Up;
            if (had && wasUp && !t.Up)
                _alerts.RaiseExternal("fg-vpn-down", $"{d.Id}:{t.Name}", $"{d.Name}: IPsec tüneli {t.Name} ({t.RemoteGateway}) düştü.", device: d.Name);
            else if (had && !wasUp && t.Up)
                _alerts.RaiseExternal("fg-vpn-up", $"{d.Id}:{t.Name}", $"{d.Name}: IPsec tüneli {t.Name} ({t.RemoteGateway}) yeniden açıldı.", device: d.Name);
        }

        // HA: mod + üyeler + roller imzası değişirse
        if (st.Ha is not null)
        {
            var sig = $"{st.Ha.Mode}|{string.Join(";", st.Ha.Members.OrderBy(m => m.Serial).Select(m => $"{m.Serial}:{m.Role}"))}";
            if (_haSignature.TryGetValue(d.Id, out var old) && old != sig)
                _alerts.RaiseExternal("fg-ha-change", $"{d.Id}", $"{d.Name}: HA durumu değişti ({old} → {sig}).", device: d.Name);
            _haSignature[d.Id] = sig;
        }
    }
}
