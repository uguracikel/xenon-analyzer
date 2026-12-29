using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using System.Xml.Linq;
using XenonAnalyzer.Core.Alerts;
using XenonAnalyzer.Core.Net;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service.Noc;

public sealed class VulnCve
{
    public string Id { get; set; } = "";
    public double? Cvss { get; set; }
    public string? Severity { get; set; }
    public DateTimeOffset? Published { get; set; }
    public string? Summary { get; set; }
    /// <summary>CISA KEV listesinde (aktif istismar ediliyor).</summary>
    public bool Kev { get; set; }
    public string? KevAdded { get; set; }
    public bool Ransomware { get; set; }
}

public sealed class VulnVersion
{
    public DateTimeOffset Checked { get; set; }
    public List<VulnCve> Cves { get; set; } = [];
    public string? Error { get; set; }
}

public sealed class FeedItem
{
    public string Title { get; set; } = "";
    public string? Link { get; set; }
    public DateTimeOffset? Date { get; set; }
    public string? Summary { get; set; }
    public string[] Cves { get; set; } = [];
}

public sealed class VulnState
{
    public DateTimeOffset? LastCheck { get; set; }
    public string? Error { get; set; }
    public Dictionary<string, VulnVersion> Versions { get; set; } = [];
    public int KevCount { get; set; }
    public List<FeedItem> Outbreaks { get; set; } = [];
    public List<FeedItem> Psirt { get; set; } = [];
    public List<string> Alerted { get; set; } = [];
}

public sealed record EolAsset(long Id, string? Ip, string? Hostname, string? Os, string? Who, string Reason, DateTimeOffset LastSeen);

/// <summary>
/// Zafiyet takibi: FortiGate'lerin FortiOS sürümlerini NVD (CVE) ve CISA KEV (aktif istismar edilen açıklar)
/// listeleriyle karşılaştırır, FortiGuard Outbreak ve PSIRT duyurularını okur, envanterde desteği bitmiş
/// işletim sistemlerini işaretler. Kaynakta olmayan bilgi üretilmez.
/// </summary>
public sealed class VulnService : BackgroundService
{
    private const string StateKey = "vuln.state";
    private readonly AlertStore _store;
    private readonly DeviceStore _devices;
    private readonly AssetStore _assets;
    private readonly AlertEngine _alerts;
    private readonly IHttpClientFactory _http;
    private readonly ILogger<VulnService> _logger;
    private readonly SemaphoreSlim _lock = new(1, 1);

    internal static string NvdBase = Environment.GetEnvironmentVariable("XENON_NVD_BASE") ?? "https://services.nvd.nist.gov/rest/json/cves/2.0";
    internal static string KevUrl = Environment.GetEnvironmentVariable("XENON_KEV_URL") ?? "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
    internal static string OutbreakUrl = Environment.GetEnvironmentVariable("XENON_OUTBREAK_URL") ?? "https://filestore.fortinet.com/fortiguard/rss/outbreakalert.xml";
    internal static string PsirtUrl = Environment.GetEnvironmentVariable("XENON_PSIRT_URL") ?? "https://filestore.fortinet.com/fortiguard/rss/ir.xml";

    public VulnService(AlertStore store, DeviceStore devices, AssetStore assets, AlertEngine alerts, IHttpClientFactory http, ILogger<VulnService> logger)
    {
        _store = store;
        _devices = devices;
        _assets = assets;
        _alerts = alerts;
        _http = http;
        _logger = logger;
    }

    public async Task<VulnState> GetStateAsync(CancellationToken ct)
    {
        var json = await _store.GetSettingAsync(StateKey, ct).ConfigureAwait(false);
        return string.IsNullOrWhiteSpace(json) ? new VulnState() : JsonSerializer.Deserialize<VulnState>(json, AlertStore.Json) ?? new VulnState();
    }

    protected override async Task ExecuteAsync(CancellationToken ct)
    {
        await Task.Delay(TimeSpan.FromMinutes(2), ct).ConfigureAwait(false);
        while (!ct.IsCancellationRequested)
        {
            try
            {
                var st = await GetStateAsync(ct).ConfigureAwait(false);
                if (st.LastCheck is null || DateTimeOffset.UtcNow - st.LastCheck > TimeSpan.FromHours(24)) await CheckNowAsync(ct).ConfigureAwait(false);
                await CheckEolAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { break; }
            catch (Exception ex) { _logger.LogWarning(ex, "Zafiyet kontrolü başarısız."); }
            try { await Task.Delay(TimeSpan.FromHours(1), ct).ConfigureAwait(false); } catch (OperationCanceledException) { break; }
        }
    }

    public static string? NormalizeVersion(string? v) => VulnRules.NormalizeVersion(v);

    public async Task<VulnState> CheckNowAsync(CancellationToken ct)
    {
        await _lock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var st = await GetStateAsync(ct).ConfigureAwait(false);
            var client = _http.CreateClient("intel");
            var errors = new List<string>();

            // CISA KEV: fidye yazılımı kullanımı bilgisi için (NVD de KEV tarihini verir)
            var kev = new Dictionary<string, (string Added, bool Ransom)>(StringComparer.OrdinalIgnoreCase);
            try
            {
                var node = JsonNode.Parse(await client.GetStringAsync(KevUrl, ct).ConfigureAwait(false));
                foreach (var v in node?["vulnerabilities"]?.AsArray() ?? [])
                {
                    var id = v?["cveID"]?.GetValue<string>();
                    if (id is null) continue;
                    kev[id] = (v?["dateAdded"]?.GetValue<string>() ?? "", string.Equals(v?["knownRansomwareCampaignUse"]?.GetValue<string>(), "Known", StringComparison.OrdinalIgnoreCase));
                }
                st.KevCount = kev.Count;
            }
            catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException or InvalidOperationException) { errors.Add("CISA KEV: " + ex.Message); }

            var versions = (await _devices.ListAsync(ct).ConfigureAwait(false))
                .Select(d => NormalizeVersion(d.Version)).Where(v => v is not null).Distinct().ToList();
            var first = true;
            foreach (var ver in versions)
            {
                if (!first) await Task.Delay(TimeSpan.FromSeconds(7), ct).ConfigureAwait(false); // NVD: anahtarsız 5 istek / 30 sn
                first = false;
                var vv = new VulnVersion { Checked = DateTimeOffset.UtcNow };
                try
                {
                    var url = $"{NvdBase}?cpeName=cpe:2.3:o:fortinet:fortios:{ver}:*:*:*:*:*:*:*&isVulnerable&noRejected&resultsPerPage=2000";
                    var node = JsonNode.Parse(await client.GetStringAsync(url, ct).ConfigureAwait(false));
                    foreach (var item in node?["vulnerabilities"]?.AsArray() ?? [])
                    {
                        var c = item?["cve"];
                        var id = c?["id"]?.GetValue<string>();
                        if (id is null) continue;
                        var (score, sev) = Cvss(c!["metrics"]);
                        var desc = c["descriptions"]?.AsArray().FirstOrDefault(d => d?["lang"]?.GetValue<string>() == "en")?["value"]?.GetValue<string>();
                        var kevAdd = c["cisaExploitAdd"]?.GetValue<string>();
                        var inKev = kevAdd is not null || kev.ContainsKey(id);
                        vv.Cves.Add(new VulnCve
                        {
                            Id = id, Cvss = score, Severity = sev, Summary = desc is { Length: > 400 } ? desc[..400] + "…" : desc,
                            Published = DateTimeOffset.TryParse(c["published"]?.GetValue<string>(), out var p) ? p : null,
                            Kev = inKev, KevAdded = kevAdd ?? (kev.TryGetValue(id, out var k) ? k.Added : null),
                            Ransomware = kev.TryGetValue(id, out var k2) && k2.Ransom,
                        });
                    }
                    vv.Cves = vv.Cves.OrderByDescending(x => x.Kev).ThenByDescending(x => x.Cvss ?? 0).ToList();
                }
                catch (Exception ex) when (ex is HttpRequestException or JsonException or TaskCanceledException or InvalidOperationException)
                {
                    vv.Error = ex.Message;
                    if (st.Versions.TryGetValue(ver!, out var old)) { vv.Cves = old.Cves; vv.Checked = old.Checked; }
                    errors.Add($"NVD ({ver}): {ex.Message}");
                }
                st.Versions[ver!] = vv;
            }
            foreach (var k in st.Versions.Keys.Where(k => !versions.Contains(k)).ToList()) st.Versions.Remove(k);

            try { st.Outbreaks = await ReadRssAsync(client, OutbreakUrl, ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or System.Xml.XmlException or TaskCanceledException) { errors.Add("Outbreak: " + ex.Message); }
            try { st.Psirt = await ReadRssAsync(client, PsirtUrl, ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is HttpRequestException or System.Xml.XmlException or TaskCanceledException) { errors.Add("PSIRT: " + ex.Message); }

            st.LastCheck = DateTimeOffset.UtcNow;
            st.Error = errors.Count == 0 ? null : string.Join(" · ", errors);
            await RaiseAlertsAsync(st, ct).ConfigureAwait(false);
            await _store.SetSettingAsync(StateKey, JsonSerializer.Serialize(st, AlertStore.Json), ct).ConfigureAwait(false);
            return st;
        }
        finally { _lock.Release(); }
    }

    private async Task RaiseAlertsAsync(VulnState st, CancellationToken ct)
    {
        foreach (var d in await _devices.ListAsync(ct).ConfigureAwait(false))
        {
            var ver = NormalizeVersion(d.Version);
            if (ver is null || !st.Versions.TryGetValue(ver, out var vv)) continue;
            var kev = vv.Cves.Where(c => c.Kev).ToList();
            var crit = vv.Cves.Where(c => !c.Kev && c.Cvss >= 9.0).ToList();
            var keyK = $"kev:{d.Id}:{ver}:{string.Join(",", kev.Select(c => c.Id))}";
            if (kev.Count > 0 && !st.Alerted.Contains(keyK))
            {
                if (_alerts.RaiseExternal("vuln-kev", $"{d.Id}:{ver}", $"{d.Name} (FortiOS {ver}) sürümünü etkileyen {kev.Count} açık saldırganlarca aktif kullanılıyor (CISA KEV): {string.Join(", ", kev.Take(5).Select(c => c.Id))}{(kev.Count > 5 ? "…" : "")}. Firmware güncellemesi gerekir.", kev.Count, d.Name))
                    st.Alerted.Add(keyK);
            }
            var keyC = $"crit:{d.Id}:{ver}:{string.Join(",", crit.Select(c => c.Id))}";
            if (crit.Count > 0 && !st.Alerted.Contains(keyC))
            {
                if (_alerts.RaiseExternal("vuln-critical", $"{d.Id}:{ver}", $"{d.Name} (FortiOS {ver}) sürümünü etkileyen {crit.Count} kritik (CVSS ≥ 9) açık var: {string.Join(", ", crit.Take(5).Select(c => c.Id))}{(crit.Count > 5 ? "…" : "")}.", crit.Count, d.Name))
                    st.Alerted.Add(keyC);
            }
        }
        if (st.Alerted.Count > 500) st.Alerted = st.Alerted.TakeLast(300).ToList();
    }

    private static (double?, string?) Cvss(JsonNode? metrics)
    {
        foreach (var k in new[] { "cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2" })
        {
            var arr = metrics?[k]?.AsArray();
            if (arr is null || arr.Count == 0) continue;
            var m = arr.FirstOrDefault(x => x?["type"]?.GetValue<string>() == "Primary") ?? arr[0];
            var data = m?["cvssData"];
            var score = data?["baseScore"]?.GetValue<double>();
            var sev = data?["baseSeverity"]?.GetValue<string>() ?? m?["baseSeverity"]?.GetValue<string>();
            return (score, sev);
        }
        return (null, null);
    }

    private static async Task<List<FeedItem>> ReadRssAsync(HttpClient client, string url, CancellationToken ct)
    {
        var xml = await client.GetStringAsync(url, ct).ConfigureAwait(false);
        var doc = XDocument.Parse(xml, LoadOptions.None);
        var list = new List<FeedItem>();
        foreach (var it in doc.Descendants("item").Take(40))
        {
            var title = (string?)it.Element("title") ?? "";
            var desc = System.Net.WebUtility.HtmlDecode(Regex.Replace((string?)it.Element("description") ?? "", "<.*?>", " "));
            desc = Regex.Replace(desc, @"\s+", " ").Trim();
            var link = (string?)it.Element("link");
            if (link is not null && !(link.StartsWith("https://", StringComparison.OrdinalIgnoreCase) || link.StartsWith("http://", StringComparison.OrdinalIgnoreCase))) link = null;
            list.Add(new FeedItem
            {
                Title = title.Trim(), Link = link,
                Date = DateTimeOffset.TryParse((string?)it.Element("pubDate"), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.AssumeUniversal, out var d) ? d : null,
                Summary = desc.Length > 500 ? desc[..500] + "…" : desc,
                Cves = Regex.Matches(title + " " + desc, @"CVE-\d{4}-\d{4,7}", RegexOptions.IgnoreCase).Select(m => m.Value.ToUpperInvariant()).Distinct().ToArray(),
            });
        }
        return list;
    }

    // ------------------------------------------------------------------ desteği bitmiş işletim sistemleri

    public static string? EolReason(string? os) => VulnRules.EolReason(os);

    public async Task<List<EolAsset>> EolAssetsAsync(CancellationToken ct)
        => (await _assets.ListAsync(null, null, null, 5000, ct).ConfigureAwait(false))
            .Select(a => (a, r: EolReason(a.Os)))
            .Where(x => x.r is not null)
            .Select(x => new EolAsset(x.a.Id, x.a.Ip, x.a.Hostname, x.a.Os, x.a.Who, x.r!, x.a.LastSeen))
            .OrderByDescending(x => x.LastSeen).ToList();

    private async Task CheckEolAsync(CancellationToken ct)
    {
        foreach (var a in (await EolAssetsAsync(ct).ConfigureAwait(false)).Where(a => a.LastSeen > DateTimeOffset.UtcNow.AddDays(-1)))
            _alerts.RaiseExternal("eol-os", "eol:" + a.Id, $"Desteği bitmiş işletim sistemi: {a.Hostname ?? a.Ip} ({a.Os}). {a.Reason}.");
    }
}
