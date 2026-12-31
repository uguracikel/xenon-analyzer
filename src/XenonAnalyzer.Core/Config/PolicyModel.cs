using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace XenonAnalyzer.Core.Config;

/// <summary>Bir VDOM'un adres, servis ve kural nesneleri; kural kapsama karşılaştırması.</summary>
public sealed class PolicyModel
{
    public readonly record struct Range(uint Lo, uint Hi);
    public readonly record struct PortRange(string Proto, int Lo, int Hi);

    private readonly Dictionary<string, List<Range>?> _addr = new(StringComparer.Ordinal);
    private readonly Dictionary<string, List<PortRange>?> _svc = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ConfigNode> _addrNodes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ConfigNode> _addrGroups = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ConfigNode> _svcNodes = new(StringComparer.Ordinal);
    private readonly Dictionary<string, ConfigNode> _svcGroups = new(StringComparer.Ordinal);
    public Dictionary<string, ConfigNode> Vips { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, ConfigNode> VipGroups { get; } = new(StringComparer.Ordinal);
    public List<ConfigNode> Policies { get; }

    public PolicyModel(ConfigNode vdom)
    {
        Fill(vdom, "firewall address", _addrNodes);
        Fill(vdom, "firewall addrgrp", _addrGroups);
        Fill(vdom, "firewall service custom", _svcNodes);
        Fill(vdom, "firewall service group", _svcGroups);
        Fill(vdom, "firewall vip", Vips);
        Fill(vdom, "firewall vipgrp", VipGroups);
        Policies = vdom.Section("firewall policy")?.Edits.ToList() ?? [];
    }

    private static void Fill(ConfigNode n, string section, Dictionary<string, ConfigNode> d)
    {
        foreach (var e in n.Section(section)?.Edits ?? []) d[e.Name] = e;
    }

    public IEnumerable<string> AddressNames => _addrNodes.Keys;
    public IEnumerable<string> AddressGroupNames => _addrGroups.Keys;

    // ------------------------------------------------------------------ adres

    public static bool TryIp(string? s, out uint ip)
    {
        ip = 0;
        if (s is null || !IPAddress.TryParse(s, out var a) || a.AddressFamily != AddressFamily.InterNetwork) return false;
        var b = a.GetAddressBytes();
        ip = (uint)b[0] << 24 | (uint)b[1] << 16 | (uint)b[2] << 8 | b[3];
        return true;
    }

    /// <summary>Adres nesnesinin IPv4 aralıkları; bilinmiyorsa (FQDN, coğrafi, dinamik) null.</summary>
    public List<Range>? Address(string name) => Address(name, 0);

    private List<Range>? Address(string name, int depth)
    {
        if (_addr.TryGetValue(name, out var r)) return r;
        if (depth > 16) return null;
        List<Range>? result = null;
        if (name == "all") result = [new(0, uint.MaxValue)];
        else if (_addrNodes.TryGetValue(name, out var n))
        {
            var type = n.Get("type");
            if (type is null or "ipmask" or "interface-subnet")
            {
                var v = n.List("subnet");
                if (v.Count == 0 && type is null) result = [new(0, uint.MaxValue)];   // FortiOS varsayılanı 0.0.0.0/0
                else if (v.Count >= 2 && TryIp(v[0], out var ip) && TryIp(v[1], out var mask)) result = [new(ip & mask, (ip & mask) | ~mask)];
            }
            else if (type == "iprange" && TryIp(n.Get("start-ip"), out var lo) && TryIp(n.Get("end-ip"), out var hi) && lo <= hi) result = [new(lo, hi)];
        }
        else if (_addrGroups.TryGetValue(name, out var g) && !g.Is("exclude", "enable"))
        {
            result = [];
            foreach (var m in g.List("member"))
            {
                if (Address(m, depth + 1) is not { } mr) { result = null; break; }
                result.AddRange(mr);
            }
        }
        return _addr[name] = result;
    }

    public static bool Covers(List<Range> outer, List<Range> inner)
    {
        var merged = new List<(ulong Lo, ulong Hi)>();
        foreach (var r in outer.OrderBy(x => x.Lo))
        {
            if (merged.Count > 0 && r.Lo <= merged[^1].Hi + 1) merged[^1] = (merged[^1].Lo, Math.Max(merged[^1].Hi, r.Hi));
            else merged.Add((r.Lo, r.Hi));
        }
        return inner.All(i => merged.Any(m => m.Lo <= i.Lo && i.Hi <= m.Hi));
    }

    public bool IsAny(IReadOnlyList<string> names) => names.Any(n => Address(n) is { } r && r.Any(x => x.Lo == 0 && x.Hi == uint.MaxValue));

    private bool AddressesCover(IReadOnlyList<string> outer, IReadOnlyList<string> inner)
    {
        if (outer.Count == 0 || inner.Count == 0) return false;
        var known = outer.Select(x => Address(x)).Where(x => x is not null).SelectMany(x => x!).ToList();
        foreach (var n in inner)
        {
            if (outer.Contains(n)) continue;
            // Sanal IP'ler (VIP) yalnızca aynı adla eşleşir; "all" ile kapsandığı varsayılmaz
            if (Vips.ContainsKey(n) || VipGroups.ContainsKey(n)) return false;
            if (known.Any(x => x.Lo == 0 && x.Hi == uint.MaxValue)) continue;
            if (Address(n) is not { } r || r.Count == 0 || !Covers(known, r)) return false;
        }
        return true;
    }

    // ------------------------------------------------------------------ servis

    public List<PortRange>? Service(string name) => Service(name, 0);

    private List<PortRange>? Service(string name, int depth)
    {
        if (_svc.TryGetValue(name, out var r)) return r;
        if (depth > 16) return null;
        List<PortRange>? result = null;
        if (_svcNodes.TryGetValue(name, out var n))
        {
            var proto = n.Get("protocol");
            if (proto == "IP")
            {
                var num = n.Get("protocol-number");
                result = num is null or "0" ? [new("any", 0, 65535)] : [new("ip" + num, 0, 65535)];
            }
            else if (proto is null or "TCP/UDP/SCTP" or "TCP/UDP/UDP-Lite/SCTP")
            {
                var ports = new List<PortRange>();
                var ok = true;
                foreach (var (key, p) in new[] { ("tcp-portrange", "tcp"), ("udp-portrange", "udp"), ("sctp-portrange", "sctp") })
                    foreach (var v in n.List(key))
                    {
                        // "hedef[:kaynak]" — kaynak port kısıtı olan servis kapsama hesabına alınmaz
                        var ends = v.Split('-');
                        if (v.Contains(':') || !int.TryParse(ends[0], CultureInfo.InvariantCulture, out var lo) || !int.TryParse(ends[^1], CultureInfo.InvariantCulture, out var hi)) ok = false;
                        else ports.Add(new(p, lo, hi));
                    }
                if (ok && ports.Count > 0) result = ports;
            }
        }
        else if (_svcGroups.TryGetValue(name, out var g))
        {
            result = [];
            foreach (var m in g.List("member"))
            {
                if (Service(m, depth + 1) is not { } mr) { result = null; break; }
                result.AddRange(mr);
            }
        }
        else if (name == "ALL") result = [new("any", 0, 65535)];
        return _svc[name] = result;
    }

    public bool IsAllServices(IReadOnlyList<string> names) => names.Any(n => Service(n) is { } r && r.Any(x => x.Proto == "any"));

    private bool ServicesCover(IReadOnlyList<string> outer, IReadOnlyList<string> inner)
    {
        if (outer.Count == 0 || inner.Count == 0) return false;
        if (IsAllServices(outer)) return true;
        var known = outer.Select(x => Service(x)).Where(x => x is not null).SelectMany(x => x!).ToList();
        return inner.All(n => outer.Contains(n) || (Service(n) is { Count: > 0 } r && r.All(i => known.Any(o => o.Proto == i.Proto && o.Lo <= i.Lo && i.Hi <= o.Hi))));
    }

    /// <summary>Verilen portlardan servis listesinin izin verdikleri.</summary>
    public IEnumerable<int> Matching(IReadOnlyList<string> services, IEnumerable<int> ports)
    {
        var r = services.Select(x => Service(x)).Where(x => x is not null).SelectMany(x => x!).ToList();
        return ports.Where(p => r.Any(x => x.Proto is "any" or "tcp" && x.Lo <= p && p <= x.Hi));
    }

    // ------------------------------------------------------------------ kural

    public static bool Enabled(ConfigNode p) => !p.Is("status", "disable");
    public static bool Accepts(ConfigNode p) => p.Is("action", "accept");

    private static readonly string[] ExtraConditions =
        ["users", "groups", "fsso-groups", "internet-service-name", "internet-service-group", "internet-service-custom", "internet-service-src-name", "internet-service-src-group",
         "internet-service-src-custom", "ztna-ems-tag", "ztna-geo-tag", "ztna-device-ownership", "srcaddr6", "dstaddr6", "src-vendor-mac", "rtp-addr", "reputation-minimum", "tos", "sgt",
         "network-service-dynamic", "network-service-src-dynamic", "policy-expiry", "dynamic-shaping"];

    /// <summary>"Bütün trafiği karşılar" denebilecek kadar sade mi: ek koşul, tersleme veya zamanlama yok.</summary>
    private static bool IsPlain(ConfigNode p) =>
        Enabled(p) && (p.Get("schedule") is null or "always")
        && !p.Is("srcaddr-negate", "enable") && !p.Is("dstaddr-negate", "enable") && !p.Is("service-negate", "enable")
        && !p.Is("internet-service", "enable") && !p.Is("internet-service-src", "enable") && !p.Is("ztna-status", "enable")
        && ExtraConditions.All(k => !p.Sets.ContainsKey(k));

    private static bool InterfacesCover(IReadOnlyList<string> outer, IReadOnlyList<string> inner) =>
        outer.Contains("any") || (inner.Count > 0 && inner.All(outer.Contains));

    /// <summary>Önceki kural sonrakini tamamen kapsıyorsa true (sonraki kural hiç eşleşmez).</summary>
    public bool Shadows(ConfigNode earlier, ConfigNode later)
    {
        if (!IsPlain(earlier) || !Enabled(later)) return false;
        if (later.Is("srcaddr-negate", "enable") || later.Is("dstaddr-negate", "enable") || later.Is("service-negate", "enable")
            || later.Is("internet-service", "enable") || later.Is("internet-service-src", "enable")
            || later.Sets.ContainsKey("srcaddr6") || later.Sets.ContainsKey("dstaddr6")) return false;
        return InterfacesCover(earlier.List("srcintf"), later.List("srcintf")) && InterfacesCover(earlier.List("dstintf"), later.List("dstintf"))
            && AddressesCover(earlier.List("srcaddr"), later.List("srcaddr")) && AddressesCover(earlier.List("dstaddr"), later.List("dstaddr"))
            && ServicesCover(earlier.List("service"), later.List("service"));
    }

    public IEnumerable<ConfigNode> VipsOf(IReadOnlyList<string> dst)
    {
        foreach (var n in dst)
        {
            if (Vips.TryGetValue(n, out var v)) yield return v;
            else if (VipGroups.TryGetValue(n, out var g))
                foreach (var m in g.List("member")) if (Vips.TryGetValue(m, out var mv)) yield return mv;
        }
    }
}
