using System.Text;
using System.Text.RegularExpressions;

namespace XenonAnalyzer.Core.Config;

/// <summary>Yapılandırma ağacındaki bir düğüm: "config ..." bölümü veya "edit ..." kaydı.</summary>
public sealed class ConfigNode
{
    public required string Name { get; init; }
    public bool IsEdit { get; init; }
    public Dictionary<string, List<string>> Sets { get; } = new(StringComparer.Ordinal);
    public List<ConfigNode> Children { get; } = [];

    public IReadOnlyList<string> List(string key) => Sets.TryGetValue(key, out var v) ? v : [];
    public string? Get(string key) => Sets.TryGetValue(key, out var v) && v.Count > 0 ? v[0] : null;
    public bool Is(string key, string value) => string.Equals(Get(key), value, StringComparison.OrdinalIgnoreCase);
    public ConfigNode? Section(string name) => Children.FirstOrDefault(c => !c.IsEdit && c.Name == name);
    public IEnumerable<ConfigNode> Edits => Children.Where(c => c.IsEdit);
}

public sealed class FortiConfigException(string message) : Exception(message);

/// <summary>
/// FortiGate CLI yedeğini (.conf) okur. Şifre, anahtar, sertifika ve SNMP community gibi gizli değerler
/// okuma sırasında atılır; ağaçta yalnızca <see cref="Hidden"/> işareti kalır.
/// </summary>
public sealed partial class FortiConfig
{
    public const string Hidden = "<gizli>";
    /// <summary>Gizli alan şifrelenmeden (düz metin) yazılmış.</summary>
    public const string HiddenPlain = "<gizli-duz-metin>";
    public const int MaxLength = 20 * 1024 * 1024;
    private const int MaxDepth = 24;
    private const int MaxNodes = 400_000;

    public string? Model { get; private set; }
    public string? Version { get; private set; }
    public string? Build { get; private set; }
    public string? Hostname => Global.Section("system global")?.Get("hostname");
    public ConfigNode Root { get; } = new() { Name = "" };

    /// <summary>Genel ayarların bulunduğu düğüm (VDOM'lu yedekte "config global").</summary>
    public ConfigNode Global { get; private set; }
    /// <summary>VDOM adı → ayarlar. VDOM yoksa tek kayıt: "root".</summary>
    public List<(string Name, ConfigNode Node)> Vdoms { get; } = [];

    private FortiConfig() => Global = Root;

    [GeneratedRegex(@"^#config-version=([A-Za-z0-9]+)-(\d+\.\d+\.\d+)-FW-build(\d+)", RegexOptions.CultureInvariant)]
    private static partial Regex HeaderRegex();

    // Anahtar adının tamamı veya son parçası bunlardan biriyse değer gizlidir
    private static readonly HashSet<string> SecretKeys = new(StringComparer.Ordinal)
    {
        "password", "passwd", "old-password", "psksecret", "psksecret-remote", "ppk-secret", "passphrase", "sae-password", "private-key", "certificate", "ca", "csr",
        "secret", "secondary-secret", "tertiary-secret", "key", "keychain", "auth-pwd", "priv-pwd", "api-key", "token", "authkey", "enckey", "seed",
        "ssh-public-key1", "ssh-public-key2", "ssh-public-key3", "buffer", "image-base64", "group-password", "authpasswd", "md5-key", "crl",
        "auth-password", "login-passwd", "passwd1", "wep-key", "sso-password", "ddns-password", "ddns-key", "http-password", "proxy-password",
    };
    private static readonly string[] SecretSuffixes = ["-password", "-passwd", "-secret", "-pwd", "-passphrase", "-private-key", "-psk"];
    // Şifre olmayıp adı benzeyen ayarlar (enable/disable, sayı, ad)
    private static readonly HashSet<string> PublicValues = new(StringComparer.Ordinal) { "enable", "disable" };

    public static bool IsSecretKey(string key) => SecretKeys.Contains(key) || SecretSuffixes.Any(s => key.EndsWith(s, StringComparison.Ordinal));

    public static FortiConfig Parse(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new FortiConfigException("Dosya boş.");
        if (text.Length > MaxLength) throw new FortiConfigException("Dosya çok büyük (en çok 20 MB).");
        text = text.TrimStart('\uFEFF');
        if (text.StartsWith("#FGBK", StringComparison.Ordinal) || text.AsSpan(0, Math.Min(text.Length, 4096)).Contains('\0'))
            throw new FortiConfigException("Bu yedek parolayla şifrelenmiş veya metin dosyası değil. FortiGate'te yedeği \"Encryption\" kapalıyken alın.");

        var cfg = new FortiConfig();
        var h = HeaderRegex().Match(text);
        if (h.Success) { cfg.Model = h.Groups[1].Value; cfg.Version = h.Groups[2].Value; cfg.Build = h.Groups[3].Value.TrimStart('0'); }

        var stack = new Stack<ConfigNode>();
        stack.Push(cfg.Root);
        var nodes = 0;
        var i = 0;
        var tokens = new List<string>();
        while (i < text.Length)
        {
            i = ReadStatement(text, i, tokens);
            if (tokens.Count == 0) continue;
            var cur = stack.Peek();
            switch (tokens[0])
            {
                case "config" when tokens.Count > 1:
                case "edit" when tokens.Count > 1:
                {
                    if (stack.Count >= MaxDepth) throw new FortiConfigException("Yapılandırma beklenenden derin; dosya bozuk olabilir.");
                    if (++nodes > MaxNodes) throw new FortiConfigException("Yapılandırmada çok fazla kayıt var.");
                    var edit = tokens[0] == "edit";
                    var name = edit ? tokens[1] : string.Join(' ', tokens.Skip(1));
                    // Aynı bölüm iki kez geçerse (ör. "config vdom") birleştirilir
                    var node = !edit || cur.Name == "vdom" ? cur.Children.FirstOrDefault(c => c.IsEdit == edit && c.Name == name) : null;
                    if (node is null) { node = new ConfigNode { Name = name, IsEdit = edit }; cur.Children.Add(node); }
                    stack.Push(node);
                    break;
                }
                case "next":
                    if (cur.IsEdit) stack.Pop();
                    break;
                case "end":
                    // "next" yazılmadan kapanan kayıt
                    if (cur.IsEdit) stack.Pop();
                    if (stack.Count > 1) stack.Pop();
                    break;
                case "set" when tokens.Count > 1:
                    cur.Sets[tokens[1]] = Clean(stack, tokens);
                    break;
                case "append" when tokens.Count > 2:
                {
                    var add = Clean(stack, tokens);
                    if (cur.Sets.TryGetValue(tokens[1], out var list)) list.AddRange(add);
                    else cur.Sets[tokens[1]] = add;
                    break;
                }
            }
        }
        if (nodes == 0) throw new FortiConfigException("Dosyada FortiGate yapılandırması bulunamadı. Uzantısı .conf olan, YAML olmayan yedeği yükleyin.");
        if (stack.Count > 1) throw new FortiConfigException("Yedek yarım kalmış: son bölüm kapanmamış. Yedeği yeniden alın.");

        cfg.Global = cfg.Root.Section("global") ?? cfg.Root;
        if (cfg.Root.Section("vdom") is { } vd && vd.Edits.Any(e => e.Children.Count > 0))
            foreach (var e in vd.Edits) cfg.Vdoms.Add((e.Name, e));
        else cfg.Vdoms.Add(("root", cfg.Root));
        return cfg;
    }

    private static List<string> Clean(Stack<ConfigNode> stack, List<string> tokens)
    {
        var key = tokens[1];
        var values = tokens.GetRange(2, tokens.Count - 2);
        if (values.Count == 0) return values;
        if (values.Contains("ENC")) return [Hidden];
        var section = stack.FirstOrDefault(n => !n.IsEdit)?.Name;
        // Sürüm 1/2c community adı parola yerine geçer: varsayılan adlar işaretlenir, değer saklanmaz
        if (section == "system snmp community" && key == "name")
            return [values[0].Equals("public", StringComparison.OrdinalIgnoreCase) || values[0].Equals("private", StringComparison.OrdinalIgnoreCase) ? HiddenPlain : Hidden];
        if (values.Any(v => v.Contains("-----BEGIN", StringComparison.Ordinal))) return [Hidden];
        if (!IsSecretKey(key)) return values;
        if (values.Count == 1 && PublicValues.Contains(values[0])) return values;
        // Anahtar/sertifika dışındaki parola alanlarında düz metin ayrıca işaretlenir
        return [key is "certificate" or "ca" or "csr" or "crl" or "buffer" or "image-base64" || key.StartsWith("ssh-public-key", StringComparison.Ordinal) ? Hidden : HiddenPlain];
    }

    /// <summary>Bir satırı (tırnak içindeki satır sonlarıyla birlikte) parçalara ayırır; sonraki konumu döndürür.</summary>
    private static int ReadStatement(string s, int i, List<string> tokens)
    {
        tokens.Clear();
        var sb = new StringBuilder();
        bool quoted = false, started = false;
        while (i < s.Length)
        {
            var c = s[i++];
            if (quoted)
            {
                if (c == '\\' && i < s.Length) sb.Append(s[i++]);
                else if (c == '"') quoted = false;
                else if (c != '\r') sb.Append(c);
                continue;
            }
            if (c == '\n') break;
            if (c == '\r') continue;
            if (c == '#' && !started && tokens.Count == 0)
            {
                while (i < s.Length && s[i] != '\n') i++;
                continue;
            }
            if (c == '"') { quoted = true; started = true; }
            else if (c == '\\' && i < s.Length && s[i] is not ('\n' or '\r')) { sb.Append(s[i++]); started = true; }
            else if (c is ' ' or '\t')
            {
                if (started) { tokens.Add(sb.ToString()); sb.Clear(); started = false; }
            }
            else { sb.Append(c); started = true; }
        }
        if (quoted) throw new FortiConfigException("Yedek yarım kalmış: kapanmayan tırnak var. Yedeği yeniden alın.");
        if (started) tokens.Add(sb.ToString());
        return i;
    }

    // ------------------------------------------------------------------ karşılaştırma için düz görünüm

    /// <summary>Kayıt yolu → ayarlar. Gizli değerler ve her yedekte değişen alanlar (uuid) dahil değildir.</summary>
    public ConfigSnapshot ToSnapshot()
    {
        var snap = new ConfigSnapshot { Version = Version };
        void Walk(ConfigNode n, string path)
        {
            if (n.Sets.Count > 0 || n.IsEdit)
            {
                var d = new Dictionary<string, string>();
                foreach (var (k, v) in n.Sets)
                    if (k is not ("uuid" or "snmp-index") && !v.Contains(Hidden) && !v.Contains(HiddenPlain)) d[k] = string.Join(' ', v);
                snap.Items[path] = d;
            }
            var edits = n.Edits.Select(e => e.Name).ToList();
            if (n.Name == "firewall policy") snap.Order[path] = edits;
            foreach (var c in n.Children) Walk(c, path.Length == 0 ? c.Name : path + " / " + c.Name);
        }
        Walk(Root, "");
        return snap;
    }
}

public sealed class ConfigSnapshot
{
    public string? Version { get; set; }
    public Dictionary<string, Dictionary<string, string>> Items { get; set; } = [];
    public Dictionary<string, List<string>> Order { get; set; } = [];
}

public sealed record ConfigChange(string Kind, string Path, string? Key, string? Old, string? New);

public static class ConfigDiff
{
    public const int Max = 3000;

    /// <summary>İki yedek arasındaki farklar: added, removed, changed, moved.</summary>
    public static List<ConfigChange> Compare(ConfigSnapshot before, ConfigSnapshot after)
    {
        var list = new List<ConfigChange>();
        static string Join(Dictionary<string, string> d) => string.Join("; ", d.Take(12).Select(x => $"{x.Key}={x.Value}"));
        foreach (var (path, a) in after.Items)
        {
            if (!before.Items.TryGetValue(path, out var b)) { list.Add(new("added", path, null, null, Join(a))); continue; }
            foreach (var key in a.Keys.Union(b.Keys))
            {
                a.TryGetValue(key, out var n); b.TryGetValue(key, out var o);
                if (n != o) list.Add(new("changed", path, key, o, n));
            }
        }
        foreach (var (path, b) in before.Items)
            if (!after.Items.ContainsKey(path)) list.Add(new("removed", path, null, Join(b), null));
        foreach (var (path, o) in before.Order)
        {
            if (!after.Order.TryGetValue(path, out var n)) continue;
            // Yalnızca iki yedekte de bulunan kuralların göreli sırası karşılaştırılır
            var oc = o.Where(n.Contains).ToList(); var nc = n.Where(o.Contains).ToList();
            if (!oc.SequenceEqual(nc)) list.Add(new("moved", path, "sıra", string.Join(", ", oc), string.Join(", ", nc)));
        }
        return list.Take(Max).ToList();
    }
}
