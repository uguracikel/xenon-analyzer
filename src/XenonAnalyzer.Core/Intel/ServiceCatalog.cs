using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Core.Intel;

/// <summary>
/// Shadow IT / yapay zekâ kullanımı için bilinen bulut servislerini tanır.
/// Eşleşme alan adı son ekine (ör. "chatgpt.com" → "x.chatgpt.com" de eşleşir) ve
/// FortiGate uygulama kontrolü adına göre yapılır.
/// </summary>
public static class ServiceCatalog
{
    public static readonly IReadOnlyDictionary<string, string> CategoryLabels = new Dictionary<string, string>
    {
        ["ai"] = "Yapay zekâ",
        ["storage"] = "Dosya paylaşımı / bulut depolama",
        ["remote"] = "Uzaktan erişim",
        ["proxy"] = "VPN / proxy / anonimleştirme",
        ["mail"] = "Kişisel e-posta",
        ["social"] = "Sosyal medya",
    };

    private static readonly (string Cat, string Name, string[] Domains, string[] Apps)[] Services =
    [
        ("ai", "ChatGPT / OpenAI", ["chatgpt.com", "openai.com", "oaiusercontent.com", "chat.openai.com"], ["ChatGPT", "OpenAI"]),
        ("ai", "Claude", ["claude.ai", "anthropic.com"], ["Claude", "Anthropic"]),
        ("ai", "Google Gemini", ["gemini.google.com", "bard.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "notebooklm.google.com"], ["Google.Gemini", "Google.Bard"]),
        ("ai", "Microsoft Copilot", ["copilot.microsoft.com", "copilot.cloud.microsoft", "sydney.bing.com"], ["Microsoft.Copilot", "Bing.Chat"]),
        ("ai", "DeepSeek", ["deepseek.com"], ["DeepSeek"]),
        ("ai", "Perplexity", ["perplexity.ai"], ["Perplexity"]),
        ("ai", "Grok (xAI)", ["grok.com", "x.ai"], ["Grok"]),
        ("ai", "Mistral", ["mistral.ai"], ["Mistral"]),
        ("ai", "Poe", ["poe.com"], ["Poe"]),
        ("ai", "Character.AI", ["character.ai"], ["Character.AI"]),
        ("ai", "Midjourney", ["midjourney.com"], ["Midjourney"]),
        ("ai", "Hugging Face", ["huggingface.co", "hf.co"], ["HuggingFace"]),
        ("ai", "Qwen / Kimi", ["chat.qwen.ai", "tongyi.aliyun.com", "kimi.moonshot.cn", "kimi.com"], []),
        ("ai", "GitHub Copilot", ["githubcopilot.com", "copilot-proxy.githubusercontent.com"], ["GitHub.Copilot"]),

        ("storage", "WeTransfer", ["wetransfer.com", "we.tl"], ["WeTransfer"]),
        ("storage", "Dropbox", ["dropbox.com", "dropboxusercontent.com", "dropboxapi.com"], ["Dropbox"]),
        ("storage", "Google Drive", ["drive.google.com", "drive.usercontent.google.com", "docs.google.com"], ["Google.Drive", "Google.Docs"]),
        ("storage", "OneDrive (kişisel)", ["onedrive.live.com", "1drv.ms", "storage.live.com"], ["Microsoft.OneDrive", "OneDrive"]),
        ("storage", "iCloud", ["icloud.com", "icloud-content.com"], ["iCloud"]),
        ("storage", "MEGA", ["mega.nz", "mega.io", "mega.co.nz"], ["MEGA"]),
        ("storage", "Yandex Disk", ["disk.yandex.com", "disk.yandex.com.tr", "disk.yandex.ru", "yadi.sk"], ["Yandex.Disk"]),
        ("storage", "Box", ["box.com", "boxcloud.com"], ["Box"]),
        ("storage", "pCloud", ["pcloud.com"], ["pCloud"]),
        ("storage", "MediaFire", ["mediafire.com"], ["MediaFire"]),
        ("storage", "4shared", ["4shared.com"], ["4shared"]),
        ("storage", "Send Anywhere / Smash / TransferNow", ["send-anywhere.com", "fromsmash.com", "transfernow.net", "filemail.com", "swisstransfer.com"], []),
        ("storage", "Pastebin / dosya yükleme", ["pastebin.com", "file.io", "gofile.io", "anonfiles.com", "catbox.moe", "transfer.sh", "tmpfiles.org"], ["Pastebin"]),

        ("remote", "AnyDesk", ["anydesk.com", "net.anydesk.com"], ["AnyDesk"]),
        ("remote", "TeamViewer", ["teamviewer.com"], ["TeamViewer"]),
        ("remote", "RustDesk", ["rustdesk.com"], ["RustDesk"]),
        ("remote", "Chrome Uzak Masaüstü", ["remotedesktop.google.com", "remotedesktop-pa.googleapis.com"], ["Chrome.Remote.Desktop"]),
        ("remote", "Splashtop / Supremo / UltraViewer", ["splashtop.com", "supremocontrol.com", "ultraviewer.net"], ["Splashtop", "Supremo", "UltraViewer"]),
        ("remote", "LogMeIn / GoTo", ["logmein.com", "goto.com", "gotomypc.com"], ["LogMeIn", "GoToMyPC"]),
        ("remote", "ngrok / tünel servisleri", ["ngrok.io", "ngrok.com", "ngrok-free.app", "trycloudflare.com", "serveo.net", "localtonet.com"], ["ngrok"]),

        ("proxy", "VPN servisleri", ["nordvpn.com", "protonvpn.com", "expressvpn.com", "surfshark.com", "windscribe.com", "hotspotshield.com", "tunnelbear.com", "cyberghostvpn.com", "privateinternetaccess.com", "mullvad.net", "hide.me", "psiphon.ca", "urban-vpn.com"], ["NordVPN", "ProtonVPN", "ExpressVPN", "Surfshark", "Windscribe", "Hotspot.Shield", "TunnelBear", "Psiphon", "Ultrasurf"]),
        ("proxy", "Tor", ["torproject.org"], ["Tor"]),
        ("proxy", "Web proxy", ["hidemyass.com", "proxysite.com", "croxyproxy.com", "kproxy.com", "4everproxy.com"], ["Proxy.HTTP", "Proxy.Websites"]),

        ("mail", "Gmail", ["mail.google.com"], ["Gmail"]),
        ("mail", "Outlook.com / Hotmail", ["outlook.live.com", "hotmail.com"], ["Outlook.com"]),
        ("mail", "Yandex Mail", ["mail.yandex.com", "mail.yandex.com.tr"], ["Yandex.Mail"]),
        ("mail", "Yahoo Mail", ["mail.yahoo.com"], ["Yahoo.Mail"]),
        ("mail", "Proton Mail", ["mail.proton.me", "proton.me"], ["ProtonMail"]),

        ("social", "Facebook / Instagram", ["facebook.com", "fbcdn.net", "instagram.com", "cdninstagram.com"], ["Facebook", "Instagram"]),
        ("social", "TikTok", ["tiktok.com", "tiktokcdn.com", "tiktokv.com", "byteoversea.com"], ["TikTok"]),
        ("social", "X (Twitter)", ["twitter.com", "x.com", "twimg.com"], ["Twitter"]),
        ("social", "LinkedIn", ["linkedin.com", "licdn.com"], ["LinkedIn"]),
        ("social", "Telegram (web)", ["web.telegram.org", "telegram.org"], ["Telegram"]),
    ];

    private static readonly Dictionary<string, (string Cat, string Name)> ByDomain = Build();
    private static readonly Dictionary<string, (string Cat, string Name)> ByApp = BuildApps();

    private static Dictionary<string, (string, string)> Build()
    {
        var d = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in Services)
            foreach (var dom in s.Domains) d[dom] = (s.Cat, s.Name);
        return d;
    }

    private static Dictionary<string, (string, string)> BuildApps()
    {
        var d = new Dictionary<string, (string, string)>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in Services)
            foreach (var a in s.Apps) d[a] = (s.Cat, s.Name);
        return d;
    }

    /// <summary>Alan adını veya uygulama adını sınıflandırır.</summary>
    public static (string Cat, string Name)? Classify(string? host, string? app)
    {
        if (!string.IsNullOrEmpty(host))
        {
            var h = host.Trim().TrimEnd('.');
            // en uzun son ekten başlayarak: a.b.chatgpt.com → b.chatgpt.com → chatgpt.com
            while (true)
            {
                if (ByDomain.TryGetValue(h, out var r)) return r;
                var dot = h.IndexOf('.');
                if (dot < 0 || h.IndexOf('.', dot + 1) < 0) break; // en az "x.tld" kalsın
                h = h[(dot + 1)..];
            }
        }
        if (!string.IsNullOrEmpty(app))
        {
            if (ByApp.TryGetValue(app, out var r)) return r;
            // FortiGate bazen "ChatGPT_File.Upload" gibi alt imzalar kullanır
            var cut = app.IndexOfAny(['_', ' ']);
            if (cut > 0 && ByApp.TryGetValue(app[..cut], out r)) return r;
        }
        return null;
    }
}

/// <summary>Kayıt yazılmadan önce servis ve kategori alanlarını doldurur.</summary>
public sealed class ServiceClassifier : ILogEnricher
{
    public void Enrich(IReadOnlyList<LogEntry> entries)
    {
        foreach (var e in entries)
        {
            if (e.Hostname is null && e.App is null) continue;
            var r = ServiceCatalog.Classify(e.Hostname, e.App);
            if (r is null) continue;
            e.SvcCat = r.Value.Cat;
            e.Svc = r.Value.Name;
        }
    }
}
