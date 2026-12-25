using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace XenonAnalyzer.Desktop;

/// <summary>
/// Web paneli WebView2 içinde gösteren ana pencere. Kapatma düğmesi uygulamayı kapatmaz,
/// pencereyi sistem tepsisine gizler.
/// </summary>
internal sealed class MainForm : Form
{
    private readonly WebView2 _web;
    private readonly Label _message;
    private readonly Uri _panel = ServiceInfo.PanelUri;

    public MainForm(Icon icon)
    {
        Text = "Xenon Analyzer";
        Icon = icon;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(1000, 680);
        Size = new Size(1440, 920);

        _web = new WebView2 { Dock = DockStyle.Fill };
        _message = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            Font = new Font("Segoe UI", 11f),
            Visible = false,
        };
        Controls.Add(_web);
        Controls.Add(_message);

        Load += async (_, _) => await InitializeWebViewAsync();
    }

    private async Task InitializeWebViewAsync()
    {
        try
        {
            var userData = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XenonAnalyzer", "WebView2");
            var env = await CoreWebView2Environment.CreateAsync(userDataFolder: userData);
            await _web.EnsureCoreWebView2Async(env);
        }
        catch (WebView2RuntimeNotFoundException)
        {
            ShowMessage("Microsoft Edge WebView2 Runtime bulunamadı.\n\nPaneli tarayıcıdan açabilirsiniz:\n" + _panel);
            return;
        }

        var core = _web.CoreWebView2;
        core.Settings.AreDevToolsEnabled = false;
        core.Settings.IsStatusBarEnabled = false;
        core.Settings.AreDefaultContextMenusEnabled = true;
        core.Settings.IsZoomControlEnabled = true;

        // Kendinden imzalı sertifika: yalnızca localhost'ta ve servisin yayımladığı sertifikayla birebir eşleşirse kabul et
        core.ServerCertificateErrorDetected += OnCertificateError;

        // Panel dışındaki bağlantıları (ör. Fortinet saldırı referansları) varsayılan tarayıcıda aç
        core.NewWindowRequested += (_, e) =>
        {
            e.Handled = true;
            OpenExternal(e.Uri);
        };
        core.NavigationStarting += (_, e) =>
        {
            if (Uri.TryCreate(e.Uri, UriKind.Absolute, out var u) && !IsPanel(u))
            {
                e.Cancel = true;
                OpenExternal(e.Uri);
            }
        };
        core.NavigationCompleted += (_, e) =>
        {
            if (!e.IsSuccess)
            {
                ShowMessage($"Panele bağlanılamadı ({e.WebErrorStatus}).\n\nServisin çalıştığından emin olun (sistem tepsisi simgesi → sağ tık).\nAdres: {_panel}\n\nYeniden denemek için F5'e basın.");
            }
            else
            {
                _message.Visible = false;
                _web.Visible = true;
            }
        };

        KeyPreview = true;
        KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.F5)
            {
                _message.Visible = false;
                _web.Visible = true;
                core.Navigate(_panel.ToString());
            }
        };

        core.Navigate(_panel.ToString());
    }

    private void OnCertificateError(object? sender, CoreWebView2ServerCertificateErrorDetectedEventArgs e)
    {
        var trusted = ServiceInfo.GetTrustedThumbprint();
        if (trusted is not null
            && Uri.TryCreate(e.RequestUri, UriKind.Absolute, out var uri)
            && IsPanel(uri))
        {
            try
            {
                using var presented = ServiceInfo.CertificateFromPem(e.ServerCertificate.ToPemEncoding());
                if (string.Equals(presented.Thumbprint, trusted, StringComparison.OrdinalIgnoreCase))
                {
                    e.Action = CoreWebView2ServerCertificateErrorAction.AlwaysAllow;
                    return;
                }
            }
            catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or FormatException)
            {
                // eşleşmedi, reddet
            }
        }
        e.Action = CoreWebView2ServerCertificateErrorAction.Cancel;
    }

    private bool IsPanel(Uri u) =>
        u.Scheme == Uri.UriSchemeHttps
        && (u.IsLoopback || u.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase))
        && u.Port == _panel.Port;

    private static void OpenExternal(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var u) || (u.Scheme != Uri.UriSchemeHttps && u.Scheme != Uri.UriSchemeHttp)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(u.ToString()) { UseShellExecute = true });
        }
        catch (System.ComponentModel.Win32Exception) { }
    }

    private void ShowMessage(string text)
    {
        _message.Text = text;
        _message.Visible = true;
        _web.Visible = false;
        _message.BringToFront();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        // Kullanıcı kapat düğmesine basarsa tepsiye gizle (uygulama çalışmaya devam eder)
        if (e.CloseReason == CloseReason.UserClosing)
        {
            e.Cancel = true;
            Hide();
            return;
        }
        base.OnFormClosing(e);
    }
}
