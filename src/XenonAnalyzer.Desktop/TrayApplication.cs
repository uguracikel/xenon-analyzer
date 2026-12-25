using System.ServiceProcess;

namespace XenonAnalyzer.Desktop;

/// <summary>
/// Sistem tepsisinde çalışan uygulama bağlamı. Panel penceresini açar, servisin durumunu izler
/// ve servis durursa Windows bildirimi gösterir.
/// </summary>
internal sealed class TrayApplication : ApplicationContext
{
    private readonly NotifyIcon _tray;
    private readonly ToolStripMenuItem _statusItem;
    private readonly System.Windows.Forms.Timer _timer;
    private readonly EventWaitHandle _showSignal;
    private readonly RegisteredWaitHandle _showWait;
    private readonly SynchronizationContext _ui;
    private MainForm? _form;
    private ServiceControllerStatus? _lastStatus;
    private bool _firstCheck = true;

    public TrayApplication(bool startMinimized)
    {
        _ui = SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        var icon = LoadIcon();

        _statusItem = new ToolStripMenuItem("Durum kontrol ediliyor…") { Enabled = false };
        var menu = new ContextMenuStrip();
        menu.Items.Add(new ToolStripMenuItem("Paneli aç", null, (_, _) => ShowPanel()) { Font = new Font(menu.Font, FontStyle.Bold) });
        menu.Items.Add(new ToolStripMenuItem("Tarayıcıda aç", null, (_, _) => OpenInBrowser()));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(_statusItem);
        menu.Items.Add(new ToolStripMenuItem("Servisi başlat", null, (_, _) => ControlService(start: true)));
        menu.Items.Add(new ToolStripMenuItem("Servisi durdur", null, (_, _) => ControlService(start: false)));
        menu.Items.Add(new ToolStripMenuItem("Log klasörünü aç", null, (_, _) => OpenFolder(Path.Combine(ServiceInfo.DataDirectory, "logs"))));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(new ToolStripMenuItem("Çıkış", null, (_, _) => ExitThread()));

        _tray = new NotifyIcon
        {
            Icon = icon,
            Text = "Xenon Analyzer",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _tray.DoubleClick += (_, _) => ShowPanel();

        _timer = new System.Windows.Forms.Timer { Interval = 10_000 };
        _timer.Tick += (_, _) => CheckService();
        _timer.Start();
        CheckService();

        _showSignal = SingleInstance.CreateListener();
        _showWait = ThreadPool.RegisterWaitForSingleObject(_showSignal, (_, _) => _ui.Post(_ => ShowPanel(), null), null, -1, executeOnlyOnce: false);

        if (!startMinimized) ShowPanel();
    }

    private static Icon LoadIcon()
    {
        using var stream = typeof(TrayApplication).Assembly.GetManifestResourceStream("XenonAnalyzer.Desktop.xenon.ico");
        return stream is null ? SystemIcons.Application : new Icon(stream);
    }

    private void ShowPanel()
    {
        if (_form is null || _form.IsDisposed)
        {
            _form = new MainForm(_tray.Icon!);
            _form.FormClosed += (_, _) => _form = null;
        }
        _form.Show();
        if (_form.WindowState == FormWindowState.Minimized) _form.WindowState = FormWindowState.Normal;
        _form.Activate();
    }

    private static void OpenInBrowser()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(ServiceInfo.PanelUri.ToString()) { UseShellExecute = true });
        }
        catch (System.ComponentModel.Win32Exception) { }
    }

    private static void OpenFolder(string path)
    {
        try
        {
            if (Directory.Exists(path))
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
        }
        catch (System.ComponentModel.Win32Exception) { }
    }

    private void ControlService(bool start)
    {
        var ok = ServiceInfo.RunScElevated(start ? $"start {ServiceInfo.ServiceName}" : $"stop {ServiceInfo.ServiceName}");
        if (!ok && start)
        {
            _tray.ShowBalloonTip(5000, "Xenon Analyzer", "Servis başlatılamadı. Ayrıntılar için log klasörüne bakın.", ToolTipIcon.Warning);
        }
        CheckService();
    }

    private void CheckService()
    {
        var status = ServiceInfo.GetStatus();
        _statusItem.Text = ServiceInfo.StatusText(status);
        _tray.Text = "Xenon Analyzer – " + ServiceInfo.StatusText(status);

        if (!_firstCheck && _lastStatus == ServiceControllerStatus.Running && status != ServiceControllerStatus.Running)
        {
            _tray.ShowBalloonTip(8000, "Xenon Analyzer", "Log toplama servisi durdu! Loglar şu an kaydedilmiyor.", ToolTipIcon.Error);
        }
        else if (_firstCheck && status != ServiceControllerStatus.Running)
        {
            _tray.ShowBalloonTip(6000, "Xenon Analyzer", ServiceInfo.StatusText(status) + ". Sağ tık → Servisi başlat.", ToolTipIcon.Warning);
        }

        _lastStatus = status;
        _firstCheck = false;
    }

    protected override void ExitThreadCore()
    {
        _timer.Stop();
        _tray.Visible = false;
        _form?.Close();
        base.ExitThreadCore();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _showWait.Unregister(null);
            _showSignal.Dispose();
            _timer.Dispose();
            _tray.Dispose();
            _form?.Dispose();
        }
        base.Dispose(disposing);
    }
}
