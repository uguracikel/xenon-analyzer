namespace XenonAnalyzer.Desktop;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        // Tek örnek: ikinci kez açılırsa mevcut pencereyi öne getir
        using var mutex = new Mutex(initiallyOwned: true, @"Local\XenonAnalyzer.Desktop", out var createdNew);
        if (!createdNew)
        {
            SingleInstance.SignalExisting();
            return;
        }

        ApplicationConfiguration.Initialize();
        var startMinimized = args.Any(a => a.Equals("--tray", StringComparison.OrdinalIgnoreCase));
        using var app = new TrayApplication(startMinimized);
        Application.Run(app);
    }
}

/// <summary>Çalışan örneğe "pencereni göster" mesajı gönderir (adlandırılmış olay ile).</summary>
internal static class SingleInstance
{
    private const string EventName = @"Local\XenonAnalyzer.Desktop.Show";

    public static void SignalExisting()
    {
        try
        {
            using var ev = EventWaitHandle.OpenExisting(EventName);
            ev.Set();
        }
        catch (WaitHandleCannotBeOpenedException)
        {
            // diğer örnek henüz hazır değil
        }
    }

    public static EventWaitHandle CreateListener() => new(false, EventResetMode.AutoReset, EventName);
}
