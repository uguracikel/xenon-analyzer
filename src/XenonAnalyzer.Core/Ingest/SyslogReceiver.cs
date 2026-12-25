using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading.Channels;
using XenonAnalyzer.Core.Models;

namespace XenonAnalyzer.Core.Ingest;

public sealed class SyslogReceiverOptions
{
    /// <summary>Dinlenecek arayüz. Varsayılan: tüm IPv4 arayüzleri.</summary>
    public string BindAddress { get; set; } = "0.0.0.0";

    /// <summary>UDP portu. -1 = kapalı, 0 = işletim sisteminin seçtiği port (testler için).</summary>
    public int UdpPort { get; set; } = 514;

    /// <summary>
    /// TCP portları (ör. 514 ve FortiGate "reliable" modu için 601). Boş = kapalı.
    /// Not: Varsayılan boştur; değerler appsettings.json'dan gelir (yapılandırma bağlayıcısı
    /// listelere ekleme yaptığı için burada varsayılan değer verilmez).
    /// </summary>
    public List<int> TcpPorts { get; set; } = [];

    /// <summary>
    /// Kabul edilecek kaynak IP'ler. Boşsa her kaynaktan log kabul edilir
    /// (ilk kurulum kolaylığı için; panelde uyarı gösterilir).
    /// </summary>
    public List<string> AllowedSources { get; set; } = [];

    public int MaxMessageBytes { get; set; } = 64 * 1024;

    public int MaxTcpConnections { get; set; } = 64;

    /// <summary>TCP bağlantısında bu süre veri gelmezse bağlantı kapatılır.</summary>
    public TimeSpan TcpIdleTimeout { get; set; } = TimeSpan.FromMinutes(10);
}

/// <summary>
/// UDP ve TCP üzerinden syslog dinler, gelen mesajları sınırlı kapasiteli bir kanala yazar.
/// Kanal doluysa mesaj atılır ve <see cref="IngestStats.QueueDropped"/> artar (alıcı asla bloklanmaz).
/// </summary>
public sealed class SyslogReceiver : IAsyncDisposable
{
    private readonly SyslogReceiverOptions _options;
    private readonly ChannelWriter<SyslogMessage> _writer;
    private readonly IngestStats _stats;
    private readonly Action<string>? _log;
    private volatile HashSet<IPAddress> _allowed;
    private readonly List<Task> _tasks = [];
    private readonly List<IDisposable> _sockets = [];
    private CancellationTokenSource? _cts;
    private int _activeTcp;

    public SyslogReceiver(SyslogReceiverOptions options, ChannelWriter<SyslogMessage> writer, IngestStats stats, Action<string>? log = null)
    {
        _options = options;
        _writer = writer;
        _stats = stats;
        _log = log;
        _allowed = ParseList(options.AllowedSources);
    }

    /// <summary>
    /// İzinli kaynak listesini çalışırken değiştirir (ör. panelden cihaz eklenince).
    /// Boş liste: her kaynaktan log kabul edilir.
    /// </summary>
    public void UpdateAllowedSources(IEnumerable<string> sources) => _allowed = ParseList(sources);

    public IReadOnlyCollection<string> AllowedSources => _allowed.Select(a => a.ToString()).ToList();

    private static HashSet<IPAddress> ParseList(IEnumerable<string> sources) => sources
        .Select(s => IPAddress.TryParse(s.Trim(), out var ip) ? ip : null)
        .Where(ip => ip is not null)
        .Select(ip => Normalize(ip!))
        .ToHashSet();

    /// <summary>Gerçekte bağlanılan portlar (port 0 verilirse işletim sisteminin atadığı port).</summary>
    public int? BoundUdpPort { get; private set; }
    public List<int> BoundTcpPorts { get; } = [];

    public int ActiveTcpConnections => Volatile.Read(ref _activeTcp);

    public void Start(CancellationToken cancellationToken = default)
    {
        if (_cts is not null) throw new InvalidOperationException("Alıcı zaten çalışıyor.");
        _cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var bind = IPAddress.Parse(_options.BindAddress);

        if (_options.UdpPort >= 0)
        {
            var udp = new UdpClient(AddressFamily.InterNetwork);
            udp.Client.ReceiveBufferSize = 8 * 1024 * 1024;
            udp.Client.Bind(new IPEndPoint(bind, _options.UdpPort));
            BoundUdpPort = ((IPEndPoint)udp.Client.LocalEndPoint!).Port;
            _sockets.Add(udp);
            _tasks.Add(Task.Run(() => UdpLoopAsync(udp, _cts.Token)));
            _log?.Invoke($"Syslog UDP dinleniyor: {bind}:{BoundUdpPort}");
        }

        foreach (var port in _options.TcpPorts.Distinct())
        {
            var listener = new TcpListener(bind, port);
            listener.Start(backlog: 128);
            var bound = ((IPEndPoint)listener.LocalEndpoint).Port;
            BoundTcpPorts.Add(bound);
            _sockets.Add(new ListenerHandle(listener));
            _tasks.Add(Task.Run(() => AcceptLoopAsync(listener, _cts.Token)));
            _log?.Invoke($"Syslog TCP dinleniyor: {bind}:{bound}");
        }
    }

    private async Task UdpLoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult result;
            try
            {
                result = await udp.ReceiveAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException ex)
            {
                // Windows'ta ICMP port unreachable sonrası ConnectionReset gelebilir; devam et
                _log?.Invoke($"UDP hata: {ex.SocketErrorCode}");
                continue;
            }

            var source = Normalize(result.RemoteEndPoint.Address);
            if (!IsAllowed(source))
            {
                _stats.OnRejectedSource();
                continue;
            }

            if (result.Buffer.Length > _options.MaxMessageBytes)
            {
                _stats.OnOversized();
                continue;
            }

            // Bazı cihazlar tek datagramda birden fazla satır gönderebilir
            var text = Encoding.UTF8.GetString(result.Buffer);
            foreach (var line in SplitLines(text))
            {
                Enqueue(new SyslogMessage(DateTimeOffset.UtcNow, source, line, SyslogTransport.Udp));
            }
        }
    }

    private async Task AcceptLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch (SocketException ex)
            {
                _log?.Invoke($"TCP accept hata: {ex.SocketErrorCode}");
                continue;
            }

            var remote = Normalize(((IPEndPoint)client.Client.RemoteEndPoint!).Address);
            if (!IsAllowed(remote))
            {
                _stats.OnRejectedSource();
                client.Dispose();
                continue;
            }

            if (Interlocked.Increment(ref _activeTcp) > _options.MaxTcpConnections)
            {
                Interlocked.Decrement(ref _activeTcp);
                _log?.Invoke($"TCP bağlantı sınırı aşıldı, {remote} reddedildi");
                client.Dispose();
                continue;
            }

            _ = Task.Run(async () =>
            {
                try { await HandleTcpAsync(client, remote, ct).ConfigureAwait(false); }
                finally
                {
                    Interlocked.Decrement(ref _activeTcp);
                    client.Dispose();
                }
            }, ct);
        }
    }

    private async Task HandleTcpAsync(TcpClient client, IPAddress remote, CancellationToken ct)
    {
        var decoder = new SyslogFrameDecoder(_options.MaxMessageBytes);
        var buffer = new byte[64 * 1024];
        var stream = client.GetStream();
        long lastOversized = 0;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                idle.CancelAfter(_options.TcpIdleTimeout);

                int read;
                try
                {
                    read = await stream.ReadAsync(buffer, idle.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                {
                    _log?.Invoke($"TCP bağlantısı boşta kaldığı için kapatıldı: {remote}");
                    break;
                }

                if (read == 0) break;

                foreach (var msg in decoder.Feed(buffer.AsSpan(0, read)))
                {
                    Enqueue(new SyslogMessage(DateTimeOffset.UtcNow, remote, msg, SyslogTransport.Tcp));
                }

                if (decoder.OversizedDropped != lastOversized)
                {
                    _stats.OnOversized(decoder.OversizedDropped - lastOversized);
                    lastOversized = decoder.OversizedDropped;
                }
            }

            var tail = decoder.Flush();
            if (tail is not null)
            {
                Enqueue(new SyslogMessage(DateTimeOffset.UtcNow, remote, tail, SyslogTransport.Tcp));
            }
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        catch (SocketException) { }
    }

    private void Enqueue(SyslogMessage msg)
    {
        _stats.OnReceived(msg.Source.ToString());
        if (!_writer.TryWrite(msg))
        {
            _stats.OnQueueDropped();
        }
    }

    private bool IsAllowed(IPAddress source)
    {
        var allowed = _allowed;
        return allowed.Count == 0 || allowed.Contains(source);
    }

    private static IPAddress Normalize(IPAddress ip) => ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip;

    internal static IEnumerable<string> SplitLines(string text)
    {
        if (text.IndexOf('\n') < 0)
        {
            var t = text.TrimEnd('\r', '\0', ' ');
            if (t.Length > 0) yield return t;
            yield break;
        }

        foreach (var part in text.Split('\n'))
        {
            var t = part.TrimEnd('\r', '\0', ' ');
            if (t.Length > 0) yield return t;
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is null) return;
        await _cts.CancelAsync().ConfigureAwait(false);
        foreach (var s in _sockets) s.Dispose();
        try { await Task.WhenAll(_tasks).ConfigureAwait(false); }
        catch { /* kapanırken oluşan hatalar önemsiz */ }
        _cts.Dispose();
        _cts = null;
    }

    private sealed class ListenerHandle(TcpListener listener) : IDisposable
    {
        public void Dispose() => listener.Stop();
    }
}
