using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Text;
using FortiLogSimulator;

// Xenon Analyzer geliştirme ve test aracı: gerçekçi FortiGate syslog trafiği üretir.
//
// Örnekler:
//   FortiLogSimulator --host 127.0.0.1 --port 514 --proto udp --rate 200 --duration 60
//   FortiLogSimulator --proto tcp --port 601 --rate 5000 --duration 600       (performans testi)
//   FortiLogSimulator --scenario bruteforce --count 50                         (admin kaba kuvvet senaryosu)
//   FortiLogSimulator --stdout --count 20                                       (sadece ekrana yaz)

var opt = Options.Parse(args);
if (opt is null)
{
    Options.PrintHelp();
    return 1;
}

var gen = new LogGenerator(opt.DevName, opt.DevId, opt.Tz, opt.Seed);
Func<DateTimeOffset, string> next = opt.Scenario switch
{
    "bruteforce" => gen.AdminLoginFailed,
    "ips" => gen.Ips,
    "scan" => gen.TrafficLocalDeny,
    "vpn" => gen.VpnEvent,
    "virus" => gen.Virus,
    "web" => gen.WebFilter,
    "traffic" => gen.TrafficForward,
    _ => gen.Next,
};

if (opt.Stdout)
{
    for (var i = 0; i < (opt.Count ?? 10); i++) Console.WriteLine(next(DateTimeOffset.UtcNow));
    return 0;
}

using var cts = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cts.Cancel(); };
if (opt.DurationSeconds is > 0) cts.CancelAfter(TimeSpan.FromSeconds(opt.DurationSeconds.Value));

ISender sender = opt.Proto == "tcp"
    ? new TcpSender(opt.Host, opt.Port, opt.OctetCounting)
    : new UdpSender(opt.Host, opt.Port);

Console.WriteLine($"Gönderiliyor → {opt.Host}:{opt.Port}/{opt.Proto} | hız: {(opt.Rate > 0 ? opt.Rate + " log/sn" : "sınırsız")} | senaryo: {opt.Scenario}");

long sent = 0;
var sw = Stopwatch.StartNew();
var lastReport = sw.Elapsed;
long lastSent = 0;

try
{
    while (!cts.IsCancellationRequested && (opt.Count is null || sent < opt.Count))
    {
        // Hız sınırı: her 10 ms'lik dilimde hedef sayıya ulaşana kadar gönder
        if (opt.Rate > 0)
        {
            var target = (long)(sw.Elapsed.TotalSeconds * opt.Rate);
            if (sent >= target)
            {
                await Task.Delay(5, CancellationToken.None);
                continue;
            }
        }

        await sender.SendAsync(next(DateTimeOffset.UtcNow), cts.Token);
        sent++;

        if (sw.Elapsed - lastReport >= TimeSpan.FromSeconds(5))
        {
            var rate = (sent - lastSent) / (sw.Elapsed - lastReport).TotalSeconds;
            Console.WriteLine($"  {sent,10:N0} log gönderildi  ({rate:N0} log/sn)");
            lastReport = sw.Elapsed;
            lastSent = sent;
        }
    }
}
catch (OperationCanceledException) { }
catch (SocketException ex)
{
    Console.Error.WriteLine($"Bağlantı hatası: {ex.Message}");
    return 2;
}
finally
{
    await sender.DisposeAsync();
}

var total = sw.Elapsed.TotalSeconds;
Console.WriteLine($"Bitti: {sent:N0} log, {total:N1} sn, ortalama {sent / Math.Max(total, 0.001):N0} log/sn");
return 0;

// ---------------------------------------------------------------------------

internal sealed class Options
{
    public string Host { get; set; } = "127.0.0.1";
    public int Port { get; set; } = 514;
    public string Proto { get; set; } = "udp";
    public bool OctetCounting { get; set; } = true;
    public int Rate { get; set; } = 100;
    public int? DurationSeconds { get; set; }
    public long? Count { get; set; }
    public string Scenario { get; set; } = "mixed";
    public string DevName { get; set; } = "FortiGate-80F";
    public string DevId { get; set; } = "FGT80FTK00000001";
    public string Tz { get; set; } = "+0300";
    public int? Seed { get; set; }
    public bool Stdout { get; set; }

    public static Options? Parse(string[] args)
    {
        var o = new Options();
        for (var i = 0; i < args.Length; i++)
        {
            string Val() => i + 1 < args.Length ? args[++i] : throw new ArgumentException($"{args[i]} için değer eksik");
            try
            {
                switch (args[i])
                {
                    case "--host": o.Host = Val(); break;
                    case "--port": o.Port = int.Parse(Val(), CultureInfo.InvariantCulture); break;
                    case "--proto": o.Proto = Val().ToLowerInvariant(); break;
                    case "--lf": o.OctetCounting = false; break;
                    case "--rate": o.Rate = int.Parse(Val(), CultureInfo.InvariantCulture); break;
                    case "--duration": o.DurationSeconds = int.Parse(Val(), CultureInfo.InvariantCulture); break;
                    case "--count": o.Count = long.Parse(Val(), CultureInfo.InvariantCulture); break;
                    case "--scenario": o.Scenario = Val().ToLowerInvariant(); break;
                    case "--devname": o.DevName = Val(); break;
                    case "--devid": o.DevId = Val(); break;
                    case "--tz": o.Tz = Val(); break;
                    case "--seed": o.Seed = int.Parse(Val(), CultureInfo.InvariantCulture); break;
                    case "--stdout": o.Stdout = true; break;
                    case "-h" or "--help": return null;
                    default:
                        Console.Error.WriteLine($"Bilinmeyen seçenek: {args[i]}");
                        return null;
                }
            }
            catch (Exception ex) when (ex is FormatException or ArgumentException)
            {
                Console.Error.WriteLine(ex.Message);
                return null;
            }
        }
        if (o.Proto is not ("udp" or "tcp"))
        {
            Console.Error.WriteLine("--proto udp veya tcp olmalı");
            return null;
        }
        return o;
    }

    public static void PrintHelp() => Console.WriteLine("""
        FortiLogSimulator — Xenon Analyzer için FortiGate syslog simülatörü

        Seçenekler:
          --host <ip>          Hedef (varsayılan 127.0.0.1)
          --port <n>           Hedef port (varsayılan 514)
          --proto udp|tcp      Taşıma protokolü (varsayılan udp)
          --lf                 TCP'de octet-counting yerine satır sonu (LF) ile çerçevele
          --rate <n>           Saniyedeki log sayısı, 0 = sınırsız (varsayılan 100)
          --duration <sn>      Çalışma süresi
          --count <n>          Gönderilecek toplam log
          --scenario <ad>      mixed | bruteforce | ips | scan | vpn | virus | web | traffic
          --devname <ad>       Cihaz adı (varsayılan FortiGate-80F)
          --devid <seri>       Seri numarası
          --tz <+HHMM>         Saat dilimi (varsayılan +0300)
          --seed <n>           Tekrarlanabilir çıktı için rastgelelik tohumu
          --stdout             Göndermek yerine ekrana yaz
        """);
}

internal interface ISender : IAsyncDisposable
{
    ValueTask SendAsync(string line, CancellationToken ct);
}

internal sealed class UdpSender(string host, int port) : ISender
{
    private readonly UdpClient _udp = Connect(host, port);

    private static UdpClient Connect(string host, int port)
    {
        var c = new UdpClient();
        c.Connect(host, port);
        return c;
    }

    public async ValueTask SendAsync(string line, CancellationToken ct)
        => await _udp.SendAsync(Encoding.UTF8.GetBytes(line), ct);

    public ValueTask DisposeAsync()
    {
        _udp.Dispose();
        return ValueTask.CompletedTask;
    }
}

internal sealed class TcpSender : ISender
{
    private readonly TcpClient _tcp;
    private readonly BufferedStream _stream;
    private readonly bool _octet;
    private readonly Stopwatch _sinceFlush = Stopwatch.StartNew();

    public TcpSender(string host, int port, bool octetCounting)
    {
        _tcp = new TcpClient { NoDelay = false };
        _tcp.Connect(host, port);
        _stream = new BufferedStream(_tcp.GetStream(), 64 * 1024);
        _octet = octetCounting;
    }

    public async ValueTask SendAsync(string line, CancellationToken ct)
    {
        var payload = Encoding.UTF8.GetBytes(line);
        if (_octet)
        {
            var prefix = Encoding.ASCII.GetBytes(payload.Length.ToString(CultureInfo.InvariantCulture) + " ");
            await _stream.WriteAsync(prefix, ct);
            await _stream.WriteAsync(payload, ct);
        }
        else
        {
            await _stream.WriteAsync(payload, ct);
            _stream.WriteByte((byte)'\n');
        }

        // Düşük hızlarda logların tamponda beklememesi için en geç 100 ms'de bir gönder
        if (_sinceFlush.ElapsedMilliseconds >= 100)
        {
            await _stream.FlushAsync(ct);
            _sinceFlush.Restart();
        }
    }

    public async ValueTask DisposeAsync()
    {
        try { await _stream.FlushAsync(); } catch { }
        _stream.Dispose();
        _tcp.Dispose();
    }
}
