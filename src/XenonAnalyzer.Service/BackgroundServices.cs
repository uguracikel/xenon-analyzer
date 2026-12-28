using Microsoft.Extensions.Options;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Data;

namespace XenonAnalyzer.Service;

/// <summary>Syslog alıcıyı ve log işleme hattını çalıştırır.</summary>
public sealed class IngestHostedService : BackgroundService
{
    private readonly AppOptions _options;
    private readonly IngestStats _stats;
    private readonly LogWriter _writer;
    private readonly IEnumerable<ILogObserver> _observers;
    private readonly IEnumerable<ILogEnricher> _enrichers;
    private readonly ILogger<IngestHostedService> _logger;

    public IngestHostedService(IOptions<AppOptions> options, IngestStats stats, LogWriter writer, IEnumerable<ILogObserver> observers, IEnumerable<ILogEnricher> enrichers, ILogger<IngestHostedService> logger)
    {
        _enrichers = enrichers;
        _options = options.Value;
        _stats = stats;
        _writer = writer;
        _observers = observers;
        _logger = logger;
    }

    public SyslogReceiver? Receiver { get; private set; }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var pipelineOptions = _options.Pipeline;
        pipelineOptions.DefaultTimeZoneOffset = ResolveOffset(_options.TimeZone);

        var channel = LogPipeline.CreateChannel(pipelineOptions);
        var pipeline = new LogPipeline(channel.Reader, _writer, _stats, pipelineOptions, _writer, _observers,
            msg => _logger.LogWarning("{Message}", msg), _enrichers);

        if (_options.Syslog.AllowedSources.Count == 0)
        {
            _logger.LogWarning("Syslog izin listesi boş: her kaynaktan log kabul ediliyor. Ayarlardan FortiGate IP adreslerini tanımlayın.");
        }

        var receiver = new SyslogReceiver(_options.Syslog, channel.Writer, _stats, msg => _logger.LogInformation("{Message}", msg));
        try
        {
            receiver.Start(stoppingToken);
        }
        catch (System.Net.Sockets.SocketException ex)
        {
            _logger.LogCritical(ex, "Syslog portları açılamadı (başka bir uygulama kullanıyor olabilir). Ayarlardan portları kontrol edin.");
            throw;
        }
        Receiver = receiver;

        var pipelineTask = pipeline.RunAsync(stoppingToken);
        try
        {
            await Task.Delay(Timeout.Infinite, stoppingToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) { }

        await receiver.DisposeAsync().ConfigureAwait(false);
        channel.Writer.TryComplete();
        await pipelineTask.ConfigureAwait(false);
        _logger.LogInformation("Log alma durduruldu. Toplam yazılan: {Written}", _stats.Written);
    }

    private static TimeSpan ResolveOffset(string timeZoneId)
    {
        try
        {
            return TimeZoneInfo.FindSystemTimeZoneById(timeZoneId).GetUtcOffset(DateTime.UtcNow);
        }
        catch (Exception ex) when (ex is TimeZoneNotFoundException or InvalidTimeZoneException)
        {
            return TimeZoneInfo.Local.GetUtcOffset(DateTime.UtcNow);
        }
    }
}

/// <summary>Her gece 03:30'da (ve açılıştan 5 dk sonra) eski logları temizler.</summary>
public sealed class RetentionHostedService : BackgroundService
{
    private readonly RetentionService _retention;
    private readonly ILogger<RetentionHostedService> _logger;

    public RetentionHostedService(RetentionService retention, ILogger<RetentionHostedService> logger)
    {
        _retention = retention;
        _logger = logger;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Eski loglarda bilgisayar adı / pasif kullanıcı adını arka planda doldur (v0.5.0)
        try
        {
            await Task.Delay(TimeSpan.FromSeconds(20), stoppingToken).ConfigureAwait(false);
            var steps = 0;
            while (await _retention.BackfillSrcNameStepAsync(20_000, stoppingToken).ConfigureAwait(false))
            {
                steps++;
                await Task.Delay(200, stoppingToken).ConfigureAwait(false);
            }
            if (steps > 0) _logger.LogInformation("Eski loglarda bilgisayar adları dolduruldu ({Steps} adım).", steps);
        }
        catch (OperationCanceledException) { return; }
        catch (Exception ex)
        {
            _logger.LogWarning(ex, "Bilgisayar adı doldurma görevi tamamlanamadı; yeni loglar etkilenmez.");
        }

        var delay = TimeSpan.FromMinutes(5);
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(delay, stoppingToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) { break; }

            try
            {
                var deleted = await _retention.RunAsync(DateTimeOffset.UtcNow, stoppingToken).ConfigureAwait(false);
                if (deleted > 0) _logger.LogInformation("Saklama süresi dolan {Count} log silindi.", deleted);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _logger.LogError(ex, "Saklama görevi başarısız oldu.");
            }

            var now = DateTime.Now;
            var next = now.Date.AddHours(3).AddMinutes(30);
            if (next <= now) next = next.AddDays(1);
            delay = next - now;
        }
    }
}

/// <summary>Son logları bellekte tutar (canlı akış sayfası için).</summary>
public sealed class LiveFeed : ILogObserver
{
    private const int Capacity = 500;
    private readonly LinkedList<LogEntry> _items = new();
    private readonly object _gate = new();

    public void OnBatch(IReadOnlyList<LogEntry> entries)
    {
        lock (_gate)
        {
            foreach (var e in entries)
            {
                _items.AddFirst(e);
                if (_items.Count > Capacity) _items.RemoveLast();
            }
        }
    }

    public IReadOnlyList<LogEntry> Snapshot(int max)
    {
        lock (_gate)
        {
            return _items.Take(Math.Clamp(max, 1, Capacity)).ToList();
        }
    }
}
