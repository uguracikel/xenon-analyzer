using System.Threading.Channels;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;

namespace XenonAnalyzer.Core.Ingest;

/// <summary>Ayrıştırılmış logların yazılacağı hedef (veritabanı vb.).</summary>
public interface ILogSink
{
    Task WriteBatchAsync(IReadOnlyList<LogEntry> entries, CancellationToken cancellationToken);
}

/// <summary>Ayrıştırılamayan satırların yazılacağı hedef.</summary>
public interface IParseErrorSink
{
    Task WriteParseErrorsAsync(IReadOnlyList<(SyslogMessage Message, string Error)> errors, CancellationToken cancellationToken);
}

/// <summary>Yazılan her log grubunu dinlemek isteyenler (alarm motoru, canlı akış) için.</summary>
public interface ILogObserver
{
    void OnBatch(IReadOnlyList<LogEntry> entries);
}

/// <summary>
/// Kayıtlar veritabanına yazılmadan önce çalışır ve kayıtları zenginleştirir
/// (servis sınıflandırma, tehdit istihbaratı eşleşmesi). Hızlı olmalı: ağ/disk erişimi yapmaz.
/// </summary>
public interface ILogEnricher
{
    void Enrich(IReadOnlyList<LogEntry> entries);
}

public sealed class LogPipelineOptions
{
    public int BatchSize { get; set; } = 500;
    public TimeSpan FlushInterval { get; set; } = TimeSpan.FromSeconds(1);
    public int QueueCapacity { get; set; } = 200_000;

    /// <summary>Logda "tz" alanı yoksa kullanılacak saat dilimi farkı.</summary>
    public TimeSpan DefaultTimeZoneOffset { get; set; } = TimeSpan.FromHours(3);

    /// <summary>Yazma başarısız olursa kaç kez tekrar denenecek.</summary>
    public int WriteRetries { get; set; } = 3;
}

/// <summary>
/// Kanaldan syslog mesajlarını okur, ayrıştırır ve toplu olarak <see cref="ILogSink"/>'e yazar.
/// Toplu yazma, <see cref="LogPipelineOptions.BatchSize"/> dolduğunda ya da
/// <see cref="LogPipelineOptions.FlushInterval"/> geçtiğinde (hangisi önce olursa) yapılır.
/// </summary>
public sealed class LogPipeline
{
    private readonly ChannelReader<SyslogMessage> _reader;
    private readonly ILogSink _sink;
    private readonly IParseErrorSink? _errorSink;
    private readonly IReadOnlyList<ILogObserver> _observers;
    private readonly IReadOnlyList<ILogEnricher> _enrichers;
    private readonly IngestStats _stats;
    private readonly LogPipelineOptions _options;
    private readonly FortiLogParser _parser;
    private readonly Action<string>? _log;

    public LogPipeline(
        ChannelReader<SyslogMessage> reader,
        ILogSink sink,
        IngestStats stats,
        LogPipelineOptions options,
        IParseErrorSink? errorSink = null,
        IEnumerable<ILogObserver>? observers = null,
        Action<string>? log = null,
        IEnumerable<ILogEnricher>? enrichers = null)
    {
        _enrichers = enrichers?.ToList() ?? [];
        _reader = reader;
        _sink = sink;
        _stats = stats;
        _options = options;
        _errorSink = errorSink;
        _observers = observers?.ToList() ?? [];
        _log = log;
        _parser = new FortiLogParser(options.DefaultTimeZoneOffset);
    }

    public static Channel<SyslogMessage> CreateChannel(LogPipelineOptions options)
        => Channel.CreateBounded<SyslogMessage>(new BoundedChannelOptions(options.QueueCapacity)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropWrite, // TryWrite false döner, sayaç artar
        });

    /// <summary>
    /// Kanal kapanana ve boşalana kadar çalışır. İptal edildiğinde elindeki kayıtları yazıp çıkar.
    /// </summary>
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        var batch = new List<LogEntry>(_options.BatchSize);
        var errors = new List<(SyslogMessage, string)>();
        var lastFlush = DateTime.UtcNow;

        try
        {
            while (true)
            {
                var hasData = await WaitForDataAsync(lastFlush, cancellationToken).ConfigureAwait(false);
                if (hasData is null) break; // kanal kapandı

                while (batch.Count < _options.BatchSize && _reader.TryRead(out var msg))
                {
                    if (_parser.TryParse(msg.Text, msg.ReceivedAt, msg.Source.ToString(), out var entry, out var error))
                    {
                        _stats.OnParsed();
                        batch.Add(entry);
                    }
                    else
                    {
                        _stats.OnParseError();
                        errors.Add((msg, error ?? "Bilinmeyen hata"));
                    }
                }

                var due = DateTime.UtcNow - lastFlush >= _options.FlushInterval;
                if (batch.Count >= _options.BatchSize || (due && (batch.Count > 0 || errors.Count > 0)))
                {
                    await FlushAsync(batch, errors, CancellationToken.None).ConfigureAwait(false);
                    lastFlush = DateTime.UtcNow;
                }
                else if (due)
                {
                    lastFlush = DateTime.UtcNow;
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // kapanış: kanalda kalanları da işle
            while (_reader.TryRead(out var msg))
            {
                if (_parser.TryParse(msg.Text, msg.ReceivedAt, msg.Source.ToString(), out var entry, out _))
                {
                    _stats.OnParsed();
                    batch.Add(entry);
                    if (batch.Count >= _options.BatchSize)
                        await FlushAsync(batch, errors, CancellationToken.None).ConfigureAwait(false);
                }
                else
                {
                    _stats.OnParseError();
                }
            }
        }

        await FlushAsync(batch, errors, CancellationToken.None).ConfigureAwait(false);
    }

    /// <returns>true: veri var, false: zaman aşımı (flush zamanı), null: kanal kapandı.</returns>
    private async Task<bool?> WaitForDataAsync(DateTime lastFlush, CancellationToken ct)
    {
        if (_reader.TryPeek(out _)) return true;

        var remaining = _options.FlushInterval - (DateTime.UtcNow - lastFlush);
        if (remaining <= TimeSpan.Zero) return false;

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(remaining);
        try
        {
            var more = await _reader.WaitToReadAsync(timeout.Token).ConfigureAwait(false);
            return more ? true : null;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return false;
        }
    }

    private async Task FlushAsync(List<LogEntry> batch, List<(SyslogMessage, string)> errors, CancellationToken ct)
    {
        if (batch.Count > 0)
        {
            var snapshot = batch.ToArray();
            batch.Clear();

            foreach (var en in _enrichers)
            {
                try { en.Enrich(snapshot); }
                catch (Exception ex) { _log?.Invoke($"Zenginleştirme hatası: {ex.Message}"); }
            }

            for (var attempt = 0; ; attempt++)
            {
                try
                {
                    await _sink.WriteBatchAsync(snapshot, ct).ConfigureAwait(false);
                    _stats.OnWritten(snapshot.Length);
                    break;
                }
                catch (Exception ex) when (attempt < _options.WriteRetries)
                {
                    _log?.Invoke($"Log yazma hatası (deneme {attempt + 1}): {ex.Message}");
                    await Task.Delay(TimeSpan.FromMilliseconds(200 * (attempt + 1)), ct).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _stats.OnWriteError(snapshot.Length);
                    _log?.Invoke($"Log yazılamadı, {snapshot.Length} kayıt kaybedildi: {ex.Message}");
                    snapshot = [];
                    break;
                }
            }

            if (snapshot.Length > 0)
            {
                foreach (var o in _observers)
                {
                    try { o.OnBatch(snapshot); }
                    catch (Exception ex) { _log?.Invoke($"Gözlemci hatası: {ex.Message}"); }
                }
            }
        }

        if (errors.Count > 0 && _errorSink is not null)
        {
            var errSnapshot = errors.ToArray();
            errors.Clear();
            try { await _errorSink.WriteParseErrorsAsync(errSnapshot, ct).ConfigureAwait(false); }
            catch (Exception ex) { _log?.Invoke($"Ayrıştırma hataları yazılamadı: {ex.Message}"); }
        }
        else
        {
            errors.Clear();
        }
    }
}
