using System.Collections.Concurrent;

namespace XenonAnalyzer.Core.Ingest;

/// <summary>Log alma hattının sayaçları. Tüm üyeler thread-safe'tir.</summary>
public sealed class IngestStats
{
    private long _received;
    private long _rejectedSource;
    private long _queueDropped;
    private long _oversized;
    private long _parsed;
    private long _parseErrors;
    private long _written;
    private long _writeErrors;

    private readonly ConcurrentDictionary<string, DeviceCounter> _devices = new();

    public long Received => Interlocked.Read(ref _received);
    public long RejectedSource => Interlocked.Read(ref _rejectedSource);
    public long QueueDropped => Interlocked.Read(ref _queueDropped);
    public long Oversized => Interlocked.Read(ref _oversized);
    public long Parsed => Interlocked.Read(ref _parsed);
    public long ParseErrors => Interlocked.Read(ref _parseErrors);
    public long Written => Interlocked.Read(ref _written);
    public long WriteErrors => Interlocked.Read(ref _writeErrors);

    public void OnReceived(string source)
    {
        Interlocked.Increment(ref _received);
        var d = _devices.GetOrAdd(source, static _ => new DeviceCounter());
        d.Increment();
    }

    public void OnRejectedSource() => Interlocked.Increment(ref _rejectedSource);
    public void OnQueueDropped() => Interlocked.Increment(ref _queueDropped);
    public void OnOversized(long n = 1) => Interlocked.Add(ref _oversized, n);
    public void OnParsed() => Interlocked.Increment(ref _parsed);
    public void OnParseError() => Interlocked.Increment(ref _parseErrors);
    public void OnWritten(int n) => Interlocked.Add(ref _written, n);
    public void OnWriteError(int n) => Interlocked.Add(ref _writeErrors, n);

    /// <summary>Cihaz bazında son log zamanı ve toplam sayı.</summary>
    public IReadOnlyDictionary<string, (long Count, DateTimeOffset LastSeen)> Devices
        => _devices.ToDictionary(kv => kv.Key, kv => (kv.Value.Count, kv.Value.LastSeen));

    private sealed class DeviceCounter
    {
        private long _count;
        private long _lastTicks;

        public long Count => Interlocked.Read(ref _count);
        public DateTimeOffset LastSeen => new(Interlocked.Read(ref _lastTicks), TimeSpan.Zero);

        public void Increment()
        {
            Interlocked.Increment(ref _count);
            Interlocked.Exchange(ref _lastTicks, DateTimeOffset.UtcNow.UtcTicks);
        }
    }
}
