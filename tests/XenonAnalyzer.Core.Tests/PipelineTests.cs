using System.Diagnostics;
using System.Net.Sockets;
using System.Text;
using FortiLogSimulator;
using XenonAnalyzer.Core.Ingest;
using XenonAnalyzer.Core.Models;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class PipelineTests
{
    private sealed class CountingSink : ILogSink
    {
        private long _n;
        public long Count => Interlocked.Read(ref _n);
        public Task WriteBatchAsync(IReadOnlyList<LogEntry> entries, CancellationToken ct)
        {
            Interlocked.Add(ref _n, entries.Count);
            return Task.CompletedTask;
        }
    }

    private static async Task WaitUntil(Func<bool> cond, int timeoutMs = 10_000)
    {
        var sw = Stopwatch.StartNew();
        while (!cond() && sw.ElapsedMilliseconds < timeoutMs) await Task.Delay(25);
    }

    [Fact]
    public async Task UdpAndTcp_AllMessagesWritten_NoLoss()
    {
        var opts = new LogPipelineOptions { BatchSize = 200, FlushInterval = TimeSpan.FromMilliseconds(100) };
        var channel = LogPipeline.CreateChannel(opts);
        var stats = new IngestStats();
        var sink = new CountingSink();
        await using var rx = new SyslogReceiver(new SyslogReceiverOptions { BindAddress = "127.0.0.1", UdpPort = 0, TcpPorts = [0] }, channel.Writer, stats);
        rx.Start();
        using var cts = new CancellationTokenSource();
        var run = new LogPipeline(channel.Reader, sink, stats, opts).RunAsync(cts.Token);
        var gen = new LogGenerator("FG", "FGT1", "+0300", seed: 1);

        using (var udp = new UdpClient())
        {
            udp.Connect("127.0.0.1", rx.BoundUdpPort!.Value);
            for (var i = 0; i < 500; i++)
            {
                var b = Encoding.UTF8.GetBytes(gen.Next(DateTimeOffset.UtcNow));
                udp.Send(b, b.Length);
                if (i % 100 == 0) await Task.Delay(2);
            }
        }

        using (var tcp = new TcpClient("127.0.0.1", rx.BoundTcpPorts[0]))
        {
            var s = tcp.GetStream();
            for (var i = 0; i < 1500; i++)
            {
                var b = Encoding.UTF8.GetBytes(gen.Next(DateTimeOffset.UtcNow));
                s.Write(Encoding.ASCII.GetBytes(b.Length + " "));
                s.Write(b);
            }
            for (var i = 0; i < 500; i++) s.Write(Encoding.UTF8.GetBytes(gen.Next(DateTimeOffset.UtcNow) + "\n"));
            s.Flush();
        }

        await WaitUntil(() => sink.Count >= 2500);
        cts.Cancel();
        await run;

        Assert.Equal(2500, sink.Count);
        Assert.Equal(0, stats.ParseErrors);
        Assert.Equal(0, stats.QueueDropped);
        Assert.Equal(stats.Written, sink.Count);
    }

    [Fact]
    public async Task AllowList_RejectsUnknownSources()
    {
        var opts = new LogPipelineOptions();
        var channel = LogPipeline.CreateChannel(opts);
        var stats = new IngestStats();
        await using var rx = new SyslogReceiver(new SyslogReceiverOptions { BindAddress = "127.0.0.1", UdpPort = 0, AllowedSources = ["10.9.9.9"] }, channel.Writer, stats);
        rx.Start();

        using (var udp = new UdpClient())
        {
            udp.Connect("127.0.0.1", rx.BoundUdpPort!.Value);
            for (var i = 0; i < 10; i++) udp.Send(Encoding.UTF8.GetBytes("<189>a=1"), 8);
        }

        await WaitUntil(() => stats.RejectedSource >= 10, 3000);
        Assert.Equal(10, stats.RejectedSource);
        Assert.Equal(0, stats.Received);
    }

    [Fact]
    public async Task InvalidLines_GoToErrorSink()
    {
        var opts = new LogPipelineOptions { FlushInterval = TimeSpan.FromMilliseconds(50) };
        var channel = LogPipeline.CreateChannel(opts);
        var stats = new IngestStats();
        var errors = new List<string>();
        var errorSink = new ErrorSink(errors);
        using var cts = new CancellationTokenSource();
        var run = new LogPipeline(channel.Reader, new CountingSink(), stats, opts, errorSink).RunAsync(cts.Token);

        channel.Writer.TryWrite(new SyslogMessage(DateTimeOffset.UtcNow, System.Net.IPAddress.Loopback, "this is not a forti log", SyslogTransport.Udp));
        channel.Writer.TryWrite(new SyslogMessage(DateTimeOffset.UtcNow, System.Net.IPAddress.Loopback, "<189>type=\"event\" subtype=\"system\"", SyslogTransport.Udp));
        channel.Writer.Complete();
        await run;

        Assert.Equal(1, stats.ParseErrors);
        Assert.Equal(1, stats.Parsed);
        Assert.Single(errors);
    }

    private sealed class ErrorSink(List<string> list) : IParseErrorSink
    {
        public Task WriteParseErrorsAsync(IReadOnlyList<(SyslogMessage Message, string Error)> errors, CancellationToken ct)
        {
            lock (list) list.AddRange(errors.Select(e => e.Message.Text));
            return Task.CompletedTask;
        }
    }
}
