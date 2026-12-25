using System.Text;
using XenonAnalyzer.Core.Ingest;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class FrameDecoderTests
{
    [Fact]
    public void MixedFraming_FedByteByByte()
    {
        var d = new SyslogFrameDecoder();
        var data = Encoding.UTF8.GetBytes("5 hello11 hello world\nline two\r\n<189>x=1\n");
        var all = new List<string>();
        foreach (var b in data) all.AddRange(d.Feed(new[] { b }));
        Assert.Equal(new[] { "hello", "hello world", "line two", "<189>x=1" }, all);
    }

    [Fact]
    public void OctetCounting_UsesByteLength_ForUtf8()
    {
        var d = new SyslogFrameDecoder();
        var payload = Encoding.UTF8.GetBytes("ğüş=ç");
        var frame = Encoding.ASCII.GetBytes(payload.Length + " ").Concat(payload).ToArray();
        Assert.Equal(new[] { "ğüş=ç" }, d.Feed(frame));
    }

    [Fact]
    public void IncompleteFrame_WaitsForMoreData_ThenFlushReturnsTail()
    {
        var d = new SyslogFrameDecoder();
        Assert.Empty(d.Feed(Encoding.UTF8.GetBytes("20 <189>a=1 b=2")));
        Assert.NotNull(d.Flush());
    }

    [Fact]
    public void OversizedFrame_IsDropped_AndNextFrameStillParsed()
    {
        var d = new SyslogFrameDecoder(maxMessageBytes: 10);
        var r = d.Feed(Encoding.UTF8.GetBytes("20 aaaaaaaaaaaaaaaaaaaa3 abc"));
        Assert.Equal(new[] { "abc" }, r);
        Assert.Equal(1, d.OversizedDropped);
    }

    [Fact]
    public void SplitLines_HandlesCrLfAndNul()
    {
        Assert.Equal(new[] { "a=1", "b=2" }, SyslogReceiver.SplitLines("a=1\r\nb=2\n\0"));
        Assert.Equal(new[] { "single=1" }, SyslogReceiver.SplitLines("single=1\0"));
    }
}
