using FortiLogSimulator;
using XenonAnalyzer.Core.Models;
using XenonAnalyzer.Core.Parsing;
using Xunit;

namespace XenonAnalyzer.Core.Tests;

public class ParserTests
{
    private readonly FortiLogParser _parser = new();
    private readonly LogGenerator _gen = new("FortiGate-80F", "FGT80FTK0001", "+0300", seed: 42);
    private static readonly DateTimeOffset Now = DateTimeOffset.UtcNow;

    public static IEnumerable<object[]> Scenarios() =>
    [
        ["traffic", LogCategory.TrafficForward, SecurityEventKind.None],
        ["local", LogCategory.TrafficLocal, SecurityEventKind.LocalDenied],
        ["ips", LogCategory.Ips, SecurityEventKind.IpsAttack],
        ["virus", LogCategory.Virus, SecurityEventKind.VirusDetected],
        ["adminfail", LogCategory.EventSystem, SecurityEventKind.AdminLoginFailed],
        ["adminok", LogCategory.EventSystem, SecurityEventKind.AdminLoginSucceeded],
        ["perf", LogCategory.EventSystem, SecurityEventKind.None],
    ];

    private Func<DateTimeOffset, string> Gen(string name) => name switch
    {
        "traffic" => _gen.TrafficForward,
        "local" => _gen.TrafficLocalDeny,
        "ips" => _gen.Ips,
        "virus" => _gen.Virus,
        "adminfail" => _gen.AdminLoginFailed,
        "adminok" => _gen.AdminLoginSuccess,
        "perf" => _gen.SystemPerf,
        _ => throw new ArgumentException(name),
    };

    [Theory]
    [MemberData(nameof(Scenarios))]
    public void GeneratedLogs_AreParsedAndClassified(string scenario, LogCategory category, SecurityEventKind kind)
    {
        var gen = Gen(scenario);
        for (var i = 0; i < 100; i++)
        {
            var line = gen(Now);
            Assert.True(_parser.TryParse(line, Now, "10.0.0.1", out var e, out var err), err + " :: " + line);
            Assert.Equal(category, e.Category);
            Assert.Equal(kind, SecurityEventClassifier.Classify(e));
            Assert.Equal("FortiGate-80F", e.DevName);
            Assert.Equal("FGT80FTK0001", e.DevId);
            Assert.True(Math.Abs((e.Timestamp - Now).TotalSeconds) < 2, $"zaman {e.Timestamp:o} ≠ {Now:o}");
        }
    }

    [Fact]
    public void VpnEvents_AreFailedOrTunnelUp()
    {
        for (var i = 0; i < 300; i++)
        {
            Assert.True(_parser.TryParse(_gen.VpnEvent(Now), Now, null, out var e, out _));
            Assert.Equal(LogCategory.EventVpn, e.Category);
            Assert.Contains(SecurityEventClassifier.Classify(e), new[] { SecurityEventKind.VpnLoginFailed, SecurityEventKind.VpnTunnelUp });
        }
    }

    [Fact]
    public void QuotedValues_WithEscapesSpacesAndEquals()
    {
        const string line = "<189>date=2026-12-25 time=15:20:11 devname=\"FG 80F\" msg=\"a \\\"quoted\\\" = text\" empty= key2=v2";
        Assert.True(_parser.TryParse(line, Now, null, out var e, out _));
        Assert.Equal("a \"quoted\" = text", e.Get("msg"));
        Assert.Equal("", e.Get("empty"));
        Assert.Equal("v2", e.Get("key2"));
        Assert.Equal("FG 80F", e.DevName);
    }

    [Fact]
    public void DateTime_UsesTzField()
    {
        Assert.True(_parser.TryParse("<189>date=2026-12-25 time=15:20:11 tz=\"+0300\" type=\"event\"", Now, null, out var e, out _));
        Assert.Equal(new DateTimeOffset(2026, 12, 25, 12, 20, 11, TimeSpan.Zero), e.Timestamp);
    }

    [Fact]
    public void DateTime_WithoutTz_UsesDefaultOffset()
    {
        const string line = "<189>date=2026-12-25 time=15:20:11 type=\"event\"";
        Assert.True(new FortiLogParser().TryParse(line, Now, null, out var utc, out _));
        Assert.Equal(new DateTimeOffset(2026, 12, 25, 15, 20, 11, TimeSpan.Zero), utc.Timestamp);
        Assert.True(new FortiLogParser(TimeSpan.FromHours(3)).TryParse(line, Now, null, out var tr, out _));
        Assert.Equal(new DateTimeOffset(2026, 12, 25, 12, 20, 11, TimeSpan.Zero), tr.Timestamp);
    }

    [Theory]
    [InlineData("1798186811")]
    [InlineData("1798186811000")]
    [InlineData("1798186811000000")]
    [InlineData("1798186811000000000")]
    public void EventTime_AnyPrecision(string eventtime)
    {
        var ts = FortiLogParser.ResolveTimestamp(new Dictionary<string, string> { ["eventtime"] = eventtime }, DateTimeOffset.FromUnixTimeSeconds(1798186811));
        Assert.Equal(1798186811, ts.ToUnixTimeSeconds());
    }

    [Fact]
    public void Rfc5424Header_IsSkipped()
    {
        const string line = "<189>1 2026-12-25T15:20:11+03:00 FGT80F - - - [meta x=\"y\"] date=2026-12-25 time=15:20:11 type=\"traffic\" subtype=\"local\" action=\"deny\"";
        Assert.True(_parser.TryParse(line, Now, null, out var e, out _));
        Assert.Equal(LogCategory.TrafficLocal, e.Category);
        Assert.Equal("deny", e.Action);
        Assert.False(e.Fields.ContainsKey("x"));
    }

    [Fact]
    public void Rfc3164Header_IsSkipped()
    {
        Assert.True(_parser.TryParse("<189>Dec 25 15:20:11 FGT80F date=2026-12-25 time=15:20:11 type=\"utm\" subtype=\"ips\"", Now, null, out var e, out _));
        Assert.Equal(LogCategory.Ips, e.Category);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("garbage line without pairs")]
    public void InvalidLines_AreRejected(string line)
    {
        Assert.False(_parser.TryParse(line, Now, null, out _, out var err));
        Assert.NotNull(err);
    }

    [Fact]
    public void AdminLoginFailed_WithoutSrcIp_TakesIpFromUi()
    {
        const string line = "<185>date=2026-12-25 time=15:20:11 type=\"event\" subtype=\"system\" logid=\"0100032002\" logdesc=\"Admin login failed\" user=\"admin\" ui=\"https(45.1.2.3)\" action=\"login\" status=\"failed\"";
        Assert.True(_parser.TryParse(line, Now, null, out var e, out _));
        Assert.Equal("45.1.2.3", e.SrcIp);
        Assert.Equal(SecurityEventKind.AdminLoginFailed, SecurityEventClassifier.Classify(e));
    }

    [Theory]
    [InlineData("https(185.1.2.3)", "185.1.2.3")]
    [InlineData("ssh(10.0.0.5)", "10.0.0.5")]
    [InlineData("GUI(xyz)", null)]
    [InlineData(null, null)]
    public void ExtractIpFromUi(string? ui, string? expected) => Assert.Equal(expected, FortiLogParser.ExtractIpFromUi(ui));

    [Theory]
    [InlineData("+0300", 180)]
    [InlineData("-05:30", -330)]
    [InlineData("UTC", 0)]
    [InlineData("bogus", null)]
    public void ParseTz(string tz, int? minutes) => Assert.Equal(minutes is null ? null : TimeSpan.FromMinutes(minutes.Value), FortiLogParser.ParseTz(tz));
}
