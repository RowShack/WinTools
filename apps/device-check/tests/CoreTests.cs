using System.Net;
using System.Net.Sockets;
using DeviceCheck.Core;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace DeviceCheck.Tests;

public class ProfileTests
{
    [Fact]
    public void BuiltInProfilesLoadAndAreValid()
    {
        var all = ProfileStore.LoadBuiltIn();
        Assert.True(all.Count >= 8);
        Assert.Contains(all, x => x.Name == "Print server (Windows)");
        foreach (var p in all)
            Assert.True(ProfileStore.Validate(p).Count == 0, $"{p.Name}: {string.Join("; ", ProfileStore.Validate(p))}");
    }

    [Fact]
    public void PrinterIsFirstAndHasTheKeyPorts()
    {
        var all = ProfileStore.LoadBuiltIn();
        Assert.Equal("Printer", all[0].Name);
        var keys = all[0].Ports.Select(p => p.Key).ToHashSet();
        foreach (var k in new[] { "tcp/9100", "tcp/631", "tcp/515", "tcp/80", "tcp/443", "tcp/445", "udp/161", "udp/5353", "udp/3702" })
            Assert.Contains(k, keys);
    }

    [Fact]
    public void ParseReadsProtoCaseInsensitivelyAndComments()
    {
        var p = ProfileStore.Parse("""
            { // my profile
              "name": "X", "ports": [ { "proto": "TCP", "port": 22, "name": "SSH" }, { "proto": "udp", "port": 53, "name": "DNS" } ],
              "capabilities": [ { "name": "ssh", "anyOf": ["tcp/22"], "level": "fail" } ], }
            """);
        Assert.Equal(Proto.Tcp, p.Ports[0].Proto);
        Assert.Equal("udp/53", p.Ports[1].Key);
        Assert.Equal(Severity.Fail, p.Capabilities[0].MissingSeverity);
        Assert.Empty(ProfileStore.Validate(p));
    }

    [Fact]
    public void ValidateCatchesProblems()
    {
        var p = ProfileStore.Parse("""
            { "name": "", "ports": [ {"proto":"tcp","port":70000,"name":"a"}, {"proto":"tcp","port":70000,"name":"b"} ],
              "capabilities": [ {"name":"c","anyOf":["tcp/1"]} ], "inspectors": ["nope"] }
            """);
        var errs = string.Join("|", ProfileStore.Validate(p));
        Assert.Contains("missing name", errs);
        Assert.Contains("out of range", errs);
        Assert.Contains("listed twice", errs);
        Assert.Contains("not in the ports list", errs);
        Assert.Contains("unknown check", errs);
    }

    [Fact]
    public void UserProfileOverridesBuiltInAndBadOnesAreReported()
    {
        var dir = Path.Combine(Path.GetTempPath(), "dc-tests-" + Guid.NewGuid());
        Directory.CreateDirectory(dir);
        try
        {
            File.WriteAllText(Path.Combine(dir, "mine.json"), """{ "name": "Printer", "description": "custom", "ports": [ {"proto":"tcp","port":9100,"name":"RAW"} ] }""");
            File.WriteAllText(Path.Combine(dir, "broken.json"), "{ not json");
            File.WriteAllText(Path.Combine(dir, "empty.json"), """{ "name": "Empty" }""");
            var (profiles, warnings) = ProfileStore.LoadAll(dir);
            var printer = profiles.Single(p => p.Name == "Printer");
            Assert.Equal("custom", printer.Description);
            Assert.StartsWith("yours", printer.Source);
            Assert.Equal(2, warnings.Count);
        }
        finally { Directory.Delete(dir, true); }
    }

    [Fact]
    public void RoundTripThroughJson()
    {
        var p = ProfileStore.LoadBuiltIn()[0];
        var back = ProfileStore.Parse(ProfileStore.ToJson(p));
        Assert.Equal(p.Ports.Count, back.Ports.Count);
        Assert.Equal(p.Capabilities.Count, back.Capabilities.Count);
    }
}

public class PayloadTests
{
    [Fact]
    public void HandBuiltSnmpPacketIsAValidGetRequest()
    {
        var bytes = UdpPayloads.SnmpGetSysDescr("secret");
        var msgs = MessageFactory.ParseMessages(bytes, new UserRegistry());
        var m = Assert.Single(msgs);
        Assert.IsType<GetRequestMessage>(m);
        Assert.Equal("secret", m.Parameters.UserName.ToString());
        Assert.Equal("1.3.6.1.2.1.1.1.0", m.Variables()[0].Id.ToString());
    }

    [Fact]
    public void TlvUsesLongLengthForBigContent()
    {
        var t = UdpPayloads.Tlv(0x04, new byte[200]);
        Assert.Equal(new byte[] { 0x04, 0x81, 200 }, t.Take(3).ToArray());
        var t2 = UdpPayloads.Tlv(0x04, new byte[300]);
        Assert.Equal(new byte[] { 0x04, 0x82, 0x01, 0x2C }, t2.Take(4).ToArray());
    }

    [Fact]
    public void KnownUdpPortsGetRealPayloads()
    {
        Assert.True(UdpPayloads.For(3702, "x").Length > 200);
        Assert.Equal(48, UdpPayloads.For(123, "x").Length);
        Assert.Equal(new byte[] { 0 }, UdpPayloads.For(9999, "x"));
        Assert.Equal(12 + 1 + 9 + 1 + 7 + 1 + 4 + 1 + 5 + 1 + 4, UdpPayloads.For(5353, "x").Length);
    }
}

public class ReplyTests
{
    [Fact]
    public void SnmpReplyIsDecodedToItsValue()
    {
        // build a response by taking our own request and turning it into a GET response with a value
        var req = (GetRequestMessage)MessageFactory.ParseMessages(UdpPayloads.SnmpGetSysDescr("public"), new UserRegistry())[0];
        var vars = new List<Variable> { new(new ObjectIdentifier("1.3.6.1.2.1.1.1.0"), new OctetString("ACME Printer 9000")) };
        var resp = new ResponseMessage(req.RequestId(), VersionCode.V2, new OctetString("public"), ErrorCode.NoError, 0, vars);
        Assert.Equal("SNMP reply: ACME Printer 9000", Scanner.DescribeReply(161, resp.ToBytes()));
    }

    [Fact]
    public void NonSnmpBytesOnPort161FallBackToACleanNote()
    {
        Assert.Contains("binary", Scanner.DescribeReply(161, new byte[] { 1, 2, 3, 250, 251, 252 }));
        Assert.Equal("pong", Scanner.DescribeReply(9999, "pong"u8.ToArray()));
    }
}

public class IppTests
{
    [Fact]
    public void RequestStartsWithHeaderAndContainsAttributes()
    {
        var b = Ipp.BuildGetPrinterAttributes("ipp://10.0.0.5:631/ipp/print");
        Assert.Equal(new byte[] { 0x02, 0x00, 0x00, 0x0B, 0, 0, 0, 1, 0x01 }, b.Take(9).ToArray());
        Assert.Equal(0x03, b[^1]);
        var text = System.Text.Encoding.UTF8.GetString(b);
        Assert.Contains("printer-uri", text);
        Assert.Contains("ipp://10.0.0.5:631/ipp/print", text);
        Assert.Contains("requested-attributes", text);
        Assert.Contains("marker-levels", text);
    }

    // a hand-made response: status ok, printer group with make-and-model, state (enum 3) and two marker levels
    private static byte[] Response()
    {
        var ms = new MemoryStream();
        void W(params byte[] x) => ms.Write(x);
        void S(byte tag, string name, string value)
        {
            W(tag); var n = System.Text.Encoding.UTF8.GetBytes(name); W((byte)(n.Length >> 8), (byte)n.Length); W(n);
            var v = System.Text.Encoding.UTF8.GetBytes(value); W((byte)(v.Length >> 8), (byte)v.Length); W(v);
        }
        W(0x02, 0x00, 0x00, 0x00, 0, 0, 0, 1);
        W(0x01); S(0x47, "attributes-charset", "utf-8");
        W(0x04);
        S(0x41, "printer-make-and-model", "ACME LaserJet 9000");
        W(0x23); W(0, 13); W(System.Text.Encoding.ASCII.GetBytes("printer-state")); W(0, 4); W(0, 0, 0, 3);
        S(0x44, "printer-state-reasons", "none");
        S(0x44, "marker-names", "Black Toner");
        S(0x44, "", "Cyan Toner");
        W(0x21); W(0, 13); W(System.Text.Encoding.ASCII.GetBytes("marker-levels")); W(0, 4); W(0, 0, 0, 80);
        W(0x21); W(0, 0); W(0, 4); W(0, 0, 0, 15);
        W(0x22); W(0, 25); W(System.Text.Encoding.ASCII.GetBytes("printer-is-accepting-jobs")); W(0, 1); W(1);
        W(0x03);
        return ms.ToArray();
    }

    [Fact]
    public void ParsesStatusStringsEnumsIntegersAndAdditionalValues()
    {
        var r = Ipp.Parse(Response());
        Assert.True(r.Success);
        Assert.Equal("successful-ok", r.StatusText);
        Assert.Equal("ACME LaserJet 9000", r.First("printer-make-and-model"));
        Assert.Equal("3", r.First("printer-state"));
        Assert.Equal("idle (ready)", Ipp.StateText(r.First("printer-state")));
        Assert.Equal(new[] { "Black Toner", "Cyan Toner" }, r.Attributes["marker-names"]);
        Assert.Equal(new[] { "80", "15" }, r.Attributes["marker-levels"]);
        Assert.Equal("true", r.First("printer-is-accepting-jobs"));
    }

    [Fact]
    public void ErrorStatusIsNotSuccessAndShortDataThrows()
    {
        var r = Ipp.Parse(new byte[] { 2, 0, 0x04, 0x06, 0, 0, 0, 1, 3 });
        Assert.False(r.Success);
        Assert.Equal("client-error-not-found", r.StatusText);
        Assert.Throws<FormatException>(() => Ipp.Parse(new byte[] { 1, 2 }));
    }

    [Fact]
    public void TruncatedResponseDoesNotCrash()
    {
        var full = Response();
        for (int cut = 9; cut < full.Length; cut += 7)
            Ipp.Parse(full[..cut]);   // must not throw
    }
}

public class ScannerTests
{
    private static PortDef Tcp(int port) => new() { Proto = Proto.Tcp, Port = port, Name = "t" };
    private static PortDef Udp(int port) => new() { Proto = Proto.Udp, Port = port, Name = "u" };
    private static ScanOptions Fast => new() { Timeout = TimeSpan.FromMilliseconds(3000), BannerWait = TimeSpan.FromMilliseconds(150) };

    [Fact]
    public async Task OpenTcpPortIsOpenAndBannerIsRead()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        _ = Task.Run(async () => { using var c = await l.AcceptTcpClientAsync(); await c.GetStream().WriteAsync("220 hello\r\n"u8.ToArray()); await Task.Delay(500); });
        var r = await Scanner.ProbeTcpAsync(IPAddress.Loopback, Tcp(port), Fast, CancellationToken.None);
        Assert.Equal(PortState.Open, r.State);
        Assert.Equal("220 hello", r.Banner);
    }

    [Fact]
    public async Task SilentOpenPortHasNoBannerAndWeSendNothing()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        int port = ((IPEndPoint)l.LocalEndpoint).Port;
        int received = -1;
        var server = Task.Run(async () =>
        {
            using var c = await l.AcceptTcpClientAsync();
            var buf = new byte[16];
            using var cts = new CancellationTokenSource(600);
            try { received = await c.GetStream().ReadAsync(buf, cts.Token); } catch (OperationCanceledException) { received = 0; } catch (IOException) { received = 0; }
        });
        var r = await Scanner.ProbeTcpAsync(IPAddress.Loopback, Tcp(port), Fast, CancellationToken.None);
        await server;
        Assert.Equal(PortState.Open, r.State);
        Assert.Null(r.Banner);
        Assert.Equal(0, received);   // the scanner never wrote to the printer port
    }

    [Fact]
    public async Task ClosedTcpPortIsClosed()
    {
        var tmp = new TcpListener(IPAddress.Loopback, 0); tmp.Start();
        int port = ((IPEndPoint)tmp.LocalEndpoint).Port; tmp.Stop();
        var r = await Scanner.ProbeTcpAsync(IPAddress.Loopback, Tcp(port), new ScanOptions { Timeout = TimeSpan.FromSeconds(5) }, CancellationToken.None);
        Assert.Equal(PortState.Closed, r.State);
    }

    [Fact]
    public async Task UdpReplyIsOpenAndSilenceIsNoReply()
    {
        using var server = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)server.Client.LocalEndPoint!).Port;
        var echo = Task.Run(async () => { var rx = await server.ReceiveAsync(); await server.SendAsync("pong"u8.ToArray(), rx.RemoteEndPoint); });
        var open = await Scanner.ProbeUdpAsync(IPAddress.Loopback, Udp(port), Fast, CancellationToken.None);
        await echo;
        Assert.Equal(PortState.Open, open.State);
        Assert.Equal("pong", open.Banner);

        using var silent = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int p2 = ((IPEndPoint)silent.Client.LocalEndPoint!).Port;
        // a bound-but-silent socket: loopback may report port-unreachable only when closed, so a bound socket gives NoReply
        var r = await Scanner.ProbeUdpAsync(IPAddress.Loopback, Udp(p2), new ScanOptions { Timeout = TimeSpan.FromMilliseconds(400) }, CancellationToken.None);
        Assert.Equal(PortState.NoReply, r.State);
    }

    [Fact]
    public async Task ClosedUdpPortGivesIcmpClosed()
    {
        var tmp = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int port = ((IPEndPoint)tmp.Client.LocalEndPoint!).Port; tmp.Dispose();
        var r = await Scanner.ProbeUdpAsync(IPAddress.Loopback, Udp(port), Fast, CancellationToken.None);
        Assert.Equal(PortState.Closed, r.State);
    }

    [Fact]
    public async Task RunAsyncScansManyAndReportsProgress()
    {
        using var l = new TcpListener(IPAddress.Loopback, 0); l.Start();
        int open = ((IPEndPoint)l.LocalEndpoint).Port;
        _ = Task.Run(async () => { while (true) { try { (await l.AcceptTcpClientAsync()).Dispose(); } catch { return; } } });
        int seen = 0;
        var progress = new Progress<PortResult>(_ => Interlocked.Increment(ref seen));
        var ports = new[] { Tcp(open), Tcp(open) };   // duplicates are fine for the scanner itself
        var res = await Scanner.RunAsync(IPAddress.Loopback, ports, Fast, progress, CancellationToken.None);
        Assert.Equal(2, res.Count);
        Assert.All(res, r => Assert.Equal(PortState.Open, r.State));
    }

    [Fact]
    public async Task CancelReturnsWithoutThrowing()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var res = await Scanner.RunAsync(IPAddress.Loopback, new[] { Tcp(1), Tcp(2) }, Fast, null, cts.Token);
        Assert.Empty(res);
    }

    [Theory]
    [InlineData("hello", "hello")]
    [InlineData("a\r\nb", "a  b")]
    public void CleanBannerKeepsPrintableText(string input, string expected)
    {
        var b = System.Text.Encoding.ASCII.GetBytes(input);
        Assert.Equal(expected, Scanner.CleanBanner(b, b.Length));
    }

    [Fact]
    public void BinaryBannerBecomesANote()
    {
        var b = new byte[] { 1, 2, 3, 4, 200, 201, 202, 0 };
        Assert.Contains("binary", Scanner.CleanBanner(b, b.Length));
        Assert.Null(Scanner.CleanBanner(b, 0));
    }
}

public class VerdictTests
{
    private static Profile Printer => ProfileStore.LoadBuiltIn().Single(p => p.Name == "Printer");

    private static List<PortResult> Results(Profile p, Func<PortDef, PortState> state) =>
        p.Ports.Select(d => new PortResult(d, state(d), 5, null, null)).ToList();

    private static InspectorResult Insp(string name, bool ok, string summary = "s", Severity sev = Severity.Warn, string? advice = null) =>
        new(name, ok, summary, new List<KeyValuePair<string, string>>(), sev, advice);

    [Fact]
    public void HealthyPrinterIsAllGoodWithNoFailures()
    {
        var p = Printer;
        var ports = Results(p, d => d.Key is "tcp/9100" or "tcp/631" or "tcp/80" or "tcp/443" or "udp/161" or "udp/5353" ? PortState.Open : PortState.Closed);
        var f = Verdict.Evaluate(p, ports, new[] { Insp("Ping", true), Insp("SNMP", true, "ACME, status: idle") });
        Assert.DoesNotContain(f, x => x.Severity == Severity.Fail);
        Assert.Contains(f, x => x.Title.StartsWith("Can receive print jobs") && x.Severity == Severity.Ok);
        Assert.Equal("Everything checked is fine", Verdict.Headline(f));
    }

    [Fact]
    public void NothingAnswersAndNoPingMeansNoSignOfDevice()
    {
        var p = Printer;
        var ports = Results(p, d => d.Proto == Proto.Tcp ? PortState.Filtered : PortState.NoReply);
        var f = Verdict.Evaluate(p, ports, new[] { Insp("Ping", false, sev: Severity.Info) });
        Assert.Equal("No sign of the device", f[0].Title);
        Assert.Equal(Severity.Fail, f[0].Severity);
        Assert.Contains("DHCP", f[0].Detail);
    }

    [Fact]
    public void PingWorksButPortsBlockedPointsAtFirewall()
    {
        var p = Printer;
        var ports = Results(p, d => PortState.Filtered);
        var f = Verdict.Evaluate(p, ports, new[] { Insp("Ping", true) });
        Assert.Contains(f, x => x.Title.Contains("answers ping but none of the ports") && x.Severity == Severity.Fail);
    }

    [Fact]
    public void RefusedPrintPortsMeanServiceOffNotFirewall()
    {
        var p = Printer;
        var ports = Results(p, d => d.Key == "tcp/80" ? PortState.Open : PortState.Closed);
        var f = Verdict.Evaluate(p, ports, new[] { Insp("Ping", true) });
        var print = f.Single(x => x.Title.StartsWith("Can receive print jobs"));
        Assert.Equal(Severity.Fail, print.Severity);
        Assert.Contains("service is off, not firewalled", print.Detail);
        Assert.Equal(Severity.Fail, f[0].Severity);   // worst first
    }

    [Fact]
    public void FilteredPrintPortsPointAtFirewall()
    {
        var p = Printer;
        var ports = Results(p, d => d.Key == "tcp/80" ? PortState.Open : PortState.Filtered);
        var print = Verdict.Evaluate(p, ports, new[] { Insp("Ping", true) }).Single(x => x.Title.StartsWith("Can receive print jobs"));
        Assert.Contains("firewall or ACL", print.Detail);
    }

    [Fact]
    public void TelnetOpenRaisesAWarning()
    {
        var p = Printer;
        var ports = Results(p, d => d.Key is "tcp/9100" or "tcp/23" ? PortState.Open : PortState.Closed);
        var f = Verdict.Evaluate(p, ports, new[] { Insp("Ping", true) });
        Assert.Contains(f, x => x.Severity == Severity.Warn && x.Title.StartsWith("Telnet is open"));
    }

    [Fact]
    public void FailedInspectorBecomesFindingWithAdviceAndSkippedOnesAreHidden()
    {
        var p = Printer;
        var ports = Results(p, d => d.Key == "tcp/9100" ? PortState.Open : PortState.Closed);
        var f = Verdict.Evaluate(p, ports, new[]
        {
            Insp("Ping", true),
            Insp("SNMP", false, "No SNMP reply", Severity.Warn, "Check the community."),
            InspectorResult.Skip("Web page", "no web port is open"),
        });
        var snmp = f.Single(x => x.Title == "SNMP");
        Assert.Equal(Severity.Warn, snmp.Severity);
        Assert.Contains("Check the community.", snmp.Detail);
        Assert.DoesNotContain(f, x => x.Title == "Web page");
    }

    [Fact]
    public void BlockedPingButOpenPortsIsOnlyAnObservation()
    {
        var p = Printer;
        var ports = Results(p, d => d.Key == "tcp/9100" ? PortState.Open : PortState.Closed);
        var f = Verdict.Evaluate(p, ports, new[] { Insp("Ping", false, sev: Severity.Info) });
        var reach = f.Single(x => x.Title == "Device is reachable");
        Assert.Equal(Severity.Ok, reach.Severity);
        Assert.Contains("Ping is blocked", reach.Detail);
    }

    [Fact]
    public void CancelledScanSaysSo()
    {
        var f = Verdict.Evaluate(Printer, new List<PortResult>(), Array.Empty<InspectorResult>());
        Assert.Equal("Nothing was scanned", f[0].Title);
    }

    [Fact]
    public void HeadlineCountsProblemsAndWarnings()
    {
        var f = new List<Finding> { new(Severity.Fail, "a", ""), new(Severity.Fail, "b", ""), new(Severity.Warn, "c", "") };
        Assert.Equal("2 problems found, 1 warning", Verdict.Headline(f));
        Assert.Equal("Works, with 1 warning", Verdict.Headline(new[] { new Finding(Severity.Warn, "c", "") }));
    }

    [Fact]
    public void EveryBuiltInProfileProducesAVerdictForAnEmptyNetwork()
    {
        foreach (var p in ProfileStore.LoadBuiltIn())
        {
            var f = Verdict.Evaluate(p, Results(p, _ => PortState.Filtered), new[] { Insp("Ping", false, sev: Severity.Info) });
            Assert.Equal(Severity.Fail, f[0].Severity);
        }
    }
}

public class ReportTests
{
    private static ScanReport Sample()
    {
        var p = ProfileStore.LoadBuiltIn().Single(x => x.Name == "Printer");
        var r = new ScanReport { Target = "printer1.example.test", Address = IPAddress.Parse("192.0.2.10"), Profile = p };
        r.Ports.Add(new PortResult(p.Ports.Single(x => x.Key == "tcp/9100"), PortState.Open, 3, "=HYPERLINK(\"evil\")", null));
        r.Ports.Add(new PortResult(p.Ports.Single(x => x.Key == "tcp/515"), PortState.Closed, 2, null, "connection refused"));
        r.Ports.Add(new PortResult(p.Ports.Single(x => x.Key == "udp/161"), PortState.NoReply, null, null, "timeout"));
        r.Inspections.Add(new InspectorResult("SNMP", true, "ACME 9000, status: idle (ready)", new() { new("Description", "ACME, with comma") }));
        r.Findings = Verdict.Evaluate(p, r.Ports, r.Inspections);
        return r;
    }

    [Fact]
    public void TextReportHasAllSections()
    {
        var t = Report.ToText(Sample());
        Assert.Contains("Device check: printer1.example.test (192.0.2.10)", t);
        Assert.Contains("FINDINGS", t);
        Assert.Contains("PORTS", t);
        Assert.Contains("tcp/9100", t);
        Assert.Contains("SNMP: ACME 9000", t);
    }

    [Fact]
    public void TicketTextIsShortAndListsOpenAndRefused()
    {
        var t = Report.ToTicket(Sample());
        Assert.Contains("\"Printer\" profile", t);
        Assert.Contains("Open: tcp/9100", t);
        Assert.Contains("Refused (service off): tcp/515", t);
        Assert.Contains("SNMP: ACME 9000", t);
        Assert.True(t.Length < Report.ToText(Sample()).Length);
    }

    [Fact]
    public void CsvQuotesCommasAndNeutralisesFormulas()
    {
        var csv = Report.ToCsv(Sample());
        var lines = csv.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(4, lines.Length);
        Assert.StartsWith("Target,Address,Profile", lines[0]);
        Assert.Contains("'=HYPERLINK", csv);          // formula prefix neutralised
        Assert.DoesNotContain(",=HYPERLINK", csv);
        Assert.Equal("\"a,b\"", Report.Csv("a,b"));
        Assert.Equal("\"say \"\"hi\"\"\"", Report.Csv("say \"hi\""));
        Assert.Equal("", Report.Csv(null));
    }
}

public class CheckerTests
{
    [Fact]
    public async Task ResolveHandlesIpsAndRejectsEmpty()
    {
        Assert.Equal(IPAddress.Parse("192.0.2.1"), await DeviceChecker.ResolveAsync(" 192.0.2.1 ", CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() => DeviceChecker.ResolveAsync("  ", CancellationToken.None));
        var local = await DeviceChecker.ResolveAsync("localhost", CancellationToken.None);
        Assert.True(IPAddress.IsLoopback(local));
    }

    [Fact]
    public async Task UnresolvableNameGivesFriendlyError()
    {
        var p = ProfileStore.LoadBuiltIn()[0];
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            DeviceChecker.RunAsync("no-such-host.invalid", p, new ScanOptions(), null, null, CancellationToken.None));
        Assert.Contains("Could not resolve", ex.Message);
    }

    [Fact]
    public async Task EndToEndAgainstLocalFakeDevice()
    {
        // a tiny local "printer": RAW 9100-like port + a web page, everything else closed
        using var raw = new TcpListener(IPAddress.Loopback, 0); raw.Start();
        int rawPort = ((IPEndPoint)raw.LocalEndpoint).Port;
        _ = Task.Run(async () => { while (true) { try { (await raw.AcceptTcpClientAsync()).Dispose(); } catch { return; } } });

        var profile = new Profile
        {
            Name = "Fake",
            Ports = { new PortDef { Proto = Proto.Tcp, Port = rawPort, Name = "RAW" } },
            Capabilities = { new Capability { Name = "Print", AnyOf = { $"tcp/{rawPort}" }, Level = "fail", Missing = "no print" } },
            Inspectors = { "ping", "dns" },
        };
        Assert.Empty(ProfileStore.Validate(profile));
        var rep = await DeviceChecker.RunAsync("127.0.0.1", profile, new ScanOptions { Timeout = TimeSpan.FromSeconds(2), BannerWait = TimeSpan.FromMilliseconds(100) }, null, null, CancellationToken.None);
        Assert.Equal(PortState.Open, rep.Ports.Single().State);
        Assert.Contains(rep.Findings, f => f.Title == "Print" && f.Severity == Severity.Ok);
        Assert.Contains(rep.Findings, f => f.Title == "Device is reachable");
        Assert.NotEqual(Severity.Fail, rep.Worst);
    }
}
