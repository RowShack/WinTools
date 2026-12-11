using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;

namespace DeviceCheck.Core;

public sealed record InspectContext(IPAddress Ip, string HostInput, IReadOnlyList<PortResult> Ports, ScanOptions Options)
{
    public bool IsOpen(Proto proto, int port) => Ports.Any(r => r.Def.Proto == proto && r.Def.Port == port && r.State == PortState.Open);
    public bool IsOpenTcp(int port) => IsOpen(Proto.Tcp, port);
    public string HostForUrl => Ip.AddressFamily == AddressFamily.InterNetworkV6 ? $"[{Ip}]" : Ip.ToString();
}

/// <summary>The deeper checks that go beyond open/closed: ping, DNS, web page, certificate, SNMP, IPP.</summary>
public static class Inspectors
{
    private static List<KeyValuePair<string, string>> D() => new();
    private static void Add(List<KeyValuePair<string, string>> l, string k, string? v) { if (!string.IsNullOrWhiteSpace(v)) l.Add(new(k, v!)); }

    public static async Task<List<InspectorResult>> RunAsync(IEnumerable<string> names, InspectContext ctx, IProgress<string>? status, CancellationToken ct)
    {
        var list = new List<InspectorResult>();
        foreach (var n in names.Select(x => x.ToLowerInvariant()).Distinct())
        {
            ct.ThrowIfCancellationRequested();
            status?.Report("Checking " + n + "...");
            try
            {
                list.Add(n switch
                {
                    "ping" => await PingAsync(ctx, ct).ConfigureAwait(false),
                    "dns" => await DnsAsync(ctx, ct).ConfigureAwait(false),
                    "web" => await WebAsync(ctx, ct).ConfigureAwait(false),
                    "tls" => await TlsAsync(ctx, ct).ConfigureAwait(false),
                    "snmp" => await SnmpAsync(ctx, ct).ConfigureAwait(false),
                    "ipp" => await IppAsync(ctx, ct).ConfigureAwait(false),
                    _ => InspectorResult.Skip(n, "unknown check"),
                });
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
            catch (Exception ex)
            {
                list.Add(new InspectorResult(n, false, "The check failed: " + ex.Message, D(), Severity.Info));
            }
        }
        return list;
    }

    // ---------------------------------------------------------------- ping
    public static async Task<InspectorResult> PingAsync(InspectContext ctx, CancellationToken ct)
    {
        using var ping = new Ping();
        int ok = 0; long total = 0; const int count = 4;
        for (int i = 0; i < count; i++)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                var r = await ping.SendPingAsync(ctx.Ip, 1000).ConfigureAwait(false);
                if (r.Status == IPStatus.Success) { ok++; total += r.RoundtripTime; }
            }
            catch (PingException) { }
        }
        var d = D();
        Add(d, "Replies", $"{ok} of {count}");
        if (ok > 0) Add(d, "Average", $"{total / ok} ms");
        return ok > 0
            ? new InspectorResult("Ping", true, $"{ok}/{count} replies, average {total / ok} ms", d)
            : new InspectorResult("Ping", false, "No ping replies (ICMP is often blocked on purpose, so this alone proves nothing)", d, Severity.Info);
    }

    // ---------------------------------------------------------------- dns
    public static async Task<InspectorResult> DnsAsync(InspectContext ctx, CancellationToken ct)
    {
        var d = D();
        bool inputIsIp = IPAddress.TryParse(ctx.HostInput, out _);
        if (!inputIsIp)
        {
            try
            {
                var addrs = await Dns.GetHostAddressesAsync(ctx.HostInput, ct).ConfigureAwait(false);
                Add(d, "Name " + ctx.HostInput + " resolves to", string.Join(", ", addrs.Select(a => a.ToString())));
            }
            catch (SocketException ex) { Add(d, "Forward lookup", ex.Message); }
        }
        try
        {
            var entry = await Dns.GetHostEntryAsync(ctx.Ip.ToString(), ct).ConfigureAwait(false);
            Add(d, "Reverse lookup (PTR) of " + ctx.Ip, entry.HostName);
            return new InspectorResult("DNS", true, "Reverse lookup: " + entry.HostName, d);
        }
        catch (SocketException)
        {
            return new InspectorResult("DNS", false, "No reverse DNS (PTR) record for " + ctx.Ip, d, Severity.Info,
                "Not a fault by itself. But if people add the device by name, make sure a forward (A) record exists, and consider a PTR record so logs show a name.");
        }
    }

    // ---------------------------------------------------------------- web
    private static readonly Regex TitleRx = new(@"<title[^>]*>\s*(.*?)\s*</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);

    public static HttpClient NewInsecureClient(TimeSpan timeout)
    {
        var handler = new SocketsHttpHandler
        {
            SslOptions = new SslClientAuthenticationOptions { RemoteCertificateValidationCallback = (_, _, _, _) => true },
            AllowAutoRedirect = true,
            MaxAutomaticRedirections = 3,
            ConnectTimeout = timeout,
        };
        return new HttpClient(handler) { Timeout = timeout };
    }

    public static async Task<InspectorResult> WebAsync(InspectContext ctx, CancellationToken ct)
    {
        var candidates = new[] { (443, "https"), (80, "http"), (8443, "https"), (8080, "http"), (8000, "http") }
            .Where(c => ctx.IsOpenTcp(c.Item1)).Take(2).ToList();
        if (candidates.Count == 0) return InspectorResult.Skip("Web page", "no web port is open");

        var d = D();
        using var http = NewInsecureClient(TimeSpan.FromSeconds(6));
        bool anyOk = false;
        string summary = "";
        foreach (var (port, scheme) in candidates)
        {
            string url = $"{scheme}://{ctx.HostForUrl}:{port}/";
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                req.Headers.UserAgent.ParseAdd("DeviceCheck/0.1");
                using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                string body = "";
                try
                {
                    var buf = new byte[16384];
                    await using var s = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false);
                    int n = await s.ReadAsync(buf, ct).ConfigureAwait(false);
                    body = System.Text.Encoding.UTF8.GetString(buf, 0, n);
                }
                catch (Exception ex) when (ex is IOException or HttpRequestException) { }
                var m = TitleRx.Match(body);
                string title = m.Success ? System.Net.WebUtility.HtmlDecode(m.Groups[1].Value).Trim() : "";
                Add(d, $"{scheme.ToUpperInvariant()} {port}", $"{(int)resp.StatusCode} {resp.ReasonPhrase}");
                Add(d, $"  page title ({port})", title);
                if (resp.Headers.Server.Count > 0) Add(d, $"  server ({port})", string.Join(" ", resp.Headers.Server));
                if (resp.RequestMessage?.RequestUri is { } final && final != new Uri(url)) Add(d, $"  redirected to ({port})", final.ToString());
                anyOk = true;
                if (summary == "") summary = $"{scheme.ToUpperInvariant()} {port} answered {(int)resp.StatusCode}" + (title != "" ? $", page title \"{Trim(title, 50)}\"" : "");
            }
            catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException or IOException) && !ct.IsCancellationRequested)
            {
                Add(d, $"{scheme.ToUpperInvariant()} {port}", "no usable HTTP answer: " + ex.Message);
            }
        }
        return anyOk
            ? new InspectorResult("Web page", true, summary, d)
            : new InspectorResult("Web page", false, "The port is open but no web page came back", d, Severity.Warn,
                "The service on the open port did not speak HTTP properly. It may need TLS on a plain port (or the reverse), or the web UI is disabled.");
    }

    private static string Trim(string s, int max) => s.Length <= max ? s : s[..(max - 1)] + "…";

    // ---------------------------------------------------------------- tls
    private static readonly int[] TlsPorts = { 443, 8443, 636, 3269, 993, 995, 465, 5061, 5986 };

    public static async Task<InspectorResult> TlsAsync(InspectContext ctx, CancellationToken ct)
    {
        var ports = TlsPorts.Where(ctx.IsOpenTcp).Take(3).ToList();
        if (ports.Count == 0) return InspectorResult.Skip("TLS certificate", "no TLS port is open");
        var d = D();
        bool allOk = true; string summary = ""; string? advice = null;
        foreach (var port in ports)
        {
            var info = await CheckTlsAsync(ctx.HostInput, port, TimeSpan.FromSeconds(5), ct).ConfigureAwait(false);
            string pre = $"Port {port}: ";
            if (!info.Handshake) { allOk = false; Add(d, pre + "TLS", "handshake failed: " + info.Detail); continue; }
            Add(d, pre + "subject", info.Subject);
            Add(d, pre + "issuer", info.Issuer);
            Add(d, pre + "expires", info.NotAfter?.ToString("yyyy-MM-dd") + (info.DaysLeft is int dl ? $" ({dl} days)" : ""));
            Add(d, pre + "protocol", info.Protocol);
            Add(d, pre + "trust", info.Errors);
            if (info.DaysLeft is < 0) { allOk = false; advice = "The certificate has expired. Clients that validate certificates will refuse to connect."; }
            else if (info.DaysLeft is < 30) advice ??= "The certificate expires within 30 days.";
            if (summary == "") summary = $"port {port}: {Trim(info.Subject ?? "?", 45)}, " + (info.DaysLeft is int x ? (x < 0 ? "EXPIRED" : $"{x} days left") : "?");
            if (info.Errors != null && !info.Errors.StartsWith("none", StringComparison.Ordinal))
                advice ??= "The certificate is not trusted by this PC (self-signed, unknown issuer or name mismatch). Normal for printers and appliances, but clients that insist on a valid certificate will refuse it.";
        }
        if (summary == "") summary = "TLS handshake failed";
        return new InspectorResult("TLS certificate", allOk, summary, d, Severity.Warn, advice);
    }

    public sealed record TlsInfo(bool Handshake, string? Subject, string? Issuer, DateTime? NotAfter, string? Protocol, string? Errors, string? Detail)
    {
        public int? DaysLeft => NotAfter is DateTime d ? (int)Math.Floor((d - DateTime.UtcNow).TotalDays) : null;
    }

    public static async Task<TlsInfo> CheckTlsAsync(string host, int port, TimeSpan timeout, CancellationToken ct)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        SslPolicyErrors errors = SslPolicyErrors.None;
        X509Certificate2? cert = null;
        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, cts.Token).ConfigureAwait(false);
            using var ssl = new SslStream(client.GetStream(), false, (_, c, _, e) =>
            {
                errors = e;
                if (c != null) cert = new X509Certificate2(c);
                return true;   // accept anything so we can inspect bad certificates
            });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions { TargetHost = host, EnabledSslProtocols = SslProtocols.None }, cts.Token).ConfigureAwait(false);
            string err = errors == SslPolicyErrors.None ? "none (trusted and the name matches)" : errors.ToString();
            return new TlsInfo(true, cert?.Subject, cert?.Issuer, cert?.NotAfter.ToUniversalTime(), ssl.SslProtocol.ToString(), err, null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { return new TlsInfo(false, null, null, null, null, null, "timeout"); }
        catch (Exception ex) when (ex is not OperationCanceledException) { return new TlsInfo(false, cert?.Subject, cert?.Issuer, cert?.NotAfter.ToUniversalTime(), null, null, ex.Message); }
    }

    // ---------------------------------------------------------------- snmp
    public static class Oids
    {
        public const string SysDescr = "1.3.6.1.2.1.1.1.0";
        public const string SysUpTime = "1.3.6.1.2.1.1.3.0";
        public const string SysName = "1.3.6.1.2.1.1.5.0";
        public const string HrDeviceDescr = "1.3.6.1.2.1.25.3.2.1.3.1";
        public const string HrPrinterStatus = "1.3.6.1.2.1.25.3.5.1.1.1";
        public const string PrtSerial = "1.3.6.1.2.1.43.5.1.1.17.1";
        public const string PrtSupplyDesc = "1.3.6.1.2.1.43.11.1.1.6.1.";    // + index
        public const string PrtSupplyMax = "1.3.6.1.2.1.43.11.1.1.8.1.";
        public const string PrtSupplyLevel = "1.3.6.1.2.1.43.11.1.1.9.1.";
    }

    public static string PrinterStatusText(int s) => s switch { 1 => "other", 2 => "unknown", 3 => "idle (ready)", 4 => "printing", 5 => "warming up", _ => s.ToString() };

    private static string? Str(IDictionary<string, ISnmpData?> v, string oid) =>
        v.TryGetValue(oid, out var d) && d != null ? (d is OctetString os ? os.ToString().Trim() : d.ToString()) : null;

    private static async Task<Dictionary<string, ISnmpData?>> SnmpGetAsync(IPAddress ip, string community, IEnumerable<string> oids, TimeSpan timeout, CancellationToken ct)
    {
        var vars = oids.Select(o => new Variable(new ObjectIdentifier(o))).ToList();
        using var t = CancellationTokenSource.CreateLinkedTokenSource(ct);
        t.CancelAfter(timeout);
        var res = await Messenger.GetAsync(VersionCode.V2, new IPEndPoint(ip, 161), new OctetString(community), vars, t.Token).ConfigureAwait(false);
        return res.ToDictionary(x => x.Id.ToString(), x => x.Data is NoSuchInstance or NoSuchObject or EndOfMibView ? null : (ISnmpData?)x.Data);
    }

    public static async Task<InspectorResult> SnmpAsync(InspectContext ctx, CancellationToken ct)
    {
        var d = D();
        Dictionary<string, ISnmpData?> general;
        try
        {
            general = await SnmpGetAsync(ctx.Ip, ctx.Options.Community,
                new[] { Oids.SysDescr, Oids.SysName, Oids.SysUpTime, Oids.HrDeviceDescr, Oids.HrPrinterStatus, Oids.PrtSerial },
                TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException && !ct.IsCancellationRequested
                                    || ex is Lextm.SharpSnmpLib.Messaging.TimeoutException)
        {
            return new InspectorResult("SNMP", false, $"No SNMP reply using community '{ctx.Options.Community}'", d, Severity.Warn,
                "Possible causes: SNMP is switched off on the device; the community is not '" + ctx.Options.Community + "' (type the right one in the Community box); the device only answers certain IPs; or UDP 161 is blocked. " +
                "On printers this matters: a Windows 'Standard TCP/IP port' with 'SNMP Status Enabled' and a wrong community shows the printer as offline even though printing works. Untick SNMP on that port, or fix the community.");
        }
        catch (SocketException se) when (se.SocketErrorCode is SocketError.ConnectionReset or SocketError.ConnectionRefused)
        {
            return new InspectorResult("SNMP", false, "The device refused SNMP (UDP 161 is closed)", d, Severity.Warn,
                "The device was reached but nothing listens on UDP 161: SNMP is switched off on it. Enable SNMP in its network settings, or untick 'SNMP Status Enabled' on the Windows printer port so Windows stops asking.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new InspectorResult("SNMP", false, "SNMP error: " + ex.Message, d, Severity.Warn);
        }

        Add(d, "Description", Str(general, Oids.SysDescr));
        Add(d, "Name", Str(general, Oids.SysName));
        if (general.TryGetValue(Oids.SysUpTime, out var up) && up is TimeTicks tt) Add(d, "Uptime", FormatSpan(tt.ToTimeSpan()));
        Add(d, "Device", Str(general, Oids.HrDeviceDescr));
        Add(d, "Serial number", Str(general, Oids.PrtSerial));
        string? statusText = null;
        if (general.TryGetValue(Oids.HrPrinterStatus, out var ps) && ps is Integer32 pi) { statusText = PrinterStatusText(pi.ToInt32()); Add(d, "Printer status", statusText); }

        // consumables (toner, drums...): best effort, many devices have none
        try
        {
            var oids = new List<string>();
            for (int i = 1; i <= 8; i++) { oids.Add(Oids.PrtSupplyDesc + i); oids.Add(Oids.PrtSupplyMax + i); oids.Add(Oids.PrtSupplyLevel + i); }
            var sup = await SnmpGetAsync(ctx.Ip, ctx.Options.Community, oids, TimeSpan.FromSeconds(3), ct).ConfigureAwait(false);
            for (int i = 1; i <= 8; i++)
            {
                var desc = Str(sup, Oids.PrtSupplyDesc + i);
                if (desc == null) continue;
                int max = sup.TryGetValue(Oids.PrtSupplyMax + i, out var mx) && mx is Integer32 m1 ? m1.ToInt32() : -1;
                int lvl = sup.TryGetValue(Oids.PrtSupplyLevel + i, out var lv) && lv is Integer32 l1 ? l1.ToInt32() : -2;
                Add(d, "Supply: " + desc, SupplyText(lvl, max));
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException || !ct.IsCancellationRequested) { /* supplies are optional */ }

        string who = Str(general, Oids.HrDeviceDescr) ?? Str(general, Oids.SysDescr) ?? "device";
        return new InspectorResult("SNMP", true, Trim(who, 70) + (statusText != null ? $", status: {statusText}" : ""), d);
    }

    public static string SupplyText(int level, int max)
    {
        if (level == -3) return "some supply remaining";
        if (level == -2 || level < 0) return "unknown";
        if (max > 0) return $"{Math.Min(100, level * 100 / max)}%";
        return level.ToString();
    }

    private static string FormatSpan(TimeSpan t) => t.TotalDays >= 1 ? $"{(int)t.TotalDays}d {t.Hours}h" : $"{t.Hours}h {t.Minutes}m";

    // ---------------------------------------------------------------- ipp
    public static async Task<InspectorResult> IppAsync(InspectContext ctx, CancellationToken ct)
    {
        var candidates = new[] { (631, "http"), (443, "https") }.Where(c => ctx.IsOpenTcp(c.Item1)).ToList();
        if (candidates.Count == 0) return InspectorResult.Skip("IPP", "IPP ports (631/443) are not open");
        var d = D();
        using var http = NewInsecureClient(TimeSpan.FromSeconds(6));
        string lastError = "";
        foreach (var (port, scheme) in candidates)
        {
            foreach (var path in new[] { "/ipp/print", "/ipp/printer", "/" })
            {
                string url = $"{scheme}://{ctx.HostForUrl}:{port}{path}";
                try
                {
                    // IPP requests carry an ipp:// style URI inside the body.
                    var body = Ipp.BuildGetPrinterAttributes($"{(scheme == "https" ? "ipps" : "ipp")}://{ctx.HostForUrl}:{port}{path}");
                    using var content = new ByteArrayContent(body);
                    content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/ipp");
                    using var resp = await http.PostAsync(url, content, ct).ConfigureAwait(false);
                    if (!resp.IsSuccessStatusCode) { lastError = $"{url} -> HTTP {(int)resp.StatusCode}"; continue; }
                    var bytes = await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
                    var ipp = Ipp.Parse(bytes);
                    if (!ipp.Success) { lastError = $"{url} -> IPP {ipp.StatusText}"; continue; }

                    Add(d, "Queried", url);
                    Add(d, "Model", ipp.First("printer-make-and-model"));
                    Add(d, "Name", ipp.First("printer-name"));
                    Add(d, "State", Ipp.StateText(ipp.First("printer-state")));
                    if (ipp.Attributes.TryGetValue("printer-state-reasons", out var reasons)) Add(d, "State reasons", string.Join(", ", reasons));
                    Add(d, "Accepting jobs", ipp.First("printer-is-accepting-jobs"));
                    if (ipp.Attributes.TryGetValue("printer-uri-supported", out var uris)) Add(d, "IPP addresses to use", string.Join("  ", uris));
                    if (ipp.Attributes.TryGetValue("marker-names", out var names) && ipp.Attributes.TryGetValue("marker-levels", out var levels))
                        for (int i = 0; i < Math.Min(names.Count, levels.Count); i++) Add(d, "Supply: " + names[i], levels[i] + "%");

                    bool stopped = ipp.First("printer-state") == "5";
                    bool notAccepting = ipp.First("printer-is-accepting-jobs") == "false";
                    string model = ipp.First("printer-make-and-model") ?? "printer";
                    string sum = $"{Trim(model, 50)}, state: {Ipp.StateText(ipp.First("printer-state"))}";
                    if (stopped || notAccepting)
                        return new InspectorResult("IPP", false, sum + (notAccepting ? ", NOT accepting jobs" : ""), d, Severity.Warn,
                            "The printer itself reports a problem (stopped or not accepting jobs). Look at the printer's panel for paper, toner or jam messages.");
                    return new InspectorResult("IPP", true, sum, d);
                }
                catch (Exception ex) when ((ex is HttpRequestException or TaskCanceledException or FormatException or IOException) && !ct.IsCancellationRequested)
                {
                    lastError = $"{url}: {ex.Message}";
                }
            }
        }
        Add(d, "Last problem", lastError);
        return new InspectorResult("IPP", false, "An IPP port is open but the printer did not answer an IPP request", d, Severity.Info,
            "Not every printer supports IPP (or it may be turned off), so printing by RAW 9100 can still work. If you expected IPP, enable it in the printer's network settings.");
    }
}
