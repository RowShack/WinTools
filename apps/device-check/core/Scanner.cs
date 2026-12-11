using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Lextm.SharpSnmpLib.Messaging;
using Lextm.SharpSnmpLib.Security;

namespace DeviceCheck.Core;

public static class Scanner
{
    public static async Task<List<PortResult>> RunAsync(IPAddress target, IReadOnlyList<PortDef> ports, ScanOptions opt,
        IProgress<PortResult>? progress, CancellationToken ct)
    {
        var results = new PortResult?[ports.Count];
        using var gate = new SemaphoreSlim(Math.Max(1, opt.Parallelism));
        var tasks = ports.Select(async (def, i) =>
        {
            await gate.WaitAsync(ct).ConfigureAwait(false);
            try
            {
                ct.ThrowIfCancellationRequested();
                var r = def.Proto == Proto.Tcp
                    ? await ProbeTcpAsync(target, def, opt, ct).ConfigureAwait(false)
                    : await ProbeUdpAsync(target, def, opt, ct).ConfigureAwait(false);
                results[i] = r;
                progress?.Report(r);
            }
            finally { gate.Release(); }
        });
        try { await Task.WhenAll(tasks).ConfigureAwait(false); }
        catch (OperationCanceledException) { /* return whatever finished */ }
        return results.Where(r => r != null).Select(r => r!).ToList();
    }

    public static async Task<PortResult> ProbeTcpAsync(IPAddress target, PortDef def, ScanOptions opt, CancellationToken ct)
    {
        using var client = new TcpClient(target.AddressFamily);
        var sw = Stopwatch.StartNew();
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(opt.Timeout);
        try
        {
            await client.ConnectAsync(target, def.Port, timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new PortResult(def, PortState.Filtered, null, null, "timeout");
        }
        catch (SocketException se)
        {
            return se.SocketErrorCode switch
            {
                SocketError.ConnectionRefused => new PortResult(def, PortState.Closed, (int)sw.ElapsedMilliseconds, null, "connection refused"),
                SocketError.NetworkUnreachable or SocketError.HostUnreachable or SocketError.HostDown or SocketError.NetworkDown
                    => new PortResult(def, PortState.Unreachable, null, null, se.SocketErrorCode.ToString()),
                SocketError.TimedOut => new PortResult(def, PortState.Filtered, null, null, "timeout"),
                _ => new PortResult(def, PortState.Error, null, null, se.SocketErrorCode.ToString()),
            };
        }

        int latency = (int)sw.ElapsedMilliseconds;
        string? banner = null;
        try
        {
            // Listen only: never send anything, so a print port (9100) is not fed stray data.
            using var bt = CancellationTokenSource.CreateLinkedTokenSource(ct);
            bt.CancelAfter(opt.BannerWait);
            var buf = new byte[256];
            int n = await client.GetStream().ReadAsync(buf, bt.Token).ConfigureAwait(false);
            if (n > 0) banner = CleanBanner(buf, n);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested) { /* silent: waits for the client */ }
        catch (IOException) { }
        catch (SocketException) { }

        return new PortResult(def, PortState.Open, latency, banner, banner == null ? "no banner" : null);
    }

    public static async Task<PortResult> ProbeUdpAsync(IPAddress target, PortDef def, ScanOptions opt, CancellationToken ct)
    {
        using var udp = new UdpClient(target.AddressFamily);
        var sw = Stopwatch.StartNew();
        try
        {
            udp.Connect(target, def.Port);   // connected UDP: an ICMP port-unreachable surfaces as ConnectionReset
            await udp.SendAsync(UdpPayloads.For(def.Port, opt.Community), ct).ConfigureAwait(false);
            using var rt = CancellationTokenSource.CreateLinkedTokenSource(ct);
            rt.CancelAfter(opt.Timeout);
            var resp = await udp.ReceiveAsync(rt.Token).ConfigureAwait(false);
            return new PortResult(def, PortState.Open, (int)sw.ElapsedMilliseconds, DescribeReply(def.Port, resp.Buffer), null);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return new PortResult(def, PortState.NoReply, null, null, "timeout");
        }
        catch (SocketException se)
        {
            return se.SocketErrorCode switch
            {
                SocketError.ConnectionReset or SocketError.ConnectionRefused => new PortResult(def, PortState.Closed, (int)sw.ElapsedMilliseconds, null, "ICMP port unreachable"),
                SocketError.NetworkUnreachable or SocketError.HostUnreachable => new PortResult(def, PortState.Unreachable, null, null, se.SocketErrorCode.ToString()),
                _ => new PortResult(def, PortState.Error, null, null, se.SocketErrorCode.ToString()),
            };
        }
    }

    /// <summary>Human-readable text for a UDP reply: SNMP replies are decoded, other binary ones become a short note.</summary>
    public static string? DescribeReply(int port, byte[] buf)
    {
        if (port == 161)
        {
            try
            {
                var msg = MessageFactory.ParseMessages(buf, new UserRegistry()).FirstOrDefault();
                var v = msg?.Variables().FirstOrDefault();
                if (v != null && v.Data is not (Lextm.SharpSnmpLib.NoSuchInstance or Lextm.SharpSnmpLib.NoSuchObject or Lextm.SharpSnmpLib.EndOfMibView))
                    return "SNMP reply: " + v.Data;
                return "SNMP reply (no sysDescr)";
            }
            catch (Exception) { /* not valid SNMP: fall through */ }
        }
        return CleanBanner(buf, Math.Min(buf.Length, 120));
    }

    /// <summary>Printable ASCII only; binary replies become a short note instead of garbage.</summary>
    public static string? CleanBanner(byte[] buf, int n)
    {
        if (n <= 0) return null;
        var sb = new StringBuilder();
        int printable = 0;
        for (int i = 0; i < n; i++)
        {
            byte b = buf[i];
            if (b is >= 0x20 and < 0x7f) { sb.Append((char)b); printable++; }
            else if (b is (byte)'\r' or (byte)'\n' or (byte)'\t') sb.Append(' ');
        }
        if (printable < n / 2) return $"({n} bytes, binary reply)";
        return sb.ToString().Trim();
    }
}

/// <summary>Small, harmless request packets so UDP services that only answer a valid query will reply.</summary>
public static class UdpPayloads
{
    public static byte[] For(int port, string community) => port switch
    {
        161 => SnmpGetSysDescr(community),
        5353 => MdnsServiceQuery(),
        3702 => WsDiscoveryProbe(),
        123 => Ntp(),
        53 => DnsRootNs(),
        1900 => Encoding.ASCII.GetBytes("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"),
        _ => new byte[] { 0 },
    };

    public static byte[] Tlv(byte tag, byte[] content)
    {
        var len = content.Length < 128
            ? new[] { (byte)content.Length }
            : content.Length < 256 ? new byte[] { 0x81, (byte)content.Length }
            : new byte[] { 0x82, (byte)(content.Length >> 8), (byte)content.Length };
        return new[] { tag }.Concat(len).Concat(content).ToArray();
    }

    /// <summary>SNMPv2c GET sysDescr.0 built by hand (BER), so the port check needs no library.</summary>
    public static byte[] SnmpGetSysDescr(string community)
    {
        byte[] oid = { 0x2b, 0x06, 0x01, 0x02, 0x01, 0x01, 0x01, 0x00 };   // 1.3.6.1.2.1.1.1.0
        var varbind = Tlv(0x30, Tlv(0x06, oid).Concat(new byte[] { 0x05, 0x00 }).ToArray());
        var varbinds = Tlv(0x30, varbind);
        var pdu = Tlv(0xA0, new byte[] { 0x02, 0x04, 0x44, 0x43, 0x4B, 0x31 }          // request id "DCK1"
            .Concat(new byte[] { 0x02, 0x01, 0x00, 0x02, 0x01, 0x00 })                   // error status 0, index 0
            .Concat(varbinds).ToArray());
        var msg = new byte[] { 0x02, 0x01, 0x01 }                                         // version: 1 = v2c
            .Concat(Tlv(0x04, Encoding.ASCII.GetBytes(community)))
            .Concat(pdu).ToArray();
        return Tlv(0x30, msg);
    }

    public static byte[] MdnsServiceQuery()
    {
        var b = new List<byte> { 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
        foreach (var label in new[] { "_services", "_dns-sd", "_udp", "local" })
        {
            b.Add((byte)label.Length);
            b.AddRange(Encoding.ASCII.GetBytes(label));
        }
        b.Add(0);
        b.AddRange(new byte[] { 0x00, 0x0c, 0x80, 0x01 });   // PTR, class IN with the unicast-response bit
        return b.ToArray();
    }

    public static byte[] WsDiscoveryProbe() => Encoding.UTF8.GetBytes(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>" +
        "<soap:Envelope xmlns:soap=\"http://www.w3.org/2003/05/soap-envelope\" xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" xmlns:wsd=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">" +
        "<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>" +
        "<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>" +
        $"<wsa:MessageID>urn:uuid:{Guid.NewGuid()}</wsa:MessageID></soap:Header>" +
        "<soap:Body><wsd:Probe/></soap:Body></soap:Envelope>");

    public static byte[] Ntp() { var b = new byte[48]; b[0] = 0x1B; return b; }

    public static byte[] DnsRootNs() => new byte[] { 0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x02, 0x00, 0x01 };
}
