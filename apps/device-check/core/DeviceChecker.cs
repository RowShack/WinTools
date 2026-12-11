using System.Net;
using System.Net.Sockets;

namespace DeviceCheck.Core;

/// <summary>Runs one complete check: resolve the name, scan the profile's ports, run the extra checks, build the verdict.</summary>
public static class DeviceChecker
{
    public static async Task<IPAddress> ResolveAsync(string host, CancellationToken ct)
    {
        host = host.Trim();
        if (host.Length == 0) throw new ArgumentException("Enter an IP address or a host name.");
        if (IPAddress.TryParse(host, out var ip)) return ip;
        var addrs = await Dns.GetHostAddressesAsync(host, ct).ConfigureAwait(false);
        return addrs.FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork)
            ?? addrs.FirstOrDefault()
            ?? throw new SocketException((int)SocketError.HostNotFound);
    }

    public static async Task<ScanReport> RunAsync(string host, Profile profile, ScanOptions opt,
        IProgress<string>? status, IProgress<PortResult>? portProgress, CancellationToken ct)
    {
        status?.Report("Resolving " + host + "...");
        IPAddress ip;
        try { ip = await ResolveAsync(host, ct).ConfigureAwait(false); }
        catch (SocketException) { throw new InvalidOperationException($"Could not resolve '{host.Trim()}'. Check the spelling, or type the IP address."); }

        var report = new ScanReport { Target = host.Trim(), Address = ip, Profile = profile };
        status?.Report($"Scanning {profile.Ports.Count} ports on {ip}...");
        var ports = await Scanner.RunAsync(ip, profile.Ports, opt, portProgress, ct).ConfigureAwait(false);
        report.Ports.AddRange(ports);
        ct.ThrowIfCancellationRequested();

        var ctx = new InspectContext(ip, host.Trim(), report.Ports, opt);
        var inspections = await Inspectors.RunAsync(profile.Inspectors, ctx, status, ct).ConfigureAwait(false);
        report.Inspections.AddRange(inspections);

        report.Findings = Verdict.Evaluate(profile, report.Ports, report.Inspections);
        status?.Report("Done: " + Verdict.Headline(report.Findings));
        return report;
    }
}
