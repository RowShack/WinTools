using System.Net;
using System.Text.Json.Serialization;

namespace DeviceCheck.Core;

public enum Proto { Tcp, Udp }

public enum PortState
{
    /// <summary>TCP connected, or a UDP reply came back.</summary>
    Open,
    /// <summary>The device answered "nothing listening" (TCP reset / ICMP port unreachable): it was reached.</summary>
    Closed,
    /// <summary>No answer at all: usually a firewall or ACL silently dropping the traffic, or the device is off.</summary>
    Filtered,
    /// <summary>A router or firewall said there is no route / the host is unreachable.</summary>
    Unreachable,
    /// <summary>UDP only: no reply. "Open but silent" and "blocked" look identical.</summary>
    NoReply,
    Error,
}

public enum Severity { Ok, Info, Warn, Fail }

public sealed class PortDef
{
    public Proto Proto { get; set; }
    public int Port { get; set; }
    public string Name { get; set; } = "";
    public string Purpose { get; set; } = "";
    /// <summary>If set and the port is open, a warning with this text is shown (for example telnet on a printer).</summary>
    public string? Risk { get; set; }

    [JsonIgnore] public string Key => MakeKey(Proto, Port);
    public static string MakeKey(Proto proto, int port) => $"{proto.ToString().ToLowerInvariant()}/{port}";
}

public sealed class Capability
{
    public string Name { get; set; } = "";
    /// <summary>Port keys such as "tcp/9100". The capability works if ANY of them is open.</summary>
    public List<string> AnyOf { get; set; } = new();
    /// <summary>What it means, and what to check, when none of the ports is open.</summary>
    public string Missing { get; set; } = "";
    /// <summary>How bad it is when missing: "fail", "warn" or "info".</summary>
    public string Level { get; set; } = "warn";

    [JsonIgnore]
    public Severity MissingSeverity => Level.Trim().ToLowerInvariant() switch
    {
        "fail" => Severity.Fail,
        "info" => Severity.Info,
        _ => Severity.Warn,
    };
}

public sealed class Profile
{
    public string Name { get; set; } = "";
    public string Description { get; set; } = "";
    public List<PortDef> Ports { get; set; } = new();
    public List<Capability> Capabilities { get; set; } = new();
    /// <summary>Extra checks to run: ping, dns, web, tls, snmp, ipp.</summary>
    public List<string> Inspectors { get; set; } = new();

    [JsonIgnore] public string Source { get; set; } = "built-in";
    public override string ToString() => Name;
}

public sealed record PortResult(PortDef Def, PortState State, int? LatencyMs, string? Banner, string? Detail)
{
    public string Explanation => Explain(Def.Proto, State);

    public static string Explain(Proto proto, PortState state) => (proto, state) switch
    {
        (Proto.Tcp, PortState.Open) => "Connected. A service is listening and the path to it is open.",
        (Proto.Udp, PortState.Open) => "Got a reply. The service answers and the path is open.",
        (Proto.Tcp, PortState.Closed) => "The device answered 'connection refused'. It WAS reached, so no firewall is blocking this; the service is simply not running or is switched off in the device settings.",
        (Proto.Udp, PortState.Closed) => "The device answered 'port unreachable'. It was reached and nothing listens on this UDP port.",
        (_, PortState.Filtered) => "No answer within the timeout. A firewall or ACL is probably dropping the traffic silently (or the device is off, or the route is missing).",
        (_, PortState.Unreachable) => "A router or firewall reported 'no route / host unreachable'. Check routing, VLANs and firewall reject rules.",
        (_, PortState.NoReply) => "No UDP reply. UDP gives no confirmation: the port may be open but silent, or the traffic may be blocked.",
        _ => "The probe failed for a local reason (see details).",
    };
}

public sealed record Finding(Severity Severity, string Title, string Detail);

public sealed record InspectorResult(
    string Name,
    bool Ok,
    string Summary,
    List<KeyValuePair<string, string>> Details,
    Severity FailSeverity = Severity.Warn,
    string? Advice = null,
    bool Skipped = false)
{
    public static InspectorResult Skip(string name, string why) =>
        new(name, true, why, new List<KeyValuePair<string, string>>(), Severity.Info, null, true);
}

public sealed class ScanOptions
{
    public TimeSpan Timeout { get; set; } = TimeSpan.FromMilliseconds(1500);
    public int Parallelism { get; set; } = 40;
    public string Community { get; set; } = "public";
    public TimeSpan BannerWait { get; set; } = TimeSpan.FromMilliseconds(500);
}

public sealed class ScanReport
{
    public string Target { get; init; } = "";
    public IPAddress? Address { get; init; }
    public Profile Profile { get; init; } = new();
    public DateTime StartedUtc { get; init; } = DateTime.UtcNow;
    public List<PortResult> Ports { get; init; } = new();
    public List<InspectorResult> Inspections { get; init; } = new();
    public List<Finding> Findings { get; set; } = new();

    public Severity Worst => Findings.Count == 0 ? Severity.Ok : Findings.Max(f => f.Severity);
}
