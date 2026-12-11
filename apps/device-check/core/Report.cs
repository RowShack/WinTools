using System.Text;

namespace DeviceCheck.Core;

public static class Report
{
    /// <summary>Full text report: verdict, findings, port table and the details of every check.</summary>
    public static string ToText(ScanReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Device check: {r.Target}" + (r.Address != null && r.Address.ToString() != r.Target ? $" ({r.Address})" : ""));
        sb.AppendLine($"Profile: {r.Profile.Name}    Scanned: {r.StartedUtc.ToLocalTime():yyyy-MM-dd HH:mm:ss}");
        sb.AppendLine($"Verdict: {Verdict.Headline(r.Findings)}");
        sb.AppendLine();
        sb.AppendLine("FINDINGS");
        foreach (var f in r.Findings) sb.AppendLine($"  [{Label(f.Severity)}] {f.Title}: {f.Detail}");
        sb.AppendLine();
        sb.AppendLine("PORTS");
        foreach (var p in r.Ports.OrderBy(p => p.Def.Proto).ThenBy(p => p.Def.Port))
            sb.AppendLine($"  {p.Def.Key,-9} {Verdict.Describe(p.State),-22} {p.Def.Name}" + (p.LatencyMs is int ms ? $"  {ms} ms" : "") + (p.Banner != null ? $"  banner: {p.Banner}" : ""));
        foreach (var i in r.Inspections.Where(i => !i.Skipped))
        {
            sb.AppendLine();
            sb.AppendLine(i.Name.ToUpperInvariant() + ": " + i.Summary);
            foreach (var d in i.Details) sb.AppendLine($"  {d.Key}: {d.Value}");
        }
        return sb.ToString();
    }

    /// <summary>Short version for pasting into a ticket: verdict, problems and warnings, and which ports are open.</summary>
    public static string ToTicket(ScanReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Connectivity check of {r.Target}" + (r.Address != null && r.Address.ToString() != r.Target ? $" ({r.Address})" : "") +
                      $" using the \"{r.Profile.Name}\" profile, {r.StartedUtc.ToLocalTime():yyyy-MM-dd HH:mm}.");
        sb.AppendLine("Result: " + Verdict.Headline(r.Findings) + ".");
        foreach (var f in r.Findings.Where(x => x.Severity is Severity.Fail or Severity.Warn))
            sb.AppendLine($"- {Label(f.Severity)}: {f.Title}. {f.Detail}");
        var open = r.Ports.Where(p => p.State == PortState.Open).OrderBy(p => p.Def.Proto).ThenBy(p => p.Def.Port).ToList();
        sb.AppendLine("Open: " + (open.Count == 0 ? "none" : string.Join(", ", open.Select(p => $"{p.Def.Key} {p.Def.Name}"))));
        var blocked = r.Ports.Where(p => p.State is PortState.Filtered or PortState.Unreachable).OrderBy(p => p.Def.Proto).ThenBy(p => p.Def.Port).ToList();
        if (blocked.Count > 0) sb.AppendLine("No answer (likely blocked): " + string.Join(", ", blocked.Select(p => p.Def.Key)));
        var closed = r.Ports.Where(p => p.State == PortState.Closed).OrderBy(p => p.Def.Proto).ThenBy(p => p.Def.Port).ToList();
        if (closed.Count > 0) sb.AppendLine("Refused (service off): " + string.Join(", ", closed.Select(p => p.Def.Key)));
        var info = r.Inspections.Where(i => i.Ok && !i.Skipped && i.Name is "SNMP" or "IPP").ToList();
        foreach (var i in info) sb.AppendLine($"{i.Name}: {i.Summary}");
        return sb.ToString();
    }

    public static string ToCsv(ScanReport r)
    {
        var sb = new StringBuilder();
        sb.AppendLine("Target,Address,Profile,Proto,Port,Service,State,Latency ms,Banner,Detail,Meaning");
        foreach (var p in r.Ports.OrderBy(p => p.Def.Proto).ThenBy(p => p.Def.Port))
            sb.AppendLine(string.Join(",", new[]
            {
                Csv(r.Target), Csv(r.Address?.ToString()), Csv(r.Profile.Name), Csv(p.Def.Proto.ToString().ToUpperInvariant()), p.Def.Port.ToString(),
                Csv(p.Def.Name), Csv(Verdict.Describe(p.State)), p.LatencyMs?.ToString() ?? "", Csv(p.Banner), Csv(p.Detail), Csv(p.Explanation),
            }));
        return sb.ToString();
    }

    public static string Label(Severity s) => s switch { Severity.Ok => "OK", Severity.Info => "INFO", Severity.Warn => "WARN", _ => "FAIL" };

    public static string Csv(string? s)
    {
        if (s == null) return "";
        // guard against spreadsheet formula injection from banners
        if (s.Length > 0 && s[0] is '=' or '+' or '-' or '@') s = "'" + s;
        return s.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0 ? "\"" + s.Replace("\"", "\"\"") + "\"" : s;
    }
}
