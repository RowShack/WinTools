namespace DeviceCheck.Core;

/// <summary>Turns raw port results and inspector output into plain-English findings.</summary>
public static class Verdict
{
    public static List<Finding> Evaluate(Profile profile, IReadOnlyList<PortResult> ports, IReadOnlyList<InspectorResult> inspections)
    {
        var f = new List<Finding>();
        var byKey = ports.ToDictionary(p => p.Def.Key, p => p);
        var ping = inspections.FirstOrDefault(i => i.Name == "Ping" && !i.Skipped);

        // ---- is the device there at all?
        bool answered = ports.Any(p => p.State is PortState.Open or PortState.Closed);
        bool pingOk = ping?.Ok == true;
        if (ports.Count == 0)
        {
            f.Add(new Finding(Severity.Warn, "Nothing was scanned", "The scan was cancelled before any port finished."));
        }
        else if (!answered)
        {
            f.Add(pingOk
                ? new Finding(Severity.Fail, "Device answers ping but none of the ports do",
                    "The device is on the network, but every port in this profile is blocked or silent. That points to a firewall or ACL between you and it, or to the services being turned off.")
                : new Finding(Severity.Fail, "No sign of the device",
                    "No ping reply and no port answered. Check: is it powered on, is the IP address right (a changed DHCP address is the classic cause), are you on the right VLAN/subnet, and is a firewall dropping everything?"));
        }
        else
        {
            f.Add(new Finding(Severity.Ok, "Device is reachable",
                pingOk ? "It answers ping and at least one port replied." : "At least one port replied. (Ping is blocked or filtered, which is common and harmless.)"));
        }

        // ---- what the device can do
        if (ports.Count > 0)
        {
            foreach (var cap in profile.Capabilities)
            {
                var keys = cap.AnyOf.Select(k => k.Trim().ToLowerInvariant()).ToList();
                var results = keys.Where(byKey.ContainsKey).Select(k => byKey[k]).ToList();
                if (results.Count == 0) continue;   // those ports were not scanned (cancelled)
                var open = results.Where(r => r.State == PortState.Open).ToList();
                if (open.Count > 0)
                    f.Add(new Finding(Severity.Ok, cap.Name, "Working: " + string.Join(", ", open.Select(r => $"{r.Def.Key} ({r.Def.Name})")) + " answered."));
                else
                    f.Add(new Finding(cap.MissingSeverity, cap.Name, MissingDetail(cap, results)));
            }

            // ---- risky services that are open
            foreach (var r in ports.Where(p => p.State == PortState.Open && !string.IsNullOrWhiteSpace(p.Def.Risk)))
                f.Add(new Finding(Severity.Warn, $"{r.Def.Name} is open ({r.Def.Key})", r.Def.Risk!));
        }

        // ---- the deeper checks
        foreach (var i in inspections)
        {
            if (i.Skipped || i.Name == "Ping") continue;
            if (i.Ok) f.Add(new Finding(Severity.Ok, i.Name, i.Summary));
            else f.Add(new Finding(i.FailSeverity, i.Name, i.Summary.TrimEnd('.', ' ') + "." + (i.Advice != null ? " " + i.Advice : "")));
            if (i.Ok && i.Advice != null) f.Add(new Finding(Severity.Info, i.Name + " note", i.Advice));
        }

        // sort: worst first, keep the original order inside each level
        return f.Select((x, idx) => (x, idx)).OrderByDescending(t => t.x.Severity).ThenBy(t => t.idx).Select(t => t.x).ToList();
    }

    private static string MissingDetail(Capability cap, List<PortResult> results)
    {
        string states = string.Join("; ", results.Select(r => $"{r.Def.Key}: {Describe(r.State)}"));
        bool anyClosed = results.Any(r => r.State == PortState.Closed);
        bool anyFiltered = results.Any(r => r.State is PortState.Filtered or PortState.NoReply);
        string hint = anyClosed && !anyFiltered ? " The device replied 'refused', so it was reached: the service is off, not firewalled."
            : anyFiltered && !anyClosed ? " No answer at all: a firewall or ACL is the likely cause."
            : "";
        return $"{cap.Missing} ({states}.{hint})".Replace("..", ".");
    }

    public static string Describe(PortState s) => s switch
    {
        PortState.Open => "open",
        PortState.Closed => "closed (refused)",
        PortState.Filtered => "no answer (filtered)",
        PortState.Unreachable => "unreachable",
        PortState.NoReply => "no reply",
        _ => "error",
    };

    /// <summary>One-line verdict for the headline.</summary>
    public static string Headline(IReadOnlyList<Finding> findings)
    {
        int fail = findings.Count(x => x.Severity == Severity.Fail);
        int warn = findings.Count(x => x.Severity == Severity.Warn);
        if (fail > 0) return $"{fail} problem{(fail == 1 ? "" : "s")} found" + (warn > 0 ? $", {warn} warning{(warn == 1 ? "" : "s")}" : "");
        if (warn > 0) return $"Works, with {warn} warning{(warn == 1 ? "" : "s")}";
        return "Everything checked is fine";
    }
}
