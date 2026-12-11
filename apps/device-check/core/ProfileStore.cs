using System.Reflection;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace DeviceCheck.Core;

/// <summary>Loads scan profiles: built-in ones embedded in the exe, plus user JSON files in a folder.</summary>
public static class ProfileStore
{
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string DefaultUserFolder =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "DeviceCheck", "profiles");

    public static readonly string[] KnownInspectors = { "ping", "dns", "web", "tls", "snmp", "ipp" };

    public static Profile Parse(string json)
    {
        var p = JsonSerializer.Deserialize<Profile>(json, Json) ?? throw new JsonException("empty profile");
        return p;
    }

    public static string ToJson(Profile p) => JsonSerializer.Serialize(p, Json);

    /// <summary>Returns a list of problems; empty means the profile is usable.</summary>
    public static List<string> Validate(Profile p)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(p.Name)) errors.Add("missing name");
        if (p.Ports.Count == 0) errors.Add("no ports defined");
        var keys = new HashSet<string>();
        foreach (var port in p.Ports)
        {
            if (port.Port is < 1 or > 65535) errors.Add($"port {port.Port} is out of range");
            if (!keys.Add(port.Key)) errors.Add($"{port.Key} is listed twice");
        }
        foreach (var c in p.Capabilities)
        {
            if (string.IsNullOrWhiteSpace(c.Name)) errors.Add("a capability has no name");
            if (c.AnyOf.Count == 0) errors.Add($"capability '{c.Name}' lists no ports");
            foreach (var k in c.AnyOf)
                if (!keys.Contains(k.Trim().ToLowerInvariant())) errors.Add($"capability '{c.Name}' refers to {k}, which is not in the ports list");
        }
        foreach (var i in p.Inspectors)
            if (!KnownInspectors.Contains(i.ToLowerInvariant())) errors.Add($"unknown check '{i}' (known: {string.Join(", ", KnownInspectors)})");
        return errors;
    }

    public static List<Profile> LoadBuiltIn()
    {
        var asm = typeof(ProfileStore).Assembly;
        var list = new List<Profile>();
        foreach (var res in asm.GetManifestResourceNames().Where(n => n.StartsWith("profiles.", StringComparison.Ordinal) && n.EndsWith(".json", StringComparison.Ordinal)).OrderBy(n => n))
        {
            using var s = asm.GetManifestResourceStream(res)!;
            using var r = new StreamReader(s);
            var p = Parse(r.ReadToEnd());
            p.Source = "built-in";
            list.Add(p);
        }
        return list.OrderBy(p => p.Name == "Printer" ? 0 : 1).ThenBy(p => p.Name, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>Built-in profiles plus the user's. A user profile with the same name replaces the built-in one.</summary>
    public static (List<Profile> Profiles, List<string> Warnings) LoadAll(string? userFolder)
    {
        var all = LoadBuiltIn();
        var warnings = new List<string>();
        if (userFolder != null && Directory.Exists(userFolder))
        {
            foreach (var file in Directory.EnumerateFiles(userFolder, "*.json").OrderBy(f => f, StringComparer.OrdinalIgnoreCase))
            {
                try
                {
                    var p = Parse(File.ReadAllText(file));
                    var errs = Validate(p);
                    if (errs.Count > 0) { warnings.Add($"{Path.GetFileName(file)}: {string.Join("; ", errs)}"); continue; }
                    p.Source = "yours: " + Path.GetFileName(file);
                    all.RemoveAll(x => string.Equals(x.Name, p.Name, StringComparison.OrdinalIgnoreCase));
                    all.Add(p);
                }
                catch (Exception ex) when (ex is JsonException or IOException or UnauthorizedAccessException)
                {
                    warnings.Add($"{Path.GetFileName(file)}: {ex.Message}");
                }
            }
        }
        return (all, warnings);
    }
}
