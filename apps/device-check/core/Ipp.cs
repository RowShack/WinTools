using System.Buffers.Binary;
using System.Text;

namespace DeviceCheck.Core;

public sealed record IppResponse(int StatusCode, Dictionary<string, List<string>> Attributes)
{
    public bool Success => StatusCode < 0x0100;
    public string StatusText => StatusCode switch
    {
        0x0000 => "successful-ok",
        0x0001 => "successful-ok-ignored-or-substituted-attributes",
        0x0400 => "client-error-bad-request",
        0x0403 => "client-error-forbidden",
        0x0404 => "client-error-not-possible",
        0x0405 => "client-error-timeout",
        0x0406 => "client-error-not-found",
        0x040A => "client-error-document-format-not-supported",
        0x0500 => "server-error-internal-error",
        0x0501 => "server-error-operation-not-supported",
        0x0507 => "server-error-printer-is-deactivated",
        _ => $"0x{StatusCode:X4}",
    };

    public string? First(string name) => Attributes.TryGetValue(name, out var v) && v.Count > 0 ? v[0] : null;
}

/// <summary>Minimal IPP 2.0 client pieces: a Get-Printer-Attributes request and a response parser.</summary>
public static class Ipp
{
    public static readonly string[] RequestedAttributes =
    {
        "printer-make-and-model", "printer-name", "printer-state", "printer-state-reasons",
        "printer-uri-supported", "uri-security-supported", "marker-names", "marker-levels", "printer-is-accepting-jobs",
    };

    public static byte[] BuildGetPrinterAttributes(string printerUri)
    {
        var ms = new MemoryStream();
        void Bytes(params byte[] b) => ms.Write(b, 0, b.Length);
        void U16(int v) { Span<byte> s = stackalloc byte[2]; BinaryPrimitives.WriteUInt16BigEndian(s, (ushort)v); ms.Write(s); }
        void Attr(byte tag, string name, string value)
        {
            Bytes(tag);
            var n = Encoding.UTF8.GetBytes(name); U16(n.Length); Bytes(n);
            var v = Encoding.UTF8.GetBytes(value); U16(v.Length); Bytes(v);
        }

        Bytes(0x02, 0x00);          // IPP version 2.0
        U16(0x000B);                // Get-Printer-Attributes
        Bytes(0, 0, 0, 1);          // request id
        Bytes(0x01);                // operation-attributes group
        Attr(0x47, "attributes-charset", "utf-8");
        Attr(0x48, "attributes-natural-language", "en");
        Attr(0x45, "printer-uri", printerUri);
        for (int i = 0; i < RequestedAttributes.Length; i++)
            Attr(0x44, i == 0 ? "requested-attributes" : "", RequestedAttributes[i]);   // empty name = additional value
        Bytes(0x03);                // end of attributes
        return ms.ToArray();
    }

    public static IppResponse Parse(byte[] data)
    {
        if (data.Length < 8) throw new FormatException("IPP response too short");
        int status = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(2, 2));
        var attrs = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        int pos = 8;
        string? current = null;
        while (pos < data.Length)
        {
            byte tag = data[pos++];
            if (tag == 0x03) break;                  // end-of-attributes
            if (tag <= 0x05) { current = null; continue; }   // group delimiter
            if (pos + 2 > data.Length) break;
            int nameLen = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(pos, 2)); pos += 2;
            if (pos + nameLen + 2 > data.Length) break;
            string name = Encoding.UTF8.GetString(data, pos, nameLen); pos += nameLen;
            int valLen = BinaryPrimitives.ReadUInt16BigEndian(data.AsSpan(pos, 2)); pos += 2;
            if (pos + valLen > data.Length) break;
            var value = data.AsSpan(pos, valLen); pos += valLen;
            if (nameLen > 0) current = name;
            if (current == null) continue;
            string text = tag switch
            {
                0x21 or 0x23 when valLen == 4 => BinaryPrimitives.ReadInt32BigEndian(value).ToString(),
                0x22 when valLen == 1 => value[0] != 0 ? "true" : "false",
                0x41 or 0x42 or 0x44 or 0x45 or 0x46 or 0x47 or 0x48 or 0x49 => Encoding.UTF8.GetString(value),
                _ => $"({valLen} bytes)",
            };
            if (!attrs.TryGetValue(current, out var list)) attrs[current] = list = new List<string>();
            list.Add(text);
        }
        return new IppResponse(status, attrs);
    }

    public static string StateText(string? s) => s switch
    {
        "3" => "idle (ready)",
        "4" => "processing a job",
        "5" => "stopped (needs attention)",
        null => "unknown",
        _ => s,
    };
}
