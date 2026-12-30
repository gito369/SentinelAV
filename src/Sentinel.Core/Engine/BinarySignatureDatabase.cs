using System.Text;
using System.Text.RegularExpressions;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>
/// Byte-pattern signatures with wildcards, e.g.
///   [Rule Name] | Severity | Description
///   pattern: 4D 5A ?? 90 ?? 00
///   offset: 0          (optional; 4 = first 4 bytes)
/// A pattern matches when every non-wildcard byte equals the file content at the given offset.
/// </summary>
public sealed class BinarySignature
{
    public string Name { get; init; } = "";
    public ThreatSeverity Severity { get; init; }
    public string Description { get; init; } = "";
    public byte[] Bytes { get; init; } = Array.Empty<byte>();
    public bool[] Mask { get; init; } = Array.Empty<bool>();
    public long Offset { get; init; }
}

public sealed class BinarySignatureDatabase
{
    public List<BinarySignature> Signatures { get; } = new();
    public List<string> Errors { get; } = new();
    public string DatabasePath { get; private set; } = "";

    public int Count => Signatures.Count;

    public void Load(string path)
    {
        DatabasePath = path;
        Signatures.Clear();
        Errors.Clear();
        if (!File.Exists(path)) return;

        var lines = File.ReadAllLines(path, Encoding.UTF8);
        string? currentName = null, currentSeverity = null, currentDesc = null, currentPattern = null;
        long currentOffset = 0;
        int blockLine = 0;

        void Flush(int lineNo)
        {
            if (currentName == null && currentPattern == null) return;
            if (currentName == null || currentPattern == null)
            {
                Errors.Add($"Line {lineNo}: incomplete signature block (need [Name], severity, pattern)");
            }
            else
            {
                var parsed = ParseHex(currentPattern);
                if (parsed == null)
                {
                    Errors.Add($"Line {lineNo}: invalid hex pattern for '{currentName}'");
                }
                else
                {
                    var (bytes, mask) = parsed.Value;
                    ThreatSeverity sev = ThreatSeverity.Medium;
                    if (currentSeverity != null) Enum.TryParse(currentSeverity, true, out sev);
                    Signatures.Add(new BinarySignature
                    {
                        Name = currentName,
                        Severity = sev,
                        Description = currentDesc ?? "",
                        Bytes = bytes,
                        Mask = mask,
                        Offset = currentOffset
                    });
                }
            }
            currentName = currentSeverity = currentDesc = currentPattern = null;
            currentOffset = 0;
        }

        for (int i = 0; i < lines.Length; i++)
        {
            var line = lines[i].Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                Flush(i + 1);
                currentName = line[1..^1].Trim();
                blockLine = i + 1;
                continue;
            }

            // Accept both "key = value" and the documented "key: value" form.
            var sep = line.IndexOf('=');
            var colon = line.IndexOf(':');
            if (colon >= 0 && (sep < 0 || colon < sep)) sep = colon;
            if (sep < 0) { Flush(i + 1); continue; }
            var key = line[..sep].Trim().ToLowerInvariant();
            var value = line[(sep + 1)..].Trim();
            switch (key)
            {
                case "severity": currentSeverity = value; break;
                case "description": currentDesc = value; break;
                case "pattern": currentPattern = value; break;
                case "offset": long.TryParse(value, out currentOffset); break;
                default: Flush(i + 1); break;
            }
        }
        Flush(lines.Length);
    }

    public void Reload() => Load(DatabasePath);

    /// <summary>Loads the signature database from a file. Returns false when the file is missing.</summary>
    public bool TryLoad(string path)
    {
        if (!File.Exists(path)) return false;
        Load(path);
        return true;
    }

    public static (byte[] Bytes, bool[] Mask)? ParseHex(string pattern)
    {
        var tokens = Regex.Matches(pattern, @"\S+");
        if (tokens.Count == 0) return null;
        var bytes = new byte[tokens.Count];
        var mask = new bool[tokens.Count];
        for (int i = 0; i < tokens.Count; i++)
        {
            var t = tokens[i].Value;
            if (t == "??" || t == "?") { bytes[i] = 0; mask[i] = false; continue; }
            if (t.Length != 2) return null;
            char hi = t[0] == '?' ? '0' : t[0];
            char lo = t[1] == '?' ? '0' : t[1];
            if (!Uri.IsHexDigit(hi) || !Uri.IsHexDigit(lo)) return null;
            bytes[i] = Convert.ToByte(new string(new[] { hi, lo }), 16);
            mask[i] = t[0] != '?' && t[1] != '?';
        }
        return (bytes, mask);
    }

    public static bool MatchesAt(byte[] data, long offset, byte[] bytes, bool[] mask)
    {
        if (offset < 0 || offset + bytes.Length > data.Length) return false;
        for (int i = 0; i < bytes.Length; i++)
        {
            if (mask[i] && data[offset + i] != bytes[i]) return false;
        }
        return true;
    }

    public IEnumerable<BinarySignature> MatchFile(byte[] data)
    {
        foreach (var sig in Signatures)
        {
            int limit = data.Length - sig.Bytes.Length;
            if (limit < 0) continue;

            if (sig.Offset > 0)
            {
                // Explicit offset: match exactly where the signature author pinned it.
                if (sig.Offset <= limit && MatchesAt(data, sig.Offset, sig.Bytes, sig.Mask))
                    yield return sig;
                continue;
            }

            // No pinned offset: treat the pattern as a byte-pattern signature that may
            // appear anywhere in the scanned window (e.g. inside a sample or an overlay).
            long start = Math.Max(0, sig.Offset);
            for (int i = (int)start; i <= limit; i++)
            {
                if (MatchesAt(data, i, sig.Bytes, sig.Mask))
                {
                    yield return sig;
                    break;
                }
            }
        }
    }
}
