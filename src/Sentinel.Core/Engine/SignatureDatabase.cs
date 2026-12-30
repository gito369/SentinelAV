using System.Text;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>
/// Loads and queries the custom signature database.
/// One rule per line: SHA256 | RuleName | Severity | Description
/// Comments start with '#'. Hashes are compared case-insensitively.
/// </summary>
public sealed class SignatureDatabase
{
    private readonly Dictionary<string, SignatureEntry> _byHash = new(StringComparer.OrdinalIgnoreCase);

    public string DatabasePath { get; }
    public int Count => _byHash.Count;
    public IReadOnlyCollection<SignatureEntry> Entries => _byHash.Values;

    public SignatureDatabase(string databasePath)
    {
        DatabasePath = databasePath;
        if (File.Exists(databasePath))
        {
            Load(databasePath);
        }
    }

    public void Load(string path)
    {
        _byHash.Clear();
        foreach (var rawLine in File.ReadLines(path, Encoding.UTF8))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#')) continue;

            var parts = line.Split('|');
            if (parts.Length < 2) continue;

            var hash = parts[0].Trim();
            if (hash.Length != 64 || !IsHex(hash)) continue;

            var severity = ThreatSeverity.High;
            if (parts.Length > 2 && Enum.TryParse<ThreatSeverity>(parts[2].Trim(), true, out var parsed))
                severity = parsed;

            _byHash[hash] = new SignatureEntry
            {
                Sha256 = hash,
                RuleName = parts[1].Trim(),
                Severity = severity,
                Description = parts.Length > 3 ? parts[3].Trim() : ""
            };
        }
    }

    public bool TryMatch(string sha256, out SignatureEntry entry) => _byHash.TryGetValue(sha256, out entry!);

    /// <summary>Re-reads the signature file from disk (hot reload).</summary>
    public void Reload()
    {
        if (File.Exists(DatabasePath))
            Load(DatabasePath);
    }

    public static bool IsHex(string s)
    {
        foreach (var c in s)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }
}

public sealed class SignatureEntry
{
    public string Sha256 { get; init; } = "";
    public string RuleName { get; init; } = "";
    public ThreatSeverity Severity { get; init; }
    public string Description { get; init; } = "";
}
