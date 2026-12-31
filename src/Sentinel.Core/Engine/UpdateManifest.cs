using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Sentinel.Core.Engine;

/// <summary>
/// A signature update as published by the vendor: rules.json describing the files
/// and signatures.json carrying the Ed25519 signature over the canonical payload.
/// </summary>
public sealed class UpdateManifest
{
    public string Schema { get; set; } = "sentinel-av-signatures/1";
    public string Version { get; set; } = "";
    public string Published { get; set; } = "";
    public string MinAppVersion { get; set; } = "1.0.0";
    public List<UpdateFile> Files { get; set; } = new();

    [JsonIgnore]
    public string CanonicalPayload => UpdateManifestSigner.Canonicalize(this);

    public static UpdateManifest? Parse(string json, out string error)
    {
        error = "";
        try
        {
            var m = JsonSerializer.Deserialize<UpdateManifest>(json, UpdateManifestSigner.JsonOptions);
            if (m == null) { error = "manifest is empty"; return null; }
            if (m.Schema != "sentinel-av-signatures/1") { error = $"unsupported manifest schema '{m.Schema}'"; return null; }
            if (string.IsNullOrWhiteSpace(m.Version)) { error = "manifest has no version"; return null; }
            if (m.Files.Count == 0) { error = "manifest lists no files"; return null; }
            foreach (var f in m.Files)
            {
                if (!UpdateManifestSigner.IsSafeRelativePath(f.Path)) { error = $"unsafe manifest path '{f.Path}'"; return null; }
                if (!IsSha256(f.Sha256)) { error = $"invalid sha256 for '{f.Path}'"; return null; }
                if (f.Size < 0) { error = $"invalid size for '{f.Path}'"; return null; }
            }
            return m;
        }
        catch (Exception ex)
        {
            error = "manifest is not valid JSON: " + ex.Message;
            return null;
        }
    }

    public static bool IsSha256(string? s) => s != null && s.Length == 64 && s.All(Uri.IsHexDigit);
}

public sealed class UpdateFile
{
    public string Path { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public long Size { get; set; }
}

/// <summary>
/// The canonical byte-string a manifest signature covers. Version, published date and
/// the ordered file list are bound together so a signer cannot be tricked into signing
/// a different set of files than the one the client installs.
/// </summary>
public static class UpdateManifestSigner
{
    public static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        WriteIndented = true
    };

    public static string Canonicalize(UpdateManifest m)
    {
        var sb = new StringBuilder();
        sb.Append("sentinel-av-signatures/1\n");
        sb.Append("version:").Append(m.Version.Trim()).Append('\n');
        sb.Append("published:").Append((m.Published ?? "").Trim()).Append('\n');
        sb.Append("minAppVersion:").Append((m.MinAppVersion ?? "").Trim()).Append('\n');
        foreach (var f in m.Files.OrderBy(f => f.Path, StringComparer.Ordinal))
            sb.Append(f.Sha256.ToLowerInvariant()).Append(' ').Append(f.Size).Append(' ').Append(f.Path).Append('\n');
        return sb.ToString();
    }

    public static bool IsSafeRelativePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        var p = path!.Replace('\\', '/');
        if (p.StartsWith('/') || p.Contains(':')) return false;
        // Canonical form only: no empty segments, no "." / "..", no leading "./".
        var parts = p.Split('/');
        if (parts.Length == 0 || parts.Length > 2) return false;
        if (parts.Any(x => x.Length == 0 || x == "." || x == "..")) return false;
        var leaf = parts[^1];
        if (parts.Length == 1)
            return leaf.Equals("Signatures.db", StringComparison.OrdinalIgnoreCase)
                || leaf.Equals("BinarySignatures.db", StringComparison.OrdinalIgnoreCase);
        if (parts.Length == 2 && parts[0].Equals("yara", StringComparison.OrdinalIgnoreCase))
            return (leaf.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || leaf.EndsWith(".yara", StringComparison.OrdinalIgnoreCase))
                && leaf.Length > 5;
        return false;
    }
}
