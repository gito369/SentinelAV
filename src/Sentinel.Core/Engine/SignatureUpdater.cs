using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Sentinel.Core.Engine;

/// <summary>Result of checking the update source for a newer signature version.</summary>
public sealed class UpdateCheckResult
{
    public bool UpdateAvailable { get; init; }
    public string CurrentVersion { get; init; } = "0";
    public string LatestVersion { get; init; } = "0";
    public string Published { get; init; } = "";
    public int FileCount { get; init; }
    public long TotalBytes { get; init; }
    public string Source { get; init; } = "";
    public string Message { get; init; } = "";
    public string? Error { get; init; }
    public UpdateManifest? Manifest { get; init; }
}

/// <summary>Result of applying an update that was fetched during a check.</summary>
public sealed class UpdateApplyResult
{
    public bool Success { get; init; }
    public string Version { get; init; } = "";
    public int FilesApplied { get; init; }
    public string Message { get; init; } = "";
    public string? Error { get; init; }
}

/// <summary>
/// Pulls signed signature updates from a remote source (HTTP or local folder), verifies
/// them against the compiled-in Ed25519 trust anchor, and installs the rule files into the
/// user-layer folder so the shipped files next to the executable are never modified.
///
/// Source layout:  {baseUrl}/rules.json     - the manifest (files, hashes, version)
///                 {baseUrl}/signatures.json  - { "signature": base64 } Ed25519 over the canonical manifest payload
///                 {baseUrl}/Signatures.db, BinarySignatures.db, yara/*.yar
/// </summary>
public sealed class SignatureUpdater
{
    public const string ManifestFileName = "rules.json";
    public const string SignatureFileName = "signatures.json";
    public const string StateFileName = "signature-update.json";

    private const long MaxManifestBytes = 256 * 1024;
    private const long MaxRuleFileBytes = 32 * 1024 * 1024;

    private readonly string _userDir;
    private readonly string _shippedDir;
    private readonly HttpClient _http;
    private readonly string _trustedPublicKeyHex;

    private UpdateManifest? _stagedManifest;
    private Dictionary<string, byte[]>? _stagedFiles;

    public string UserDir => _userDir;
    public string ShippedDir => _shippedDir;
    public string StatePath => Path.Combine(_userDir, StateFileName);

    /// <summary>Public key (hex) this instance trusts; empty or missing means every update is refused.</summary>
    public string TrustedPublicKeyHex => _trustedPublicKeyHex;
    public bool HasTrustedKey => Ed25519Verifier.IsValidPublicKeyHex(_trustedPublicKeyHex);

    public SignatureUpdater(string userDir, string shippedDir, string trustedPublicKeyHex, HttpMessageHandler? handler = null)
    {
        _userDir = userDir;
        _shippedDir = shippedDir;
        _trustedPublicKeyHex = (trustedPublicKeyHex ?? "").Trim().ToLowerInvariant();
        _http = handler != null ? new HttpClient(handler) : new HttpClient();
        _http.Timeout = TimeSpan.FromSeconds(60);
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("SentinelAV-SignatureUpdater/1.0");
    }

    // ---------- State ----------

    public string AppliedVersion { get; private set; } = "0";

    /// <summary>Loads the installed-version marker written by a successful Apply.</summary>
    public void LoadState()
    {
        try
        {
            if (!File.Exists(StatePath)) return;
            using var doc = JsonDocument.Parse(File.ReadAllText(StatePath));
            if (doc.RootElement.TryGetProperty("version", out var v) && v.ValueKind == JsonValueKind.String)
                AppliedVersion = v.GetString() ?? "0";
        }
        catch { /* corrupt marker: treat as no update installed */ }
    }

    public bool HasUserLayer =>
        File.Exists(Path.Combine(_userDir, "Signatures.db"))
        || File.Exists(Path.Combine(_userDir, "BinarySignatures.db"))
        || (Directory.Exists(Path.Combine(_userDir, "yara"))
            && Directory.EnumerateFiles(Path.Combine(_userDir, "yara"), "*.yar").Any());

    // ---------- Check ----------

    /// <summary>
    /// Downloads rules.json + signatures.json from <paramref name="source"/> (an http(s) URL
    /// or a local directory), verifies the Ed25519 signature and compares versions.
    /// When an update is available its files are downloaded and hash-verified and kept in
    /// memory so <see cref="ApplyStaged"/> can install them without a second download.
    /// </summary>
    public async Task<UpdateCheckResult> CheckAsync(string source, string currentAppVersion, CancellationToken ct = default)
    {
        LoadState();
        var current = AppliedVersion;
        if (!HasTrustedKey)
            return Fail("updater has no trusted signing key compiled in; refusing to check", current);

        if (string.IsNullOrWhiteSpace(source))
            return Fail("no update source configured", current);

        try
        {
            var baseUri = NormalizeSource(source);
            var rulesBytes = await FetchAsync(baseUri, ManifestFileName, MaxManifestBytes, ct);
            if (rulesBytes == null) return Fail($"manifest {ManifestFileName} not found at the source", current);

            var manifest = UpdateManifest.Parse(Encoding.UTF8.GetString(rulesBytes), out var parseError);
            if (manifest == null) return Fail(parseError, current);

            var sigBytes = await FetchAsync(baseUri, SignatureFileName, 16 * 1024, ct);
            if (sigBytes == null) return Fail($"signature file {SignatureFileName} not found at the source", current);

            string sigBase64;
            try
            {
                using var doc = JsonDocument.Parse(Encoding.UTF8.GetString(sigBytes));
                sigBase64 = doc.RootElement.TryGetProperty("signature", out var s) && s.ValueKind == JsonValueKind.String
                    ? s.GetString() ?? "" : "";
            }
            catch (Exception ex) { return Fail("signature file is not valid JSON: " + ex.Message, current); }
            if (sigBase64.Length == 0) return Fail("signature file has no signature value", current);

            if (!Ed25519Verifier.VerifyHex(_trustedPublicKeyHex, manifest.CanonicalPayload, sigBase64))
                return Fail("manifest signature is not valid for the trusted key - update refused", current);

            int cmp = CompareVersions(manifest.Version, current);
            var result = new UpdateCheckResult
            {
                UpdateAvailable = cmp > 0,
                CurrentVersion = current,
                LatestVersion = manifest.Version,
                Published = manifest.Published,
                FileCount = manifest.Files.Count,
                TotalBytes = manifest.Files.Sum(f => f.Size),
                Source = source,
                Manifest = manifest,
                Message = cmp > 0
                    ? $"Update available: {manifest.Version} (installed {current})."
                    : $"Signatures are up to date (installed {current})."
            };
            if (cmp <= 0) return result;

            // Minimum app version gate: a manifest that needs a newer client is not installed.
            if (CompareVersions(manifest.MinAppVersion, currentAppVersion) > 0)
            {
                return new UpdateCheckResult
                {
                    UpdateAvailable = false,
                    CurrentVersion = current,
                    LatestVersion = manifest.Version,
                    Published = manifest.Published,
                    FileCount = manifest.Files.Count,
                    TotalBytes = manifest.Files.Sum(f => f.Size),
                    Source = source,
                    Manifest = manifest,
                    Message = $"Signatures {manifest.Version} require Sentinel AV {manifest.MinAppVersion} or newer - not installed."
                };
            }

            // Download and hash-verify every file before staging anything.
            var staged = new Dictionary<string, byte[]>(StringComparer.OrdinalIgnoreCase);
            foreach (var f in manifest.Files)
            {
                ct.ThrowIfCancellationRequested();
                var bytes = await FetchAsync(baseUri, f.Path, MaxRuleFileBytes, ct);
                if (bytes == null) return Fail($"update file '{f.Path}' not found at the source", current);
                if (bytes.Length != f.Size)
                    return Fail($"update file '{f.Path}' has size {bytes.Length}, manifest says {f.Size} - update refused", current);
                var actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
                if (!actual.Equals(f.Sha256, StringComparison.OrdinalIgnoreCase))
                    return Fail($"update file '{f.Path}' failed its SHA-256 check - update refused", current);
                staged[f.Path] = bytes;
            }

            _stagedManifest = manifest;
            _stagedFiles = staged;
            return new UpdateCheckResult
            {
                UpdateAvailable = true,
                CurrentVersion = current,
                LatestVersion = manifest.Version,
                Published = manifest.Published,
                FileCount = manifest.Files.Count,
                TotalBytes = manifest.Files.Sum(f => f.Size),
                Source = source,
                Manifest = manifest,
                Message = $"Update {manifest.Version} is ready to install ({manifest.Files.Count} file(s), {manifest.Files.Sum(f => f.Size)} bytes)."
            };
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception ex)
        {
            return Fail("update check failed: " + ex.Message, current);
        }
    }

    private UpdateCheckResult Fail(string error, string current) => new()
    {
        UpdateAvailable = false, CurrentVersion = current, LatestVersion = current, Error = error, Message = error
    };

    // ---------- Apply ----------

    /// <summary>
    /// Installs the files staged by the most recent successful <see cref="CheckAsync"/>.
    /// Each file is written to a temporary name and moved into place; the old user-layer
    /// copies are backed up first and restored if any step fails.
    /// </summary>
    public UpdateApplyResult ApplyStaged()
    {
        var manifest = _stagedManifest;
        var staged = _stagedFiles;
        if (manifest == null || staged == null || staged.Count == 0)
            return new UpdateApplyResult { Success = false, Error = "no staged update to apply", Message = "No staged update." };

        var written = new List<string>();
        var backups = new Dictionary<string, byte[]?>(StringComparer.OrdinalIgnoreCase);
        try
        {
            Directory.CreateDirectory(_userDir);
            foreach (var kv in staged)
            {
                var dest = Path.Combine(_userDir, kv.Key.Replace('/', Path.DirectorySeparatorChar));
                Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                backups[dest] = File.Exists(dest) ? File.ReadAllBytes(dest) : null;
                var tmp = dest + ".sentinel-new";
                File.WriteAllBytes(tmp, kv.Value);
                File.Move(tmp, dest, overwrite: true);
                written.Add(dest);
            }

            var state = new
            {
                version = manifest.Version,
                published = manifest.Published,
                installedAt = DateTimeOffset.UtcNow.ToString("O"),
                files = manifest.Files.Select(f => new { path = f.Path, sha256 = f.Sha256, size = f.Size }).ToList()
            };
            var stateTmp = StatePath + ".sentinel-new";
            File.WriteAllText(stateTmp, JsonSerializer.Serialize(state, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(stateTmp, StatePath, overwrite: true);

            AppliedVersion = manifest.Version;
            _stagedManifest = null;
            _stagedFiles = null;
            return new UpdateApplyResult
            {
                Success = true, Version = manifest.Version, FilesApplied = written.Count,
                Message = $"Installed signature update {manifest.Version} ({written.Count} file(s))."
            };
        }
        catch (Exception ex)
        {
            // Roll back anything written so the installed rule set stays consistent.
            foreach (var path in written)
            {
                try
                {
                    if (backups.TryGetValue(path, out var old) && old != null) File.WriteAllBytes(path, old);
                    else if (File.Exists(path)) File.Delete(path);
                }
                catch { /* best effort */ }
            }
            return new UpdateApplyResult { Success = false, Error = "could not install update: " + ex.Message, Message = "Install failed." };
        }
    }

    /// <summary>Forgets the staged update (e.g. after the user dismisses it).</summary>
    public void ClearStaged()
    {
        _stagedManifest = null;
        _stagedFiles = null;
    }

    /// <summary>
    /// Test seam: stages a manifest and its file contents without going through the network
    /// or signature check. Not used by the application; exists so the rollback path can be
    /// exercised with contents that deliberately fail mid-install.
    /// </summary>
    public void StageForTest(UpdateManifest manifest, Dictionary<string, byte[]> files)
    {
        _stagedManifest = manifest;
        _stagedFiles = new Dictionary<string, byte[]>(files, StringComparer.OrdinalIgnoreCase);
    }

    // ---------- Fetching ----------

    private static string NormalizeSource(string source)
    {
        var s = source.Trim();
        if (s.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || s.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return s.TrimEnd('/') + "/";
        return s.TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
    }

    /// <summary>Fetches {baseUri}{relativePath} from HTTP(S) or from a local directory. Null when missing.</summary>
    private async Task<byte[]?> FetchAsync(string baseUri, string relativePath, long maxBytes, CancellationToken ct)
    {
        if (baseUri.StartsWith("http", StringComparison.OrdinalIgnoreCase))
        {
            var url = baseUri + relativePath.Replace('\\', '/');
            using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            if (!resp.IsSuccessStatusCode) return null;
            if (resp.Content.Headers.ContentLength is long len && len > maxBytes) return null;
            await using var stream = await resp.Content.ReadAsStreamAsync(ct);
            return await ReadLimitedAsync(stream, maxBytes, ct);
        }

        var local = Path.Combine(baseUri, relativePath.Replace('/', Path.DirectorySeparatorChar));
        if (!File.Exists(local)) return null;
        var info = new FileInfo(local);
        if (info.Length > maxBytes) return null;
        return await File.ReadAllBytesAsync(local, ct);
    }

    private static async Task<byte[]> ReadLimitedAsync(Stream stream, long maxBytes, CancellationToken ct)
    {
        using var ms = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer, ct)) > 0)
        {
            if (ms.Length + read > maxBytes) throw new InvalidDataException("response exceeds the allowed size");
            ms.Write(buffer, 0, read);
        }
        return ms.ToArray();
    }

    // ---------- Version helpers ----------

    /// <summary>Numeric dotted-version comparison ("1.10" > "1.9"). Unparseable parts count as 0.</summary>
    public static int CompareVersions(string? a, string? b)
    {
        var pa = ParseVersion(a);
        var pb = ParseVersion(b);
        int n = Math.Max(pa.Length, pb.Length);
        for (int i = 0; i < n; i++)
        {
            int x = i < pa.Length ? pa[i] : 0;
            int y = i < pb.Length ? pb[i] : 0;
            if (x != y) return x < y ? -1 : 1;
        }
        return 0;
    }

    private static int[] ParseVersion(string? v)
    {
        if (string.IsNullOrWhiteSpace(v)) return Array.Empty<int>();
        var parts = v!.Trim().TrimStart('v', 'V').Split('.', '-', '+');
        var nums = new List<int>();
        foreach (var p in parts)
        {
            if (int.TryParse(p, out var n)) nums.Add(n);
            else nums.Add(0);
        }
        return nums.ToArray();
    }
}

/// <summary>
/// Old->new migration for the user layer: copies content-rule files an earlier build
/// (1.0.0) read from the shipping folder into the per-user folder, so existing installs
/// keep their rules when the loader starts preferring the user layer.
/// </summary>
public static class SignatureMigration
{
    public static bool MigrateFrom(string userDir, string shippedDir)
    {
        var changes = false;
        try
        {
            Directory.CreateDirectory(userDir);
            foreach (var name in new[] { "Signatures.db", "BinarySignatures.db" })
            {
                var src = Path.Combine(shippedDir, name);
                var dst = Path.Combine(userDir, name);
                if (File.Exists(src) && !File.Exists(dst))
                {
                    File.Copy(src, dst);
                    changes = true;
                }
            }
            var shippedYara = Path.Combine(shippedDir, "yara");
            var userYara = Path.Combine(userDir, "yara");
            if (Directory.Exists(shippedYara))
            {
                Directory.CreateDirectory(userYara);
                foreach (var src in Directory.EnumerateFiles(shippedYara, "*.yar").Concat(Directory.EnumerateFiles(shippedYara, "*.yara")))
                {
                    var dst = Path.Combine(userYara, Path.GetFileName(src));
                    if (!File.Exists(dst))
                    {
                        File.Copy(src, dst);
                        changes = true;
                    }
                }
            }
        }
        catch { /* migration is best effort; the shipped files remain a fallback */ }
        return changes;
    }
}
