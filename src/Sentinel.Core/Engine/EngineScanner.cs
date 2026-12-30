using System.Security.Cryptography;
using System.Text;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

public sealed class ScanResult
{
    public string FilePath { get; init; } = "";
    public string FileName => Path.GetFileName(FilePath);
    public long Size { get; init; }
    public string Sha256 { get; init; } = "";
    public List<Detection> Detections { get; init; } = new();
    public bool IsThreat => Detections.Count > 0;
    public ThreatSeverity MaxSeverity => Detections.Count == 0 ? ThreatSeverity.Low : Detections.Max(d => d.Severity);
}

/// <summary>
/// Stateless scanning engine. Every call is thread-safe and can be invoked
/// concurrently from multiple workers.
///
/// Detection layers, in order:
///   1. SHA-256 match against the signature database (exact known-bad -> early exit)
///   2. Extension heuristics (suspicious type, double extension)
///   3. For executables: entropy threshold, PE import APIs, PE structural anomaly score
///   4. Binary (hex + wildcard) signatures over the head window of any readable file
///   5. YARA-style rules over file content (capped at MaxYaraBytes)
/// </summary>
public sealed class EngineScanner : IDisposable
{
    private const int HeadBytes = 1024 * 1024;        // PE header / binary signature window
    private const int MaxYaraBytes = 8 * 1024 * 1024; // cap for full-content YARA scans

    private readonly SignatureDatabase _signatures;
    private volatile BinarySignatureDatabase? _binarySignatures;
    private volatile YaraRuleSet? _yara;
    private readonly AppSettings _settings;

    public SignatureDatabase Signatures => _signatures;
    public BinarySignatureDatabase? BinarySignatures => _binarySignatures;
    public YaraRuleSet? Yara => _yara;
    public AppSettings Settings => _settings;

    /// <summary>
    /// Replaces the content rule sets after a hot reload, so in-flight scans and the
    /// real-time monitor pick up edits immediately. Pass null to disable a layer.
    /// </summary>
    public void UpdateContentRules(BinarySignatureDatabase? binary, YaraRuleSet? yara)
    {
        _binarySignatures = binary;
        _yara = yara;
    }

    private static readonly HashSet<string> SuspiciousExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".scr", ".bat", ".cmd", ".com", ".pif", ".vbs", ".vbe",
        ".js", ".jse", ".wsf", ".wsh", ".ps1", ".psm1", ".hta", ".lnk",
        ".msi", ".msp", ".reg", ".jar", ".cpl", ".scf"
    };

    private static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr", ".sys", ".ocx", ".cpl", ".com"
    };

    // Executables that get entropy / import checks.
    private static readonly HashSet<string> ExecutableExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".scr"
    };

    // Only these are considered "benign-looking" outer extensions for the double-extension heuristic.
    private static readonly HashSet<string> BenignOuter = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg",
        ".png", ".gif", ".zip", ".rar", ".7z", ".mp3", ".mp4", ".avi", ".csv", ".rtf",
        ".odt", ".ods", ".html", ".htm", ".xml", ".json", ".md"
    };

    private static readonly HashSet<string> SuspiciousApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "ReadProcessMemory",
        "CreateRemoteThread", "SetWindowsHookEx", "URLDownloadToFileA", "URLDownloadToFileW",
        "WinExec", "ShellExecuteA", "ShellExecuteW", "GetAsyncKeyState", "GetKeyboardState",
        "IsDebuggerPresent", "NtUnmapViewOfSection", "LoadLibraryA", "LoadLibraryW"
    };

    public EngineScanner(
        SignatureDatabase signatures,
        BinarySignatureDatabase? binarySignatures = null,
        YaraRuleSet? yara = null,
        AppSettings? settings = null)
    {
        _signatures = signatures;
        _binarySignatures = binarySignatures;
        _yara = yara;
        _settings = settings ?? new AppSettings();
    }

    public ScanResult Scan(string filePath, CancellationToken ct = default)
    {
        if (!File.Exists(filePath))
            return new ScanResult { FilePath = filePath };

        try
        {
            var info = new FileInfo(filePath);
            var result = new ScanResult { FilePath = filePath, Size = info.Length };

            if (IsExcluded(filePath))
                return result;

            string sha;
            using (var stream = OpenShared(filePath))
            {
                if (stream == null) return result;
                sha = Sha256Hex(stream);
            }
            result = new ScanResult { FilePath = filePath, Size = info.Length, Sha256 = sha };

            // Layer 1: exact hash signature.
            if (_signatures.TryMatch(sha, out var entry))
            {
                result.Detections.Add(new Detection
                {
                    FilePath = filePath,
                    RuleName = entry.RuleName,
                    Type = ThreatType.SignatureHash,
                    Severity = entry.Severity,
                    Description = entry.Description.Length > 0 ? entry.Description : "Matches a known malware signature.",
                    Sha256 = sha,
                    Size = info.Length
                });
                return result; // known-bad: no further analysis needed
            }

            ct.ThrowIfCancellationRequested();

            var ext = Path.GetExtension(filePath);
            bool peCandidate = PeExtensions.Contains(ext);
            // Binary signatures and YARA rules are content-based: they apply to any file
            // we can read. PE-only heuristics stay restricted to executable extensions.
            bool binaryActive = _settings.EnableBinarySignatures && _binarySignatures != null && _binarySignatures.Count > 0;
            bool yaraActive = _settings.EnableYaraRules && _yara != null && _yara.Count > 0;
            bool needsContent = binaryActive || (yaraActive && info.Length <= MaxYaraBytes);
            byte[]? head = (peCandidate || needsContent) ? ReadHead(filePath, HeadBytes) : null;

            // Layer 2: extension heuristics.
            AddHeuristics(filePath, sha, info.Length, result);

            // Layer 3: executable heuristics.
            if (ExecutableExtensions.Contains(ext) && info.Length > 0)
            {
                AddEntropyHeuristic(filePath, sha, info.Length, head, result);
                AddPeImportHeuristic(filePath, sha, info.Length, head, result);
            }

            // Layer 4: binary (hex+wildcard) signatures over the head window.
            var binary = _binarySignatures;
            if (binaryActive && head != null && binary != null)
            {
                foreach (var bsig in binary.MatchFile(head))
                {
                    result.Detections.Add(new Detection
                    {
                        FilePath = filePath, Sha256 = sha, Size = info.Length,
                        RuleName = bsig.Name,
                        Type = ThreatType.BinarySignature,
                        Severity = bsig.Severity,
                        Description = bsig.Description.Length > 0 ? bsig.Description : "Matches a known byte pattern."
                    });
                }
            }

            // Layer 5: YARA-style rules over file content (capped at MaxYaraBytes).
            if (yaraActive && info.Length <= MaxYaraBytes && head != null)
                AddYaraDetections(filePath, sha, info.Length, head, result);

            return result;
        }
        catch (OperationCanceledException) { throw; }
        catch
        {
            // Unreadable/locked files are not treated as threats; errors must not abort a scan.
            return new ScanResult { FilePath = filePath };
        }
    }

    private bool IsExcluded(string filePath)
    {
        var ext = Path.GetExtension(filePath);
        foreach (var excludedExt in _settings.ExcludedExtensions)
        {
            if (!string.IsNullOrWhiteSpace(excludedExt) &&
                ext.Equals(excludedExt.Trim(), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        var full = Path.GetFullPath(filePath);
        foreach (var dir in _settings.ExcludedPaths)
        {
            if (string.IsNullOrWhiteSpace(dir)) continue;
            var normalized = dir.Trim().TrimEnd('\\', '/');
            if (full.Equals(normalized, StringComparison.OrdinalIgnoreCase) ||
                full.StartsWith(normalized + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private void AddHeuristics(string filePath, string sha, long size, ScanResult result)
    {
        var name = Path.GetFileName(filePath);
        var ext = Path.GetExtension(name);

        if (!string.IsNullOrEmpty(ext) && SuspiciousExtensions.Contains(ext))
        {
            result.Detections.Add(new Detection
            {
                FilePath = filePath, Sha256 = sha, Size = size,
                RuleName = "SuspiciousExtension",
                Type = ThreatType.SuspiciousExtension,
                Severity = ThreatSeverity.Low,
                Description = $"Potentially dangerous file type ({ext}) capable of executing code."
            });
        }

        var lower = name.ToLowerInvariant();
        int lastDot = lower.LastIndexOf('.');
        if (lastDot > 0)
        {
            string inner = lower[..lastDot];
            int innerDot = inner.LastIndexOf('.');
            if (innerDot >= 0)
            {
                string innerExt = inner[innerDot..];
                if (BenignOuter.Contains(innerExt) && SuspiciousExtensions.Contains(ext))
                {
                    result.Detections.Add(new Detection
                    {
                        FilePath = filePath, Sha256 = sha, Size = size,
                        RuleName = "DoubleExtension",
                        Type = ThreatType.DoubleExtension,
                        Severity = ThreatSeverity.High,
                        Description = $"File disguised with a double extension ({innerExt}{ext})."
                    });
                }
            }
        }
    }

    private void AddEntropyHeuristic(string filePath, string sha, long size, byte[]? head, ScanResult result)
    {
        if (size < 8 * 1024) return;
        double threshold = Math.Clamp(_settings.EntropyThreshold, 0, 1000) / 100.0;

        double entropy;
        if (head != null)
        {
            entropy = PeAnalyzer.Entropy(head, 0, Math.Min(head.Length, 512 * 1024));
        }
        else
        {
            var buf = ReadHead(filePath, 512 * 1024);
            if (buf == null) return;
            entropy = PeAnalyzer.Entropy(buf, 0, buf.Length);
        }

        if (entropy >= threshold)
        {
            result.Detections.Add(new Detection
            {
                FilePath = filePath, Sha256 = sha, Size = size,
                RuleName = "HighEntropy",
                Type = ThreatType.HighEntropy,
                Severity = ThreatSeverity.Medium,
                Description = $"Executable has unusually high entropy ({entropy:F2}), suggests packing or encryption."
            });
        }
    }

    private void AddPeImportHeuristic(string filePath, string sha, long size, byte[]? head, ScanResult result)
    {
        if (head == null) return;

        var imports = PeImports.Extract(head);
        var hits = imports.Where(SuspiciousApis.Contains).ToList();
        if (hits.Count >= 2)
        {
            result.Detections.Add(new Detection
            {
                FilePath = filePath, Sha256 = sha, Size = size,
                RuleName = "SuspiciousImports",
                Type = ThreatType.SuspiciousImports,
                Severity = hits.Count >= 4 ? ThreatSeverity.High : ThreatSeverity.Medium,
                Description = $"Imports {hits.Count} suspicious API(s): {string.Join(", ", hits.Take(6))}."
            });
        }

        // Structural PE analysis -> anomaly score.
        var pe = PeAnalyzer.Analyze(head);
        if (pe.IsValid)
        {
            var reasons = PeAnalyzer.ScoreAnomalies(pe);
            int threshold = Math.Max(1, _settings.PeAnomalyThreshold);
            if (reasons.Count >= threshold)
            {
                result.Detections.Add(new Detection
                {
                    FilePath = filePath, Sha256 = sha, Size = size,
                    RuleName = "PeAnomaly",
                    Type = ThreatType.PeAnomaly,
                    Severity = reasons.Count >= threshold + 2 ? ThreatSeverity.High : ThreatSeverity.Medium,
                    Description = $"PE structure anomaly score {reasons.Count}/{threshold}: {string.Join("; ", reasons.Take(4))}."
                });
            }
        }
    }

    private void AddYaraDetections(string filePath, string sha, long size, byte[]? head, ScanResult result)
    {
        byte[]? data = head;
        if (data == null || data.Length == 0)
        {
            data = ReadHead(filePath, MaxYaraBytes);
            if (data == null || data.Length == 0) return;
        }

        var yara = _yara;
        if (yara == null) return;

        foreach (var rule in yara.Rules)
        {
            try
            {
                if (rule.Matches(data))
                {
                    Enum.TryParse<ThreatSeverity>(rule.Severity, true, out var sev);
                    result.Detections.Add(new Detection
                    {
                        FilePath = filePath, Sha256 = sha, Size = size,
                        RuleName = rule.Name,
                        Type = ThreatType.YaraRule,
                        Severity = sev,
                        Description = string.IsNullOrEmpty(rule.Description) ? $"YARA rule '{rule.Name}' matched." : rule.Description
                    });
                }
            }
            catch { /* a misbehaving rule must never break the scan */ }
        }
    }

    private static byte[]? ReadHead(string path, int maxBytes)
    {
        try
        {
            using var fs = OpenShared(path);
            if (fs == null) return null;
            int len = (int)Math.Min(maxBytes, fs.Length);
            if (len <= 0) return Array.Empty<byte>();
            var buf = new byte[len];
            int read = 0;
            while (read < len)
            {
                int n = fs.Read(buf, read, len - read);
                if (n <= 0) break;
                read += n;
            }
            if (read == len) return buf;
            var trimmed = new byte[read];
            Array.Copy(buf, trimmed, read);
            return trimmed;
        }
        catch { return null; }
    }

    private static FileStream? OpenShared(string path)
    {
        try
        {
            return new FileStream(path, FileMode.Open, FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
        }
        catch
        {
            return null;
        }
    }

    private static string Sha256Hex(Stream stream)
    {
        using var sha = SHA256.Create();
        var hash = sha.ComputeHash(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    public void Dispose() { }
}
