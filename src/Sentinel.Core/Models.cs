namespace Sentinel.Core.Models;

public enum ThreatSeverity
{
    Low,
    Medium,
    High
}

public enum ThreatType
{
    SignatureHash,
    SuspiciousExtension,
    DoubleExtension,
    HighEntropy,
    SuspiciousImports,
    MacroDocument,
    BinarySignature,
    YaraRule,
    PeAnomaly
}

public sealed class Detection
{
    public string FilePath { get; init; } = "";
    public string FileName => Path.GetFileName(FilePath);
    public string RuleName { get; init; } = "";
    public ThreatType Type { get; init; }
    public ThreatSeverity Severity { get; init; }
    public string Description { get; init; } = "";
    public string Sha256 { get; init; } = "";
    public long Size { get; init; }
    public DateTime DetectedAt { get; init; } = DateTime.Now;

    public override string ToString() => $"[{Severity}] {RuleName} - {FileName}";
}

public sealed class QuarantinedItem
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string OriginalPath { get; init; } = "";
    public string QuarantinePath { get; init; } = "";
    public string RuleName { get; init; } = "";
    public string Sha256 { get; init; } = "";
    public long Size { get; init; }
    public DateTime QuarantinedAt { get; init; } = DateTime.Now;
}

public sealed class ScanRecord
{
    public string Id { get; init; } = Guid.NewGuid().ToString("N");
    public string Kind { get; init; } = "Quick";
    public string Target { get; init; } = "";
    public int FilesScanned { get; init; }
    public int ThreatsFound { get; init; }
    public double ElapsedSeconds { get; init; }
    public bool Cancelled { get; init; }
    public DateTime StartedAt { get; init; } = DateTime.Now;
    public DateTime FinishedAt { get; init; } = DateTime.Now;
}

public sealed class AuditItem
{
    public string Name { get; init; } = "";
    public string Location { get; init; } = "";
    public string Source { get; init; } = "";
    public string Command { get; init; } = "";
    public string Severity { get; init; } = "Info";
    public bool Suspicious { get; init; }
    public string Reason { get; init; } = "";
}
