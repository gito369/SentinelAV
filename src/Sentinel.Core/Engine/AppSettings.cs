using System.Text.Json;

namespace Sentinel.Core.Engine;

/// <summary>User-configurable settings persisted as JSON in the app data folder.</summary>
public sealed class AppSettings
{
    public bool RealTimeEnabled { get; set; } = true;
    public bool AutoQuarantineRealtime { get; set; } = true;
    public bool StartWithWindows { get; set; } = false;
    public bool MinimizeToTray { get; set; } = true;
    public List<string> ExcludedPaths { get; set; } = new();
    public List<string> ExcludedExtensions { get; set; } = new();
    public int EntropyThreshold { get; set; } = 735; // 0-1000 scale, i.e. 7.35
    public int PeAnomalyThreshold { get; set; } = 3;
    public bool EnableYaraRules { get; set; } = true;
    public bool EnableBinarySignatures { get; set; } = true;

    // Signature updates (signed manifest pulled from UpdateSourceUrl).
    public bool SignatureUpdatesEnabled { get; set; } = true;
    public bool SignatureCheckOnStartup { get; set; } = true;
    public string UpdateSourceUrl { get; set; } = DefaultUpdateSourceUrl;
    public string LastSignatureCheckUtc { get; set; } = "";
    // One-time migration marker: 1.0.0 read content rules from the folder next to the exe,
    // the user layer in %LOCALAPPDATA% takes precedence from 1.1.0 onward.
    public bool SignatureMigrationDoneV2 { get; set; } = false;

    public const string DefaultUpdateSourceUrl = "https://raw.githubusercontent.com/gito369/SentinelAV/signatures/";

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };

    public static AppSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path), JsonOptions) ?? new AppSettings();
        }
        catch { /* corrupt file -> defaults */ }
        return new AppSettings();
    }

    public void Save(string path)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOptions));
        }
        catch { /* best effort */ }
    }
}
