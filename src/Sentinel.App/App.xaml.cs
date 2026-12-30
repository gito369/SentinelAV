using System.IO;
using System.Windows;
using Sentinel.Core.Engine;

namespace Sentinel.App;

public partial class App : Application
{
    private static string _appData = "";

    public static SignatureDatabase Signatures { get; private set; } = null!;
    public static BinarySignatureDatabase BinarySignatures { get; private set; } = null!;
    public static YaraRuleSet YaraRules { get; private set; } = null!;
    public static AppSettings Settings { get; private set; } = null!;
    public static EngineScanner Scanner { get; private set; } = null!;
    public static ScanService ScanService { get; private set; } = null!;
    public static QuarantineManager Quarantine { get; private set; } = null!;
    public static RealtimeMonitor Monitor { get; private set; } = null!;
    public static ScanHistory History { get; private set; } = null!;

    public static string AppDataDirectory => _appData;
    public static string SettingsPath => Path.Combine(_appData, "settings.json");

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _appData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelAV");
        Directory.CreateDirectory(_appData);

        // Settings first: the engine reads thresholds and exclusions from them.
        Settings = AppSettings.Load(SettingsPath);

        // 1. Hash signatures (SHA-256 | Rule | Severity | Description).
        var sigPath = Path.Combine(AppContext.BaseDirectory, "signatures", "Signatures.db");
        if (!File.Exists(sigPath))
        {
            // Fall back to the user profile copy that can be edited without admin rights.
            var userSig = Path.Combine(_appData, "Signatures.db");
            if (!File.Exists(userSig)) File.WriteAllText(userSig, "# SHA256 | RuleName | Severity | Description\n");
            sigPath = userSig;
        }
        Signatures = new SignatureDatabase(sigPath);

        // 2. Binary (hex + wildcard) signatures shipped next to the app, overridable per user.
        BinarySignatures = new BinarySignatureDatabase();
        var userBin = Path.Combine(_appData, "BinarySignatures.db");
        if (!BinarySignatures.TryLoad(userBin))
            BinarySignatures.TryLoad(Path.Combine(AppContext.BaseDirectory, "signatures", "BinarySignatures.db"));

        // 3. YARA-style rules (Default.yar ships with the app; *.yar in app data are merged in).
        YaraRules = new YaraRuleSet();
        var appRules = Path.Combine(AppContext.BaseDirectory, "signatures", "yara");
        if (Directory.Exists(appRules)) YaraRules.LoadDirectory(appRules);
        MergeUserRules(YaraRules, Path.Combine(_appData, "yara"));

        Scanner = new EngineScanner(Signatures, BinarySignatures, YaraRules, Settings);
        ScanService = new ScanService(Scanner);
        Quarantine = new QuarantineManager(Path.Combine(_appData, "Quarantine"));
        Monitor = new RealtimeMonitor(Scanner);
        Monitor.QuarantineAction = det => Quarantine.TryQuarantine(det);
        History = new ScanHistory(Path.Combine(_appData, "scan-history.json"));
    }

    /// <summary>
    /// Adds user-supplied *.yar files from app data on top of the shipped rule set
    /// (a same-named rule from the shipped set wins, matching LoadDirectory semantics).
    /// </summary>
    private static void MergeUserRules(YaraRuleSet target, string dir)
    {
        if (!Directory.Exists(dir)) return;
        var files = Directory.EnumerateFiles(dir, "*.yar")
            .Concat(Directory.EnumerateFiles(dir, "*.yara"))
            .OrderBy(f => f, StringComparer.OrdinalIgnoreCase);
        foreach (var file in files)
        {
            try
            {
                foreach (var rule in target.Parse(File.ReadAllText(file), Path.GetFileName(file)))
                {
                    // A same-named rule from the shipped set wins over a user copy.
                    if (target.Rules.Any(r => r.Name.Equals(rule.Name, StringComparison.OrdinalIgnoreCase)))
                    {
                        target.Errors.Add($"{Path.GetFileName(file)}: duplicate rule '{rule.Name}' skipped");
                        continue;
                    }
                    target.Rules.Add(rule);
                }
            }
            catch (Exception ex)
            {
                target.Errors.Add($"{Path.GetFileName(file)}: {ex.Message}");
            }
        }
    }

    /// <summary>
    /// Reloads the content rule sets (binary signatures + YARA rules) from disk and
    /// swaps them into the live scanner. Returns a short status line for the UI.
    /// </summary>
    public static string ReloadContentRules()
    {
        BinarySignatures.Reload();
        YaraRules.LoadDirectory(Path.Combine(AppContext.BaseDirectory, "signatures", "yara"));
        MergeUserRules(YaraRules, Path.Combine(_appData, "yara"));
        Scanner.UpdateContentRules(BinarySignatures, YaraRules);
        return $"{BinarySignatures.Count} binary signature(s), {YaraRules.Count} YARA rule(s) loaded"
               + (YaraRules.Errors.Count > 0 ? $", {YaraRules.Errors.Count} rule error(s)" : "");
    }

    /// <summary>Applies an edited settings object to the live scanner and persists it.</summary>
    public static void ApplySettings()
    {
        Settings.Save(SettingsPath);
        // The scanner holds the settings by reference, so edits are live immediately.
        AutostartManager.Set(Settings.StartWithWindows);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        Monitor.Dispose();
        base.OnExit(e);
    }
}
