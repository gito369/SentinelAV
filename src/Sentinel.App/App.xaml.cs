using System.IO;
using System.Windows;
using Sentinel.Core.Engine;

namespace Sentinel.App;

public partial class App : Application
{
    private static string _appData = "";
    private static string _shippedSigDir = "";

    public static SignatureDatabase Signatures { get; private set; } = null!;
    public static BinarySignatureDatabase BinarySignatures { get; private set; } = null!;
    public static YaraRuleSet YaraRules { get; private set; } = null!;
    public static AppSettings Settings { get; private set; } = null!;
    public static EngineScanner Scanner { get; private set; } = null!;
    public static ScanService ScanService { get; private set; } = null!;
    public static QuarantineManager Quarantine { get; private set; } = null!;
    public static RealtimeMonitor Monitor { get; private set; } = null!;
    public static ScanHistory History { get; private set; } = null!;
    public static SignatureUpdater Updater { get; private set; } = null!;

    public static string AppDataDirectory => _appData;
    public static string SettingsPath => Path.Combine(_appData, "settings.json");
    public static string ShippedSignatureDirectory => _shippedSigDir;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        _appData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "SentinelAV");
        Directory.CreateDirectory(_appData);
        _shippedSigDir = Path.Combine(AppContext.BaseDirectory, "signatures");

        // Settings first: the engine reads thresholds and exclusions from them.
        Settings = AppSettings.Load(SettingsPath);

        // 1. Signature updates: user-layer copies in %LOCALAPPDATA%\SentinelAV take precedence
        //    over the files shipped next to the executable. Installing 1.1.0 over 1.0.0 keeps
        //    the user's earlier rules by migrating them into the user layer once.
        if (!Settings.SignatureMigrationDoneV2)
        {
            SignatureMigration.MigrateFrom(_appData, _shippedSigDir);
            Settings.SignatureMigrationDoneV2 = true;
            Settings.Save(SettingsPath);
        }
        Updater = new SignatureUpdater(_appData, _shippedSigDir, SignatureUpdaterConfig.TrustedPublicKeyHex);
        Updater.LoadState();

        // 2. Hash signatures (SHA-256 | Rule | Severity | Description).
        var userSig = Path.Combine(_appData, "Signatures.db");
        var sigPath = File.Exists(userSig) ? userSig : Path.Combine(_shippedSigDir, "Signatures.db");
        if (!File.Exists(sigPath)) File.WriteAllText(sigPath, "# SHA256 | RuleName | Severity | Description\n");
        Signatures = new SignatureDatabase(sigPath);

        // 3. Binary (hex + wildcard) signatures, same precedence.
        BinarySignatures = LoadEffectiveBinarySignatures();

        // 4. YARA-style rules: the user-layer copies replace the shipped Default.yar when
        //    present; without an update the shipped rules are used.
        YaraRules = LoadEffectiveYaraRules();

        Scanner = new EngineScanner(Signatures, BinarySignatures, YaraRules, Settings);
        ScanService = new ScanService(Scanner);
        Quarantine = new QuarantineManager(Path.Combine(_appData, "Quarantine"));
        Monitor = new RealtimeMonitor(Scanner);
        Monitor.QuarantineAction = det => Quarantine.TryQuarantine(det);
        History = new ScanHistory(Path.Combine(_appData, "scan-history.json"));
    }

    // ---- Effective rule sets (user layer wins when present) ----

    private static string YaraDirectory => Path.Combine(_appData, "yara");

    private static bool UserYaraPresent()
    {
        var dir = YaraDirectory;
        return Directory.Exists(dir)
               && Directory.EnumerateFiles(dir).Any(f =>
                   f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yara", StringComparison.OrdinalIgnoreCase));
    }

    /// <summary>
    /// Reloads every rule set from disk using the same precedence as startup: a user-layer
    /// file replaces the shipped one; with no user-layer file the shipped rule set is used.
    /// Returns a short status line for the UI.
    /// </summary>
    public static string ReloadSignatures()
    {
        var userSig = Path.Combine(_appData, "Signatures.db");
        Signatures.Load(File.Exists(userSig) ? userSig : Path.Combine(_shippedSigDir, "Signatures.db"));
        BinarySignatures.Load(GetEffectiveBinarySignaturePath());
        YaraRules.LoadDirectory(GetEffectiveYaraDirectory());
        Scanner.UpdateContentRules(BinarySignatures, YaraRules);
        return DescribeEffectiveRules();
    }

    private static string GetEffectiveBinarySignaturePath()
    {
        var user = Path.Combine(_appData, "BinarySignatures.db");
        return File.Exists(user) ? user : Path.Combine(_shippedSigDir, "BinarySignatures.db");
    }

    private static string GetEffectiveYaraDirectory()
        => UserYaraPresent() ? YaraDirectory : Path.Combine(_shippedSigDir, "yara");

    private static BinarySignatureDatabase LoadEffectiveBinarySignatures()
    {
        var db = new BinarySignatureDatabase();
        db.TryLoad(GetEffectiveBinarySignaturePath());
        return db;
    }

    private static YaraRuleSet LoadEffectiveYaraRules()
    {
        var set = new YaraRuleSet();
        set.LoadDirectory(GetEffectiveYaraDirectory());
        return set;
    }

    private static string DescribeEffectiveRules()
        => $"{Signatures.Count} hash, {BinarySignatures.Count} byte-pattern, {YaraRules.Count} YARA rule(s)"
           + (YaraRules.Errors.Count > 0 ? $", {YaraRules.Errors.Count} rule error(s)" : "")
           + (YaraRules.RulesDirectory.Length > 0 && YaraRules.RulesDirectory.StartsWith(_appData, StringComparison.OrdinalIgnoreCase)
               ? " (user layer)" : " (shipped)");

    /// <summary>
    /// Applies a successfully staged signature update: reloads the live rule sets from the
    /// user layer and returns a status line. The user layer now holds the signed files.
    /// </summary>
    public static string ApplyUpdateResult(UpdateApplyResult result)
    {
        if (!result.Success) return result.Error ?? "Update failed.";
        ReloadSignatures();
        return result.Message + " " + DescribeEffectiveRules();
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
