using System.IO;
using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using Microsoft.Win32;
using Sentinel.Core.Engine;
using Sentinel.Core.Models;

namespace Sentinel.App;

public partial class MainWindow : Window
{
    // Rows bound to the scan results list.
    private sealed class ResultRow
    {
        public ScanResult Result { get; init; } = null!;
        public bool Quarantined { get; set; }
        public string Severity => Result.Detections.Max(d => d.Severity).ToString();
        public string Rule => string.Join(", ", Result.Detections.Select(d => d.RuleName).Distinct());
        public string File => Result.FilePath;
        public string Description => (Quarantined ? "[Quarantined] " : "") + Result.Detections[0].Description;
    }

    private sealed class QuarantineRow
    {
        public QuarantinedItem Item { get; init; } = null!;
        public string When => Item.QuarantinedAt.ToString("g");
        public string Rule => Item.RuleName;
        public string Path => Item.OriginalPath;
        public string Size => FormatSize(Item.Size);
    }

    private sealed class DetectionRow
    {
        public string Time { get; init; } = "";
        public string File { get; init; } = "";
        public string Rule { get; init; } = "";
        public string Severity { get; init; } = "";
    }

    private sealed class SignatureRow
    {
        public string Rule { get; init; } = "";
        public string Severity { get; init; } = "";
        public string Hash { get; init; } = "";
        public string Description { get; init; } = "";
    }

    private sealed class BinarySignatureRow
    {
        public string Rule { get; init; } = "";
        public string Severity { get; init; } = "";
        public string Offset { get; init; } = "";
        public string Pattern { get; init; } = "";
        public string Description { get; init; } = "";
    }

    private sealed class YaraRow
    {
        public string Rule { get; init; } = "";
        public string Severity { get; init; } = "";
        public string Patterns { get; init; } = "";
        public string Condition { get; init; } = "";
        public string Description { get; init; } = "";
    }

    private sealed class AuditRow
    {
        public string Severity { get; init; } = "";
        public string Name { get; init; } = "";
        public string Source { get; init; } = "";
        public string Location { get; init; } = "";
        public string Command { get; init; } = "";
        public string Reason { get; init; } = "";
    }

    private sealed class HistoryRow
    {
        public string When { get; init; } = "";
        public string Kind { get; init; } = "";
        public string Target { get; init; } = "";
        public string Files { get; init; } = "";
        public string Threats { get; init; } = "";
        public string Elapsed { get; init; } = "";
        public string Outcome { get; init; } = "";
    }

    private readonly ObservableCollection<ResultRow> _scanRows = new();
    private readonly ObservableCollection<QuarantineRow> _quarantineRows = new();
    private readonly ObservableCollection<DetectionRow> _recentRows = new();
    private readonly ObservableCollection<SignatureRow> _signatureRows = new();
    private readonly ObservableCollection<BinarySignatureRow> _binaryRows = new();
    private readonly ObservableCollection<YaraRow> _yaraRows = new();
    private readonly ObservableCollection<AuditRow> _auditRows = new();
    private readonly ObservableCollection<HistoryRow> _historyRows = new();

    private CancellationTokenSource? _scanCts;
    private bool _scanning;

    // Update-check state: one check at a time; the banner shows the latest outcome.
    private bool _updateChecking;
    private bool _updateReady;
    private UpdateManifest? _pendingManifest;
    private bool _startupCheckDone;

    public MainWindow()
    {
        InitializeComponent();

        ScanResultsList.ItemsSource = _scanRows;
        QuarantineList.ItemsSource = _quarantineRows;
        DashRecentList.ItemsSource = _recentRows;
        SigList.ItemsSource = _signatureRows;
        BinarySigList.ItemsSource = _binaryRows;
        YaraList.ItemsSource = _yaraRows;
        AuditList.ItemsSource = _auditRows;
        HistoryList.ItemsSource = _historyRows;

        App.Monitor.Detection += OnRealtimeDetection;
        App.Monitor.Quarantined += OnRealtimeQuarantined;
        App.Monitor.Error += msg => Dispatcher.BeginInvoke(() => ScanStatusText.Text = msg);

        Loaded += (_, _) =>
        {
            if (App.Settings.RealTimeEnabled)
                App.Monitor.Start();
            RefreshSignatures();
            RefreshQuarantine();
            RefreshProtectionStatus();
            LoadSettingsToUi();
            RefreshHistory();
            RefreshPersistenceAudit(); // one audit at startup; the dashboard banner shows flagged entries
            RefreshUpdateBanner();
            if (App.Settings.SignatureUpdatesEnabled && App.Settings.SignatureCheckOnStartup && !_startupCheckDone)
            {
                _startupCheckDone = true;
                _ = CheckForSignatureUpdatesAsync(silent: true);
            }
        };
        Closed += (_, _) => _scanCts?.Cancel();
    }

    // ---------- Navigation ----------

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (!IsLoaded) return;
        PageDashboard.Visibility = NavDashboard.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PageScan.Visibility = NavScan.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PageProtection.Visibility = NavProtection.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PageQuarantine.Visibility = NavQuarantine.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PageSignatures.Visibility = NavSignatures.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PageHistory.Visibility = NavHistory.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        PageSettings.Visibility = NavSettings.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;

        if (NavProtection.IsChecked == true) RefreshPersistenceAudit();
        if (NavQuarantine.IsChecked == true) RefreshQuarantine();
        if (NavSignatures.IsChecked == true) RefreshSignatures();
        if (NavHistory.IsChecked == true) RefreshHistory();
        if (NavSettings.IsChecked == true) LoadSettingsToUi();
    }

    // ---------- Dashboard ----------

    private void RefreshProtectionStatus()
    {
        bool on = App.Monitor.IsRunning;
        HeroTitle.Text = on ? "Protection is on" : "Protection is off";
        HeroSubtitle.Text = on
            ? "Real-time protection is monitoring Desktop, Documents, Downloads and Temp."
            : "Real-time protection is paused. New files will not be scanned automatically.";
        BtnToggleRealtime.Content = on ? "Turn off" : "Turn on";
        int totalRules = App.Signatures.Count + App.BinarySignatures.Count + App.YaraRules.Count;
        DashSigText.Text = $"{totalRules} rule{(totalRules == 1 ? "" : "s")} loaded "
                         + $"({App.Signatures.Count} hash, {App.BinarySignatures.Count} byte-pattern, {App.YaraRules.Count} YARA)";
        SidebarSigCount.Text = $"{totalRules} signatures";
    }

    private void BtnToggleRealtime_Click(object sender, RoutedEventArgs e)
    {
        if (App.Monitor.IsRunning) App.Monitor.Stop();
        else App.Monitor.Start();
        // Persist the user's choice so it survives a restart.
        App.Settings.RealTimeEnabled = App.Monitor.IsRunning;
        App.Settings.Save(App.SettingsPath);
        RefreshProtectionStatus();
    }

    private void BtnManageSigs_Click(object sender, RoutedEventArgs e) => NavSignatures.IsChecked = true;

    // ---------- Realtime ----------

    private void OnRealtimeDetection(ScanResult result)
    {
        Dispatcher.BeginInvoke(() =>
        {
            var det = result.Detections.OrderByDescending(d => d.Severity).First();
            _recentRows.Insert(0, new DetectionRow
            {
                Time = DateTime.Now.ToString("HH:mm:ss"),
                File = result.FilePath,
                Rule = det.RuleName,
                Severity = det.Severity.ToString()
            });
            while (_recentRows.Count > 50) _recentRows.RemoveAt(_recentRows.Count - 1);

            if (!App.Settings.AutoQuarantineRealtime)
            {
                ScanStatusText.Text = $"Real-time: {det.RuleName} detected in {result.FileName}. Auto-quarantine is off - left in place.";
            }
            else if (File.Exists(result.FilePath))
            {
                // File was locked or could not be moved: tell the user and refresh the vault view.
                ScanStatusText.Text = $"Real-time: {det.RuleName} detected in {result.FileName}. Auto-quarantine failed - the file is still on disk.";
                RefreshQuarantine();
            }
            else
            {
                ScanStatusText.Text = $"Real-time: {det.RuleName} detected in {result.FileName} and moved to Quarantine.";
            }
        });
    }

    private void OnRealtimeQuarantined(ScanResult result, QuarantinedItem item)
    {
        Dispatcher.BeginInvoke(() =>
        {
            RefreshQuarantine();
            RefreshProtectionStatus();
        });
    }

    // ---------- Scanning ----------

    private void BtnQuickScan_Click(object sender, RoutedEventArgs e) => StartScan(ScanTarget.Quick);
    private void BtnFullScan_Click(object sender, RoutedEventArgs e) => StartScan(ScanTarget.Full);

    private void BtnScanCustom_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "Choose a folder to scan" };
        if (dialog.ShowDialog() == true)
            StartScan(ScanTarget.Custom, dialog.FolderName);
    }

    private void BtnScanCancel_Click(object sender, RoutedEventArgs e)
    {
        _scanCts?.Cancel();
        ScanStatusText.Text = "Stopping...";
    }

    private async void StartScan(ScanTarget target, string? customPath = null)
    {
        if (_scanning)
        {
            MessageBox.Show(this, "A scan is already running.", "Sentinel AV", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        NavScan.IsChecked = true;
        _scanning = true;
        _scanCts = new CancellationTokenSource();
        _scanRows.Clear();
        UpdateQuarantineButtonState();
        ScanProgressBar.Value = 0;
        ScanSummaryText.Text = "Scanning...";
        ScanCountText.Text = "";
        BtnScanCancel.IsEnabled = true;
        SetScanButtons(false);

        var progress = new Progress<ScanProgress>(p =>
        {
            if (p.IsCompleted)
            {
                ScanProgressBar.Value = 1;
                ScanStatusText.Text = p.ThreatsFound > 0
                    ? $"Scan complete. {p.ThreatsFound} detection{(p.ThreatsFound == 1 ? "" : "s")} found."
                    : "Scan complete. No threats found.";
                ScanCountText.Text = $"{p.Scanned:N0} files scanned";
                ScanSummaryText.Text = $"{p.ThreatsFound} detection{(p.ThreatsFound == 1 ? "" : "s")}";
                return;
            }
            if (p.Total > 0) ScanProgressBar.Value = (double)p.Scanned / p.Total;
            ScanStatusText.Text = $"Scanning {p.CurrentFile}";
            ScanCountText.Text = $"{p.Scanned:N0} / {p.Total:N0}  ({p.ThreatsFound} threats)";
            ScanSummaryText.Text = $"{p.ThreatsFound} detection{(p.ThreatsFound == 1 ? "" : "s")} so far";
        });

        var resultProgress = new Progress<ScanResult>(r =>
        {
            _scanRows.Add(new ResultRow { Result = r });
            UpdateQuarantineButtonState();
            var det = r.Detections.OrderByDescending(d => d.Severity).First();
            _recentRows.Insert(0, new DetectionRow
            {
                Time = DateTime.Now.ToString("HH:mm:ss"),
                File = r.FilePath,
                Rule = det.RuleName,
                Severity = det.Severity.ToString()
            });
        });

        try
        {
            var outcome = await App.ScanService.ScanAndCaptureAsync(target, progress, resultProgress, _scanCts.Token, customPath);
            if (outcome.Record != null)
            {
                App.History.Add(outcome.Record);
                RefreshHistory();
            }
            if (outcome.Cancelled)
            {
                ScanStatusText.Text = "Scan cancelled.";
                ScanSummaryText.Text = $"{_scanRows.Count} detection(s) before cancel";
            }
        }
        catch (OperationCanceledException)
        {
            ScanStatusText.Text = "Scan cancelled.";
            ScanSummaryText.Text = $"{_scanRows.Count} detection(s) before cancel";
        }
        catch (Exception ex)
        {
            ScanStatusText.Text = "Scan error: " + ex.Message;
        }
        finally
        {
            _scanning = false;
            BtnScanCancel.IsEnabled = false;
            SetScanButtons(true);
            _scanCts?.Dispose();
            _scanCts = null;
        }
    }

    private void SetScanButtons(bool enabled)
    {
        BtnScanQuick.IsEnabled = enabled;
        BtnScanFull.IsEnabled = enabled;
        BtnScanCustom.IsEnabled = enabled;
    }

    private void ScanResultsList_SelectionChanged(object sender, SelectionChangedEventArgs e) => UpdateQuarantineButtonState();

    private void AddQuarantineRow(QuarantinedItem q) =>
        _quarantineRows.Insert(0, new QuarantineRow { Item = q });

    private void UpdateQuarantineButtonState() =>
        BtnQuarantineSelected.IsEnabled = ScanResultsList.SelectedItems.Cast<ResultRow>().Any(r => !r.Quarantined);

    /// <summary>
    /// Quarantines every selected detection row, one click for the whole selection.
    /// Files already in quarantine are skipped so the button is idempotent.
    /// </summary>
    private void BtnQuarantineSelected_Click(object sender, RoutedEventArgs e)
    {
        var rows = ScanResultsList.SelectedItems.Cast<ResultRow>().Where(r => !r.Quarantined).ToList();
        if (rows.Count == 0)
        {
            ScanStatusText.Text = "Select one or more detections first.";
            return;
        }

        int ok = 0, failed = 0;
        foreach (var row in rows)
        {
            var det = row.Result.Detections.OrderByDescending(d => d.Severity).First();
            var picked = App.Quarantine.TryQuarantine(det, attempts: 1);
            if (picked != null)
            {
                ok++;
                row.Quarantined = true;
                AddQuarantineRow(picked);
            }
            else
            {
                failed++;
            }
        }

        ScanResultsList.Items.Refresh();
        QuarantineSummary.Text = $"{_quarantineRows.Count} file{(_quarantineRows.Count == 1 ? "" : "s")} in quarantine.";
        ScanStatusText.Text = failed == 0
            ? $"Quarantined {ok} file{(ok == 1 ? "" : "s")}."
            : $"Quarantined {ok} file{(ok == 1 ? "" : "s")}, {failed} could not be moved (in use or access denied).";
        UpdateQuarantineButtonState();
    }

    // ---------- Quarantine ----------

    private void RefreshQuarantine()
    {
        _quarantineRows.Clear();
        foreach (var item in App.Quarantine.Items.OrderByDescending(i => i.QuarantinedAt))
            _quarantineRows.Add(new QuarantineRow { Item = item });
        QuarantineSummary.Text = $"{_quarantineRows.Count} file{(_quarantineRows.Count == 1 ? "" : "s")} in quarantine.";
    }

    private void BtnQuarantineRestore_Click(object sender, RoutedEventArgs e)
    {
        var selected = QuarantineList.SelectedItems.Cast<QuarantineRow>().ToList();
        if (selected.Count == 0) { QuarantineSummary.Text = "Select an item first."; return; }

        int restored = 0;
        foreach (var row in selected)
        {
            if (App.Quarantine.Restore(row.Item.Id))
            {
                restored++;
                _recentRows.Insert(0, new DetectionRow
                {
                    Time = DateTime.Now.ToString("HH:mm:ss"),
                    File = row.Item.OriginalPath,
                    Rule = "Restored from quarantine",
                    Severity = "-"
                });
            }
        }
        RefreshQuarantine();
        QuarantineSummary.Text = $"Restored {restored} file{(restored == 1 ? "" : "s")}.";
    }

    private void BtnQuarantineDelete_Click(object sender, RoutedEventArgs e)
    {
        var selected = QuarantineList.SelectedItems.Cast<QuarantineRow>().ToList();
        if (selected.Count == 0) { QuarantineSummary.Text = "Select an item first."; return; }

        var confirm = MessageBox.Show(this,
            $"Permanently delete {selected.Count} quarantined file(s)? This cannot be undone.",
            "Sentinel AV", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        foreach (var row in selected) App.Quarantine.Delete(row.Item.Id);
        RefreshQuarantine();
        QuarantineSummary.Text = $"Deleted {selected.Count} item{(selected.Count == 1 ? "" : "s")}.";
    }

    // ---------- Signatures ----------

    private void RefreshSignatures()
    {
        _signatureRows.Clear();
        foreach (var e in App.Signatures.Entries.OrderBy(e => e.RuleName))
            _signatureRows.Add(new SignatureRow
            {
                Rule = e.RuleName, Severity = e.Severity.ToString(), Hash = e.Sha256, Description = e.Description
            });

        _binaryRows.Clear();
        foreach (var b in App.BinarySignatures.Signatures.OrderBy(b => b.Name))
            _binaryRows.Add(new BinarySignatureRow
            {
                Rule = b.Name,
                Severity = b.Severity.ToString(),
                Offset = b.Offset > 0 ? b.Offset.ToString("N0") : "anywhere",
                Pattern = FormatPattern(b.Bytes, b.Mask),
                Description = b.Description
            });

        _yaraRows.Clear();
        foreach (var y in App.YaraRules.Rules.OrderBy(y => y.Name))
            _yaraRows.Add(new YaraRow
            {
                Rule = y.Name,
                Severity = y.Severity,
                Patterns = y.Patterns.Count.ToString(),
                Condition = DescribeCondition(y),
                Description = y.Description
            });

        string errs = App.YaraRules.Errors.Count > 0
            ? $"  ({App.YaraRules.Errors.Count} YARA parse error(s))"
            : "";
        SigCountText.Text = $"{App.Signatures.Count} hash signature(s), {App.BinarySignatures.Count} byte-pattern signature(s), "
                          + $"{App.YaraRules.Count} YARA rule(s){errs}";
        RefreshProtectionStatus();
    }

    private static string FormatPattern(byte[] bytes, bool[] mask)
    {
        var parts = new string[bytes.Length];
        for (int i = 0; i < bytes.Length; i++)
            parts[i] = mask[i] ? bytes[i].ToString("X2") : "??";
        return string.Join(' ', parts);
    }

    private static string DescribeCondition(YaraRule rule) => rule.Condition switch
    {
        YaraCondition.All => "all of them",
        YaraCondition.Count => $"{rule.RequiredCount} of them",
        YaraCondition.SingleId => rule.RequiredId.ToLowerInvariant(),
        _ => "any of them"
    };

    private void BtnReloadSigs_Click(object sender, RoutedEventArgs e)
    {
        int before = App.Signatures.Count;
        string summary = App.ReloadSignatures();
        RefreshSignatures();
        SigStatusText.Text = $"Reloaded: {App.Signatures.Count} hash signature(s) ({App.Signatures.Count - before:+0;-0;0}), {summary}.";
    }

    // ---------- Signature updates ----------

    /// <summary>Shows the installed signature version and the last check outcome on the Signatures page.</summary>
    private void RefreshUpdateBanner()
    {
        var installed = App.Updater.AppliedVersion;
        string layer = App.Updater.HasUserLayer ? "user layer (signed update)" : "shipped with the app";
        UpdateVersionText.Text = installed == "0"
            ? $"Signatures: shipped build, no update installed"
            : $"Signatures: version {installed} installed ({layer})";

        if (_pendingManifest != null)
        {
            UpdateStatusText.Text = $"Update {_pendingManifest.Version} is ready to install "
                + $"({_pendingManifest.Files.Count} file(s)). Click Install update.";
            BtnApplyUpdate.IsEnabled = _updateReady && !_updateChecking;
        }
        else if (string.IsNullOrEmpty(UpdateStatusText.Text))
        {
            UpdateStatusText.Text = App.Settings.SignatureUpdatesEnabled
                ? "Updates are signed with the vendor key and verified before install."
                : "Signature updates are disabled in Settings.";
            BtnApplyUpdate.IsEnabled = false;
        }
    }

    private async void BtnCheckUpdates_Click(object sender, RoutedEventArgs e)
    {
        await CheckForSignatureUpdatesAsync(silent: false);
    }

    private async void BtnApplyUpdate_Click(object sender, RoutedEventArgs e)
    {
        if (_updateChecking || !_updateReady) return;
        _updateChecking = true;
        BtnApplyUpdate.IsEnabled = false;
        BtnCheckUpdates.IsEnabled = false;
        UpdateStatusText.Text = "Installing signature update...";
        try
        {
            var result = await Task.Run(() => App.Updater.ApplyStaged());
            if (!result.Success)
            {
                UpdateStatusText.Text = "Update failed: " + (result.Error ?? "unknown error");
                return;
            }
            _updateReady = false;
            _pendingManifest = null;
            string summary = App.ApplyUpdateResult(result);
            RefreshSignatures();
            UpdateStatusText.Text = summary;
            SigStatusText.Text = summary;
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = "Update failed: " + ex.Message;
        }
        finally
        {
            _updateChecking = false;
            BtnCheckUpdates.IsEnabled = true;
            RefreshUpdateBanner();
        }
    }

    /// <summary>
    /// Checks the configured source for a signed signature update. A silent startup check
    /// only reports a result when an update is available or the check failed; a manual
    /// check always reports. Downloading and signature verification happen off the UI thread.
    /// </summary>
    private async Task CheckForSignatureUpdatesAsync(bool silent)
    {
        if (_updateChecking) return;
        _updateChecking = true;
        BtnCheckUpdates.IsEnabled = false;
        BtnApplyUpdate.IsEnabled = false;
        if (!silent) UpdateStatusText.Text = "Checking for signature updates...";
        try
        {
            var source = App.Settings.UpdateSourceUrl;
            var result = await Task.Run(() => App.Updater.CheckAsync(source, AppVersion));
            App.Settings.LastSignatureCheckUtc = DateTime.UtcNow.ToString("O");
            App.Settings.Save(App.SettingsPath);

            if (result.Error != null)
            {
                UpdateStatusText.Text = result.Error;
                _pendingManifest = null;
                _updateReady = false;
                return;
            }
            if (result.UpdateAvailable && result.Manifest != null)
            {
                _pendingManifest = result.Manifest;
                _updateReady = true;
                UpdateStatusText.Text = $"Update {result.LatestVersion} is available "
                    + $"({result.FileCount} file(s), {(result.TotalBytes / 1024.0):F1} KB). Click Install update.";
                SigStatusText.Text = UpdateStatusText.Text;
            }
            else
            {
                _pendingManifest = null;
                _updateReady = false;
                App.Updater.ClearStaged();
                UpdateStatusText.Text = result.Message;
                if (!silent) SigStatusText.Text = result.Message;
            }
        }
        catch (Exception ex)
        {
            UpdateStatusText.Text = "Update check failed: " + ex.Message;
        }
        finally
        {
            _updateChecking = false;
            BtnCheckUpdates.IsEnabled = true;
            BtnApplyUpdate.IsEnabled = _updateReady;
        }
    }

    private static string AppVersion
    {
        get
        {
            var v = typeof(MainWindow).Assembly.GetName().Version;
            return v == null ? "1.0.0" : $"{v.Major}.{v.Minor}.{v.Build}";
        }
    }

    private void BtnAddSig_Click(object sender, RoutedEventArgs e)
    {
        var hash = SigHashBox.Text.Trim().ToLowerInvariant();
        var name = SigNameBox.Text.Trim();
        var severity = (SigSeverityBox.SelectedItem as ComboBoxItem)?.Content?.ToString() ?? "High";
        var desc = SigDescBox.Text.Trim();

        if (!IsSha256(hash))
        {
            SigStatusText.Text = "Hash must be 64 hexadecimal characters.";
            return;
        }
        if (string.IsNullOrWhiteSpace(name)) name = "Custom-Rule";

        try
        {
            var line = $"{hash} | {name} | {severity} | {desc}";
            File.AppendAllText(App.Signatures.DatabasePath, line + Environment.NewLine);
            App.Signatures.Reload();
            RefreshSignatures();
            SigHashBox.Clear();
            SigDescBox.Clear();
            SigStatusText.Text = $"Added '{name}'. {App.Signatures.Count} rule(s) loaded.";
        }
        catch (Exception ex)
        {
            SigStatusText.Text = "Could not save: " + ex.Message;
        }
    }

    private void BtnImportSigs_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "Import signature file",
            Filter = "Signature files (*.db;*.sig;*.txt)|*.db;*.sig;*.txt|All files (*.*)|*.*"
        };
        if (dialog.ShowDialog(this) != true) return;

        try
        {
            int before = App.Signatures.Count;
            // Import copies the selected lines into the active database.
            foreach (var raw in File.ReadLines(dialog.FileName))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var parts = line.Split('|');
                if (parts.Length >= 2 && IsSha256(parts[0].Trim()))
                    File.AppendAllText(App.Signatures.DatabasePath, line + Environment.NewLine);
            }
            App.Signatures.Reload();
            RefreshSignatures();
            int added = App.Signatures.Count - before;
            SigStatusText.Text = $"Imported {added} new rule(s). Total {App.Signatures.Count}.";
        }
        catch (Exception ex)
        {
            SigStatusText.Text = "Import failed: " + ex.Message;
        }
    }

    private static bool IsSha256(string s)
    {
        if (s.Length != 64) return false;
        foreach (var c in s)
            if (!Uri.IsHexDigit(c)) return false;
        return true;
    }

    // ---------- Persistence audit (Protection page) ----------

    private bool _auditRunning;

    /// <summary>
    /// Runs the autorun audit off the UI thread (WMI / scheduled tasks can take a
    /// second or two) and fills the Protection page plus the dashboard banner.
    /// </summary>
    private async void RefreshPersistenceAudit()
    {
        if (_auditRunning) return;
        _auditRunning = true;
        AuditSummaryText.Text = "Auditing autorun entries...";
        try
        {
            var items = await Task.Run(PersistenceAuditor.Run);
            _auditRows.Clear();
            foreach (var item in items
                         .OrderByDescending(i => i.Suspicious)
                         .ThenByDescending(i => i.Severity)
                         .ThenBy(i => i.Name))
            {
                _auditRows.Add(new AuditRow
                {
                    Severity = item.Severity,
                    Name = item.Name,
                    Source = item.Source,
                    Location = item.Location,
                    Command = item.Command,
                    Reason = item.Reason
                });
            }

            int suspicious = items.Count(i => i.Suspicious);
            AuditSummaryText.Text = items.Count == 0
                ? "No autorun entries found."
                : $"{items.Count} autorun entr{(items.Count == 1 ? "y" : "ies")}, {suspicious} flagged as suspicious.";

            DashboardAuditBanner.Visibility = suspicious > 0 ? Visibility.Visible : Visibility.Collapsed;
            if (suspicious > 0)
            {
                DashboardAuditTitle.Text = $"{suspicious} suspicious autorun entr{(suspicious == 1 ? "y" : "ies")} need review";
                DashboardAuditText.Text = "Run keys, startup folders, services and scheduled tasks contain commands worth a look.";
            }
        }
        catch (Exception ex)
        {
            AuditSummaryText.Text = "Audit failed: " + ex.Message;
        }
        finally
        {
            _auditRunning = false;
        }
    }

    private void BtnRunAudit_Click(object sender, RoutedEventArgs e) => RefreshPersistenceAudit();

    private void BtnDashboardAudit_Click(object sender, RoutedEventArgs e)
    {
        if (NavProtection.IsChecked == true) RefreshPersistenceAudit();
        else NavProtection.IsChecked = true;
    }

    // ---------- History ----------

    private void RefreshHistory()
    {
        _historyRows.Clear();
        foreach (var r in App.History.Records)
        {
            _historyRows.Add(new HistoryRow
            {
                When = r.FinishedAt.ToString("g"),
                Kind = r.Kind,
                Target = r.Target,
                Files = r.FilesScanned.ToString("N0"),
                Threats = r.ThreatsFound.ToString("N0"),
                Elapsed = $"{r.ElapsedSeconds:F1}s",
                Outcome = r.Cancelled ? "Cancelled" : "Completed"
            });
        }

        HistorySummaryText.Text = _historyRows.Count == 0
            ? "No scans recorded yet."
            : $"{_historyRows.Count} scan record{(_historyRows.Count == 1 ? "" : "s")}, newest first.";
    }

    private void BtnClearHistory_Click(object sender, RoutedEventArgs e)
    {
        if (_historyRows.Count == 0) return;
        var confirm = MessageBox.Show(this,
            "Clear all scan history? This cannot be undone.",
            "Sentinel AV", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (confirm != MessageBoxResult.Yes) return;
        App.History.Clear();
        RefreshHistory();
    }

    // ---------- Settings ----------

    private void LoadSettingsToUi()
    {
        var s = App.Settings;
        SetCheck(ChkRealtimeOnStart, s.RealTimeEnabled);
        SetCheck(ChkStartWithWindows, s.StartWithWindows);
        SetCheck(ChkAutoQuarantine, s.AutoQuarantineRealtime);
        SetCheck(ChkEnableYara, s.EnableYaraRules);
        SetCheck(ChkEnableBinary, s.EnableBinarySignatures);
        EntropyBox.Text = (s.EntropyThreshold / 1000.0).ToString("0.00");
        PeThresholdBox.Text = s.PeAnomalyThreshold.ToString();
        ExcludedPathsBox.Text = string.Join(Environment.NewLine, s.ExcludedPaths);
        ExcludedExtsBox.Text = string.Join(", ", s.ExcludedExtensions);
        SetCheck(ChkSignatureUpdates, s.SignatureUpdatesEnabled);
        SetCheck(ChkSignatureCheckOnStartup, s.SignatureCheckOnStartup);
        UpdateSourceBox.Text = s.UpdateSourceUrl;
        SignatureUpdatedText.Text = s.LastSignatureCheckUtc.Length > 0
            ? $"Last check: {DateTime.Parse(s.LastSignatureCheckUtc, null, System.Globalization.DateTimeStyles.RoundtripKind).ToLocalTime():g}"
            : "No signature check has run yet.";
        SettingsStatusText.Text = $"Settings file: {App.SettingsPath}";
    }

    private static void SetCheck(CheckBox box, bool value) => box.IsChecked = value;

    private void BtnSaveSettings_Click(object sender, RoutedEventArgs e)
    {
        var s = App.Settings;

        if (!double.TryParse(EntropyBox.Text.Trim(), out var entropy) || entropy < 0 || entropy > 8)
        {
            SettingsStatusText.Text = "Entropy threshold must be a number between 0.00 and 8.00.";
            return;
        }
        if (!int.TryParse(PeThresholdBox.Text.Trim(), out var pe) || pe < 1 || pe > 20)
        {
            SettingsStatusText.Text = "PE anomaly threshold must be a whole number between 1 and 20.";
            return;
        }

        s.RealTimeEnabled = ChkRealtimeOnStart.IsChecked == true;
        s.StartWithWindows = ChkStartWithWindows.IsChecked == true;
        s.AutoQuarantineRealtime = ChkAutoQuarantine.IsChecked == true;
        s.EnableYaraRules = ChkEnableYara.IsChecked == true;
        s.EnableBinarySignatures = ChkEnableBinary.IsChecked == true;
        s.SignatureUpdatesEnabled = ChkSignatureUpdates.IsChecked == true;
        s.SignatureCheckOnStartup = ChkSignatureCheckOnStartup.IsChecked == true;
        var source = UpdateSourceBox.Text.Trim();
        if (source.Length > 0 && !IsValidUpdateSource(source))
        {
            SettingsStatusText.Text = "Update source must be an https:// URL or a local folder path.";
            return;
        }
        s.UpdateSourceUrl = source.Length > 0 ? source : AppSettings.DefaultUpdateSourceUrl;
        s.EntropyThreshold = (int)Math.Round(entropy * 1000);
        s.PeAnomalyThreshold = pe;
        s.ExcludedPaths = ExcludedPathsBox.Text
            .Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.Trim())
            .Where(x => x.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        s.ExcludedExtensions = ExcludedExtsBox.Text
            .Split(new[] { ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(x => x.StartsWith('.') ? x.Trim() : "." + x.Trim())
            .Where(x => x.Length > 1)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        App.ApplySettings();
        App.ReloadSignatures();
        RefreshSignatures();
        RefreshUpdateBanner();
        SettingsStatusText.Text = "Settings saved and applied.";
    }

    // ---------- Helpers ----------

    private static bool IsValidUpdateSource(string source)
    {
        if (source.StartsWith("https://", StringComparison.OrdinalIgnoreCase) ||
            source.StartsWith("http://", StringComparison.OrdinalIgnoreCase))
            return Uri.TryCreate(source, UriKind.Absolute, out _);
        // A local folder path (development / offline mirror).
        return source.Length >= 3 && (source[1] == ':' || source.StartsWith(@"\\"));
    }

    private static string FormatSize(long bytes)
    {
        if (bytes < 1024) return $"{bytes} B";
        if (bytes < 1024 * 1024) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes / (1024.0 * 1024.0):F1} MB";
    }
}
