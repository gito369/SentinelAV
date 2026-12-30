using Sentinel.Core.Engine;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>
/// Real-time protection: watches the user profile for newly created or modified
/// files, scans them asynchronously, and reports detections.
/// </summary>
public sealed class RealtimeMonitor : IDisposable
{
    private readonly EngineScanner _scanner;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly HashSet<string> _inFlight = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _gate = new();
    private CancellationTokenSource? _cts;
    private bool _running;

    public bool IsRunning => _running;
    public event Action<ScanResult>? Detection;
    public event Action<string>? Error;

    /// <summary>
    /// Optional hook that moves a real-time detection into quarantine and returns the
    /// vault item it created (or null when the file could not be moved, e.g. still locked).
    /// </summary>
    public Func<Detection, QuarantinedItem?>? QuarantineAction { get; set; }

    /// <summary>Raised after a real-time detection has been moved to the vault.</summary>
    public event Action<ScanResult, QuarantinedItem>? Quarantined;

    public RealtimeMonitor(EngineScanner scanner) => _scanner = scanner;

    public void Start(IEnumerable<string>? roots = null)
    {
        if (_running) return;
        _cts = new CancellationTokenSource();

        var watchRoots = roots ?? new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + @"\Temp"
        }.Where(Directory.Exists).Distinct().ToList();

        foreach (var root in watchRoots)
        {
            try
            {
                var watcher = new FileSystemWatcher(root)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 64 * 1024,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                    EnableRaisingEvents = false
                };
                watcher.Created += OnCreated;
                watcher.Changed += OnCreated;
                watcher.Renamed += OnRenamed;
                watcher.EnableRaisingEvents = true;
                _watchers.Add(watcher);
            }
            catch (Exception ex)
            {
                Error?.Invoke($"Cannot watch '{root}': {ex.Message}");
            }
        }

        _running = true;
    }

    public void Stop()
    {
        if (!_running) return;
        _cts?.Cancel();
        foreach (var w in _watchers)
        {
            w.EnableRaisingEvents = false;
            w.Dispose();
        }
        _watchers.Clear();
        _cts?.Dispose();
        _cts = null;
        _running = false;
    }

    private void OnRenamed(object sender, RenamedEventArgs e) => Enqueue(e.FullPath);

    private void OnCreated(object sender, FileSystemEventArgs e) => Enqueue(e.FullPath);

    private void Enqueue(string path)
    {
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        lock (_gate)
        {
            if (!_inFlight.Add(path)) return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                // Give the writer a moment to finish (avoids scanning half-written temp files).
                await Task.Delay(300, _cts?.Token ?? CancellationToken.None);
                if (!File.Exists(path)) return;

                // Skip files inside excluded paths before scanning.
                if (_scanner.Settings.ExcludedPaths.Any(d =>
                        !string.IsNullOrWhiteSpace(d) &&
                        path.StartsWith(d.Trim().TrimEnd('\\', '/') + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)))
                    return;

                var result = _scanner.Scan(path, _cts?.Token ?? CancellationToken.None);
                if (result.IsThreat)
                {
                    var action = QuarantineAction;
                    if (action != null && result.Detections.Count > 0 && _scanner.Settings.AutoQuarantineRealtime)
                    {
                        var det = result.Detections.OrderByDescending(d => d.Severity).First();
                        try
                        {
                            var item = action(det);
                            if (item != null)
                            {
                                var quarantined = Quarantined;
                                if (quarantined != null) quarantined.Invoke(result, item);
                            }
                        }
                        catch (Exception ex) { Error?.Invoke(ex.Message); }
                    }
                    Detection?.Invoke(result);
                }
            }
            catch (OperationCanceledException) { }
            catch (Exception ex) { Error?.Invoke(ex.Message); }
            finally
            {
                lock (_gate) _inFlight.Remove(path);
            }
        });
    }

    public void Dispose() => Stop();
}
