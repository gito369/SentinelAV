using System.Diagnostics;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

public sealed class ScanProgress
{
    public string CurrentFile { get; init; } = "";
    public int Scanned { get; init; }
    public int Total { get; init; }
    public int ThreatsFound { get; init; }
    public bool IsCompleted { get; init; }
}

public enum ScanTarget
{
    Quick,
    Full,
    Custom
}

public sealed class ScanOutcome
{
    public int Scanned { get; init; }
    public int ThreatsFound { get; init; }
    public double ElapsedSeconds { get; init; }
    public bool Cancelled { get; init; }
    public ScanRecord? Record { get; init; }
}

/// <summary>
/// Enumerates files for a scan and fans the work out across a bounded number of
/// parallel workers. Results stream back as they are discovered.
/// </summary>
public sealed class ScanService : IDisposable
{
    private readonly EngineScanner _scanner;

    public ScanService(EngineScanner scanner) => _scanner = scanner;

    private static readonly (string Path, bool Recursive)[] QuickRoots =
    {
        (Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), true),
        (Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments), true),
        (Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"), true),
        (Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData) + @"\Temp", true),
        (Environment.GetFolderPath(Environment.SpecialFolder.Startup), true)
    };

    private static readonly (string Path, bool Recursive)[] FullRoots =
    {
        (Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), true),
        (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), true),
        (Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), true),
        (Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), true)
    };

    public async Task ScanAsync(
        ScanTarget target,
        IProgress<ScanProgress>? progress,
        IProgress<ScanResult>? resultProgress,
        CancellationToken ct,
        string? customPath = null)
    {
        await ScanAndCaptureAsync(target, progress, resultProgress, ct, customPath);
    }

    /// <summary>
    /// Runs the scan and returns an outcome record (for history), also on cancellation.
    /// </summary>
    public async Task<ScanOutcome> ScanAndCaptureAsync(
        ScanTarget target,
        IProgress<ScanProgress>? progress,
        IProgress<ScanResult>? resultProgress,
        CancellationToken ct,
        string? customPath = null)
    {
        var roots = target switch
        {
            ScanTarget.Quick => QuickRoots,
            ScanTarget.Full => FullRoots,
            _ => new[] { (customPath ?? "", true) }
        };

        var files = EnumerateFiles(roots, ct).ToList();
        int total = files.Count;
        int scanned = 0, threats = 0;
        var sw = Stopwatch.StartNew();

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2),
            CancellationToken = ct
        };

        try
        {
            await Parallel.ForEachAsync(files, parallelOptions, (file, token) =>
            {
                var result = _scanner.Scan(file, token);
                int done = Interlocked.Increment(ref scanned);
                if (result.IsThreat)
                {
                    Interlocked.Increment(ref threats);
                    resultProgress?.Report(result);
                }

                // Throttle progress reporting to avoid flooding the UI thread.
                if (progress != null && (done % 25 == 0 || done == total))
                {
                    progress.Report(new ScanProgress
                    {
                        CurrentFile = file,
                        Scanned = done,
                        Total = total,
                        ThreatsFound = threats
                    });
                }

                return ValueTask.CompletedTask;
            });
        }
        catch (OperationCanceledException)
        {
            sw.Stop();
            var cancelledRecord = new ScanRecord
            {
                Kind = target.ToString(),
                Target = customPath ?? "",
                FilesScanned = scanned,
                ThreatsFound = threats,
                ElapsedSeconds = sw.Elapsed.TotalSeconds,
                Cancelled = true,
                FinishedAt = DateTime.Now
            };
            return new ScanOutcome
            {
                Scanned = scanned, ThreatsFound = threats, ElapsedSeconds = sw.Elapsed.TotalSeconds,
                Cancelled = true, Record = cancelledRecord
            };
        }

        sw.Stop();
        progress?.Report(new ScanProgress
        {
            CurrentFile = "",
            Scanned = scanned,
            Total = total,
            ThreatsFound = threats,
            IsCompleted = true
        });

        var record = new ScanRecord
        {
            Kind = target.ToString(),
            Target = customPath ?? "",
            FilesScanned = scanned,
            ThreatsFound = threats,
            ElapsedSeconds = sw.Elapsed.TotalSeconds,
            Cancelled = false,
            FinishedAt = DateTime.Now
        };
        return new ScanOutcome
        {
            Scanned = scanned, ThreatsFound = threats, ElapsedSeconds = sw.Elapsed.TotalSeconds,
            Cancelled = false, Record = record
        };
    }

    private static IEnumerable<string> EnumerateFiles(IEnumerable<(string Path, bool Recursive)> roots, CancellationToken ct)
    {
        foreach (var (root, recursive) in roots)
        {
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) continue;
            ct.ThrowIfCancellationRequested();
            var option = new EnumerationOptions
            {
                IgnoreInaccessible = true,
                RecurseSubdirectories = recursive,
                MaxRecursionDepth = recursive ? 24 : 0,
                AttributesToSkip = FileAttributes.ReparsePoint
            };
            foreach (var f in Directory.EnumerateFiles(root, "*", option))
                yield return f;
        }
    }

    public void Dispose() { }
}
