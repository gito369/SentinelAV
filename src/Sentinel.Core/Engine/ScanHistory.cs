using System.Text.Json;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>Persists the last N scan records as JSON, newest first.</summary>
public sealed class ScanHistory
{
    private readonly string _path;
    private readonly int _maxEntries;
    private readonly List<ScanRecord> _records = new();
    private readonly object _gate = new();

    public IReadOnlyList<ScanRecord> Records { get { lock (_gate) return _records.ToList(); } }

    public ScanHistory(string path, int maxEntries = 100)
    {
        _path = path;
        _maxEntries = maxEntries;
        Load();
    }

    public void Add(ScanRecord record)
    {
        lock (_gate)
        {
            _records.Insert(0, record);
            while (_records.Count > _maxEntries) _records.RemoveAt(_records.Count - 1);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
                File.WriteAllText(_path, JsonSerializer.Serialize(_records, new JsonSerializerOptions { WriteIndented = true }));
            }
            catch { /* best effort */ }
        }
    }

    public void Clear()
    {
        lock (_gate)
        {
            _records.Clear();
            try { if (File.Exists(_path)) File.Delete(_path); } catch { }
        }
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var loaded = JsonSerializer.Deserialize<List<ScanRecord>>(File.ReadAllText(_path));
                if (loaded != null) _records.AddRange(loaded);
            }
        }
        catch { /* corrupt history: start fresh */ }
    }
}
