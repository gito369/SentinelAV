using System.Text.Json;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>
/// Moves detected files into an encrypted-at-rest vault (XOR with a per-vault key;
/// the goal is to neutralize the payload, not to be a cryptographic safe) and
/// records metadata in a JSON index so files can be restored later.
/// </summary>
public sealed class QuarantineManager
{
    private readonly string _quarantineDir;
    private readonly string _indexPath;
    private readonly byte[] _key;
    private List<QuarantinedItem> _items = new();

    public QuarantineManager(string quarantineDir)
    {
        _quarantineDir = quarantineDir;
        _indexPath = Path.Combine(quarantineDir, "index.json");
        _key = DeriveKey(quarantineDir);
        Directory.CreateDirectory(_quarantineDir);
        LoadIndex();
    }

    public IReadOnlyList<QuarantinedItem> Items => _items;

    public QuarantinedItem Quarantine(Detection detection)
    {
        var item = new QuarantinedItem
        {
            OriginalPath = detection.FilePath,
            RuleName = detection.RuleName,
            Sha256 = detection.Sha256,
            Size = detection.Size
        };

        // Vault stores the payload XOR-obfuscated; the extension is neutralized to .qtn.
        var quarantinePath = Path.Combine(_quarantineDir, item.Id + ".qtn");
        var plain = ReadShared(detection.FilePath);
        var obfuscated = new byte[plain.Length];
        for (int i = 0; i < plain.Length; i++)
            obfuscated[i] = (byte)(plain[i] ^ _key[i % _key.Length]);
        File.WriteAllBytes(quarantinePath, obfuscated);

        item = new QuarantinedItem
        {
            Id = item.Id,
            OriginalPath = item.OriginalPath,
            QuarantinePath = quarantinePath,
            RuleName = item.RuleName,
            Sha256 = item.Sha256,
            Size = plain.Length,
            QuarantinedAt = DateTime.Now
        };

        // Only delete the original after the vault copy is safely written.
        try { DeleteWithRetry(detection.FilePath); }
        catch { /* locked file: quarantine copy still exists, original remains */ }

        _items.Add(item);
        SaveIndex();
        return item;
    }

    /// <summary>
    /// Quarantines a detection and reports whether the original file was actually
    /// removed from its location. Used by real-time protection, where a file that is
    /// still being written by another process cannot be moved on the first attempt.
    /// </summary>
    public QuarantinedItem? TryQuarantine(Detection detection, int attempts = 3)
    {
        if (string.IsNullOrWhiteSpace(detection.FilePath) || !File.Exists(detection.FilePath))
            return null;

        QuarantinedItem? item = null;
        for (int attempt = 0; attempt < Math.Max(1, attempts); attempt++)
        {
            try
            {
                item = Quarantine(detection);
                if (!File.Exists(detection.FilePath)) return item;
            }
            catch (IOException)
            {
                // File still open elsewhere; back off briefly before retrying.
            }
            catch (UnauthorizedAccessException)
            {
                // Read-only or permission-protected file: leave it for the scan UI.
                return null;
            }

            if (attempt + 1 < attempts) Thread.Sleep(200 * (attempt + 1));
        }
        return item != null && !File.Exists(detection.FilePath) ? item : null;
    }

    private static byte[] ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, 64 * 1024, FileOptions.SequentialScan);
        var buf = new byte[fs.Length];
        int read = 0;
        while (read < buf.Length)
        {
            int n = fs.Read(buf, read, buf.Length - read);
            if (n <= 0) break;
            read += n;
        }
        if (read == buf.Length) return buf;
        var trimmed = new byte[read];
        Array.Copy(buf, trimmed, read);
        return trimmed;
    }

    private static void DeleteWithRetry(string path, int attempts = 4)
    {
        for (int i = 0; i < attempts; i++)
        {
            try
            {
                File.Delete(path);
                if (!File.Exists(path)) return;
            }
            catch (IOException) when (i + 1 < attempts)
            {
                Thread.Sleep(60 * (i + 1));
            }
        }
    }

    public bool Restore(string id, string? targetPath = null)
    {
        var item = _items.FirstOrDefault(x => x.Id == id);
        if (item == null || !File.Exists(item.QuarantinePath)) return false;

        var dest = targetPath ?? item.OriginalPath;
        Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
        var obfuscated = File.ReadAllBytes(item.QuarantinePath);
        for (int i = 0; i < obfuscated.Length; i++)
            obfuscated[i] = (byte)(obfuscated[i] ^ _key[i % _key.Length]);
        File.WriteAllBytes(dest, obfuscated);

        File.Delete(item.QuarantinePath);
        _items.Remove(item);
        SaveIndex();
        return true;
    }

    public bool Delete(string id)
    {
        var item = _items.FirstOrDefault(x => x.Id == id);
        if (item == null) return false;
        if (File.Exists(item.QuarantinePath))
            File.Delete(item.QuarantinePath);
        _items.Remove(item);
        SaveIndex();
        return true;
    }

    private void LoadIndex()
    {
        try
        {
            if (File.Exists(_indexPath))
            {
                var json = File.ReadAllText(_indexPath);
                _items = JsonSerializer.Deserialize<List<QuarantinedItem>>(json) ?? new();
            }
        }
        catch { _items = new(); }
    }

    private void SaveIndex()
    {
        File.WriteAllText(_indexPath, JsonSerializer.Serialize(_items, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static byte[] DeriveKey(string seed)
    {
        using var sha = System.Security.Cryptography.SHA256.Create();
        return sha.ComputeHash(System.Text.Encoding.UTF8.GetBytes("SentinelAV-vault:" + seed));
    }
}
