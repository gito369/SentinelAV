using System.Text;

namespace Sentinel.Core.Engine;

public sealed class PeSectionInfo
{
    public string Name { get; init; } = "";
    public uint VirtualSize { get; init; }
    public uint VirtualAddress { get; init; }
    public uint RawSize { get; init; }
    public uint RawPointer { get; init; }
    public uint Characteristics { get; init; }
    public double Entropy { get; init; }
    public bool IsWritable => (Characteristics & 0x80000000) != 0;
    public bool IsExecutable => (Characteristics & 0x20000000) != 0;
}

public sealed class PeInfo
{
    public bool IsValid { get; init; }
    public bool Is64Bit { get; init; }
    public uint TimeDateStamp { get; init; }
    public ushort Subsystem { get; init; }
    public double OverallEntropy { get; init; }
    public List<PeSectionInfo> Sections { get; init; } = new();
    public bool HasOverlay { get; init; }
    public uint OverlaySize { get; init; }
    public bool HasDebugDirectory { get; init; }
    public uint ImportCount { get; init; }
}

/// <summary>
/// Structural PE analysis used both for scoring anomalies and as the data source
/// for the entropic executive heuristics.
/// </summary>
public static class PeAnalyzer
{
    public static PeInfo Analyze(byte[] data)
    {
        var empty = new PeInfo();
        try
        {
            if (data.Length < 0x40 || data[0] != 0x4D || data[1] != 0x5A) return empty;
            int peOffset = BitConverter.ToInt32(data, 0x3C);
            if (peOffset <= 0 || peOffset + 24 > data.Length) return empty;
            if (BitConverter.ToUInt32(data, peOffset) != 0x00004550) return empty;

            int coff = peOffset + 4;
            ushort sectionCount = BitConverter.ToUInt16(data, coff + 2);
            uint timeDateStamp = BitConverter.ToUInt32(data, coff + 4);
            ushort optHeaderSize = BitConverter.ToUInt16(data, coff + 16);
            int opt = coff + 20;
            if (opt + optHeaderSize > data.Length) return empty;

            ushort magic = BitConverter.ToUInt16(data, opt);
            bool pe32Plus = magic == 0x20B;
            if (magic != 0x10B && magic != 0x20B) return empty;
            ushort subsystem = BitConverter.ToUInt16(data, opt + 68);

            int importDirOffset = pe32Plus ? 0x70 : 0x68;
            bool hasDebug = false;
            int debugDirOffset = importDirOffset + 2 * 8; // DataDirectory[6] = Debug
            if (debugDirOffset + 8 <= optHeaderSize)
            {
                uint debugRva = BitConverter.ToUInt32(data, opt + debugDirOffset);
                uint debugSize = BitConverter.ToUInt32(data, opt + debugDirOffset + 4);
                hasDebug = debugRva != 0 && debugSize != 0;
            }

            var sections = new List<PeSectionInfo>();
            int secTable = opt + optHeaderSize;
            for (int i = 0; i < sectionCount && secTable + i * 40 + 40 <= data.Length; i++)
            {
                int s = secTable + i * 40;
                var rawName = Encoding.ASCII.GetString(data, s, 8).TrimEnd('\0');
                uint virtualSize = BitConverter.ToUInt32(data, s + 8);
                uint virtualAddress = BitConverter.ToUInt32(data, s + 12);
                uint rawSize = BitConverter.ToUInt32(data, s + 16);
                uint rawPointer = BitConverter.ToUInt32(data, s + 20);
                uint characteristics = BitConverter.ToUInt32(data, s + 36);

                double entropy = 0;
                if (rawPointer < data.Length && rawSize > 0)
                {
                    int len = (int)Math.Min(rawSize, data.Length - rawPointer);
                    entropy = Entropy(data, (int)rawPointer, len);
                }

                sections.Add(new PeSectionInfo
                {
                    Name = rawName,
                    VirtualSize = virtualSize,
                    VirtualAddress = virtualAddress,
                    RawSize = rawSize,
                    RawPointer = rawPointer,
                    Characteristics = characteristics,
                    Entropy = entropy
                });
            }

            double overall = Entropy(data, 0, Math.Min(data.Length, 1024 * 1024));

            uint overlaySize = 0;
            if (sections.Count > 0)
            {
                uint maxRawEnd = 0;
                foreach (var sec in sections)
                {
                    uint end = sec.RawPointer + sec.RawSize;
                    if (end > maxRawEnd) maxRawEnd = end;
                }
                if ((uint)data.Length > maxRawEnd)
                    overlaySize = (uint)data.Length - maxRawEnd;
            }

            return new PeInfo
            {
                IsValid = true,
                Is64Bit = pe32Plus,
                TimeDateStamp = timeDateStamp,
                Subsystem = subsystem,
                OverallEntropy = overall,
                Sections = sections,
                HasOverlay = overlaySize > 0,
                OverlaySize = overlaySize,
                HasDebugDirectory = hasDebug,
                ImportCount = 0
            };
        }
        catch
        {
            return empty;
        }
    }

    public static double Entropy(byte[] data, int offset, int length)
    {
        if (length <= 0 || offset < 0 || offset >= data.Length) return 0;
        length = Math.Min(length, data.Length - offset);
        var counts = new long[256];
        for (int i = offset; i < offset + length; i++) counts[data[i]]++;
        double e = 0;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / (double)length;
            e -= p * Math.Log2(p);
        }
        return e;
    }

    /// <summary>
    /// Returns human-readable reasons this binary looks anomalous. Heuristic only:
    /// used for a Low/Medium/Higher score, never a hard block.
    /// </summary>
    public static List<string> ScoreAnomalies(PeInfo pe)
    {
        var reasons = new List<string>();
        if (!pe.IsValid || pe.Sections.Count == 0) return reasons;

        var suspiciousNames = new[] { "UPX", "UPX0", "UPX1", "MPRESS", "MPRESS1", "MPRESS2", ".aspack", ".adata", "PELock", ".petite", "Themida", ".themida" };
        foreach (var s in pe.Sections)
        {
            foreach (var known in suspiciousNames)
            {
                if (s.Name.StartsWith(known, StringComparison.OrdinalIgnoreCase))
                {
                    reasons.Add($"Known packer section '{s.Name}'");
                    break;
                }
            }
            if (s.Name.Length == 0 || s.Name == " " || s.Name == "        ")
                reasons.Add("Section with empty name");
            if (s.Entropy >= 7.5 && s.RawSize >= 4096)
                reasons.Add($"High-entropy section '{s.Name}' ({s.Entropy:F2})");
            if (s.IsWritable && s.IsExecutable)
                reasons.Add($"Writable+executable section '{s.Name}' (W^X violation)");
            if (s.VirtualSize > 0 && s.RawSize > 0 && s.RawSize > s.VirtualSize * 2 && s.RawSize > 65536)
                reasons.Add($"Section '{s.Name}' raw size far exceeds virtual size");
            if (s.RawPointer % 0x200 != 0 && s.RawSize > 0)
                reasons.Add($"Section '{s.Name}' misaligned or out-of-range raw pointer");
        }

        if (pe.TimeDateStamp == 0)
            reasons.Add("Missing compile timestamp");
        if (!pe.HasDebugDirectory)
            reasons.Add("No debug directory (stripped)");
        if (pe.HasOverlay && pe.OverlaySize > 1024 * 1024)
            reasons.Add($"Large overlay ({pe.OverlaySize / 1024 / 1024} MB) appended to PE");
        if (pe.OverallEntropy >= 7.35)
            reasons.Add($"High overall entropy ({pe.OverallEntropy:F2})");

        return reasons.Distinct().ToList();
    }
}
