using System.Text;

namespace Sentinel.Core.Engine;

/// <summary>
/// Reads the imported function names from a PE image already loaded in memory
/// (used by the engine's head buffer; avoids a second file handle).
/// </summary>
public static class PeImports
{
    public static List<string> Extract(byte[] data)
    {
        var imports = new List<string>();
        try
        {
            if (data.Length < 0x40 || data[0] != 0x4D || data[1] != 0x5A) return imports;
            int peOffset = BitConverter.ToInt32(data, 0x3C);
            if (peOffset <= 0 || peOffset + 24 > data.Length) return imports;
            if (BitConverter.ToUInt32(data, peOffset) != 0x00004550) return imports;

            int coff = peOffset + 4;
            ushort sectionCount = BitConverter.ToUInt16(data, coff + 2);
            ushort optHeaderSize = BitConverter.ToUInt16(data, coff + 16);
            int opt = coff + 20;
            if (opt + 2 > data.Length || opt + optHeaderSize > data.Length) return imports;

            ushort magic = BitConverter.ToUInt16(data, opt);
            bool pe32Plus;
            if (magic == 0x10B) pe32Plus = false;
            else if (magic == 0x20B) pe32Plus = true;
            else return imports;

            int importDirOffset = pe32Plus ? 0x70 : 0x68;
            if (opt + importDirOffset + 8 > data.Length) return imports;
            uint importRva = BitConverter.ToUInt32(data, opt + importDirOffset);
            uint importSize = BitConverter.ToUInt32(data, opt + importDirOffset + 4);
            if (importRva == 0 || importSize == 0) return imports;

            // Section table follows the optional header.
            int secTable = opt + optHeaderSize;
            var sections = new List<(uint Va, uint Raw, uint RawSize)>();
            for (int i = 0; i < sectionCount && secTable + i * 40 + 40 <= data.Length; i++)
            {
                int s = secTable + i * 40;
                uint va = BitConverter.ToUInt32(data, s + 12);
                uint rawSize = BitConverter.ToUInt32(data, s + 16);
                uint rawPtr = BitConverter.ToUInt32(data, s + 20);
                sections.Add((va, rawPtr, rawSize));
            }

            uint RvaToOffset(uint rva)
            {
                foreach (var (va, raw, rawSize) in sections)
                {
                    uint size = Math.Max(rawSize, 0x1000);
                    if (rva >= va && rva < va + size)
                        return raw + (rva - va);
                }
                return 0;
            }

            uint importTableOff = RvaToOffset(importRva);
            if (importTableOff == 0 || importTableOff >= (uint)data.Length) return imports;

            for (int desc = 0; desc < 64; desc++)
            {
                long off = importTableOff + desc * 20L;
                if (off + 20 > data.Length) break;
                int o = (int)off;
                uint originalFirstThunk = BitConverter.ToUInt32(data, o);
                uint nameRva = BitConverter.ToUInt32(data, o + 12);
                uint firstThunk = BitConverter.ToUInt32(data, o + 16);
                if (nameRva == 0 && firstThunk == 0) break;

                uint thunkRva = originalFirstThunk != 0 ? originalFirstThunk : firstThunk;
                uint thunkOff = RvaToOffset(thunkRva);
                if (thunkOff == 0) continue;

                for (int t = 0; t < 512; t++)
                {
                    long toff = thunkOff + t * (long)(pe32Plus ? 8 : 4);
                    if (toff + (pe32Plus ? 8 : 4) > data.Length) break;
                    ulong entry = pe32Plus ? BitConverter.ToUInt64(data, (int)toff) : BitConverter.ToUInt32(data, (int)toff);
                    if (entry == 0) break;
                    if ((entry & (pe32Plus ? 0x8000000000000000UL : 0x80000000UL)) != 0) continue;

                    uint hintNameRva = (uint)(entry & 0x7FFFFFFF);
                    long nameOff = RvaToOffset(hintNameRva);
                    if (nameOff == 0 || nameOff + 2 >= data.Length) continue;

                    // Hint/name entry: 2-byte hint, followed by a NUL-terminated ASCII name.
                    int start = (int)nameOff + 2;
                    int end = start;
                    while (end < data.Length && data[end] != 0 && end - start < 64) end++;
                    if (end > start)
                        imports.Add(Encoding.ASCII.GetString(data, start, end - start));
                }
            }
        }
        catch { /* malformed PE: ignore */ }
        return imports;
    }
}
