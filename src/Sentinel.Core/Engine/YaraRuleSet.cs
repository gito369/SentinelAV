using System.Text;
using System.Text.RegularExpressions;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>
/// A lightweight YARA-style rule subset. Example:
///
///   rule Suspicious_PowerShell_Download {
///       meta:
///           severity = "High"
///           description = "PowerShell download cradle"
///       strings:
///           $a = "IEX(" ascii
///           $b = { 4D 5A ?? 90 }
///       condition:
///           1 of them
///   }
///
/// Strings: quoted literals (UTF-8) and hex byte patterns with ?? wildcards.
/// Conditions: "N of them", "all of them", "any of them" or a single "$id".
/// </summary>
public sealed class YaraRule
{
    public string Name { get; init; } = "";
    public string Severity { get; init; } = "Medium";
    public string Description { get; init; } = "";
    public List<YaraPattern> Patterns { get; init; } = new();
    public YaraCondition Condition { get; init; } = YaraCondition.Any;
    public int RequiredCount { get; init; } = 1;
    public string RequiredId { get; init; } = "";

    public bool Matches(byte[] data)
    {
        if (Patterns.Count == 0) return false;
        var hits = new HashSet<string>(StringComparer.Ordinal);
        foreach (var p in Patterns)
        {
            if (p.Matches(data)) hits.Add(p.Id.ToUpperInvariant());
        }

        return Condition switch
        {
            YaraCondition.All => hits.Count == Patterns.Count,
            YaraCondition.Count => hits.Count >= RequiredCount,
            YaraCondition.SingleId => hits.Contains(RequiredId),
            _ => hits.Count > 0
        };
    }
}

public enum YaraCondition
{
    Any,
    All,
    Count,
    SingleId
}

/// <summary>A literal byte pattern with a per-byte "must match" mask.</summary>
public sealed class YaraPattern
{
    public string Id { get; init; } = "";
    public byte[] Bytes { get; init; } = Array.Empty<byte>();
    public bool[] Mask { get; init; } = Array.Empty<bool>();

    public bool Matches(byte[] data)
    {
        if (Bytes.Length == 0 || Bytes.Length > data.Length) return false;
        int limit = data.Length - Bytes.Length;
        for (int i = 0; i <= limit; i++)
        {
            if (Mask[0] && data[i] != Bytes[0]) continue;
            bool ok = true;
            for (int j = 1; j < Bytes.Length; j++)
            {
                if (Mask[j] && data[i + j] != Bytes[j]) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }
}

public sealed class YaraRuleSet
{
    private static readonly Regex StringLine = new(@"^\s*(\$[A-Za-z0-9_]*)\s*=\s*(.+?)\s*$", RegexOptions.Compiled);
    private static readonly Regex SectionKeyword = new(@"^[ \t]*(meta|strings|condition)\s*:", RegexOptions.Multiline | RegexOptions.Compiled);

    public List<YaraRule> Rules { get; } = new();
    public List<string> Errors { get; } = new();
    public string RulesDirectory { get; private set; } = "";
    public int Count => Rules.Count;

    public void LoadDirectory(string dir)
    {
        Rules.Clear();
        Errors.Clear();
        RulesDirectory = dir;
        if (!Directory.Exists(dir)) return;

        var files = Directory.EnumerateFiles(dir, "*.yar").Concat(Directory.EnumerateFiles(dir, "*.yara")).OrderBy(f => f).ToList();
        foreach (var file in files)
        {
            try
            {
                foreach (var rule in Parse(File.ReadAllText(file, Encoding.UTF8), Path.GetFileName(file)))
                {
                    if (Rules.Any(r => r.Name.Equals(rule.Name, StringComparison.OrdinalIgnoreCase)))
                    {
                        Errors.Add($"{Path.GetFileName(file)}: duplicate rule '{rule.Name}' skipped");
                        continue;
                    }
                    Rules.Add(rule);
                }
            }
            catch (Exception ex)
            {
                Errors.Add($"{Path.GetFileName(file)}: {ex.Message}");
            }
        }
    }

    public void Reload() => LoadDirectory(RulesDirectory);

    /// <summary>Loads all *.yar / *.yara rules from a directory. Returns true when the directory exists.</summary>
    public bool TryLoadDirectory(string dir)
    {
        if (!Directory.Exists(dir)) return false;
        LoadDirectory(dir);
        return true;
    }

    public IEnumerable<YaraRule> Parse(string text, string sourceName = "inline")
    {
        var result = new List<YaraRule>();
        // Strip block and line comments.
        text = Regex.Replace(text, @"/\*.*?\*/", "", RegexOptions.Singleline);
        text = Regex.Replace(text, @"//[^\n]*", "");

        // Brace-aware scan so nested braces (hex patterns like { 4D 5A }) do not terminate the rule.
        var headerMatches = Regex.Matches(text, @"\brule\s+([A-Za-z_][A-Za-z0-9_]*)\s*\{");
        int searchFrom = 0;
        foreach (Match header in headerMatches)
        {
            if (header.Index < searchFrom) continue;
            int bodyStart = header.Index + header.Length;
            int depth = 1, i = bodyStart;
            while (i < text.Length && depth > 0)
            {
                char c = text[i];
                if (c == '{') depth++;
                else if (c == '}') depth--;
                i++;
            }
            if (depth != 0)
            {
                Errors.Add($"{sourceName}: rule '{header.Groups[1].Value}' has unbalanced braces, skipped");
                continue;
            }
            int bodyEnd = i - 1; // index of matching '}'
            searchFrom = i;
            if (bodyEnd <= bodyStart) continue;

            string name = header.Groups[1].Value;
            string body = text.Substring(bodyStart, bodyEnd - bodyStart);
            if (body.Length > 20000)
            {
                Errors.Add($"{sourceName}: rule '{name}' is too large, skipped");
                continue;
            }

            // Split into sections on keyword lines.
            var sections = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            var kwMatches = SectionKeyword.Matches(body);
            for (int k = 0; k < kwMatches.Count; k++)
            {
                var kw = kwMatches[k];
                int sectionStart = kw.Index + kw.Length;
                int sectionEnd = k + 1 < kwMatches.Count ? kwMatches[k + 1].Index : body.Length;
                sections[kw.Groups[1].Value.ToLowerInvariant()] = body.Substring(sectionStart, sectionEnd - sectionStart);
            }

            if (!sections.TryGetValue("strings", out var strings) || !sections.TryGetValue("condition", out var condition))
            {
                Errors.Add($"{sourceName}: rule '{name}' is missing a strings: or condition: section");
                continue;
            }

            sections.TryGetValue("meta", out var meta);
            meta ??= "";

            var severity = "Medium";
            var sevMatch = Regex.Match(meta, @"severity\s*=\s*""?([A-Za-z]+)""?", RegexOptions.IgnoreCase);
            if (sevMatch.Success && Enum.TryParse<ThreatSeverity>(sevMatch.Groups[1].Value, true, out var parsedSev))
                severity = parsedSev.ToString();

            var descMatch = Regex.Match(meta, @"description\s*=\s*""([^""]*)""", RegexOptions.IgnoreCase);
            string description = descMatch.Success ? descMatch.Groups[1].Value : "";

            var patterns = new List<YaraPattern>();
            foreach (var rawLine in strings.Split('\n'))
            {
                var sm = StringLine.Match(rawLine);
                if (!sm.Success) continue;
                string id = sm.Groups[1].Value;
                string value = sm.Groups[2].Value.Trim();

                if (value.StartsWith('"'))
                {
                    int end = value.IndexOf('"', 1);
                    if (end < 0) { Errors.Add($"{sourceName}: rule '{name}' has an unterminated string {id}"); continue; }
                    var literal = value[1..end];
                    if (literal.Length == 0) continue;
                    var bytes = Encoding.UTF8.GetBytes(literal);
                    patterns.Add(new YaraPattern { Id = id, Bytes = bytes, Mask = Enumerable.Repeat(true, bytes.Length).ToArray() });
                }
                else if (value.StartsWith('{'))
                {
                    int end = value.IndexOf('}');
                    if (end < 0) { Errors.Add($"{sourceName}: rule '{name}' has an unterminated hex pattern {id}"); continue; }
                    var tokens = Regex.Matches(value[1..end], @"\S+");
                    if (tokens.Count == 0) { Errors.Add($"{sourceName}: rule '{name}' has an empty hex pattern {id}"); continue; }

                    int n = tokens.Count;
                    var bytes = new byte[n];
                    var mask = new bool[n];
                    bool valid = true;
                    for (int b = 0; b < n; b++)
                    {
                        var token = tokens[b].Value;
                        if (token is "??" or "?") { bytes[b] = 0; mask[b] = false; continue; }
                        if (token.Length != 2) { valid = false; break; }
                        char hi = token[0] == '?' ? '0' : token[0];
                        char lo = token[1] == '?' ? '0' : token[1];
                        if (!Uri.IsHexDigit(hi) || !Uri.IsHexDigit(lo)) { valid = false; break; }
                        bytes[b] = Convert.ToByte(new string(new[] { hi, lo }), 16);
                        mask[b] = token[0] != '?' && token[1] != '?';
                    }
                    if (!valid) { Errors.Add($"{sourceName}: rule '{name}' has an invalid hex pattern {id}"); continue; }
                    patterns.Add(new YaraPattern { Id = id, Bytes = bytes, Mask = mask });
                }
                else
                {
                    Errors.Add($"{sourceName}: rule '{name}' string {id} must be a quoted literal or a hex pattern");
                }
            }

            if (patterns.Count == 0)
            {
                Errors.Add($"{sourceName}: rule '{name}' has no usable strings, skipped");
                continue;
            }

            var (cond, required, requiredId) = ParseCondition(condition, patterns.Count);
            result.Add(new YaraRule
            {
                Name = name,
                Severity = severity,
                Description = description,
                Patterns = patterns,
                Condition = cond,
                RequiredCount = required,
                RequiredId = requiredId
            });
        }
        return result;
    }

    private static (YaraCondition Condition, int Required, string RequiredId) ParseCondition(string condition, int patternCount)
    {
        var c = Regex.Replace(condition, @"\s+", " ").Trim().ToLowerInvariant();
        if (c.StartsWith("all of them")) return (YaraCondition.All, patternCount, "");
        if (c.StartsWith("any of them")) return (YaraCondition.Any, 1, "");
        var m = Regex.Match(c, @"^(\d+)\s+of\s+them");
        if (m.Success) return (YaraCondition.Count, int.Parse(m.Groups[1].Value), "");
        var id = Regex.Match(c, @"^\$[a-z0-9_]+");
        if (id.Success) return (YaraCondition.SingleId, 1, id.Value.ToUpperInvariant());
        return (YaraCondition.Any, 1, "");
    }
}
