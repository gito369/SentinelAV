using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using Sentinel.Core.Models;

namespace Sentinel.Core.Engine;

/// <summary>
/// Audits persistence locations where malware commonly registers itself to run:
/// Run keys, startup folders, Winlogon Shell/Userinit, IFEO debuggers, services
/// and the current user's scheduled tasks.
/// </summary>
public static class PersistenceAuditor
{
    private static readonly (string Hive, string View, string Path)[] RunKeys =
    {
        ("HKCU", "CurrentUser", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKCU", "CurrentUser", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", "LocalMachine", @"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", "LocalMachine", @"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        ("HKLM", "LocalMachine", @"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM", "LocalMachine", @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        ("HKCU", "CurrentUser", @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run")
    };

    private static readonly Regex SuspiciousCommand = new(
        @"(?i)(powershell|wscript|cscript|mshta|rundll32|regsvr32|cmd(\.exe)?\s+/c|bitsadmin|certutil|base64|frombase64string|-enc\b|%temp%|\\temp\\|\\appdata\\local\\temp|http[s]?://|javascript:|\\users\\public\\)",
        RegexOptions.Compiled);

    public static List<AuditItem> Run()
    {
        var results = new List<AuditItem>();
        try { results.AddRange(ScanRunKeys()); } catch { }
        try { results.AddRange(ScanStartupFolders()); } catch { }
        try { results.AddRange(ScanWinlogon()); } catch { }
        try { results.AddRange(ScanIfeo()); } catch { }
        try { results.AddRange(ScanServices()); } catch { }
        try { results.AddRange(ScanScheduledTasks()); } catch { }
        return results;
    }

    private static List<AuditItem> ScanRunKeys()
    {
        var list = new List<AuditItem>();
        foreach (var (hive, view, path) in RunKeys)
        {
            using var baseKey = RegistryKey.OpenBaseKey(hive == "HKCU" ? RegistryHive.CurrentUser : RegistryHive.LocalMachine,
                hive == "HKCU" ? RegistryView.Default : RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(path);
            if (key == null) continue;
            foreach (var name in key.GetValueNames())
            {
                var cmd = key.GetValue(name)?.ToString() ?? "";
                list.Add(Classify(name, $"Registry: {hive}\\{path}", "Run key", cmd, hasFile: FileReferenceExists(cmd), isBuiltIn: false));
            }
        }
        return list;
    }

    private static List<AuditItem> ScanStartupFolders()
    {
        var list = new List<AuditItem>();
        var folders = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Startup),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)
        };
        foreach (var folder in folders.Where(f => !string.IsNullOrEmpty(f) && Directory.Exists(f)))
        {
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                var name = Path.GetFileName(file);
                if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                list.Add(new AuditItem
                {
                    Name = name,
                    Location = file,
                    Source = "Startup folder",
                    Command = file,
                    Suspicious = false,
                    Severity = "Info"
                });
            }
        }
        return list;
    }

    private static List<AuditItem> ScanWinlogon()
    {
        var list = new List<AuditItem>();
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var key = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon");
        if (key == null) return list;

        foreach (var valueName in new[] { "Shell", "Userinit" })
        {
            var value = key.GetValue(valueName)?.ToString() ?? "";
            if (value.Length == 0) continue;
            bool defaultShell = value.Trim().Equals("explorer.exe", StringComparison.OrdinalIgnoreCase);
            bool defaultUserinit = value.Trim().Equals(@"C:\Windows\system32\userinit.exe,", StringComparison.OrdinalIgnoreCase) ||
                                   value.Trim().Equals(@"C:\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase);
            if (!defaultShell && !defaultUserinit)
            {
                list.Add(Classify($"Winlogon\\{valueName}", @"Registry: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
                    "Winlogon", value, hasFile: true, isBuiltIn: false));
            }
        }
        return list;
    }

    private static List<AuditItem> ScanIfeo()
    {
        var list = new List<AuditItem>();
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var ifeo = baseKey.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
        if (ifeo == null) return list;

        foreach (var subName in ifeo.GetSubKeyNames())
        {
            using var sub = ifeo.OpenSubKey(subName);
            var debugger = sub?.GetValue("Debugger")?.ToString() ?? "";
            if (debugger.Length == 0) continue;
            list.Add(new AuditItem
            {
                Name = subName,
                Location = @"HKLM\...\Image File Execution Options\" + subName,
                Source = "IFEO debugger",
                Command = debugger,
                Suspicious = true,
                Severity = "High",
                Reason = "Image hijack: every launch of this executable is redirected through a custom debugger."
            });
        }
        return list;
    }

    private static List<AuditItem> ScanServices()
    {
        var list = new List<AuditItem>();
        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using var services = baseKey.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (services == null) return list;

        foreach (var name in services.GetSubKeyNames())
        {
            try
            {
                using var svc = services.OpenSubKey(name);
                if (svc == null) continue;
                int type = svc.GetValue("Type") is int t ? t : 0;
                if ((type & 0x30) == 0) continue; // only Win32 service/driver entries

                var image = svc.GetValue("ImagePath")?.ToString() ?? "";
                if (image.Length == 0) continue;

                var cleanPath = image.Trim().Trim('"');
                if (cleanPath.StartsWith(@"\??\", StringComparison.Ordinal)) cleanPath = cleanPath[4..];
                if (!File.Exists(cleanPath)) continue; // missing binary: nothing to inspect

                var audit = Classify(name, @"Registry: HKLM\SYSTEM\CurrentControlSet\Services\" + name, "Service", image,
                    hasFile: true, isBuiltIn: false);

                // Unsigned binaries living outside the standard locations are worth flagging.
                bool outsideWindows = !cleanPath.StartsWith(Environment.GetFolderPath(Environment.SpecialFolder.Windows), StringComparison.OrdinalIgnoreCase);
                if (outsideWindows)
                {
                    audit = new AuditItem
                    {
                        Name = audit.Name, Location = audit.Location, Source = audit.Source, Command = audit.Command,
                        Suspicious = true,
                        Severity = string.Compare(audit.Severity, "Medium", StringComparison.OrdinalIgnoreCase) >= 0 ? audit.Severity : "Medium",
                        Reason = (audit.Reason.Length > 0 ? audit.Reason + "; " : "") + "Service binary located outside the Windows directory."
                    };
                }
                list.Add(audit);
            }
            catch { /* skip unreadable service entries */ }
        }
        return list;
    }

    private static List<AuditItem> ScanScheduledTasks()
    {
        var list = new List<AuditItem>();
        try
        {
            var tasksDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Tasks");
            if (!Directory.Exists(tasksDir)) return list;
            // Best effort: scheduled task XML files are plain-text and may be readable without admin rights.
            foreach (var file in Directory.EnumerateFiles(tasksDir))
            {
                try
                {
                    var xml = File.ReadAllText(file, Encoding.UTF8);
                    if (xml.Contains("<LogonTrigger", StringComparison.OrdinalIgnoreCase) ||
                        xml.Contains("<BootTrigger", StringComparison.OrdinalIgnoreCase))
                    {
                        var cmd = Regex.Match(xml, @"<Command>(.*?)</Command>", RegexOptions.Singleline);
                        var args = Regex.Match(xml, @"<Arguments>(.*?)</Arguments>", RegexOptions.Singleline);
                        var cmdText = (cmd.Success ? cmd.Groups[1].Value : "") + " " + (args.Success ? args.Groups[1].Value : "");
                        var name = Path.GetFileName(file);
                        list.Add(Classify(name, "File: " + file, "Scheduled task", cmdText.Trim(), hasFile: true, isBuiltIn: false));
                    }
                }
                catch { /* unreadable task file */ }
            }
        }
        catch { }
        return list;
    }

    private static AuditItem Classify(string name, string location, string source, string command, bool hasFile, bool isBuiltIn)
    {
        var reasons = new List<string>();
        string severity = "Info";

        if (SuspiciousCommand.IsMatch(command))
        {
            reasons.Add("Command uses a scripting host, temp path or download technique");
            severity = "High";
        }
        if (location.StartsWith(@"Registry: HKLM\...", StringComparison.Ordinal) && !hasFile)
        {
            reasons.Add("Target file does not exist");
            severity = "Low";
        }
        if (isBuiltIn) severity = "Info";

        return new AuditItem
        {
            Name = name,
            Location = location,
            Source = source,
            Command = command,
            Suspicious = reasons.Count > 0,
            Severity = severity,
            Reason = string.Join("; ", reasons)
        };
    }

    private static bool FileReferenceExists(string command)
    {
        var path = ExtractExecutablePath(command);
        return path != null && File.Exists(path);
    }

    public static string? ExtractExecutablePath(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var cmd = command.Trim();
        if (cmd.StartsWith('"'))
        {
            int end = cmd.IndexOf('"', 1);
            if (end > 1) return cmd[1..end];
        }
        int space = cmd.IndexOf(' ');
        return space > 0 ? cmd[..space] : cmd;
    }
}
