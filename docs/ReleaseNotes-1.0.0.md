## Sentinel AV 1.0.0

First public release of Sentinel AV, a signature and heuristic antivirus for Windows (C# / WPF, .NET 8).

### Download

- `SentinelAV-1.0.0-win-x64.zip` - portable build. Extract anywhere and run `SentinelAV.exe`. Self-contained: no .NET runtime is required. Keep the `signatures` folder next to the executable.

### What is included

- Five detection layers: SHA-256 hash signatures, extension heuristics, executable (entropy + PE) heuristics, byte-pattern signatures with `??` wildcards, YARA-style content rules.
- Quick, full and custom-folder scans with progress, cancellation and scan history.
- Quarantine vault with restore and permanent delete; real-time detections are quarantined automatically (configurable).
- Real-time protection on Desktop, Documents, Downloads and Temp.
- Autorun persistence audit (Run keys, startup folders, Winlogon, IFEO, services, scheduled tasks), run at startup and on demand.
- Settings page for thresholds, exclusions, autostart and toggles.

### Notes

- The executables are **not code-signed** - Windows SmartScreen may warn on first launch.
- Requires Windows 10 1809 or later, x64.
- User data lives in `%LOCALAPPDATA%\SentinelAV`; uninstall by deleting the program folder and that directory.
- Quarantined files are obfuscated, not encrypted.

### Checksum

SHA-256 of `SentinelAV-1.0.0-win-x64.zip`:

```
daa5b27cbc134e14c52e9e1652cfa33f98916bc4f398a60b49b711516b4ef194
```

### License

MIT - see the `LICENSE` file in the repository.
