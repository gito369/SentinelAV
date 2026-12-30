# Sentinel AV

A custom-signature antivirus application for Windows, written in C# / WPF on .NET 8.

Sentinel AV combines exact hash matching with heuristic and content-based detection, a
quarantine vault, real-time folder monitoring and an autorun persistence audit. It is
designed as a small, readable reference implementation rather than a competing
commercial product.

## Features

- **Five detection layers** per file:
  1. SHA-256 hash signatures (exact known-bad, early exit)
  2. Extension heuristics (suspicious types, double extensions)
  3. Executable heuristics (entropy threshold, PE import APIs, PE structural anomalies)
  4. Byte-pattern signatures (hex with `??` wildcards, pinned offset or search-anywhere)
  5. YARA-style content rules (quoted literals + hex patterns, `N of them` / `all of them` / `$id`)
- **Scans**: quick (Desktop, Documents, Downloads, Temp), full (profile and program folders) and
  custom folder, parallel, cancellable, with persisted scan history.
- **Quarantine vault**: XOR-obfuscated payloads with a JSON index; restore and permanent delete.
- **Real-time protection**: `FileSystemWatcher` on Desktop, Documents, Downloads and Temp, with a
  short debounce for files still being written, optional auto-quarantine of detections and a
  retry path for files that are briefly locked.
- **Persistence audit**: Run keys, startup folders, Winlogon, IFEO debuggers, services and
  scheduled tasks; runs at startup and on demand, flags suspicious commands and surfaces a
  dashboard banner.
- **Settings**: thresholds, exclusions, autostart, real-time and auto-quarantine toggles,
  persisted to `%LOCALAPPDATA%\SentinelAV\settings.json`.

## Repository layout

```
SentinelAV.slnx            solution file
src/Sentinel.Core/         engine, signatures, scanning, quarantine, monitoring, audit
src/Sentinel.App/          WPF application (SentinelAV.exe)
src/Sentinel.Core/signatures/  shipped rule files (hash DB, byte-pattern DB, *.yar)
tests/Sentinel.Tests/      console test runner (no external test framework)
scripts/verify-xaml.ps1    static XAML / event-handler / resource consistency check
scripts/package.ps1        builds portable and framework-dependent release packages
docs/ReleaseReadme.html    end-user release notes shipped in the zip
```

## Build and test

Requires the .NET 8 SDK on Windows.

```powershell
dotnet build SentinelAV.slnx
dotnet run --project tests/Sentinel.Tests/Sentinel.Tests.csproj
```

The test runner prints `Passed: 36, Failed: 0` on a clean tree.

## Run

```powershell
dotnet run --project src/Sentinel.App/Sentinel.App.csproj
```

or start `src/Sentinel.App/bin/Debug/net8.0-windows/SentinelAV.exe` directly.

The `signatures` folder must sit next to the executable: rule files are loaded from
`AppContext.BaseDirectory/signatures`. User rule overrides live in `%LOCALAPPDATA%\SentinelAV`
(`Signatures.db`, `BinarySignatures.db`, `yara\*.yar`).

## Packaging

```powershell
powershell -File scripts/package.ps1
```

Produces:

| Output | Description |
| --- | --- |
| `publish\SentinelAV\` | self-contained single-file `SentinelAV.exe` (no runtime required) |
| `publish\SentinelAV-fx\` | framework-dependent build (needs .NET 8 Desktop Runtime) |
| `publish\SentinelAV-1.0.0-win-x64.zip` | portable build + signatures + release notes |

Code signing is optional: set `SENTINEL_CERT_PFX` and `SENTINEL_CERT_PASSWORD` (or
`SENTINEL_CERT_THUMBPRINT` for a certificate in the Windows store) and the script signs both
executables with `signtool` from the Windows SDK. Without a certificate the binaries are left
unsigned and the script prints a warning.

## Signature formats

Hash database (`signatures/Signatures.db`), one rule per line, `#` starts a comment:

```
SHA256 | RuleName | Severity | Description
```

Byte-pattern database (`signatures/BinarySignatures.db`), INI-like blocks accepting `:` or `=`:

```
[RuleName]
severity: High
description: ...
pattern: 4D 5A 90 ?? 12 34
offset: 0
```

`offset: 0` (or omitted) searches the 1 MB head window anywhere; a positive offset pins the match.

YARA-style rules (`signatures/yara/*.yar`) support `meta` (`severity`, `description`), `strings`
with quoted literals or hex patterns using `??` wildcards, and conditions `N of them`,
`all of them`, `any of them`, or a single `$id`.

## Limitations

- Detection coverage is fixture-based; the project has not been evaluated against live malware.
- Quarantine payloads are obfuscated, not encrypted; treat the vault as a recovery aid.
- Real-time quarantine can fail for files held open by another process; the UI reports this.
- No installer is produced; the zip archive is the distribution unit.

## License

No license file is included; all rights reserved by the author unless stated otherwise.
