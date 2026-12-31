## Sentinel AV 1.1.0

Adds signed signature updates, so the detection rules can be refreshed from the internet (or a local folder) without
reinstalling the program.

### Download

- `SentinelAV-1.1.0-win-x64.zip` - portable build. Extract anywhere and run `SentinelAV.exe`. Self-contained: no .NET runtime is required. Keep the `signatures` folder next to the executable; it is used as the shipped baseline.

### What is new in 1.1.0

- **Signature updates.** The Signatures page has a "Check for updates" button and an "Install update" button. The app downloads `rules.json` + `signatures.json` + the rule files, verifies an Ed25519 signature over the manifest, checks the exact size and SHA-256 of every file, and only then installs the set. Files are written through temp files with rollback, and the running scanner is reloaded.
- **Default update source**: `https://raw.githubusercontent.com/gito369/SentinelAV/signatures/` (the `signatures` branch of this repository). An HTTPS URL or a local folder can be configured on the Settings page.
- **User-layer rules win.** Updated rules are installed to `%LOCALAPPDATA%\SentinelAV` (`Signatures.db`, `BinarySignatures.db`, `yara\*.yar`) and take precedence over the `signatures` folder shipped next to the executable. Existing 1.0.x rules are migrated to the user layer once on first start.
- **Startup check.** When "Check for updates on startup" is on (default), the app silently checks for a newer signed rule set after launch and shows it in the Signatures banner.
- **First published rule set 1.0.1** is already available and will be picked up by a check.

### Verification details

- Signature algorithm: Ed25519 (RFC 8032). The trusted public key is compiled into the application; the private signing key is not in the repository.
- Canonical payload: `sentinel-av-signatures/1`, version, published time, minimum app version, then `<sha256> <size> <path>` lines sorted by path.
- Only `Signatures.db`, `BinarySignatures.db` and `yara/*.yar` may be delivered; path traversal is rejected.
- Versions must increase (numeric dotted comparison); a manifest that requires a newer app version is offered but not installed.

### Notes

- The executables are **not code-signed** - Windows SmartScreen may warn on first launch.
- Requires Windows 10 1809 or later, x64.
- User data lives in `%LOCALAPPDATA%\SentinelAV` (settings, quarantine, history, installed rule updates).
- Quarantined files are obfuscated, not encrypted.

### Checksum

SHA-256 of `SentinelAV-1.1.0-win-x64.zip`:

```
ed07fdceca913be79804ff9c9a4dd2dfdeaeb99c55d35cdd63ed8626c2cedae8
```

### License

MIT - see the `LICENSE` file in the repository.
