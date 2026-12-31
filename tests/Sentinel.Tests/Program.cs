using Sentinel.Core.Engine;
using Sentinel.Core.Models;

namespace Sentinel.Tests;

/// <summary>
/// Minimal assertion runner (no external dependencies) covering the core engine.
/// </summary>
internal static class Program
{
    private static int _passed, _failed;

    private static async Task<int> Main()
    {
        var root = Path.Combine(Path.GetTempPath(), "sentinel-tests-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);

        // Optional: verify a published, signed update folder through the real client path
        // (used after scripts\publish-signatures.ps1; not part of the regular suite).
        var verifyFolder = Environment.GetEnvironmentVariable("SENTINEL_VERIFY_UPDATE_FOLDER");
        if (!string.IsNullOrWhiteSpace(verifyFolder))
        {
            var verified = await VerifyPublishedUpdate(verifyFolder!, root);
            Console.WriteLine($"Passed: {_passed}, Failed: {_failed}");
            return verified && _failed == 0 ? 0 : 1;
        }

        try
        {
            var sigPath = Path.Combine(root, "Signatures.db");
            File.WriteAllText(sigPath,
                "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f | EICAR-Test-File | High | Test string\n");
            var sigs = new SignatureDatabase(sigPath);
            var scanner = new EngineScanner(sigs);

            Test("signature db loads 1 rule", sigs.Count == 1);

            // 1. EICAR hash threshold
            var eicar = Path.Combine(root, "eicar.txt");
            File.WriteAllText(eicar, @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
            var r = scanner.Scan(eicar);
            Test("EICAR detected by hash signature", r.IsThreat && r.Detections.Any(d => d.RuleName == "EICAR-Test-File"));

            // 2. Clean text file
            var clean = Path.Combine(root, "notes.txt");
            File.WriteAllText(clean, "hello world, this is a clean file.");
            Test("clean text file has no detections", !scanner.Scan(clean).IsThreat);

            // 3. Double extension
            var dbl = Path.Combine(root, "invoice.pdf.exe");
            File.WriteAllText(dbl, "harmless");
            r = scanner.Scan(dbl);
            Test("double extension flagged High", r.Detections.Any(d => d.Type == ThreatType.DoubleExtension && d.Severity == ThreatSeverity.High));

            // 4. Suspicious extension
            var scr = Path.Combine(root, "photo.scr");
            File.WriteAllText(scr, "harmless");
            r = scanner.Scan(scr);
            Test("suspicious extension flagged", r.Detections.Any(d => d.Type == ThreatType.SuspiciousExtension));

            // 5. High entropy exe
            var rng = new Random(42);
            var packed = Path.Combine(root, "packed.exe");
            var data = new byte[128 * 1024];
            rng.NextBytes(data);
            File.WriteAllBytes(packed, data);
            r = scanner.Scan(packed);
            Test("high entropy executable flagged", r.Detections.Any(d => d.Type == ThreatType.HighEntropy));

            // 6. PE import heuristic (synthetic PE with three "suspicious" imports)
            var exe = Path.Combine(root, "quiet.exe");
            WriteMinimalPe(exe, "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread");
            r = scanner.Scan(exe);
            Test("suspicious PE imports flagged", r.Detections.Any(d => d.Type == ThreatType.SuspiciousImports));

            // 6b. PE structural anomaly scoring
            var pe = PeAnalyzer.Analyze(File.ReadAllBytes(exe));
            Test("PE analyzer parses synthetic PE", pe.IsValid && pe.Sections.Count == 1);
            var anomalies = PeAnalyzer.ScoreAnomalies(pe);
            Test("PE anomaly scoring returns reasons", anomalies.Count >= 1);

            // 7. Quarantine round trip
            var qdir = Path.Combine(root, "quarantine");
            var q = new QuarantineManager(qdir);
            var victim = Path.Combine(root, "victim.exe");
            var origBytes = System.Text.Encoding.UTF8.GetBytes("PAYLOAD-BYTES-1234567890");
            File.WriteAllBytes(victim, origBytes);
            var det = new Detection { FilePath = victim, RuleName = "Test-Rule", Severity = ThreatSeverity.High, Size = origBytes.Length, Sha256 = "abc" };
            var item = q.Quarantine(det);
            Test("quarantine moves file", !File.Exists(victim) && File.Exists(item.QuarantinePath));
            Test("vault copy is obfuscated (not plaintext)", !File.ReadAllBytes(item.QuarantinePath).SequenceEqual(origBytes));
            Test("index persists and reloads", new QuarantineManager(qdir).Items.Count == 1);
            Test("restore returns original bytes", q.Restore(item.Id) && File.ReadAllBytes(victim).SequenceEqual(origBytes) && !File.Exists(item.QuarantinePath));

            // 8. ScanService custom target + progress
            var scanDir = Path.Combine(root, "scanme");
            Directory.CreateDirectory(scanDir);
            File.Copy(eicar, Path.Combine(scanDir, "eicar-copy.txt"));
            File.WriteAllText(Path.Combine(scanDir, "clean1.txt"), "clean");
            File.WriteAllText(Path.Combine(scanDir, "clean2.txt"), "clean");
            var progress = new List<ScanProgress>();
            var found = new List<ScanResult>();
            var svc = new ScanService(scanner);
            await svc.ScanAsync(ScanTarget.Custom,
                new SyncProgress<ScanProgress>(p => progress.Add(p)),
                new SyncProgress<ScanResult>(x => found.Add(x)),
                CancellationToken.None, scanDir);
            Test("ScanService scans 3 files and reports 1 threat",
                progress.Last().Total == 3 && found.Count == 1 && progress.Last().IsCompleted);

            // 9. Cancellation
            var cts = new CancellationTokenSource();
            cts.Cancel();
            bool cancelled = false;
            try { await svc.ScanAsync(ScanTarget.Custom, null, null, cts.Token, scanDir); }
            catch (OperationCanceledException) { cancelled = true; }
            Test("cancelled scan throws OperationCanceledException", cancelled);

            // 10. Realtime monitor catches a new file
            var watchDir = Path.Combine(root, "watch");
            Directory.CreateDirectory(watchDir);
            using var monitor = new RealtimeMonitor(scanner);
            var tcs = new TaskCompletionSource<ScanResult>(TaskCreationOptions.RunContinuationsAsynchronously);
            monitor.Detection += res => tcs.TrySetResult(res);
            monitor.Start(new[] { watchDir });
            await Task.Delay(200);
            File.Copy(eicar, Path.Combine(watchDir, "dropped.txt"));
            var completed = await Task.WhenAny(tcs.Task, Task.Delay(5000));
            Test("realtime monitor detects dropped EICAR file",
                completed == tcs.Task && tcs.Task.Result.Detections.Any(d => d.RuleName == "EICAR-Test-File"));
            monitor.Stop();

            // 11. Binary signature database
            var binPath = Path.Combine(root, "BinarySignatures.db");
            File.WriteAllText(binPath, "[Test-Pattern]\nseverity = High\ndescription = test\npattern = 4D 5A 90 ?? 12 34\n");
            var bin = new BinarySignatureDatabase();
            bin.Load(binPath);
            Test("binary signature loads", bin.Count == 1 && bin.Errors.Count == 0);
            Test("binary signature matches with wildcard", BinarySignatureDatabase.MatchesAt(
                new byte[] { 0x4D, 0x5A, 0x90, 0xAA, 0x12, 0x34 }, 0, bin.Signatures[0].Bytes, bin.Signatures[0].Mask));
            Test("binary signature rejects wrong byte", !BinarySignatureDatabase.MatchesAt(
                new byte[] { 0x4D, 0x5A, 0x90, 0xAA, 0x12, 0x35 }, 0, bin.Signatures[0].Bytes, bin.Signatures[0].Mask));

            // 12. YARA-style rules
            var yaraDir = Path.Combine(root, "yara");
            Directory.CreateDirectory(yaraDir);
            File.WriteAllText(Path.Combine(yaraDir, "t.yar"), """
                rule Test_Strings {
                    meta:
                        severity = "High"
                        description = "two strings"
                    strings:
                        $a = "hello"
                        $b = "world"
                    condition:
                        all of them
                }
                rule Test_Hex {
                    meta:
                        severity = "Low"
                        description = "hex wildcard"
                    strings:
                        $h = { 4D 5A ?? 90 }
                    condition:
                        1 of them
                }
                """);
            var yara = new YaraRuleSet();
            yara.LoadDirectory(yaraDir);
            Test("yara rules load", yara.Count == 2 && yara.Errors.Count == 0);
            var yaraFile = Path.Combine(root, "sampled.bin");
            // NOTE: \xNN escapes are NOT processed in a raw string literal, so build the payload explicitly.
            // Layout satisfies both YARA rules: "hello world" literal, hex { 4D 5A ?? 90 }, and binary pattern 4D 5A 90 ?? 12 34.
            var yaraBytes = System.Text.Encoding.ASCII.GetBytes("hello world ")
                .Concat(new byte[] { 0x4D, 0x5A, 0x90, 0x77, 0x12, 0x34 })
                .Concat(new byte[] { 0x4D, 0x5A, 0x00, 0x90 })
                .Concat(System.Text.Encoding.ASCII.GetBytes(" rest")).ToArray();
            File.WriteAllBytes(yaraFile, yaraBytes);
            var mr = yara.Rules.First(x => x.Name == "Test_Strings").Matches(File.ReadAllBytes(yaraFile));
            Test("yara string condition matches", mr);
            Test("yara string condition does not match partial content", !yara.Rules.First(x => x.Name == "Test_Strings").Matches(System.Text.Encoding.ASCII.GetBytes("hello only")));
            Test("yara hex wildcard matches", yara.Rules.First(x => x.Name == "Test_Hex").Matches(File.ReadAllBytes(yaraFile)));

            // 13. EngineScanner YARA integration + exclusions
            var settings = new AppSettings { EnableYaraRules = true };
            var scanner2 = new EngineScanner(sigs, bin, yara, settings);
            // Content ("hello world" + hex marker) must be detectable regardless of file extension.
            var r2 = scanner2.Scan(yaraFile);
            Test("engine reports yara rule detection", r2.Detections.Any(d => d.Type == ThreatType.YaraRule && d.RuleName == "Test_Strings"));
            Test("engine reports binary signature detection", r2.Detections.Any(d => d.Type == ThreatType.BinarySignature && d.RuleName == "Test-Pattern"));

            // 13b. Binary signatures are searchable anywhere in the head window when no offset is pinned.
            var binMid = Path.Combine(root, "mid-signature.bin");
            var midBytes = System.Text.Encoding.ASCII.GetBytes("PREFIX-PADDING-").Concat(new byte[] { 0x4D, 0x5A, 0x90, 0x77, 0x12, 0x34 }).Concat(System.Text.Encoding.ASCII.GetBytes("-SUFFIX")).ToArray();
            File.WriteAllBytes(binMid, midBytes);
            var midResult = scanner2.Scan(binMid);
            Test("binary signature matches at non-zero offset", midResult.Detections.Any(d => d.Type == ThreatType.BinarySignature && d.RuleName == "Test-Pattern"));
            // Whole-file hex pattern scan requires the head buffer to contain the pattern (offset < 1 MB).
            var hexYara = new YaraRuleSet();
            hexYara.LoadDirectory(yaraDir);
            Test("yara hex wildcard matches", hexYara.Rules.First(x => x.Name == "Test_Hex").Matches(File.ReadAllBytes(yaraFile)));

            settings.ExcludedPaths.Add(Path.Combine(root, "excluded"));
            Directory.CreateDirectory(Path.Combine(root, "excluded"));
            var ex = Path.Combine(root, "excluded", "eicar.txt");
            File.Copy(eicar, ex);
            Test("excluded path is skipped", !scanner2.Scan(ex).IsThreat);
            settings.ExcludedExtensions.Add(".scr");
            var sr = Path.Combine(root, "excluded.scr");
            File.WriteAllText(sr, "x");
            Test("excluded extension is skipped", !scanner2.Scan(sr).IsThreat);

            // 14. Settings persistence
            var settingsPath = Path.Combine(root, "settings.json");
            var s = new AppSettings { RealTimeEnabled = false, StartWithWindows = true, PeAnomalyThreshold = 5, ExcludedPaths = { @"C:\Temp" } };
            s.Save(settingsPath);
            var s2 = AppSettings.Load(settingsPath);
            Test("settings persist round-trip", !s2.RealTimeEnabled && s2.StartWithWindows && s2.PeAnomalyThreshold == 5 && s2.ExcludedPaths.Contains(@"C:\Temp"));
            Test("settings missing file yields defaults", AppSettings.Load(Path.Combine(root, "nope.json")).EntropyThreshold == 735);

            // 15. Scan history persistence
            var history = new ScanHistory(Path.Combine(root, "history.json"));
            history.Add(new ScanRecord { Kind = "Quick", FilesScanned = 10, ThreatsFound = 1, ElapsedSeconds = 2.5 });
            history.Add(new ScanRecord { Kind = "Full", FilesScanned = 100, ThreatsFound = 0, ElapsedSeconds = 12.1 });
            var history2 = new ScanHistory(Path.Combine(root, "history.json"));
            Test("history persists newest-first", history2.Records.Count == 2 && history2.Records[0].Kind == "Full");
            history2.Clear();
            Test("history clears", new ScanHistory(Path.Combine(root, "history.json")).Records.Count == 0);

            // 16. ScanAndCaptureAsync returns a record
            var outcome = await svc.ScanAndCaptureAsync(ScanTarget.Custom, null, null, CancellationToken.None, scanDir);
            Test("capture returns scan record", outcome.Record != null && outcome.Record.FilesScanned == 3 && outcome.ThreatsFound == 1);

            // 17. Persistence auditor (smoke: must not throw and must produce structured output)
            var audit = PersistenceAuditor.Run();
            Test("persistence audit runs", audit.Count >= 0);
            Test("extract executable path handles quoted commands", PersistenceAuditor.ExtractExecutablePath("\"C:\\Program Files\\App\\app.exe\" --silent") == @"C:\Program Files\App\app.exe");

            await SignatureUpdaterTests(root);
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
        }

        Console.WriteLine();
        Console.WriteLine($"Passed: {_passed}, Failed: {_failed}");
        return _failed == 0 ? 0 : 1;
    }

    /// <summary>Signature update channel: manifest parsing, Ed25519 verification, staging, apply, rollback.</summary>
    private static async Task SignatureUpdaterTests(string root)
    {
        const string publicKeyHex = "918017fdb7cc5342c97671a55b70ec36d537d43a4dbd977b74d8fa040c4909ac";

        // Signed vector produced with the matching private key (OpenSSL Ed25519, pure).
        const string vectorSignature = "G9sofHXJ8dzSOOZefv5Gw/xjliEkZCHqrpfuv5XhL7n/QEUCm78tNhiQHNIQPqtRH+6hQ8zgP6HxEy6J7CbhAA==";
        var vector = new UpdateManifest { Version = "1.0.1", Published = "2026-12-31T00:00:00Z", MinAppVersion = "1.0.0" };
        Test("canonical payload matches the signed vector", vector.CanonicalPayload == "sentinel-av-signatures/1\nversion:1.0.1\npublished:2026-12-31T00:00:00Z\nminAppVersion:1.0.0\n");
        Test("ed25519 verifies the signed vector", Ed25519Verifier.VerifyHex(publicKeyHex, vector.CanonicalPayload, vectorSignature));
        Test("ed25519 rejects a modified payload", !Ed25519Verifier.VerifyHex(publicKeyHex, vector.CanonicalPayload.Replace("1.0.1", "1.0.2"), vectorSignature));
        Test("ed25519 rejects a wrong key", !Ed25519Verifier.VerifyHex(new string('0', 64), vector.CanonicalPayload, vectorSignature));

        // Two-file vector: the ordered file list is part of the signed payload.
        const string twoFileSig = "mXcS85AjL6bfp7tz/JdxLS6F5gaON29AOoeANLsOJ9t9B1C2ZHZpEO1R+Y/BAe3/SBA19cApxG89h7psxpwoAA==";
        var twoFile = new UpdateManifest
        {
            Version = "1.0.1", Published = "2026-12-31T00:00:00Z", MinAppVersion = "1.0.0",
            Files =
            {
                new UpdateFile { Path = "yara/new.yar", Sha256 = new string('b', 64), Size = 200 },
                new UpdateFile { Path = "Signatures.db", Sha256 = new string('a', 64), Size = 100 }
            }
        };
        Test("file order does not change the canonical payload", Ed25519Verifier.VerifyHex(publicKeyHex, twoFile.CanonicalPayload, twoFileSig));

        // Manifest validation.
        Test("manifest accepts rule paths", UpdateManifestSigner.IsSafeRelativePath("Signatures.db") && UpdateManifestSigner.IsSafeRelativePath("yara/new.yar"));
        Test("manifest rejects traversal and stray paths",
            !UpdateManifestSigner.IsSafeRelativePath("../evil.db")
            && !UpdateManifestSigner.IsSafeRelativePath("yara/../evil.yar")
            && !UpdateManifestSigner.IsSafeRelativePath("C:/Windows/evil.db")
            && !UpdateManifestSigner.IsSafeRelativePath("other.db")
            && !UpdateManifestSigner.IsSafeRelativePath("yara/evil.txt")
            && !UpdateManifestSigner.IsSafeRelativePath("//server/share/yara/a.yar"));

        // Version comparison.
        Test("version compare handles multi-digit parts", SignatureUpdater.CompareVersions("1.10", "1.9") > 0 && SignatureUpdater.CompareVersions("1.0.1", "1.0.1") == 0 && SignatureUpdater.CompareVersions("1.0.0", "1.0.1") < 0);

        // ---- End-to-end against a local directory source ----
        var srcDir = Path.Combine(root, "update-source");
        var userDir = Path.Combine(root, "user-layer");
        var shippedDir = Path.Combine(root, "shipped-layer");
        Directory.CreateDirectory(Path.Combine(srcDir, "yara"));
        Directory.CreateDirectory(shippedDir);
        Directory.CreateDirectory(userDir);

        var updateHashPath = Path.Combine(srcDir, "Signatures.db");
        File.WriteAllText(updateHashPath,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f | EICAR-Test-File | High | test string\n"
            + "1111111111111111111111111111111111111111111111111111111111111111 | Update-Added-Rule | High | added by the signed update\n");
        var updateYaraPath = Path.Combine(srcDir, "yara", "updates.yar");
        File.WriteAllText(updateYaraPath, "rule Update_Marker { meta: severity = \"Low\" description = \"marker\" strings: $a = \"SENTINEL-UPDATE-MARKER\" condition: 1 of them }");
        File.WriteAllText(Path.Combine(srcDir, "BinarySignatures.db"), "# no binary signatures\n");
        File.WriteAllText(Path.Combine(shippedDir, "Signatures.db"), "# shipped\n");

        var manifestV2 = new UpdateManifest
        {
            Version = "1.0.1", Published = "2026-12-31T00:00:00Z", MinAppVersion = "1.0.0",
            Files =
            {
                new UpdateFile { Path = "Signatures.db", Sha256 = Sha256File(updateHashPath), Size = new FileInfo(updateHashPath).Length },
                new UpdateFile { Path = "BinarySignatures.db", Sha256 = Sha256File(Path.Combine(srcDir, "BinarySignatures.db")), Size = new FileInfo(Path.Combine(srcDir, "BinarySignatures.db")).Length },
                new UpdateFile { Path = "yara/updates.yar", Sha256 = Sha256File(updateYaraPath), Size = new FileInfo(updateYaraPath).Length }
            }
        };
        void PublishSource(UpdateManifest m, string signature)
        {
            File.WriteAllText(Path.Combine(srcDir, "rules.json"), System.Text.Json.JsonSerializer.Serialize(m, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
            File.WriteAllText(Path.Combine(srcDir, "signatures.json"), "{\"signature\":\"" + signature + "\"}");
        }

        var updater = new SignatureUpdater(userDir, shippedDir, publicKeyHex);
        PublishSource(manifestV2, twoFileSig); // wrong signature for this manifest
        var bad = await updater.CheckAsync(srcDir, "1.0.0");
        Test("update with a forged manifest signature is refused", bad.Error != null && !bad.UpdateAvailable);

        PublishSource(manifestV2, vectorSignature); // signature of a different payload
        bad = await updater.CheckAsync(srcDir, "1.0.0");
        Test("update whose manifest does not match its signature is refused", bad.Error != null && !bad.UpdateAvailable);

        // A correctly signed manifest (valid vector) has no files -> check fails cleanly.
        var signedEmpty = new UpdateManifest { Version = "1.0.1", Published = "2026-12-31T00:00:00Z", MinAppVersion = "1.0.0",
            Files = { new UpdateFile { Path = "Signatures.db", Sha256 = new string('a', 64), Size = 100 },
                      new UpdateFile { Path = "yara/new.yar", Sha256 = new string('b', 64), Size = 200 } } };
        PublishSource(signedEmpty, twoFileSig);
        var missing = await updater.CheckAsync(srcDir, "1.0.0");
        Test("signed manifest naming absent files fails cleanly", missing.Error != null && !missing.UpdateAvailable);

        // ---- Positive path: a real signed manifest covering real files ----
        // Vector generated offline with the matching private key for:
        //   Signatures.db (1 byte "X") and yara/patched.yar (10 bytes "YYYYYYYYYY")
        const string realSig = "MeFQyzb38l4kzzD5ix3t8BsZjPirvifHav39LtrWWNydLliPJQvDsW5OFS+k1s0miz78VztDt3bG3XwmbC8aAQ==";
        var realDir = Path.Combine(root, "update-real");
        Directory.CreateDirectory(Path.Combine(realDir, "yara"));
        File.WriteAllText(Path.Combine(realDir, "Signatures.db"), "X");
        File.WriteAllText(Path.Combine(realDir, "yara", "patched.yar"), "YYYYYYYYYY");
        var realManifest = new UpdateManifest
        {
            Version = "1.0.1", Published = "2026-12-31T00:00:00Z", MinAppVersion = "1.0.0",
            Files =
            {
                new UpdateFile { Path = "Signatures.db", Sha256 = Sha256File(Path.Combine(realDir, "Signatures.db")), Size = 1 },
                new UpdateFile { Path = "yara/patched.yar", Sha256 = Sha256File(Path.Combine(realDir, "yara", "patched.yar")), Size = 10 }
            }
        };
        File.WriteAllText(Path.Combine(realDir, "rules.json"), System.Text.Json.JsonSerializer.Serialize(realManifest, new System.Text.Json.JsonSerializerOptions { WriteIndented = true }));
        File.WriteAllText(Path.Combine(realDir, "signatures.json"), "{\"signature\":\"" + realSig + "\"}");

        var good = await updater.CheckAsync(realDir, "1.0.0");
        Test("signed manifest with matching files is accepted and staged", good.UpdateAvailable && good.Error == null && good.LatestVersion == "1.0.1");

        // Tamper with the staged file on disk: the download hash check must catch it.
        File.WriteAllText(Path.Combine(realDir, "Signatures.db"), "Z"); // size still 1, hash differs
        var tampered = await updater.CheckAsync(realDir, "1.0.0");
        Test("downloaded file with a tampered hash is refused", tampered.Error != null && !tampered.UpdateAvailable);
        File.WriteAllText(Path.Combine(realDir, "Signatures.db"), "X");

        // Restage the good update, then apply it.
        var again = await updater.CheckAsync(realDir, "1.0.0");
        Test("restaged update is ready", again.UpdateAvailable);
        var applied = updater.ApplyStaged();
        Test("apply installs files into the user layer", applied.Success && File.ReadAllText(Path.Combine(userDir, "Signatures.db")) == "X"
            && File.ReadAllText(Path.Combine(userDir, "yara", "patched.yar")) == "YYYYYYYYYY");
        Test("apply writes the installed-version marker", updater.AppliedVersion == "1.0.1" && File.Exists(updater.StatePath));

        // State survives a restart: a fresh updater reads the marker and reports up to date.
        var updater2 = new SignatureUpdater(userDir, shippedDir, publicKeyHex);
        updater2.LoadState();
        Test("installed version is persisted across instances", updater2.AppliedVersion == "1.0.1");
        Test("no second apply without a staged update", !updater2.ApplyStaged().Success);

        // Downgrade / equal version: nothing to do.
        var upToDate = await updater.CheckAsync(realDir, "1.0.0");
        Test("same version reports up to date", !upToDate.UpdateAvailable && upToDate.Error == null);

        // JSON round-trip through the parser the app uses: a manifest written by any tool
        // with the documented field names must parse, and a case variant must also parse.
        var parsedManifest = UpdateManifest.Parse(File.ReadAllText(Path.Combine(realDir, "rules.json")), out var parseEvil);
        Test("manifest JSON round-trip parses", parsedManifest != null && parseEvil == "" && parsedManifest!.Files.Count == 2);
        Test("manifest JSON accepts case-insensitive field names",
            UpdateManifest.Parse("{\"Schema\":\"sentinel-av-signatures/1\",\"Version\":\"1.0.2\",\"Files\":[{\"Path\":\"Signatures.db\",\"Sha256\":\"" + new string('a', 64) + "\",\"Size\":1}]}", out _) != null);
        Test("manifest JSON rejects unknown schema",
            UpdateManifest.Parse("{\"schema\":\"other/1\",\"version\":\"1.0.2\",\"files\":[{\"path\":\"Signatures.db\",\"sha256\":\"" + new string('a', 64) + "\",\"size\":1}]}", out _) == null);

        // Rollback: an apply whose destination cannot be written (a file blocks a directory)
        // must leave the previously installed files untouched.
        var blockedRoot = Path.Combine(root, "blocked");
        var blockedUser = Path.Combine(blockedRoot, "user");
        Directory.CreateDirectory(Path.Combine(blockedRoot, "src"));
        Directory.CreateDirectory(blockedUser);
        File.WriteAllText(Path.Combine(blockedUser, "Signatures.db"), "OLD");
        // yara is a FILE in the user layer, so creating the yara directory for the update fails.
        File.WriteAllText(Path.Combine(blockedUser, "yara"), "i am a file");
        var rollbackManifest = new UpdateManifest
        {
            Version = "1.0.9", Published = "2026-12-31T00:00:00Z", MinAppVersion = "1.0.0",
            Files =
            {
                new UpdateFile { Path = "Signatures.db", Sha256 = Sha256File(Path.Combine(blockedUser, "Signatures.db")), Size = 3 },
                new UpdateFile { Path = "yara/p.yar", Sha256 = Sha256File(Path.Combine(blockedUser, "Signatures.db")), Size = 1 }
            }
        };
        var blockedUpdater = new SignatureUpdater(blockedUser, shippedDir, publicKeyHex);
        blockedUpdater.StageForTest(rollbackManifest, new Dictionary<string, byte[]>
        {
            ["Signatures.db"] = "NEW"u8.ToArray(),
            ["yara/p.yar"] = "Q"u8.ToArray()
        });
        var rolled = blockedUpdater.ApplyStaged();
        Test("apply fails when a destination is blocked", !rolled.Success && rolled.Error != null);
        Test("rollback restores the old file when a later write fails",
            File.ReadAllText(Path.Combine(blockedUser, "Signatures.db")) == "OLD" && blockedUpdater.AppliedVersion == "0");
    }

    /// <summary>Checks a published update folder end to end with the compiled-in trust anchor.</summary>
    private static async Task<bool> VerifyPublishedUpdate(string folder, string root)
    {
        var userDir = Path.Combine(root, "user-layer");
        var shippedDir = Path.Combine(root, "shipped-layer");
        Directory.CreateDirectory(shippedDir);
        var updater = new SignatureUpdater(userDir, shippedDir, SignatureUpdaterConfig.TrustedPublicKeyHex);
        var check = await updater.CheckAsync(folder, "1.0.0");
        Console.WriteLine($"  check: available={check.UpdateAvailable} latest={check.LatestVersion} error={check.Error ?? "-"}");
        Test("published update is signed and accepted by the client key", check.UpdateAvailable && check.Error == null && check.Manifest != null);
        if (check.Manifest != null)
        {
            Test("published update has at least one file", check.Manifest.Files.Count > 0);
            foreach (var f in check.Manifest.Files) Console.WriteLine($"    {f.Path}  {f.Size} bytes  {f.Sha256[..12]}...");
        }
        if (!check.UpdateAvailable) return false;
        var applied = updater.ApplyStaged();
        Console.WriteLine($"  apply: success={applied.Success} version={applied.Version} error={applied.Error ?? "-"}");
        Test("published update applies into the user layer", applied.Success && updater.AppliedVersion == check.LatestVersion);
        Test("applied files match the manifest hashes", check.Manifest!.Files.All(f =>
        {
            var dest = Path.Combine(userDir, f.Path.Replace('/', Path.DirectorySeparatorChar));
            return File.Exists(dest) && Sha256File(dest) == f.Sha256.ToLowerInvariant();
        }));
        return applied.Success;
    }

    private static string Sha256File(string path)
        => Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(path))).ToLowerInvariant();

    private static void Test(string name, bool condition)
    {
        if (condition) { _passed++; Console.WriteLine($"  PASS  {name}"); }
        else { _failed++; Console.WriteLine($"  FAIL  {name}"); }
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    /// <summary>Builds a tiny valid PE32 with a single .text section and one import descriptor.</summary>
    private static void WriteMinimalPe(string path, params string[] importNames)
    {
        const int peOffset = 0x80;
        const int sectionRva = 0x1000;
        const int sectionRaw = 0x200;

        var section = new byte[0x400];
        int hintPos = 0x100;
        var nameOffsets = new List<int>();
        foreach (var name in importNames)
        {
            nameOffsets.Add(hintPos);
            var nb = System.Text.Encoding.ASCII.GetBytes(name);
            Array.Copy(nb, 0, section, hintPos + 2, nb.Length);
            hintPos += 2 + nb.Length + 1;
            if ((hintPos & 1) == 1) hintPos++;
        }
        var dllName = System.Text.Encoding.ASCII.GetBytes("kernel32.dll");
        Array.Copy(dllName, 0, section, 0xA0, dllName.Length);

        for (int i = 0; i < nameOffsets.Count; i++)
        {
            uint rva = (uint)(sectionRva + nameOffsets[i]);
            BitConverter.GetBytes(rva).CopyTo(section, 0x20 + i * 4);
            BitConverter.GetBytes(rva).CopyTo(section, 0x60 + i * 4);
        }

        BitConverter.GetBytes((uint)(sectionRva + 0x20)).CopyTo(section, 0x00);
        BitConverter.GetBytes((uint)(sectionRva + 0xA0)).CopyTo(section, 0x0C);
        BitConverter.GetBytes((uint)(sectionRva + 0x60)).CopyTo(section, 0x10);

        const int optHeaderSize = 0xE0;
        var file = new byte[sectionRaw + section.Length];
        file[0] = (byte)'M'; file[1] = (byte)'Z';
        BitConverter.GetBytes(peOffset).CopyTo(file, 0x3C);
        file[peOffset] = (byte)'P'; file[peOffset + 1] = (byte)'E';

        int coff = peOffset + 4;
        BitConverter.GetBytes((ushort)0x14C).CopyTo(file, coff);
        BitConverter.GetBytes((ushort)1).CopyTo(file, coff + 2);
        BitConverter.GetBytes((ushort)optHeaderSize).CopyTo(file, coff + 16);
        BitConverter.GetBytes((ushort)0x0102).CopyTo(file, coff + 18);

        int opt = coff + 20;
        BitConverter.GetBytes((ushort)0x10B).CopyTo(file, opt);
        BitConverter.GetBytes((uint)0x1000).CopyTo(file, opt + 28);
        BitConverter.GetBytes((uint)0x1000).CopyTo(file, opt + 32);
        BitConverter.GetBytes((uint)0x2000).CopyTo(file, opt + 36);
        BitConverter.GetBytes((uint)0x1000).CopyTo(file, opt + 40);
        BitConverter.GetBytes((uint)0x200).CopyTo(file, opt + 44);
        BitConverter.GetBytes((uint)0x400000).CopyTo(file, opt + 52);
        BitConverter.GetBytes((uint)0x2000).CopyTo(file, opt + 80);
        BitConverter.GetBytes((uint)0x200).CopyTo(file, opt + 84);
        BitConverter.GetBytes((uint)16).CopyTo(file, opt + 92);
        BitConverter.GetBytes((uint)(sectionRva + 0x00)).CopyTo(file, opt + 96 + 8 * 1);
        BitConverter.GetBytes((uint)20).CopyTo(file, opt + 96 + 8 * 1 + 4);

        int sec = opt + optHeaderSize;
        var nameBytes = new byte[8];
        System.Text.Encoding.ASCII.GetBytes(".text").CopyTo(nameBytes, 0);
        nameBytes.CopyTo(file, sec);
        BitConverter.GetBytes((uint)0x400).CopyTo(file, sec + 8);
        BitConverter.GetBytes((uint)sectionRva).CopyTo(file, sec + 12);
        BitConverter.GetBytes((uint)0x400).CopyTo(file, sec + 16);
        BitConverter.GetBytes((uint)sectionRaw).CopyTo(file, sec + 20);
        BitConverter.GetBytes((uint)0x60000020).CopyTo(file, sec + 36);

        section.CopyTo(file, sectionRaw);
        File.WriteAllBytes(path, file);
    }
}
