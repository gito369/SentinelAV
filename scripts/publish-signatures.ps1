#Requires -Version 5.1
<#
.SYNOPSIS
  Builds and signs the signature-update manifest for Sentinel AV.

.DESCRIPTION
  Reads the rule files from a source folder (default: src\Sentinel.Core\signatures),
  writes rules.json (version, dates, files with SHA-256 and size), computes the canonical
  payload the client verifies, and signs it with the Ed25519 private key using OpenSSL.
  The result is a ready-to-publish folder containing rules.json, signatures.json and the
  rule files under their manifest paths.

  The private key is never read from the repository: pass its path in -PrivateKey or set
  $env:SENTINEL_UPDATE_KEY. Without the key the script only writes the unsigned manifest
  and the payload file (useful for review).

.PARAMETER Version
  Version of this signature set, e.g. 1.0.1. Must be greater than the published one.

.PARAMETER Source
  Folder holding Signatures.db, BinarySignatures.db and yara\*.yar.

.PARAMETER Out
  Output folder for the published tree (rules.json, signatures.json, rule files).

.PARAMETER PrivateKey
  PEM Ed25519 private key (openssl genpkey -algorithm ED25519 -out key.pem).

.PARAMETER MinAppVersion
  Oldest client that may install this set, default 1.0.0.

.PARAMETER Published
  ISO-8601 UTC timestamp; defaults to now.

.PARAMETER OpenSsl
  Path to openssl.exe, default "openssl" from PATH.
#>
param(
    [Parameter(Mandatory = $true)][string]$Version,
    [string]$Source = "",
    [string]$Out = "",
    [string]$PrivateKey = "",
    [string]$MinAppVersion = "1.0.0",
    [string]$Published = "",
    [string]$OpenSsl = "openssl"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
if (-not $Source) { $Source = Join-Path $root "src\Sentinel.Core\signatures" }
if (-not $Out)    { $Out    = Join-Path $root "publish\signature-updates\$Version" }
if (-not $PrivateKey) { $PrivateKey = $env:SENTINEL_UPDATE_KEY }
if (-not $Published) { $Published = [DateTimeOffset]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ") }

if ($Version -notmatch '^\d+(\.\d+){1,3}$') { throw "Version must look like 1.0.1 (got '$Version')" }
if (-not (Test-Path $Source)) { throw "Source folder not found: $Source" }

function Get-Sha256Hex([string]$path) {
    return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
}

# Collect the rule files in the fixed manifest order: hash DB, byte-pattern DB, then yara/*.yar sorted.
$files = New-Object System.Collections.Generic.List[object]
foreach ($name in @("Signatures.db", "BinarySignatures.db")) {
    $p = Join-Path $Source $name
    if (-not (Test-Path $p)) { throw "Missing rule file: $p" }
    $files.Add([pscustomobject]@{ Path = $name; Sha256 = (Get-Sha256Hex $p); Size = (Get-Item -LiteralPath $p).Length })
}
$yaraDir = Join-Path $Source "yara"
if (Test-Path $yaraDir) {
    Get-ChildItem -LiteralPath $yaraDir -File | Where-Object { $_.Extension -in ".yar", ".yara" } | Sort-Object Name | ForEach-Object {
        $files.Add([pscustomobject]@{ Path = "yara/" + $_.Name; Sha256 = (Get-Sha256Hex $_.FullName); Size = $_.Length })
    }
}

# ---- rules.json (files listed in the same order the client canonicalises) ----
$manifest = [ordered]@{
    schema        = "sentinel-av-signatures/1"
    version       = $Version
    published     = $Published
    minAppVersion = $MinAppVersion
    files         = @($files | ForEach-Object { [ordered]@{ path = $_.Path; sha256 = $_.Sha256; size = $_.Size } })
}
if (Test-Path $Out) { Remove-Item -Recurse -Force $Out }
New-Item -ItemType Directory -Path $Out | Out-Null
$rulesJson = Join-Path $Out "rules.json"
# No BOM: JSON parsers (System.Text.Json) reject a leading BOM.
[System.IO.File]::WriteAllText($rulesJson, ($manifest | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($false)))

# ---- canonical payload (must match UpdateManifestSigner.Canonicalize) ----
$sb = New-Object System.Text.StringBuilder
[void]$sb.Append("sentinel-av-signatures/1`n")
[void]$sb.Append("version:$Version`n")
[void]$sb.Append("published:$Published`n")
[void]$sb.Append("minAppVersion:$MinAppVersion`n")
foreach ($f in ($files | Sort-Object Path)) {
    [void]$sb.Append($f.Sha256.ToLowerInvariant() + " " + $f.Size + " " + $f.Path + "`n")
}
$payloadPath = Join-Path $Out "rules.payload.txt"
[System.IO.File]::WriteAllText($payloadPath, $sb.ToString(), (New-Object System.Text.UTF8Encoding($false)))

# ---- copy the rule files into the published tree ----
foreach ($f in $files) {
    $dest = Join-Path $Out ($f.Path -replace '/', '\')
    New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $Source ($f.Path -replace '/', '\')) -Destination $dest -Force
}

# ---- sign with Ed25519 ----
if (-not (Test-Path $PrivateKey)) {
    Write-Warning "No private key configured (-PrivateKey or SENTINEL_UPDATE_KEY): rules.json written UNSIGNED. signatures.json was not produced."
    Write-Host "Payload: $payloadPath"
    exit 0
}
$sigPath = Join-Path $Out "signatures.bin"
& $OpenSsl pkeyutl -sign -inkey $PrivateKey -rawin -in $payloadPath -out $sigPath
if ($LASTEXITCODE -ne 0) { throw "openssl pkeyutl -sign failed (exit $LASTEXITCODE)" }
$sigB64 = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($sigPath))
[System.IO.File]::WriteAllText((Join-Path $Out "signatures.json"), ([ordered]@{ algorithm = "Ed25519"; signature = $sigB64 } | ConvertTo-Json), (New-Object System.Text.UTF8Encoding($false)))
Remove-Item -Force $sigPath
Remove-Item -Force $payloadPath

Write-Host "Signed signature update $Version"
Write-Host ("  files    : {0} ({1} bytes)" -f $files.Count, (($files | Measure-Object Size -Sum).Sum))
Write-Host ("  manifest : {0}" -f $rulesJson)
Write-Host ("  publish  : {0}" -f $Out)
