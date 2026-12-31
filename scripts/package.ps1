#Requires -Version 5.1
<#
.SYNOPSIS
  Builds the Sentinel AV release package.

.DESCRIPTION
  Produces two flavours under publish\:
    publish\SentinelAV\          self-contained single-file exe (no runtime needed)
    publish\SentinelAV-fx\       framework-dependent build (needs .NET 8 Desktop Runtime)

  Both flavours contain signatures\ next to the executable. If a code-signing
  certificate is configured (thumbprint in $env:SENTINEL_CERT_THUMBPRINT, or a
  .pfx path in $env:SENTINEL_CERT_PFX + $env:SENTINEL_CERT_PASSWORD),
  the executable is signed with signtool. Otherwise the build is left unsigned
  and the script says so.

.PARAMETER Configuration
  Build configuration, Release by default.

.PARAMETER SkipPortable
  Build only the framework-dependent flavour.
#>
param(
    [string]$Configuration = "Release",
    [switch]$SkipPortable
)

$ErrorActionPreference = "Stop"

$root     = Split-Path -Parent $PSScriptRoot
$project  = Join-Path $root "src\Sentinel.App\Sentinel.App.csproj"
$publish  = Join-Path $root "publish"
$portable = Join-Path $publish "SentinelAV"
$fx       = Join-Path $publish "SentinelAV-fx"
$staging  = Join-Path $publish "staging"
$version  = [string]([xml](Get-Content -Raw (Join-Path $root "src\Sentinel.App\Sentinel.App.csproj"))).Project.PropertyGroup.Version
$version  = $version.Trim()
$zip      = Join-Path $publish "SentinelAV-$version-win-x64.zip"

function Invoke-Publish([string]$outDir, [string[]]$extra) {
    if (Test-Path $outDir) { Remove-Item -Recurse -Force $outDir }
    $args = @("publish", $project, "-c", $Configuration, "-r", "win-x64", "--nologo") + $extra + @("-o", $outDir)
    & dotnet @args -v:q
    if ($LASTEXITCODE -ne 0) { throw "dotnet publish failed for $outDir (exit $LASTEXITCODE)" }
    if (-not (Test-Path (Join-Path $outDir "SentinelAV.exe"))) { throw "SentinelAV.exe missing from $outDir" }
    # Release packages do not ship symbols or debug information.
    foreach ($pattern in @("*.pdb", "*.xml")) {
        Get-ChildItem -Path $outDir -Filter $pattern -Recurse -ErrorAction SilentlyContinue |
            ForEach-Object { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    }
}

Write-Host "==> Publishing portable (self-contained, single file)"
Invoke-Publish $portable @(
    "--self-contained", "true",
    "-p:PublishSingleFile=true",
    "-p:IncludeNativeLibrariesForSelfExtract=true",
    "-p:EnableCompressionInSingleFile=true"
)

if (-not $SkipPortable) {
    Write-Host "==> Publishing framework-dependent"
    Invoke-Publish $fx @("--self-contained", "false")
}

# ---- optional code signing -------------------------------------------------
$signtool = Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10\bin\10.0.26100.0\x64\signtool.exe"
if (-not (Test-Path $signtool)) {
    $found = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Filter signtool.exe -Recurse -ErrorAction SilentlyContinue |
             Where-Object { $_.FullName -match "x64" } | Sort-Object FullName | Select-Object -Last 1
    if ($found) { $signtool = $found.FullName }
}
$signed = $false
if ($env:SENTINEL_CERT_PFX -and (Test-Path $signtool)) {
    foreach ($exe in @((Join-Path $portable "SentinelAV.exe"), (Join-Path $fx "SentinelAV.exe"))) {
        if (-not (Test-Path $exe)) { continue }
        & $signtool sign /fd sha256 /f $env:SENTINEL_CERT_PFX /p $env:SENTINEL_CERT_PASSWORD /tr "http://timestamp.digicert.com" /td sha256 $exe
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $exe (exit $LASTEXITCODE)" }
        $signed = $true
    }
} elseif ($env:SENTINEL_CERT_THUMBPRINT -and (Test-Path $signtool)) {
    foreach ($exe in @((Join-Path $portable "SentinelAV.exe"), (Join-Path $fx "SentinelAV.exe"))) {
        if (-not (Test-Path $exe)) { continue }
        & $signtool sign /fd sha256 /sha1 $env:SENTINEL_CERT_THUMBPRINT /tr "http://timestamp.digicert.com" /td sha256 $exe
        if ($LASTEXITCODE -ne 0) { throw "signtool failed for $exe (exit $LASTEXITCODE)" }
        $signed = $true
    }
}
if ($signed) { Write-Host "==> Executables signed" }
else { Write-Warning "No signing certificate configured - SentinelAV.exe is NOT code-signed." }

# ---- package the portable build --------------------------------------------
Write-Host "==> Packaging $zip"
if (Test-Path $staging) { Remove-Item -Recurse -Force $staging }
Copy-Item -Recurse $portable $staging
Copy-Item (Join-Path $root "docs\ReleaseReadme.html") $staging -ErrorAction SilentlyContinue
if (Test-Path $zip) { Remove-Item -Force $zip }
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression.FileSystem
[System.IO.Compression.ZipFile]::CreateFromDirectory($staging, $zip, [System.IO.Compression.CompressionLevel]::Optimal, $false)
Remove-Item -Recurse -Force $staging

Write-Host ""
Write-Host "Done."
Write-Host ("  portable : {0}" -f $portable)
if (-not $SkipPortable) { Write-Host ("  fx       : {0}" -f $fx) }
Write-Host ("  archive  : {0}" -f $zip)
