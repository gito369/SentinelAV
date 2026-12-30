#!/usr/bin/env pwsh
# Quick static check for XAML JSON keys referenced by code-behind and event handlers.
$ErrorActionPreference = "Stop"
$xaml = Get-Content -Raw "C:\Users\EWasku\WorkBuddy AI\2026-12-30-13-39-28\src\Sentinel.App\MainWindow.xaml"
$code = Get-Content -Raw "C:\Users\EWasku\WorkBuddy AI\2026-12-30-13-39-28\src\Sentinel.App\MainWindow.xaml.cs"

$names = [regex]::Matches($xaml, 'x:Name="([^"]+)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$missing = @()
foreach ($n in $names) { if ($code -notmatch [regex]::Escape($n)) { $missing += $n } }
if ($missing.Count -eq 0) { Write-Output "OK: all $($names.Count) named controls are referenced" }
else { Write-Output ("Unreferenced x:Name: " + ($missing -join ", ")) }

$handlers = [regex]::Matches($xaml, '\b(?:Click|Checked|Loaded|Closed|SelectionChanged|TextChanged)="([A-Za-z_][A-Za-z0-9_]*)"') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique
$missingH = @()
foreach ($h in $handlers) { if ($code -notmatch ('void\s+' + [regex]::Escape($h) + '\s*\(')) { $missingH += $h } }
if ($missingH.Count -eq 0) { Write-Output "OK: all $($handlers.Count) event handlers exist" }
else { Write-Output ("Missing handlers: " + ($missingH -join ", ")) }

$res = @('BgBrush','PanelBrush','CardBrush','BorderBrush','TextBrush','MutedBrush','AccentBrush','AccentHover','DangerBrush','WarnBrush','OkBrush','PrimaryButton','GhostButton','DangerButton','DarkListView','NavButton')
$app = Get-Content -Raw "C:\Users\EWasku\WorkBuddy AI\2026-12-30-13-39-28\src\Sentinel.App\App.xaml"
foreach ($r in $res) { if ($app -notmatch [regex]::Escape("x:Key=`"$r`"")) { Write-Output "Missing resource: $r" } }
foreach ($m in [regex]::Matches($xaml + $app, 'StaticResource\s+([^}"]+)')) {
  $k = $m.Groups[1].Value.Trim()
  if ($app -notmatch [regex]::Escape("x:Key=`"$k`"")) { Write-Output "Unresolved StaticResource: $k" }
}
Write-Output "Static resource check complete."
