#Requires -Version 5.1
<#
.SYNOPSIS
    Installs or updates elevated-exec in Antigravity's global plugins directory.

.DESCRIPTION
    By default, copies a complete, self-contained plugin bundle (manifest, README,
    LICENSE, docs, logo, client CLI, skill, and sidecar broker/helper/UI) into
    `$HOME\.gemini\config\plugins\elevated-exec`, removes bundle files that no longer
    exist in the source, and writes `sidecars\broker\sidecar.json` (the source manifest
    with `args` set and an `ELEVATED_EXEC_SYNCED_AT` stamp added, UTF-8 without BOM).

    Pass `-LinkSource` during active development in a worktree to point `sidecar.json`
    directly at this checkout's `sidecars/broker/main.mjs` (stale broker copies in the
    plugin directory are removed).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $false)]
    [Alias('PluginDir')]
    [string]$PluginRoot = (Join-Path $HOME '.gemini\config\plugins\elevated-exec'),

    [Parameter(Mandatory = $false)]
    [switch]$LinkSource
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$srcRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $MyInvocation.MyCommand.Path)).Path
$regDir = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($PluginRoot)
if ($srcRoot.TrimEnd('\', '/').Equals($regDir.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "Repository is already located at '$regDir'; skipping bundle copy." -ForegroundColor Green
    return
}

# The single bundle list. Every sidecars\broker\*.mjs is picked up by the glob below, so adding a broker
# module needs no edit here; list any other new payload file in $bundle.
$bundle = @(
    'plugin.json', 'README.md', 'CHANGELOG.md', 'LICENSE', 'assets\logo.svg',
    'tools\Invoke-Elevated.ps1',
    'skills\elevated-execution\SKILL.md'
)
$optional = @('README.md', 'CHANGELOG.md', 'LICENSE', 'assets\logo.svg')
$docsDir = Join-Path $srcRoot 'docs'
if ([System.IO.Directory]::Exists($docsDir)) {
    $docFiles = @(Get-ChildItem -LiteralPath $docsDir -Filter '*.md' -File | ForEach-Object { "docs\$($_.Name)" })
    $bundle += $docFiles
    $optional += $docFiles
}
$brokerBundle = @('package.json', 'broker_helper.ps1', 'index.html', 'styles.css', 'app.js') |
    ForEach-Object { "sidecars\broker\$_" }
$brokerBundle += @(Get-ChildItem -LiteralPath (Join-Path $srcRoot 'sidecars\broker') -Filter '*.mjs' -File | ForEach-Object { "sidecars\broker\$($_.Name)" })
$helperCsDir = Join-Path $srcRoot 'sidecars\broker\helper'
if (-not [System.IO.Directory]::Exists($helperCsDir)) {
    throw "Required helper C# source directory not found: $helperCsDir"
}
$helperCsFiles = @(Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | Where-Object { $_.Extension -ieq '.cs' } | ForEach-Object { "sidecars\broker\helper\$($_.Name)" })
if ($helperCsFiles.Count -eq 0) {
    throw "No helper C# source files found in: $helperCsDir"
}
$brokerBundle += $helperCsFiles

# -LinkSource runs the broker straight from this checkout, so none of it is copied.
if (-not $LinkSource) { $bundle += $brokerBundle }

foreach ($rel in $bundle) {
    if ($optional -notcontains $rel -and -not [System.IO.File]::Exists((Join-Path $srcRoot $rel))) {
        throw "Required plugin source file not found: $(Join-Path $srcRoot $rel)"
    }
}
if ($LinkSource -and -not [System.IO.File]::Exists((Join-Path $srcRoot 'sidecars\broker\main.mjs'))) {
    throw "Required plugin source file not found: $(Join-Path $srcRoot 'sidecars\broker\main.mjs')"
}

$sidecarRel = 'sidecars\broker\sidecar.json'
$copied = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
$copied.Add($sidecarRel) | Out-Null
foreach ($rel in $bundle) {
    $src = Join-Path $srcRoot $rel
    if (-not [System.IO.File]::Exists($src)) { continue }
    $dst = Join-Path $regDir $rel
    New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force | Out-Null
    Copy-Item -LiteralPath $src -Destination $dst -Force
    $copied.Add($rel) | Out-Null
}

# Remove files left behind by earlier bundles (renamed/deleted sources, old screenshots, link-mode leftovers).
foreach ($managed in @('assets', 'docs', 'tools', 'skills\elevated-execution', 'sidecars\broker')) {
    $dir = Join-Path $regDir $managed
    if (-not [System.IO.Directory]::Exists($dir)) { continue }
    foreach ($f in (Get-ChildItem -LiteralPath $dir -Recurse -File)) {
        if (-not $copied.Contains($f.FullName.Substring($regDir.Length).TrimStart('\'))) {
            Remove-Item -LiteralPath $f.FullName -Force
        }
    }
    $subDirs = @(Get-ChildItem -LiteralPath $dir -Recurse -Directory | Sort-Object { $_.FullName.Length } -Descending)
    foreach ($sd in $subDirs) {
        if (($sd.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -eq 0 -and
            @($sd.GetFileSystemInfos()).Count -eq 0) {
            [System.IO.Directory]::Delete($sd.FullName, $false)
        }
    }
}

if ($LinkSource) {
    $sidecarArgs = @(($srcRoot -replace '\\', '/') + '/sidecars/broker/main.mjs')
    $targetDesc = "$($sidecarArgs[0]) (linked)"
}
else {
    $sidecarArgs = @('main.mjs')
    $targetDesc = (Join-Path $regDir 'sidecars\broker\main.mjs') + ' (self-contained)'
}

# sidecar.json = source manifest (all keys preserved) + args + sync stamp, replaced atomically because the
# running sidecar may restart on change.
$sidecar = [System.IO.File]::ReadAllText((Join-Path $srcRoot $sidecarRel), (New-Object System.Text.UTF8Encoding($false, $true))) | ConvertFrom-Json
$sidecar | Add-Member -NotePropertyName args -NotePropertyValue $sidecarArgs -Force
if (-not $sidecar.PSObject.Properties['env'] -or $null -eq $sidecar.env) {
    $sidecar | Add-Member -NotePropertyName env -NotePropertyValue ([pscustomobject]@{}) -Force
}
$sidecar.env | Add-Member -NotePropertyName ELEVATED_EXEC_SYNCED_AT -NotePropertyValue ([DateTime]::UtcNow.ToString('o')) -Force

$regSidecarPath = Join-Path $regDir $sidecarRel
New-Item -ItemType Directory -Path (Split-Path -Parent $regSidecarPath) -Force | Out-Null
$tempSidecar = "$regSidecarPath.tmp"
[System.IO.File]::WriteAllText($tempSidecar, ($sidecar | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($false)))
Move-Item -LiteralPath $tempSidecar -Destination $regSidecarPath -Force
Write-Host "Registered plugin 'elevated-exec' -> $targetDesc" -ForegroundColor Green
