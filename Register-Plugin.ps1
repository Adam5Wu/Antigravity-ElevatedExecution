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
[CmdletBinding(PositionalBinding = $false)]
param(
    [Parameter(Mandatory = $false)]
    [Alias('PluginDir')]
    [string]$PluginRoot = (Join-Path $HOME '.gemini\config\plugins\elevated-exec'),

    [Parameter(Mandatory = $false)]
    [switch]$LinkSource,

    [Parameter(Mandatory = $false)]
    [switch]$Force
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$srcRoot = (Resolve-Path -LiteralPath (Split-Path -Parent $MyInvocation.MyCommand.Path)).Path
$regDir = $PSCmdlet.GetUnresolvedProviderPathFromPSPath($PluginRoot)
if ($srcRoot.TrimEnd('\', '/').Equals($regDir.TrimEnd('\', '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Host "Repository is already located at '$regDir'; skipping bundle copy." -ForegroundColor Green
    return
}

$mirrorHelper = Join-Path $srcRoot 'shared\ps\Mirror-PluginFiles.ps1'
if (-not [System.IO.File]::Exists($mirrorHelper)) {
    throw "Required shared mirror helper not found: $mirrorHelper"
}
. $mirrorHelper

Assert-SafePluginRoot -PluginRoot $regDir -ExpectedPluginId 'elevated-exec' -AllowForce:$Force

$bundle = New-Object 'System.Collections.Generic.List[string]'
foreach ($rel in @(
    'plugin.json',
    'README.md',
    'CHANGELOG.md',
    'LICENSE',
    'assets\logo.svg',
    'skills\elevated-execution\SKILL.md'
)) {
    [void]$bundle.Add($rel)
}
if (-not $LinkSource) {
    [void]$bundle.Add('tools\Invoke-Elevated.ps1')
}

$optional = @('README.md', 'CHANGELOG.md')
$docsDir = Join-Path $srcRoot 'docs'
if ([System.IO.Directory]::Exists($docsDir)) {
    foreach ($df in @(Get-ChildItem -LiteralPath $docsDir -File | Where-Object { $_.Extension -in @('.md', '.json') })) {
        [void]$bundle.Add("docs\$($df.Name)")
    }
}

$sidecarRel = 'sidecars\broker\sidecar.json'
if (-not $LinkSource) {
    foreach ($rel in @(
        'sidecars\broker\package.json',
        'sidecars\broker\broker_helper.ps1',
        'sidecars\broker\helper_hash.ps1',
        'sidecars\broker\index.html',
        'sidecars\broker\styles.css',
        'sidecars\broker\app.js',
        'shared\js\classicUiBundle.mjs',
        'shared\js\sidecarBootstrap.mjs',
        'shared\js\dataDir.mjs',
        'shared\js\fsAtomic.mjs',
        'shared\ui\sidecarClient.js',
        'shared\ui\themeSync.js',
        'shared\ui\themeTokens.css',
        'shared\ui\twoClickArm.js'
    )) {
        [void]$bundle.Add($rel)
    }
    foreach ($mjs in @(Get-ChildItem -LiteralPath (Join-Path $srcRoot 'sidecars\broker') -Filter '*.mjs' -File)) {
        [void]$bundle.Add("sidecars\broker\$($mjs.Name)")
    }
    $uiDir = Join-Path $srcRoot 'sidecars\broker\ui'
    if ([System.IO.Directory]::Exists($uiDir)) {
        foreach ($uiJs in @(Get-ChildItem -LiteralPath $uiDir -Filter '*.js' -File)) {
            [void]$bundle.Add("sidecars\broker\ui\$($uiJs.Name)")
        }
    }
    $helperCsDir = Join-Path $srcRoot 'sidecars\broker\helper'
    if (-not [System.IO.Directory]::Exists($helperCsDir)) {
        throw "Required helper C# source directory not found: $helperCsDir"
    }
    $helperCsFiles = @(Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | Where-Object { $_.Extension -ieq '.cs' })
    if ($helperCsFiles.Count -eq 0) {
        throw "No helper C# source files found in: $helperCsDir"
    }
    foreach ($cs in $helperCsFiles) {
        [void]$bundle.Add("sidecars\broker\helper\$($cs.Name)")
    }
}
elseif (-not [System.IO.File]::Exists((Join-Path $srcRoot 'sidecars\broker\main.mjs'))) {
    throw "Required plugin source file not found: $(Join-Path $srcRoot 'sidecars\broker\main.mjs')"
}

$pruneDirs = @('assets', 'docs', 'skills\elevated-execution', 'sidecars\broker')
if (-not $LinkSource) {
    $pruneDirs += @('tools', 'shared')
}

$regToolsDir = Join-Path $regDir 'tools'
if (-not $LinkSource) {
    $existingTools = Get-Item -LiteralPath $regToolsDir -Force -ErrorAction SilentlyContinue
    if ($null -ne $existingTools -and (($existingTools.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
        Remove-DirectoryReparseSafe -Path $regToolsDir
    }
}

$null = Sync-PluginBundleFiles `
    -SourceRoot $srcRoot `
    -DestRoot $regDir `
    -BundleFiles $bundle.ToArray() `
    -OptionalFiles $optional `
    -PruneDirs $pruneDirs `
    -PreserveDestRelPaths @($sidecarRel)

if ($LinkSource) {
    $regSharedDir = Join-Path $regDir 'shared'
    if (Test-Path -LiteralPath $regSharedDir) {
        Remove-DirectoryReparseSafe -Path $regSharedDir
    }
    $srcToolsDir = Join-Path $srcRoot 'tools'
    $existingTools = Get-Item -LiteralPath $regToolsDir -Force -ErrorAction SilentlyContinue
    if ($null -ne $existingTools) {
        Remove-DirectoryReparseSafe -Path $regToolsDir
    }
    New-Item -ItemType Junction -Path $regToolsDir -Target $srcToolsDir | Out-Null
    $sidecarArgs = @(($srcRoot -replace '\\', '/') + '/sidecars/broker/main.mjs')
    $targetDesc = "$($sidecarArgs[0]) (linked)"
}
else {
    $sidecarArgs = @('main.mjs')
    $targetDesc = (Join-Path $regDir 'sidecars\broker\main.mjs') + ' (self-contained)'
}

# sidecar.json = source manifest (all keys preserved) + args + sync stamp, replaced atomically because the
# running sidecar may restart on change.
$null = Write-RegisteredSidecarManifest `
    -SourcePath (Join-Path $srcRoot $sidecarRel) `
    -DestPath (Join-Path $regDir $sidecarRel) `
    -CommandArgs $sidecarArgs `
    -SyncTimestampEnvVar 'ELEVATED_EXEC_SYNCED_AT'

$requiredVerify = @('plugin.json', 'LICENSE', 'assets\logo.svg', 'tools\Invoke-Elevated.ps1', 'skills\elevated-execution\SKILL.md', $sidecarRel)
if (-not $LinkSource) {
    $requiredVerify += @(
        'sidecars\broker\main.mjs',
        'sidecars\broker\helper_hash.ps1',
        'sidecars\broker\app.js',
        'sidecars\broker\ui\twoClick.js',
        'shared\js\classicUiBundle.mjs',
        'shared\js\sidecarBootstrap.mjs',
        'shared\js\dataDir.mjs',
        'shared\js\fsAtomic.mjs',
        'shared\ui\sidecarClient.js',
        'shared\ui\themeSync.js',
        'shared\ui\themeTokens.css',
        'shared\ui\twoClickArm.js'
    )
}
$null = Test-PluginRegisteredLayout `
    -PluginRoot $regDir `
    -RequiredRelPaths $requiredVerify `
    -ForbiddenRelPaths @('assets\modal-dark.png', 'assets\modal-light.png', 'assets\panel-dark.png', 'assets\panel-light.png', 'shared\.git', 'shared\test', 'shared\tests') `
    -ThrowOnFailure

Write-Host "Registered plugin 'elevated-exec' -> $targetDesc" -ForegroundColor Green
