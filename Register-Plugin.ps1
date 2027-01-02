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

$mirrorHelper = Join-Path $srcRoot 'shared\ps\Mirror-PluginFiles.ps1'
if (-not [System.IO.File]::Exists($mirrorHelper)) {
    throw "Required shared mirror helper not found: $mirrorHelper"
}
. $mirrorHelper

Invoke-AgyPluginRegistration `
    -SourceRoot $srcRoot `
    -PluginRoot $regDir `
    -PluginId 'elevated-exec' `
    -SidecarManifestRelPath 'sidecars\broker\sidecar.json' `
    -SidecarEntryRelPath 'sidecars\broker\main.mjs' `
    -BaseBundleFiles @('plugin.json', 'LICENSE', 'assets\logo.svg', 'skills\elevated-execution\SKILL.md') `
    -OptionalFiles @('README.md', 'CHANGELOG.md') `
    -ExtraBundleFiles @(
        'tools\Invoke-Elevated.ps1',
        'sidecars\broker\package.json',
        'sidecars\broker\broker_helper.ps1',
        'sidecars\broker\helper_hash.ps1',
        'sidecars\broker\index.html',
        'sidecars\broker\styles.css',
        'sidecars\broker\app.js'
    ) `
    -RequiredSourceGlobs @('sidecars\broker\helper\*.cs') `
    -SyncTimestampEnvVar 'ELEVATED_EXEC_SYNCED_AT' `
    -RequiredRelPaths @(
        'plugin.json',
        'LICENSE',
        'assets\logo.svg',
        'assets\modal-dark.png',
        'assets\modal-light.png',
        'assets\panel-dark.png',
        'assets\panel-light.png',
        'tools\Invoke-Elevated.ps1',
        'skills\elevated-execution\SKILL.md',
        'sidecars\broker\sidecar.json',
        'sidecars\broker\main.mjs',
        'sidecars\broker\helper_hash.ps1',
        'sidecars\broker\app.js',
        'shared\js\classicUiBundle.mjs',
        'shared\js\sidecarBootstrap.mjs',
        'shared\js\dataDir.mjs',
        'shared\js\fsAtomic.mjs',
        'shared\ui\sidecarClient.js',
        'shared\ui\themeSync.js',
        'shared\ui\themeTokens.css',
        'shared\ui\twoClickArm.js',
        'shared\ui\toast.js',
        'shared\ui\components.css'
    ) `
    -LinkRequiredRelPaths @(
        'plugin.json',
        'LICENSE',
        'assets\logo.svg',
        'assets\modal-dark.png',
        'assets\modal-light.png',
        'assets\panel-dark.png',
        'assets\panel-light.png',
        'tools\Invoke-Elevated.ps1',
        'skills\elevated-execution\SKILL.md',
        'sidecars\broker\sidecar.json'
    ) `
    -ForbiddenRelPaths @(
        'shared\.git',
        'shared\test',
        'shared\tests'
    ) `
    -LinkForbiddenRelPaths @(
        'shared',
        'shared\.git',
        'shared\test',
        'shared\tests'
    ) `
    -LinkSource:$LinkSource `
    -Force:$Force
