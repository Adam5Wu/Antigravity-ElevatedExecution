<#
.SYNOPSIS
Master Orchestrator for the Antigravity-ElevatedExecution Programmatic Non-Elevated Verification Suite.
Runs Areas 1-6 against the repository code via PowerShell 5.1 and Node ESM modules.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

$overallSw = [System.Diagnostics.Stopwatch]::StartNew()

if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    Write-Error "RepoRoot directory does not exist: $RepoRoot"
    exit 1
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    Write-Error "agy-node.cmd not found at: $AgyNodePath"
    exit 1
}

$loaderPath = Join-Path $HOME '.gemini\antigravity\lib\node_modules\sidecar_sdk\register_loader.js'
if (-not (Test-Path -LiteralPath $loaderPath -PathType Leaf)) {
    Write-Error "sidecar_sdk register_loader.js not found at: $loaderPath"
    exit 1
}
$loaderUrl = ([System.Uri]::new($loaderPath)).AbsoluteUri

Write-Host '========================================================================'
Write-Host 'Antigravity-ElevatedExecution Programmatic Verification Suite'
Write-Host "RepoRoot  : $RepoRoot"
Write-Host "PSVersion : $($PSVersionTable.PSVersion)"
Write-Host "NodeCmd   : $AgyNodePath"
Write-Host "SuiteRoot : $PSScriptRoot"
Write-Host '========================================================================'

$tempReportDir = Join-Path $env:TEMP ('ae-suite-rep-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempReportDir -Force | Out-Null

$allResults = New-Object 'System.Collections.Generic.List[object]'
$moduleStatuses = New-Object 'System.Collections.Generic.List[object]'

function Invoke-SuiteModule {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$Command,
        [Parameter(Mandatory = $true)][string[]]$Arguments,
        [Parameter(Mandatory = $true)][string]$ReportFile
    )
    Write-Host ''
    Write-Host ">>> Running $Name ..."
    & $Command @Arguments
    $exitCode = $LASTEXITCODE
    $modData = $null
    if (Test-Path -LiteralPath $ReportFile -PathType Leaf) {
        $modData = (Get-Content -LiteralPath $ReportFile -Raw -Encoding UTF8) | ConvertFrom-Json
        foreach ($r in $modData.results) {
            $allResults.Add($r) | Out-Null
        }
    }
    $skippedVal = if ($modData -and $modData.summary.PSObject.Properties['skipped']) { [int]$modData.summary.skipped } else { 0 }
    $moduleStatuses.Add([pscustomobject]@{
        module   = $Name
        exitCode = $exitCode
        total    = if ($modData) { [int]$modData.summary.total } else { 0 }
        passed   = if ($modData) { [int]$modData.summary.passed } else { 0 }
        failed   = if ($modData) { [int]$modData.summary.failed } else { 1 }
        skipped  = $skippedVal
    }) | Out-Null
}

try {
    foreach ($mod in @(
        'Test-EncodingAndSyntax.ps1',
        'Test-ManifestAndSecurity.ps1',
        'Test-CliAndSubsystem.ps1',
        'Test-Decoder.ps1'
    )) {
        $modPath = Join-Path $PSScriptRoot $mod
        if (-not (Test-Path -LiteralPath $modPath -PathType Leaf)) { throw "Missing test module: $modPath" }
        $repFile = Join-Path $tempReportDir ($mod + '.json')
        $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $modPath, '-RepoRoot', $RepoRoot, '-JsonReport', $repFile)
        if ($mod -ne 'Test-Decoder.ps1') { $psArgs += @('-AgyNodePath', $AgyNodePath) }
        Invoke-SuiteModule -Name $mod -Command 'powershell.exe' -Arguments $psArgs -ReportFile $repFile
    }

    $mjsPath = Join-Path $PSScriptRoot 'Test-BrokerIpc.mjs'
    if (-not (Test-Path -LiteralPath $mjsPath -PathType Leaf)) { throw "Missing test module: $mjsPath" }
    $mjsRepFile = Join-Path $tempReportDir 'Test-BrokerIpc.mjs.json'
    Invoke-SuiteModule -Name 'Test-BrokerIpc.mjs' -Command $AgyNodePath `
        -Arguments @("--import=$loaderUrl", $mjsPath, '--repo-root', $RepoRoot, '--json-report', $mjsRepFile) `
        -ReportFile $mjsRepFile
}
finally {
    if (Test-Path -LiteralPath $tempReportDir) {
        Remove-Item -LiteralPath $tempReportDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

$overallSw.Stop()

function Get-GroupSummary($PropertyName) {
    return @($allResults | Group-Object $PropertyName | Sort-Object Name | ForEach-Object {
        $g = $_.Group
        $p = @($g | Where-Object { $_.status -eq 'PASS' }).Count
        $f = @($g | Where-Object { $_.status -eq 'FAIL' }).Count
        $s = @($g | Where-Object { $_.status -eq 'SKIP' }).Count
        [pscustomobject]@{ key = $_.Name; total = $_.Count; passed = $p; failed = $f; skipped = $s }
    })
}

$areaSummary = Get-GroupSummary 'area'
$tierSummary = Get-GroupSummary 'tier'

$totalTests = $allResults.Count
$totalPassed = @($allResults | Where-Object { $_.status -eq 'PASS' }).Count
$totalFailed = @($allResults | Where-Object { $_.status -eq 'FAIL' }).Count
$totalSkipped = @($allResults | Where-Object { $_.status -eq 'SKIP' }).Count
$badModules = @($moduleStatuses | Where-Object { $_.exitCode -ne 0 -or $_.failed -gt 0 })

Write-Host ''
Write-Host '========================================================================'
Write-Host 'PER-AREA SUMMARY'
foreach ($a in $areaSummary) {
    Write-Host ("  Area {0,-13}: {1}/{2} passed ({3} failed, {4} skipped)" -f $a.key, $a.passed, $a.total, $a.failed, $a.skipped)
}
Write-Host 'PER-TIER SUMMARY'
foreach ($ts in $tierSummary) {
    Write-Host ("  Tier {0,-13}: {1}/{2} passed ({3} failed, {4} skipped)" -f $ts.key, $ts.passed, $ts.total, $ts.failed, $ts.skipped)
}
Write-Host 'MODULE EXIT STATUS'
foreach ($ms in $moduleStatuses) {
    Write-Host ("  {0,-32} exit={1} ({2}/{3} passed, {4} skipped)" -f $ms.module, $ms.exitCode, $ms.passed, $ms.total, $ms.skipped)
}
Write-Host '------------------------------------------------------------------------'
Write-Host ("TOTAL: {0}/{1} passed ({2} failed, {3} skipped) | Elapsed={4} ms" -f $totalPassed, $totalTests, $totalFailed, $totalSkipped, $overallSw.ElapsedMilliseconds)
Write-Host '========================================================================'

if ($JsonReport) {
    $reportDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($JsonReport))
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    }
    $fullReport = [pscustomobject]@{
        repoRoot  = $RepoRoot
        psVersion = $PSVersionTable.PSVersion.ToString()
        elapsedMs = $overallSw.ElapsedMilliseconds
        totals    = [pscustomobject]@{ total = $totalTests; passed = $totalPassed; failed = $totalFailed; skipped = $totalSkipped }
        byArea    = $areaSummary
        byTier    = $tierSummary
        modules   = $moduleStatuses
        results   = $allResults
    }
    $utf8NoBomOut = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($JsonReport, ($fullReport | ConvertTo-Json -Depth 7), $utf8NoBomOut)
    Write-Host "Wrote JSON report: $JsonReport"
}

if ($totalFailed -gt 0 -or $badModules.Count -gt 0 -or $totalTests -eq 0) {
    exit 1
}
exit 0
