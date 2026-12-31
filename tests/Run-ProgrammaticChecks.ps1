<#
.SYNOPSIS
Master Orchestrator for the Antigravity-ElevatedExecution Programmatic Non-Elevated Verification Suite.
Runs focused sub-suites via shared/test/TestRunnerCore.ps1 against PowerShell 5.1 and Node ESM modules.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = '',
    [string]$JsonReport,
    [string[]]$Only,
    [Alias('Serial')][switch]$Sequential,
    [switch]$QuietPass,
    [switch]$CiOnly,
    [switch]$NoIsolateSla,
    [ValidateSet('shuffle', 'reverse', 'canonical')]
    [string]$Order = 'shuffle',
    [Nullable[int]]$OrderSeed = $null,
    [int]$MaxWorkers = 0,
    [switch]$NoRamTemp,
    [switch]$AlwaysClean
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

if (-not (Test-Path -LiteralPath $RepoRoot -PathType Container)) {
    Write-Error "RepoRoot directory does not exist: $RepoRoot"
    exit 1
}
$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

. (Join-Path $RepoRoot 'shared\ps\SafeDelete.ps1')
. (Join-Path $RepoRoot 'shared\test\TestRunnerCore.ps1')

function Invoke-WarmTestCache {
    param(
        [Parameter(Mandatory = $true)][string]$CacheDir,
        [Parameter(Mandatory = $true)][string]$Root
    )
    $warmSw = [System.Diagnostics.Stopwatch]::StartNew()
    $helperPs = Join-Path $Root 'sidecars\broker\broker_helper.ps1'
    $runnerCs = Join-Path $Root 'runner\RunnerNative.cs'
    . $helperPs

    $buildRes = Build-BrokerHelperCache -CacheDir $CacheDir
    $helperSha16 = $buildRes.sha16

    $helperExe = Join-Path $CacheDir "AgentElevation.Helper.$helperSha16.exe"
    if (-not [System.IO.File]::Exists($helperExe)) {
        $srcBundle = Read-BrokerHelperCSharpSource
        $cpExe = New-Object System.CodeDom.Compiler.CompilerParameters
        $cpExe.GenerateInMemory = $false
        $cpExe.GenerateExecutable = $true
        $cpExe.MainClass = 'AgentElevation.Program'
        $cpExe.OutputAssembly = $helperExe
        $cpExe.TreatWarningsAsErrors = $false
        foreach ($refAsm in $script:HelperReferencedAssemblies) {
            [void]$cpExe.ReferencedAssemblies.Add($refAsm)
        }
        $provExe = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
            $crExe = $provExe.CompileAssemblyFromSource($cpExe, $srcBundle.Sources)
            $errsExe = @($crExe.Errors | Where-Object { -not $_.IsWarning })
            if ($crExe.Errors.HasErrors -or $errsExe.Count -gt 0) {
                $msg = ($errsExe | ForEach-Object { "$($_.FileName)($($_.Line),$($_.Column)): error $($_.ErrorNumber): $($_.ErrorText)" }) -join [Environment]::NewLine
                throw "Warm helper EXE compilation failed:`n$msg"
            }
        } finally {
            $provExe.Dispose()
        }
    }

    $runnerBytes = [System.IO.File]::ReadAllBytes($runnerCs)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $runnerSha16 = ([System.BitConverter]::ToString($sha.ComputeHash($runnerBytes)) -replace '-', '').ToLowerInvariant().Substring(0, 16)
    } finally {
        $sha.Dispose()
    }
    $runnerDll = Join-Path $CacheDir "AgentElevation.Runner.$runnerSha16.dll"
    if (-not [System.IO.File]::Exists($runnerDll)) {
        $strictUtf8 = New-Object System.Text.UTF8Encoding($false, $true)
        $offset = if ($runnerBytes.Length -ge 3 -and $runnerBytes[0] -eq 0xEF -and $runnerBytes[1] -eq 0xBB -and $runnerBytes[2] -eq 0xBF) { 3 } else { 0 }
        $runnerText = $strictUtf8.GetString($runnerBytes, $offset, $runnerBytes.Length - $offset)
        $cpRun = New-Object System.CodeDom.Compiler.CompilerParameters
        $cpRun.GenerateInMemory = $false
        $cpRun.OutputAssembly = $runnerDll
        $cpRun.TreatWarningsAsErrors = $false
        [void]$cpRun.ReferencedAssemblies.Add('System.dll')
        [void]$cpRun.ReferencedAssemblies.Add('System.Core.dll')
        $provRun = New-Object Microsoft.CSharp.CSharpCodeProvider
        try {
            $crRun = $provRun.CompileAssemblyFromSource($cpRun, [string[]]@($runnerText))
            $errsRun = @($crRun.Errors | Where-Object { -not $_.IsWarning })
            if ($crRun.Errors.HasErrors -or $errsRun.Count -gt 0) {
                $msg = ($errsRun | ForEach-Object { "$($_.FileName)($($_.Line),$($_.Column)): error $($_.ErrorNumber): $($_.ErrorText)" }) -join [Environment]::NewLine
                throw "Warm runner DLL compilation failed:`n$msg"
            }
        } finally {
            $provRun.Dispose()
        }
    }

    $warmSw.Stop()
    if (-not $QuietPass) {
        Write-Host ("Warm Cache: helper=$helperSha16 (dll+exe), runner=$runnerSha16 in {0} ms" -f $warmSw.ElapsedMilliseconds)
    }
}

$prevAgyNodePath = [Environment]::GetEnvironmentVariable('AGY_NODE_PATH', 'Process')
$prevTestCacheEnv = [Environment]::GetEnvironmentVariable('AE_TEST_CACHE_DIR', 'Process')
$prevSlaMs = [Environment]::GetEnvironmentVariable('AE_EXE_PREFLIGHT_SLA_MS', 'Process')
$prevParallelSla = [Environment]::GetEnvironmentVariable('AE_PARALLEL_SLA', 'Process')

$tempReportDir = $null
$testCacheDir = $null
$runId = [Guid]::NewGuid().ToString('N').Substring(0, 8)
$matrix = $null

$csharpDependentSuites = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
foreach ($csName in @(
    'Test-RunnerManifest.ps1',
    'Test-InstallerAndPackaging.ps1',
    'Test-Packaging.ps1',
    'Test-PreflightAclAndPipe.ps1',
    'Test-PreflightHelperCache.ps1',
    'Test-PreflightCacheRaceAndProto.ps1',
    'Test-PreflightSla.ps1',
    'Test-BrokerModalsClick1.ps1',
    'Test-BrokerModalsClick1Dpi.ps1',
    'Test-BrokerModalsReminder.ps1',
    'Test-BrokerModalsExeVis.ps1',
    'Test-BrokerModalsUacPipe.ps1',
    'Test-Decoder.ps1',
    'Test-BrokerBootCache.mjs',
    'Test-BrokerExeFastPath.mjs',
    'ScreenshotModalCheck'
)) {
    [void]$csharpDependentSuites.Add($csName)
}

try {
    if (-not [string]::IsNullOrWhiteSpace($AgyNodePath)) {
        if (-not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
            throw "AgyNodePath file does not exist: $AgyNodePath"
        }
        [Environment]::SetEnvironmentVariable('AGY_NODE_PATH', $AgyNodePath, 'Process')
    }
    $effAgyNodePath = Resolve-AgyNodeCommand -AllowSystemNodeFallback

    $suiteSpecs = @(
        @{ Name = 'Test-InstallerAndPackaging.ps1';    Group = 'packaging';   Weight = 60;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-EncodingAndSyntax.ps1';        Group = 'static';      Weight = 55;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-CliParsingAndSubsystem.ps1';   Group = 'cli';         Weight = 58;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-CliIpcInvocation.ps1';         Group = 'cli';         Weight = 54;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-CliIpcNegative.ps1';           Group = 'cli';         Weight = 46;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-Packaging.ps1';                Group = 'packaging';   Weight = 52;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-PreflightAclAndPipe.ps1';      Group = 'security';    Weight = 48;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-PreflightHelperCache.ps1';     Group = 'security';    Weight = 62;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-PreflightCacheRaceAndProto.ps1'; Group = 'security';  Weight = 56;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-RunnerManifest.ps1';           Group = 'runner';      Weight = 54;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerModalsClick1.ps1';       Group = 'modals';      Weight = 64;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerModalsClick1Dpi.ps1';    Group = 'modals';      Weight = 60;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerModalsReminder.ps1';     Group = 'modals';      Weight = 68;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerModalsExeVis.ps1';       Group = 'modals';      Weight = 52;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerModalsUacPipe.ps1';      Group = 'modals';      Weight = 58;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-Decoder.ps1';                  Group = 'decoder';     Weight = 44;  UsesCache = $true;  UsesAgyNode = $false; ForwardCiOnly = $false; NeedsDecoder = $true;  RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $true }
        @{ Name = 'Test-BrokerAuditAndCache.mjs';      Group = 'broker';      Weight = 50;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerBootCache.mjs';          Group = 'broker';      Weight = 76;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerExeFastPath.mjs';        Group = 'broker';      Weight = 72;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerUi.mjs';                 Group = 'ui';          Weight = 30;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrowserUi.mjs';                Group = 'browser';     Weight = 40;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $true;  SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerIpcCore.mjs';            Group = 'ipc';         Weight = 66;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerIpcAuthAndQueue.mjs';    Group = 'ipc';         Weight = 64;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerIpcAttribution.mjs';     Group = 'ipc';         Weight = 56;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-BrokerIpcScriptFileAttr.mjs';  Group = 'ipc';         Weight = 58;  UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $false }
        @{ Name = 'Test-PreflightSla.ps1';             Group = 'sla';         Weight = 35;  UsesCache = $true;  UsesAgyNode = $true;  ForwardCiOnly = $true;  NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = ((-not $NoIsolateSla) -and (-not $Sequential)); IsolatedProcess = $false }
        @{ Name = 'ScreenshotCheck';                   Path = (Join-Path $RepoRoot 'scripts\screenshots\capture-screenshots.mjs');       Group = 'screenshots'; Weight = 25; UsesCache = $false; UsesAgyNode = $true;  ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $true;  SerialOnly = $false; IsolatedProcess = $false; NoJsonReport = $true; Arguments = @('--check') }
        @{ Name = 'ScreenshotModalCheck';              Path = (Join-Path $RepoRoot 'scripts\screenshots\Capture-ModalScreenshots.ps1');  Group = 'screenshots'; Weight = 30; UsesCache = $true;  UsesAgyNode = $false; ForwardCiOnly = $false; NeedsDecoder = $false; RequiresBrowser = $false; SerialOnly = $false; IsolatedProcess = $true;  CiSafe = $true; NoJsonReport = $true; Arguments = @('-Check') }
    )

    $aliasMap = @{
        'Test-BrokerModals.ps1'         = @('Test-BrokerModalsClick1.ps1', 'Test-BrokerModalsClick1Dpi.ps1', 'Test-BrokerModalsReminder.ps1', 'Test-BrokerModalsExeVis.ps1', 'Test-BrokerModalsUacPipe.ps1')
        'Test-BrokerModals'             = @('Test-BrokerModalsClick1.ps1', 'Test-BrokerModalsClick1Dpi.ps1', 'Test-BrokerModalsReminder.ps1', 'Test-BrokerModalsExeVis.ps1', 'Test-BrokerModalsUacPipe.ps1')
        'Test-BrokerModalsQueueAndUac'  = @('Test-BrokerModalsReminder.ps1', 'Test-BrokerModalsExeVis.ps1', 'Test-BrokerModalsUacPipe.ps1')
        'Test-CliAndSubsystem.ps1'      = @('Test-CliParsingAndSubsystem.ps1', 'Test-CliIpcInvocation.ps1', 'Test-CliIpcNegative.ps1')
        'Test-CliAndSubsystem'          = @('Test-CliParsingAndSubsystem.ps1', 'Test-CliIpcInvocation.ps1', 'Test-CliIpcNegative.ps1')
        'Test-PreflightAndSecurity.ps1' = @('Test-PreflightAclAndPipe.ps1', 'Test-PreflightHelperCache.ps1', 'Test-PreflightCacheRaceAndProto.ps1')
        'Test-PreflightAndSecurity'     = @('Test-PreflightAclAndPipe.ps1', 'Test-PreflightHelperCache.ps1', 'Test-PreflightCacheRaceAndProto.ps1')
        'Test-BrokerAuditAndCache'      = @('Test-BrokerAuditAndCache.mjs', 'Test-BrokerBootCache.mjs', 'Test-BrokerExeFastPath.mjs')
        'Test-BrokerIpcCore'            = @('Test-BrokerIpcCore.mjs', 'Test-BrokerIpcAuthAndQueue.mjs')
        'Test-BrokerIpcAttribution'     = @('Test-BrokerIpcAttribution.mjs', 'Test-BrokerIpcScriptFileAttr.mjs')
        'BrowserUi'                     = @('Test-BrowserUi.mjs')
        'Screenshots'                   = @('ScreenshotCheck', 'ScreenshotModalCheck')
    }
    $resolvedOnly = @()
    if ($Only -and $Only.Count -gt 0) {
        $expanded = New-Object 'System.Collections.Generic.List[string]'
        foreach ($item in $Only) {
            foreach ($tok in ($item -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
                $exactOrStem = @($suiteSpecs | Where-Object {
                    $_.Name -ieq $tok -or
                    [System.IO.Path]::GetFileNameWithoutExtension($_.Name) -ieq $tok -or
                    $_.Group -ieq $tok
                })
                if ($exactOrStem.Count -gt 0) {
                    [void]$expanded.Add($tok)
                } else {
                    $wild = @($suiteSpecs | Where-Object { $_.Name -like "*$tok*" })
                    if ($wild.Count -gt 0) {
                        foreach ($w in $wild) { [void]$expanded.Add($w.Name) }
                    } else {
                        [void]$expanded.Add($tok)
                    }
                }
            }
        }
        $resolvedOnly = @($expanded | Select-Object -Unique)
    }

    $parallelSla = $NoIsolateSla -and (-not $Sequential)
    if ($parallelSla) {
        [Environment]::SetEnvironmentVariable('AE_EXE_PREFLIGHT_SLA_MS', '2000', 'Process')
        [Environment]::SetEnvironmentVariable('AE_PARALLEL_SLA', '1', 'Process')
    } else {
        [Environment]::SetEnvironmentVariable('AE_EXE_PREFLIGHT_SLA_MS', $null, 'Process')
        [Environment]::SetEnvironmentVariable('AE_PARALLEL_SLA', $null, 'Process')
    }

    $suites = New-Object 'System.Collections.Generic.List[object]'
    foreach ($sp in $suiteSpecs) {
        $fullPath = if ($sp.ContainsKey('Path') -and -not [string]::IsNullOrWhiteSpace([string]$sp.Path)) { [string]$sp.Path } else { Join-Path $PSScriptRoot $sp.Name }
        if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
            throw "Missing test module: $fullPath"
        }
        $isMjs = ($sp.Name -like '*.mjs') -or ($fullPath -like '*.mjs')
        $noJsonReport = $sp.ContainsKey('NoJsonReport') -and [bool]$sp.NoJsonReport
        $suiteArgs = if ($sp.ContainsKey('Arguments') -and $null -ne $sp.Arguments) { [string[]]@($sp.Arguments) } else { @() }
        $suites.Add([pscustomobject]@{
            Name              = $sp.Name
            Path              = $fullPath
            Kind              = if ($isMjs) { 'mjs' } else { 'ps1' }
            Group             = $sp.Group
            CiSafe            = if ($sp.ContainsKey('CiSafe')) { [bool]$sp.CiSafe } else { $true }
            SerialOnly        = [bool]$sp.SerialOnly
            IsolatedProcess   = [bool]$sp.IsolatedProcess
            Weight            = [double]$sp.Weight
            TimeoutMs         = 240000
            UseSidecarLoader  = $isMjs
            OmitNodeTestFlag  = $isMjs
            RequiresBrowser   = [bool]$sp.RequiresBrowser
            ForwardCiOnly     = [bool]$sp.ForwardCiOnly
            UsesCache         = [bool]$sp.UsesCache
            UsesAgyNode       = [bool]$sp.UsesAgyNode
            UsesNode          = [bool]$sp.UsesAgyNode
            NoJsonReport      = $noJsonReport
            Arguments         = $suiteArgs
            ReportFile        = ''
        }) | Out-Null
    }

    $suiteReportMap = @{}
    $onBeforeRun = {
        param($ctx)
        $scratchBase = [System.IO.Path]::GetTempPath()
        $script:tempReportDir = Join-Path $scratchBase ("ae_reports_{0}" -f $runId)
        $script:testCacheDir = Join-Path $scratchBase ("ae_test_cache_{0}" -f $runId)
        New-Item -ItemType Directory -Path $tempReportDir -Force | Out-Null
        New-Item -ItemType Directory -Path $testCacheDir -Force | Out-Null
        [Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $testCacheDir, 'Process')

        $needsWarmCache = $false
        foreach ($sel in $ctx.Selected) {
            if ($csharpDependentSuites.Contains($sel.Name)) {
                $needsWarmCache = $true
            }
            if ($sel.NoJsonReport) {
                continue
            }
            $repFile = Join-Path $tempReportDir ($sel.Name + '.json')
            $sel.ReportFile = $repFile
            $suiteReportMap[$sel.Name] = $repFile
            if ($sel.Kind -eq 'mjs') {
                $sel.Arguments = @('--repo-root', $RepoRoot, '--json-report', $repFile)
            } else {
                $psArgs = @('-RepoRoot', $RepoRoot, '-JsonReport', $repFile)
                if ($sel.UsesAgyNode) {
                    $psArgs += @('-AgyNodePath', $effAgyNodePath)
                }
                if ($sel.UsesCache) {
                    $psArgs += @('-CacheDir', $testCacheDir)
                }
                $sel.Arguments = $psArgs
            }
        }

        if ($needsWarmCache) {
            Invoke-WarmTestCache -CacheDir $testCacheDir -Root $RepoRoot
        }
    }

    $allResults = New-Object 'System.Collections.Generic.List[object]'
    $moduleStatuses = New-Object 'System.Collections.Generic.List[object]'

    $onSuiteComplete = {
        param($suite, $row, $ctx)
        if ($suite.NoJsonReport) {
            $isSkip = $row.Status -eq 'SKIP'
            $isPass = $row.Status -eq 'PASS'
            $allResults.Add([pscustomobject]@{
                id         = $row.Name
                area       = 'screenshots'
                tier       = 'Check'
                name       = $row.Name
                status     = $row.Status
                passed     = ($row.Status -ne 'FAIL')
                detail     = if ($isSkip) { 'Skipped' } elseif ($isPass) { 'OK' } else { "Exited with code $($row.ExitCode)" }
                durationMs = [int][Math]::Round($row.ElapsedSeconds * 1000.0)
            }) | Out-Null
            $moduleStatuses.Add([pscustomobject]@{
                module    = $row.Name
                exitCode  = [int]$row.ExitCode
                elapsedMs = [int][Math]::Round($row.ElapsedSeconds * 1000.0)
                total     = 1
                passed    = if ($isPass) { 1 } else { 0 }
                failed    = if ($row.Status -eq 'FAIL') { 1 } else { 0 }
                skipped   = if ($isSkip) { 1 } else { 0 }
                status    = $row.Status
            }) | Out-Null
            return
        }
        $repFile = if ($suiteReportMap.ContainsKey($row.Name)) { $suiteReportMap[$row.Name] } else { '' }
        $modData = $null
        if ($repFile -and (Test-Path -LiteralPath $repFile -PathType Leaf)) {
            $modData = (Get-Content -LiteralPath $repFile -Raw -Encoding UTF8) | ConvertFrom-Json
            foreach ($r in $modData.results) {
                $allResults.Add($r) | Out-Null
            }
        }
        $skippedVal = if ($modData -and $modData.summary.PSObject.Properties['skipped']) { [int]$modData.summary.skipped } elseif ($null -eq $modData -and $row.Status -eq 'SKIP') { 1 } else { 0 }
        $failedVal = if ($modData) { [int]$modData.summary.failed } elseif ($row.Status -eq 'SKIP') { 0 } else { 1 }
        $passedVal = if ($modData) { [int]$modData.summary.passed } else { 0 }
        $totalVal = if ($modData) { [int]$modData.summary.total } else { 0 }

        $moduleStatuses.Add([pscustomobject]@{
            module    = $row.Name
            exitCode  = [int]$row.ExitCode
            elapsedMs = [int][Math]::Round($row.ElapsedSeconds * 1000.0)
            total     = $totalVal
            passed    = $passedVal
            failed    = $failedVal
            skipped   = $skippedVal
            status    = $row.Status
        }) | Out-Null
    }

    $matrix = Invoke-AgyTestSuiteMatrix `
        -Suites @($suites.ToArray()) `
        -ProjectName 'Antigravity-ElevatedExecution' `
        -RepoRoot $RepoRoot `
        -Only $resolvedOnly `
        -AliasMap $aliasMap `
        -Sequential:$Sequential `
        -Order $Order `
        -OrderExplicit:($PSBoundParameters.ContainsKey('Order')) `
        -OrderSeed $OrderSeed `
        -SeedExplicit:($PSBoundParameters.ContainsKey('OrderSeed')) `
        -NoRamTemp:$NoRamTemp `
        -AlwaysClean:$AlwaysClean `
        -QuietPass:$QuietPass `
        -CiOnly:$CiOnly `
        -MaxWorkers $MaxWorkers `
        -OrderSalt 'ee-outer-suites' `
        -SuiteBudgetSeconds 60.0 `
        -TotalBudgetSeconds 180.0 `
        -OnBeforeRun $onBeforeRun `
        -OnSuiteComplete $onSuiteComplete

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
    $totalSkipped = @($allResults | Where-Object { $_.status -eq 'SKIP' }).Count + @($moduleStatuses | Where-Object { $_.status -eq 'SKIP' -and $_.total -eq 0 }).Count
    $badModules = @($moduleStatuses | Where-Object { $_.exitCode -ne 0 -or $_.failed -gt 0 -or ($_.status -ne 'SKIP' -and $_.total -eq 0 -and $_.skipped -eq 0) })
    $perfSummary = $matrix.Summary

    if (-not $QuietPass -or $totalFailed -gt 0 -or $badModules.Count -gt 0) {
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
        Write-Host '------------------------------------------------------------------------'
        Write-Host ("TOTAL: {0}/{1} passed ({2} failed, {3} skipped) | Elapsed={4:F2}s | BudgetBreached={5}" -f $totalPassed, $totalTests, $totalFailed, $totalSkipped, $perfSummary.TotalElapsedSeconds, $perfSummary.BudgetBreached)
        Write-Host '========================================================================'
    } else {
        Write-Host ("[PASS] {0}/{1} passed ({2} skipped) in {3:F2}s" -f $totalPassed, $totalTests, $totalSkipped, $perfSummary.TotalElapsedSeconds)
    }

    if ($JsonReport) {
        $reportDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($JsonReport))
        if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
            New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
        }
        # Additive-superset JSON report (dual granularity):
        #   - 14 suite-level keys copied from $perfSummary.JsonPayload (totalPassed/totalFailed/totalSkipped/suites, perf budget, order)
        #   - 8 EE case-level keys appended below (repoRoot, psVersion, elapsedMs, totals, byArea, byTier, modules, results)
        # Note: WinPS 5.1 OrderedDictionary has no .Clone(), so keys are copied explicitly into a new [ordered]@{}.
        $fullReport = [ordered]@{}
        foreach ($k in $perfSummary.JsonPayload.Keys) {
            $fullReport[$k] = $perfSummary.JsonPayload[$k]
        }
        $fullReport['repoRoot']  = $RepoRoot
        $fullReport['psVersion'] = $PSVersionTable.PSVersion.ToString()
        $fullReport['elapsedMs'] = [int][Math]::Round($perfSummary.TotalElapsedSeconds * 1000.0)
        $fullReport['totals']    = [pscustomobject]@{ total = $totalTests; passed = $totalPassed; failed = $totalFailed; skipped = $totalSkipped }
        $fullReport['byArea']    = $areaSummary
        $fullReport['byTier']    = $tierSummary
        $fullReport['modules']   = $moduleStatuses
        $fullReport['results']   = $allResults
        $utf8NoBomOut = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($JsonReport, ($fullReport | ConvertTo-Json -Depth 7), $utf8NoBomOut)
        if (-not $QuietPass) { Write-Host "Wrote JSON report: $JsonReport" }
    }

    if ($totalFailed -gt 0 -or $badModules.Count -gt 0 -or ($totalTests -eq 0 -and $totalSkipped -eq 0)) {
        exit 1
    }
    exit 0
} finally {
    [Environment]::SetEnvironmentVariable('AGY_NODE_PATH', $prevAgyNodePath, 'Process')
    [Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $prevTestCacheEnv, 'Process')
    [Environment]::SetEnvironmentVariable('AE_EXE_PREFLIGHT_SLA_MS', $prevSlaMs, 'Process')
    [Environment]::SetEnvironmentVariable('AE_PARALLEL_SLA', $prevParallelSla, 'Process')
    foreach ($d in @($tempReportDir, $testCacheDir)) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            try { Remove-DirectoryReparseSafe -Path $d } catch {}
        }
    }
}
