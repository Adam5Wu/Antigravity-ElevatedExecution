<#
.SYNOPSIS
Master Orchestrator for the Antigravity-ElevatedExecution Programmatic Non-Elevated Verification Suite.
Runs focused sub-suites against the repository code via PowerShell 5.1 and Node ESM modules.
#>
[CmdletBinding()]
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
    [switch]$NoRamTemp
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

. (Join-Path $RepoRoot 'shared\ps\TestEnvResolvers.ps1')

$prevAgyOrder = [Environment]::GetEnvironmentVariable('AGY_TEST_ORDER', 'Process')
$prevAgySeed = [Environment]::GetEnvironmentVariable('AGY_TEST_SEED', 'Process')
$prevTestCacheEnv = [Environment]::GetEnvironmentVariable('AE_TEST_CACHE_DIR', 'Process')
$orderCfg = Resolve-TestOrderConfig `
    -Order $Order `
    -OrderExplicit:($PSBoundParameters.ContainsKey('Order')) `
    -OrderSeed $OrderSeed `
    -SeedExplicit:($PSBoundParameters.ContainsKey('OrderSeed')) `
    -Quiet:$QuietPass
$ramScratch = Enter-TestRamScratch `
    -ProjectName 'Antigravity-ElevatedExecution' `
    -NoRamTemp:($NoRamTemp -or $CiOnly) `
    -Quiet:$QuietPass

$tempSdkDir = $null
$tempReportDir = $null
$testCacheDir = $null
$allResults = New-Object 'System.Collections.Generic.List[object]'
$moduleStatuses = New-Object 'System.Collections.Generic.List[object]'
$script:timingEntries = New-Object 'System.Collections.Generic.List[object]'

try {
if ([string]::IsNullOrWhiteSpace($AgyNodePath) -or -not (Test-Path -LiteralPath $AgyNodePath -PathType Leaf)) {
    $AgyNodePath = Resolve-AgyNodeCommand -AllowSystemNodeFallback
}

$loaderUrl = Resolve-SidecarSdkLoaderOrMockUri -RepoRoot $RepoRoot -ForceMock:$CiOnly
$usingMockSdk = ($loaderUrl -match 'mockSidecarLoader\.mjs$')
$browserExe = Resolve-ChromiumCommand -Optional

function Join-ProcessArgLine {
    param([string[]]$ArgList = @())
    $parts = foreach ($a in $ArgList) {
        $s = [string]$a
        if ($s.Length -gt 0 -and $s -notmatch '[\s"]') { $s }
        else { '"' + (($s -replace '(\\*)"', '$1$1\"') -replace '(\\+)$', '$1$1') + '"' }
    }
    return (@($parts) -join ' ')
}

function Resolve-NodeLaunchSpec {
    param([Parameter(Mandatory = $true)][string]$NodePath)
    $ext = [System.IO.Path]::GetExtension($NodePath).ToLowerInvariant()
    if ($ext -in @('.cmd', '.bat') -and [System.IO.File]::Exists($NodePath)) {
        $cmdText = [System.IO.File]::ReadAllText($NodePath)
        $envVars = @{}
        foreach ($m in [regex]::Matches($cmdText, '(?im)^\s*set\s+([A-Za-z_][A-Za-z0-9_]*)=([^\r\n]*)')) {
            $envVars[$m.Groups[1].Value] = $m.Groups[2].Value.Trim()
        }
        $exeMatch = [regex]::Match($cmdText, '(?im)^\s*(?:"([^"]+\.exe)"|([^\s"]+\.exe))\s+%\*')
        if ($exeMatch.Success) {
            $candidate = if ($exeMatch.Groups[1].Success) { $exeMatch.Groups[1].Value } else { $exeMatch.Groups[2].Value }
            if ([System.IO.File]::Exists($candidate)) {
                return [pscustomobject]@{ FilePath = $candidate; UseCmd = $false; CmdPath = $NodePath; Env = $envVars }
            }
        }
        return [pscustomobject]@{ FilePath = 'cmd.exe'; UseCmd = $true; CmdPath = $NodePath; Env = @{} }
    }
    return [pscustomobject]@{ FilePath = $NodePath; UseCmd = $false; CmdPath = $NodePath; Env = @{} }
}

$nodeLaunch = Resolve-NodeLaunchSpec -NodePath $AgyNodePath

$canonicalModules = @(
    'Test-InstallerAndPackaging.ps1',
    'Test-EncodingAndSyntax.ps1',
    'Test-CliAndSubsystem.ps1',
    'Test-Packaging.ps1',
    'Test-PreflightAndSecurity.ps1',
    'Test-RunnerManifest.ps1',
    'Test-BrokerModals.ps1',
    'Test-Decoder.ps1',
    'Test-BrokerAuditAndCache.mjs',
    'Test-BrokerUi.mjs',
    'Test-BrowserUi.mjs',
    'Test-BrokerIpcCore.mjs',
    'Test-PreflightSla.ps1'
)

$selectedModules = $canonicalModules
if ($Only -and $Only.Count -gt 0) {
    $tokens = @($Only | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    $selectedModules = @($canonicalModules | Where-Object {
        $modName = $_
        $baseName = [System.IO.Path]::GetFileNameWithoutExtension($modName)
        foreach ($tok in $tokens) {
            if ($modName -ieq $tok -or $baseName -ieq $tok -or $modName -like "*$tok*") {
                return $true
            }
        }
        return $false
    })
    if ($selectedModules.Count -eq 0) {
        Write-Error "No suite modules matched -Only: $($Only -join ', ')"
        exit 1
    }
}

$runSlaPhase = ($selectedModules -contains 'Test-PreflightSla.ps1') -and (-not $NoIsolateSla) -and (-not $Sequential)
$runBrowserPhase = ($selectedModules -contains 'Test-BrowserUi.mjs') -and (-not $Sequential)
$parallelModules = @($selectedModules | Where-Object {
    (-not $runSlaPhase -or $_ -ne 'Test-PreflightSla.ps1') -and
    (-not $runBrowserPhase -or $_ -ne 'Test-BrowserUi.mjs')
})
$lptWeights = @{
    'Test-BrokerAuditAndCache.mjs'  = 100
    'Test-BrokerIpcCore.mjs'        = 95
    'Test-BrokerModals.ps1'         = 90
    'Test-PreflightAndSecurity.ps1' = 85
    'Test-CliAndSubsystem.ps1'      = 80
    'Test-RunnerManifest.ps1'       = 75
    'Test-InstallerAndPackaging.ps1'= 70
    'Test-Packaging.ps1'            = 65
    'Test-Decoder.ps1'              = 60
    'Test-BrokerUi.mjs'             = 55
    'Test-EncodingAndSyntax.ps1'    = 50
    'Test-PreflightSla.ps1'         = 45
    'Test-BrowserUi.mjs'            = 40
}
if ($Sequential) {
    $parallelModules = Get-OrderedTestItems -Items $parallelModules -Mode $orderCfg.Mode -Seed $orderCfg.Seed -Salt 'ee-outer-suites'
}
elseif ($parallelModules.Count -gt 1) {
    $idxMap = @{}
    for ($mi = 0; $mi -lt $parallelModules.Count; $mi++) {
        $idxMap[$parallelModules[$mi]] = $mi
    }
    $parallelModules = @($parallelModules | Sort-Object -Property @{
        Expression = { if ($lptWeights.ContainsKey($_)) { -$lptWeights[$_] } else { 0 } }
    }, @{
        Expression = { $idxMap[$_] }
    })
}
$modeLabel = if ($Sequential) { 'Sequential' } elseif ($NoIsolateSla) { 'Parallel (NoIsolateSla)' } else { 'Parallel + Isolated Post-SLA' }
$ciLabel = if ($CiOnly) { 'Yes' } else { 'No' }

if (-not $QuietPass) {
    Write-Host '========================================================================'
    Write-Host 'Antigravity-ElevatedExecution Programmatic Verification Suite'
    Write-Host "RepoRoot  : $RepoRoot"
    Write-Host "PSVersion : $($PSVersionTable.PSVersion)"
    Write-Host "NodeCmd   : $AgyNodePath"
    Write-Host "NodeExec  : $($nodeLaunch.FilePath)$(if ($nodeLaunch.UseCmd) { ' (cmd fallback)' } else { '' })"
    Write-Host "SdkMock   : $(if ($usingMockSdk) { 'Shared PluginCommon Mock' } else { 'Antigravity Host SDK' })"
    Write-Host "Mode      : $modeLabel | CiOnly: $ciLabel | Order: $($orderCfg.Mode) (Seed: $($orderCfg.Seed))"
    Write-Host "SuiteRoot : $PSScriptRoot"
    Write-Host '========================================================================'
}

$tempReportDir = Join-Path $env:TEMP ('ae-suite-rep-' + [Guid]::NewGuid().ToString('N'))
$testCacheDir = Join-Path $env:TEMP ('ae-suite-cache-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempReportDir, $testCacheDir -Force | Out-Null

[Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $testCacheDir, 'Process')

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
    $runnerSha16 = (Get-HelperBytesSha256Hex $runnerBytes).Substring(0, 16)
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

function New-ModuleJobSpec {
    param(
        [Parameter(Mandatory = $true)][string]$ModuleName,
        [Parameter(Mandatory = $true)][string]$ReportFile,
        [switch]$SkipSla,
        [switch]$OnlySla,
        [switch]$ParallelSla
    )
    $envMap = @{
        AE_TEST_CACHE_DIR = $testCacheDir
        AGY_TEST_ORDER    = $orderCfg.Mode
        AGY_TEST_SEED     = [string]$orderCfg.Seed
    }
    if ($ParallelSla) {
        $envMap['AE_EXE_PREFLIGHT_SLA_MS'] = '2000'
        $envMap['AE_PARALLEL_SLA'] = '1'
    } else {
        $envMap['AE_EXE_PREFLIGHT_SLA_MS'] = $null
        $envMap['AE_PARALLEL_SLA'] = $null
    }

    if ($ModuleName -like '*.mjs') {
        $mjsPath = Join-Path $PSScriptRoot $ModuleName
        if (-not (Test-Path -LiteralPath $mjsPath -PathType Leaf)) { throw "Missing test module: $mjsPath" }
        $nodeArgs = @("--import=$loaderUrl")
        if ($ModuleName -eq 'Test-BrokerUi.mjs') {
            $nodeArgs += @('--experimental-vm-modules', '--no-warnings')
        }
        if ($ModuleName -eq 'Test-BrowserUi.mjs') {
            if (-not [string]::IsNullOrWhiteSpace($browserExe)) {
                $envMap['ANTIGRAVITY_TEST_BROWSER'] = $browserExe
            }
            if ($CiOnly -or $env:CI -eq 'true' -or $env:GITHUB_ACTIONS -eq 'true') {
                $envMap['AGY_BROWSER_REQUIRED'] = '1'
            }
            if (-not [string]::IsNullOrWhiteSpace($env:AGY_BROWSER_ARTIFACT_DIR)) {
                $envMap['AGY_BROWSER_ARTIFACT_DIR'] = $env:AGY_BROWSER_ARTIFACT_DIR
            }
        }
        $nodeArgs += @($mjsPath, '--repo-root', $RepoRoot, '--json-report', $ReportFile)
        foreach ($k in $nodeLaunch.Env.Keys) {
            $envMap[$k] = $nodeLaunch.Env[$k]
        }
        $fileName = $nodeLaunch.FilePath
        $argLine = if ($nodeLaunch.UseCmd) {
            '/d /c "' + (Join-ProcessArgLine (@($nodeLaunch.CmdPath) + $nodeArgs)) + '"'
        } else {
            Join-ProcessArgLine $nodeArgs
        }
    } else {
        $modPath = Join-Path $PSScriptRoot $ModuleName
        if (-not (Test-Path -LiteralPath $modPath -PathType Leaf)) { throw "Missing test module: $modPath" }
        $psArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $modPath, '-RepoRoot', $RepoRoot, '-JsonReport', $ReportFile)
        if ($ModuleName -ne 'Test-Decoder.ps1') {
            $psArgs += @('-AgyNodePath', $AgyNodePath)
        }
        if ($ModuleName -in @('Test-RunnerManifest.ps1', 'Test-InstallerAndPackaging.ps1', 'Test-Packaging.ps1', 'Test-PreflightAndSecurity.ps1', 'Test-PreflightSla.ps1', 'Test-BrokerModals.ps1', 'Test-Decoder.ps1')) {
            $psArgs += @('-CacheDir', $testCacheDir)
        }
        if ($ModuleName -in @('Test-PreflightAndSecurity.ps1', 'Test-PreflightSla.ps1', 'Test-BrokerModals.ps1') -and $CiOnly) {
            $psArgs += '-CiOnly'
        }
        $fileName = 'powershell.exe'
        $argLine = Join-ProcessArgLine $psArgs
    }

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $fileName
    $psi.Arguments = $argLine
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8
    $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8
    foreach ($k in $envMap.Keys) {
        if ($null -eq $envMap[$k]) {
            $psi.EnvironmentVariables.Remove($k)
        } else {
            $psi.EnvironmentVariables[$k] = [string]$envMap[$k]
        }
    }

    return [pscustomobject]@{
        Name       = $ModuleName
        ReportFile = $ReportFile
        Psi        = $psi
        TimeoutMs  = 240000
    }
}

function Invoke-ProcessJobs {
    param(
        [Parameter(Mandatory = $true)][object[]]$Jobs,
        [switch]$RunSequential
    )
    $completed = New-Object object[] $Jobs.Count
    $running = New-Object 'System.Collections.Generic.List[object]'
    $maxConc = if ($RunSequential) { 1 } else { [Math]::Min(3, $Jobs.Count) }
    $nextIdx = 0

    try {
        while ($nextIdx -lt $Jobs.Count -or $running.Count -gt 0) {
            while ($nextIdx -lt $Jobs.Count -and $running.Count -lt $maxConc) {
                $idx = $nextIdx++
                $job = $Jobs[$idx]
                $p = [System.Diagnostics.Process]::Start($job.Psi)
                $running.Add([pscustomobject]@{
                    Idx       = $idx
                    Job       = $job
                    Process   = $p
                    OutTask   = $p.StandardOutput.ReadToEndAsync()
                    ErrTask   = $p.StandardError.ReadToEndAsync()
                    Stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
                }) | Out-Null
            }

            $doneAny = $false
            for ($i = $running.Count - 1; $i -ge 0; $i--) {
                $item = $running[$i]
                if ($item.Process.HasExited) {
                    $item.Process.WaitForExit()
                    $item.Stopwatch.Stop()
                    $completed[$item.Idx] = [pscustomobject]@{
                        Name       = $item.Job.Name
                        ReportFile = $item.Job.ReportFile
                        ExitCode   = $item.Process.ExitCode
                        Stdout     = $item.OutTask.Result
                        Stderr     = $item.ErrTask.Result
                        ElapsedMs  = $item.Stopwatch.ElapsedMilliseconds
                    }
                    $item.Process.Dispose()
                    $running.RemoveAt($i)
                    $doneAny = $true
                } elseif ($item.Stopwatch.ElapsedMilliseconds -gt $item.Job.TimeoutMs) {
                    $null = & taskkill.exe /F /T /PID $item.Process.Id 2>&1
                    try { $item.Process.Kill() } catch {}
                    $null = $item.Process.WaitForExit(5000)
                    $item.Stopwatch.Stop()
                    $partialOut = if ($item.OutTask.Wait(2000)) { $item.OutTask.Result } else { '' }
                    $partialErr = if ($item.ErrTask.Wait(2000)) { $item.ErrTask.Result } else { '' }
                    $completed[$item.Idx] = [pscustomobject]@{
                        Name       = $item.Job.Name
                        ReportFile = $item.Job.ReportFile
                        ExitCode   = 124
                        Stdout     = $partialOut
                        Stderr     = $partialErr + "`nTimed out after $($item.Job.TimeoutMs) ms"
                        ElapsedMs  = $item.Stopwatch.ElapsedMilliseconds
                    }
                    $item.Process.Dispose()
                    $running.RemoveAt($i)
                    $doneAny = $true
                }
            }
            if (-not $doneAny -and $running.Count -gt 0) {
                Start-Sleep -Milliseconds 30
            }
        }
    } finally {
        foreach ($item in $running) {
            try { if (-not $item.Process.HasExited) { $null = & taskkill.exe /F /T /PID $item.Process.Id 2>&1 } } catch {}
            try { $item.Process.Dispose() } catch {}
        }
    }

    return , $completed
}

function Add-ModuleReport {
    param(
        [Parameter(Mandatory = $true)]$RunOutput,
        [string]$DisplayLabel = ''
    )
    $label = if ($DisplayLabel) { $DisplayLabel } else { $RunOutput.Name }
    $modData = $null
    if (Test-Path -LiteralPath $RunOutput.ReportFile -PathType Leaf) {
        $modData = (Get-Content -LiteralPath $RunOutput.ReportFile -Raw -Encoding UTF8) | ConvertFrom-Json
        foreach ($r in $modData.results) {
            $allResults.Add($r) | Out-Null
        }
    }
    $skippedVal = if ($modData -and $modData.summary.PSObject.Properties['skipped']) { [int]$modData.summary.skipped } else { 0 }
    $failedVal = if ($modData) { [int]$modData.summary.failed } else { 1 }
    $passedVal = if ($modData) { [int]$modData.summary.passed } else { 0 }
    $totalVal = if ($modData) { [int]$modData.summary.total } else { 0 }
    $modOk = ($RunOutput.ExitCode -eq 0) -and ($failedVal -eq 0)

    if (-not $QuietPass -or -not $modOk) {
        Write-Host ''
        Write-Host ">>> $label (exit=$($RunOutput.ExitCode), elapsed=$($RunOutput.ElapsedMs) ms) ..."
        if (-not [string]::IsNullOrEmpty($RunOutput.Stdout)) {
            [Console]::Out.Write($RunOutput.Stdout)
            if (-not $RunOutput.Stdout.EndsWith("`n")) { [Console]::Out.WriteLine() }
        }
        if (-not [string]::IsNullOrEmpty($RunOutput.Stderr)) {
            [Console]::Error.Write($RunOutput.Stderr)
            if (-not $RunOutput.Stderr.EndsWith("`n")) { [Console]::Error.WriteLine() }
        }
    }

    $timingName = if ($DisplayLabel) { $DisplayLabel } else { $RunOutput.Name }
    $timingEntry = [pscustomobject]@{
        timingName = $timingName
        exitCode   = [int]$RunOutput.ExitCode
        elapsedMs  = [int]$RunOutput.ElapsedMs
        total      = $totalVal
        passed     = $passedVal
        failed     = $failedVal
        skipped    = $skippedVal
    }
    $script:timingEntries.Add($timingEntry) | Out-Null

    $entry = [pscustomobject]@{
        module    = $RunOutput.Name
        exitCode  = [int]$RunOutput.ExitCode
        elapsedMs = [int]$RunOutput.ElapsedMs
        total     = $totalVal
        passed    = $passedVal
        failed    = $failedVal
        skipped   = $skippedVal
    }

    $existing = @($moduleStatuses | Where-Object { $_.module -eq $RunOutput.Name }) | Select-Object -First 1
    if ($existing) {
        if ($entry.exitCode -ne 0) { $existing.exitCode = $entry.exitCode }
        $existing.elapsedMs += $entry.elapsedMs
        $existing.total += $entry.total
        $existing.passed += $entry.passed
        $existing.failed += $entry.failed
        $existing.skipped += $entry.skipped
    } else {
        $moduleStatuses.Add($entry) | Out-Null
    }
}

    Invoke-WarmTestCache -CacheDir $testCacheDir -Root $RepoRoot

    $jobSpecs = @(foreach ($mod in $parallelModules) {
        $repFile = Join-Path $tempReportDir ($mod + '.json')
        $useParallelSla = ($mod -eq 'Test-PreflightSla.ps1') -and $NoIsolateSla -and (-not $Sequential)
        New-ModuleJobSpec -ModuleName $mod -ReportFile $repFile -ParallelSla:$useParallelSla
    })

    if ($jobSpecs.Count -gt 0) {
        $completedJobs = Invoke-ProcessJobs -Jobs $jobSpecs -RunSequential:$Sequential
        foreach ($cj in $completedJobs) {
            Add-ModuleReport -RunOutput $cj
        }
    }

    if ($runSlaPhase) {
        $slaRepFile = Join-Path $tempReportDir 'Test-PreflightSla.ps1.json'
        $slaJob = New-ModuleJobSpec -ModuleName 'Test-PreflightSla.ps1' -ReportFile $slaRepFile
        $slaDone = Invoke-ProcessJobs -Jobs @($slaJob) -RunSequential
        Add-ModuleReport -RunOutput $slaDone[0]
    }

    if ($runBrowserPhase) {
        $browserRepFile = Join-Path $tempReportDir 'Test-BrowserUi.mjs.json'
        $browserJob = New-ModuleJobSpec -ModuleName 'Test-BrowserUi.mjs' -ReportFile $browserRepFile
        $browserDone = Invoke-ProcessJobs -Jobs @($browserJob) -RunSequential
        Add-ModuleReport -RunOutput $browserDone[0]
    }
}
finally {
    [Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $prevTestCacheEnv, 'Process')
    foreach ($d in @($tempReportDir, $testCacheDir, $tempSdkDir)) {
        if ($d -and (Test-Path -LiteralPath $d)) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    Exit-TestRamScratch -Handle $ramScratch -Quiet:$QuietPass
    [Environment]::SetEnvironmentVariable('AGY_TEST_ORDER', $prevAgyOrder, 'Process')
    [Environment]::SetEnvironmentVariable('AGY_TEST_SEED', $prevAgySeed, 'Process')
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

$timingRows = @(foreach ($te in $script:timingEntries) {
    $st = if ($te.exitCode -ne 0 -or $te.failed -gt 0) { 'FAIL' } elseif ($te.passed -eq 0 -and $te.skipped -gt 0) { 'SKIP' } else { 'PASS' }
    [pscustomobject]@{
        Name           = $te.timingName
        Status         = $st
        ElapsedSeconds = [double]$te.elapsedMs / 1000.0
        Details        = "$($te.passed)/$($te.total) passed, $($te.skipped) skipped"
        Passed         = [int]$te.passed
        Failed         = [int]$te.failed
        Skipped        = [int]$te.skipped
    }
})

$perfSummary = Write-PerfBudgetSummary -Results $timingRows -TotalBudgetSeconds 180.0 -SuiteBudgetSeconds 30.0 -TotalElapsedSeconds ([double]$overallSw.ElapsedMilliseconds / 1000.0) -OrderMode $orderCfg.Mode -OrderSeed $orderCfg.Seed -QuietPass:$QuietPass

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
    Write-Host ("TOTAL: {0}/{1} passed ({2} failed, {3} skipped) | Elapsed={4} ms | BudgetBreached={5}" -f $totalPassed, $totalTests, $totalFailed, $totalSkipped, $overallSw.ElapsedMilliseconds, $perfSummary.BudgetBreached)
    if ($totalFailed -gt 0 -or $badModules.Count -gt 0) {
        Write-Host ("[ORDER] Mode={0} Seed={1} (replay: {2})" -f $orderCfg.Mode, $orderCfg.Seed, $orderCfg.ReplayArgs) -ForegroundColor Yellow
    }
    Write-Host '========================================================================'
} else {
    Write-Host ("[PASS] {0}/{1} passed ({2} skipped) in {3:F2}s" -f $totalPassed, $totalTests, $totalSkipped, $perfSummary.TotalElapsedSeconds)
}

if ($JsonReport) {
    $reportDir = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($JsonReport))
    if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
        New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
    }
    $fullReport = [pscustomobject]@{
        repoRoot       = $RepoRoot
        psVersion      = $PSVersionTable.PSVersion.ToString()
        elapsedMs      = $overallSw.ElapsedMilliseconds
        budgetBreached = $perfSummary.BudgetBreached
        orderMode      = $orderCfg.Mode
        orderSeed      = $orderCfg.Seed
        totals         = [pscustomobject]@{ total = $totalTests; passed = $totalPassed; failed = $totalFailed; skipped = $totalSkipped }
        byArea         = $areaSummary
        byTier         = $tierSummary
        modules        = $moduleStatuses
        results        = $allResults
    }
    $utf8NoBomOut = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($JsonReport, ($fullReport | ConvertTo-Json -Depth 7), $utf8NoBomOut)
    if (-not $QuietPass) { Write-Host "Wrote JSON report: $JsonReport" }
}

if ($totalFailed -gt 0 -or $badModules.Count -gt 0 -or $totalTests -eq 0) {
    exit 1
}
exit 0
