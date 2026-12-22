<#
.SYNOPSIS
Master Orchestrator for the Antigravity-ElevatedExecution Programmatic Non-Elevated Verification Suite.
Runs Areas 1-6 against the repository code via PowerShell 5.1 and Node ESM modules.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string[]]$Only,
    [switch]$Sequential,
    [switch]$NoIsolateSla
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
                return [pscustomobject]@{
                    FilePath = $candidate
                    UseCmd   = $false
                    CmdPath  = $NodePath
                    Env      = $envVars
                }
            }
        }
        return [pscustomobject]@{
            FilePath = 'cmd.exe'
            UseCmd   = $true
            CmdPath  = $NodePath
            Env      = @{}
        }
    }
    return [pscustomobject]@{
        FilePath = $NodePath
        UseCmd   = $false
        CmdPath  = $NodePath
        Env      = @{}
    }
}

$nodeLaunch = Resolve-NodeLaunchSpec -NodePath $AgyNodePath

$canonicalModules = @(
    'Test-EncodingAndSyntax.ps1',
    'Test-ManifestAndSecurity.ps1',
    'Test-CliAndSubsystem.ps1',
    'Test-Decoder.ps1',
    'Test-BrokerIpc.mjs'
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

$runSlaPhase = ($selectedModules -contains 'Test-ManifestAndSecurity.ps1') -and (-not $NoIsolateSla) -and (-not $Sequential)
$modeLabel = if ($Sequential) { 'Sequential' } elseif ($NoIsolateSla) { 'Parallel (NoIsolateSla)' } else { 'Parallel + Isolated Post-SLA' }

Write-Host '========================================================================'
Write-Host 'Antigravity-ElevatedExecution Programmatic Verification Suite'
Write-Host "RepoRoot  : $RepoRoot"
Write-Host "PSVersion : $($PSVersionTable.PSVersion)"
Write-Host "NodeCmd   : $AgyNodePath"
Write-Host "NodeExec  : $($nodeLaunch.FilePath)$(if ($nodeLaunch.UseCmd) { ' (cmd fallback)' } else { '' })"
Write-Host "Mode      : $modeLabel"
Write-Host "SuiteRoot : $PSScriptRoot"
Write-Host '========================================================================'

$tempReportDir = Join-Path $env:TEMP ('ae-suite-rep-' + [Guid]::NewGuid().ToString('N'))
$testCacheDir = Join-Path $env:TEMP ('ae-suite-cache-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempReportDir, $testCacheDir -Force | Out-Null

$prevTestCacheEnv = [Environment]::GetEnvironmentVariable('AE_TEST_CACHE_DIR', 'Process')
[Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $testCacheDir, 'Process')

$allResults = New-Object 'System.Collections.Generic.List[object]'
$moduleStatuses = New-Object 'System.Collections.Generic.List[object]'

function Invoke-WarmTestCache {
    param(
        [Parameter(Mandatory = $true)][string]$CacheDir,
        [Parameter(Mandatory = $true)][string]$Root
    )
    $warmSw = [System.Diagnostics.Stopwatch]::StartNew()
    $helperPs = Join-Path $Root 'sidecars\broker\broker_helper.ps1'
    $runnerCs = Join-Path $Root 'runner\RunnerNative.cs'
    . $helperPs

    # 1. Helper DLL (uses broker_helper.ps1 multi-file hash & CSharpCodeProvider)
    $buildRes = Build-BrokerHelperCache -CacheDir $CacheDir
    $helperSha16 = $buildRes.sha16

    # 2. Helper EXE (same canonical sources & <sha16>)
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

    # 3. Runner DLL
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
    Write-Host ("Warm Cache: helper=$helperSha16 (dll+exe), runner=$runnerSha16 in {0} ms" -f $warmSw.ElapsedMilliseconds)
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
    }
    if ($ParallelSla) {
        $envMap['AE_EXE_PREFLIGHT_SLA_MS'] = '2000'
        $envMap['AE_PARALLEL_SLA'] = '1'
    } else {
        $envMap['AE_EXE_PREFLIGHT_SLA_MS'] = $null
        $envMap['AE_PARALLEL_SLA'] = $null
    }

    if ($ModuleName -eq 'Test-BrokerIpc.mjs') {
        $mjsPath = Join-Path $PSScriptRoot 'Test-BrokerIpc.mjs'
        if (-not (Test-Path -LiteralPath $mjsPath -PathType Leaf)) { throw "Missing test module: $mjsPath" }
        $nodeArgs = @("--import=$loaderUrl", $mjsPath, '--repo-root', $RepoRoot, '--json-report', $ReportFile)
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
        if ($ModuleName -in @('Test-ManifestAndSecurity.ps1', 'Test-Decoder.ps1')) {
            $psArgs += @('-CacheDir', $testCacheDir)
        }
        if ($ModuleName -eq 'Test-ManifestAndSecurity.ps1') {
            if ($SkipSla) { $psArgs += '-SkipSla' }
            if ($OnlySla) { $psArgs += '-OnlySla' }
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
    $maxConc = if ($RunSequential) { 1 } else { $Jobs.Count }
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

    $modData = $null
    if (Test-Path -LiteralPath $RunOutput.ReportFile -PathType Leaf) {
        $modData = (Get-Content -LiteralPath $RunOutput.ReportFile -Raw -Encoding UTF8) | ConvertFrom-Json
        foreach ($r in $modData.results) {
            $allResults.Add($r) | Out-Null
        }
    }
    $skippedVal = if ($modData -and $modData.summary.PSObject.Properties['skipped']) { [int]$modData.summary.skipped } else { 0 }
    $entry = [pscustomobject]@{
        module   = $RunOutput.Name
        exitCode = [int]$RunOutput.ExitCode
        total    = if ($modData) { [int]$modData.summary.total } else { 0 }
        passed   = if ($modData) { [int]$modData.summary.passed } else { 0 }
        failed   = if ($modData) { [int]$modData.summary.failed } else { 1 }
        skipped  = $skippedVal
    }

    $existing = @($moduleStatuses | Where-Object { $_.module -eq $RunOutput.Name }) | Select-Object -First 1
    if ($existing) {
        if ($entry.exitCode -ne 0) { $existing.exitCode = $entry.exitCode }
        $existing.total += $entry.total
        $existing.passed += $entry.passed
        $existing.failed += $entry.failed
        $existing.skipped += $entry.skipped
    } else {
        $moduleStatuses.Add($entry) | Out-Null
    }
}

try {
    Invoke-WarmTestCache -CacheDir $testCacheDir -Root $RepoRoot

    $jobSpecs = @(foreach ($mod in $selectedModules) {
        $repFile = Join-Path $tempReportDir ($mod + '.json')
        $isManifest = ($mod -eq 'Test-ManifestAndSecurity.ps1')
        $useSkipSla = $isManifest -and (-not $NoIsolateSla) -and (-not $Sequential)
        $useParallelSla = $isManifest -and $NoIsolateSla -and (-not $Sequential)
        New-ModuleJobSpec -ModuleName $mod -ReportFile $repFile -SkipSla:$useSkipSla -ParallelSla:$useParallelSla
    })

    $completedJobs = Invoke-ProcessJobs -Jobs $jobSpecs -RunSequential:$Sequential
    foreach ($cj in $completedJobs) {
        Add-ModuleReport -RunOutput $cj
    }

    if ($runSlaPhase) {
        $slaRepFile = Join-Path $tempReportDir 'Test-ManifestAndSecurity.OnlySla.ps1.json'
        $slaJob = New-ModuleJobSpec -ModuleName 'Test-ManifestAndSecurity.ps1' -ReportFile $slaRepFile -OnlySla
        $slaDone = Invoke-ProcessJobs -Jobs @($slaJob) -RunSequential
        Add-ModuleReport -RunOutput $slaDone[0] -DisplayLabel 'Test-ManifestAndSecurity.ps1 (-OnlySla)'
    }
}
finally {
    [Environment]::SetEnvironmentVariable('AE_TEST_CACHE_DIR', $prevTestCacheEnv, 'Process')
    foreach ($d in @($tempReportDir, $testCacheDir)) {
        if (Test-Path -LiteralPath $d) {
            Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue
        }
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
