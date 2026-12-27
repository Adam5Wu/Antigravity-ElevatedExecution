<#
.SYNOPSIS
Area 6 (SLA): broker_helper.ps1 -PreflightOnly SLA, helper EXE --preflight-only SLA
with negative nonexistent-runner enforcement, and real-path Program Files SLA.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = '',
    [switch]$CiOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\test\TestCliResolvers.ps1')
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-sla-'
$helperPath = $ctx.HelperPath

. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    Invoke-TestCase -Id 'A6-REPO-01' -Name 'Repo broker_helper.ps1 -PreflightOnly SLA (<8s), JSON contract, and helper/*.cs loader' -Body {
        $rawHelper = Get-CommentStrippedText -Path $helperPath
        if ($rawHelper -match "Add-Type\s+-TypeDefinition\s+\`$csharp" -or $rawHelper -match "namespace\s+AgentElevation") {
            throw 'broker_helper.ps1 should load sidecars\broker\helper\*.cs instead of embedding inline C# namespaces'
        }

        $warmBin = Get-SharedHelperCacheDir -Context $ctx
        $res = Invoke-Child -PsFile $helperPath -PsArgs @('-PreflightOnly', '-RunnerPath', 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1', '-CacheDir', $warmBin) -TimeoutMs 8500
        if ($res.ElapsedMs -ge 8000) {
            throw "broker_helper.ps1 -PreflightOnly took $($res.ElapsedMs) ms (>= 8000 ms hard limit)"
        }
        $line = ($res.Stdout.Trim() -split "`r?`n")[-1]
        $obj = $line | ConvertFrom-Json -ErrorAction Stop
        $st = [AgentElevation.PreflightNative]::ProbeSessionState()
        $td = $st.ThreadDesktop
        $isNonInteractive = ($st.SessionId -eq 0 -or $st.WinSta -cne 'WinSta0' -or -not $st.InputDesktopOk -or $st.InputDesktopName -cne 'Default' -or $td -like 'exebox-*')
        if ($isNonInteractive) {
            if ($obj.ok -or $obj.code -ne 'E_SESSION_NOT_INTERACTIVE' -or $obj.exitCode -ne 1202) {
                throw "In non-interactive desktop ($td) expected 1202 E_SESSION_NOT_INTERACTIVE, got: $line (err=$($res.Stderr))"
            }
        } else {
            if ($obj.code -notin @('OK', 'E_RUNNER_INVALID')) {
                throw "On Default desktop expected OK or E_RUNNER_INVALID, got: $line"
            }
        }
        "PreflightOnly completed in $($res.ElapsedMs) ms: code=$($obj.code) exit=$($obj.exitCode)"
    }

    Invoke-TestCase -Id 'A6-REPO-09' -Name 'Repo AgentElevation.Helper.<sha16>.exe --preflight-only SLA & negative nonexistent-runner verdict (1202/1204, never 0)' -Body {
        $pfExe = Get-SharedHelperExe -Context $ctx
        $slaMs = 1500
        $envSla = 0
        if ([int]::TryParse([string]$env:AE_EXE_PREFLIGHT_SLA_MS, [ref]$envSla) -and $envSla -gt 0) {
            $slaMs = $envSla
        } elseif ($env:AE_PARALLEL_SLA -eq '1') {
            $slaMs = 2000
        }

        $warmRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
        if ($warmRun.ExitCode -ne 0) { throw "Warm --preflight-only exited $($warmRun.ExitCode): $($warmRun.Stderr)" }
        $timedRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', 'C:\NonExistent\Invoke-ElevatedRunner.ps1') -TimeoutMs 10000
        if ($timedRun.ExitCode -ne 0) { throw "Timed --preflight-only exited $($timedRun.ExitCode): $($timedRun.Stderr)" }
        $pfObj = ($timedRun.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
        if ($pfObj.ok -or $pfObj.exitCode -notin @(1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
            throw "Nonexistent runner must fail preflight with 1202 or 1204 (not ok/0): $($timedRun.Stdout)"
        }
        if ($timedRun.ElapsedMs -ge $slaMs) {
            throw "Helper EXE --preflight-only took $($timedRun.ElapsedMs) ms (>= $slaMs ms SLA)"
        }
        "Helper EXE --preflight-only completed in $($timedRun.ElapsedMs) ms (< $slaMs ms SLA): code=$($pfObj.code) exit=$($pfObj.exitCode)"
    }

    Invoke-TestCase -Id 'A6-REPO-10' -Name 'Real-path Program Files runner --preflight-only SLA (explicit skip when -CiOnly or absent)' -Body {
        if ($CiOnly) {
            Skip-TestCase 'Skipped in -CiOnly (host Program Files runner unavailable on CI)'
        }
        $realRunner = 'C:\Program Files\AgentElevation\Invoke-ElevatedRunner.ps1'
        if (-not (Test-Path -LiteralPath $realRunner -PathType Leaf)) {
            Skip-TestCase "Real Program Files runner absent: $realRunner"
        }

        $pfExe = Get-SharedHelperExe -Context $ctx
        $slaMs = 1500
        $envSla = 0
        if ([int]::TryParse([string]$env:AE_EXE_PREFLIGHT_SLA_MS, [ref]$envSla) -and $envSla -gt 0) {
            $slaMs = $envSla
        } elseif ($env:AE_PARALLEL_SLA -eq '1') {
            $slaMs = 2000
        }

        $warmRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', $realRunner) -TimeoutMs 10000
        if ($warmRun.ExitCode -ne 0) { throw "Warm real-path --preflight-only exited $($warmRun.ExitCode): $($warmRun.Stderr)" }
        $timedRun = Invoke-Child -FilePath $pfExe -ArgumentList @('--preflight-only', '--runner', $realRunner) -TimeoutMs 10000
        if ($timedRun.ExitCode -ne 0) { throw "Timed real-path --preflight-only exited $($timedRun.ExitCode): $($timedRun.Stderr)" }
        $pfObj = ($timedRun.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json -ErrorAction Stop
        if ($pfObj.exitCode -notin @(0, 1202, 1204) -or [string]::IsNullOrWhiteSpace($pfObj.code)) {
            throw "Unexpected real-path --preflight-only JSON verdict: $($timedRun.Stdout)"
        }
        if ($timedRun.ElapsedMs -ge $slaMs) {
            throw "Real-path helper EXE --preflight-only took $($timedRun.ElapsedMs) ms (>= $slaMs ms SLA)"
        }
        "Real-path helper EXE --preflight-only completed in $($timedRun.ElapsedMs) ms (< $slaMs ms SLA): code=$($pfObj.code) exit=$($pfObj.exitCode)"
    }

    Invoke-RegisteredTestCases -Salt 'Test-PreflightSla'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-PreflightSla.ps1' -JsonReport $JsonReport)
