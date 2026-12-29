<#
.SYNOPSIS
Area 6 (Helper DLL Cache Build & Fallback): -BuildCache build/prune, byte-load, hash-mismatch fallback, and corrupt DLL repair.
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

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-pf-cache-' -UseFixedTemp
$tempRoot = $ctx.TempRoot
$helperPath = $ctx.HelperPath
$helperCsDir = $ctx.HelperCsDir

. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    $script:BgA6T207 = $null
    function Start-BgA6T207 {
        if ($null -ne $script:BgA6T207) { return }
        $cacheDir = Join-Path $tempRoot 'helper_cache'
        New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
        $staleHelperDll = Join-Path $cacheDir 'AgentElevation.Helper.0000000000000000.dll'
        [System.IO.File]::WriteAllBytes($staleHelperDll, [byte[]](0x4D, 0x5A))
        $bHandle = Start-BgChild -Context $ctx -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $cacheDir) -TimeoutMs 30000
        $script:BgA6T207 = [pscustomobject]@{
            CacheDir       = $cacheDir
            StaleHelperDll = $staleHelperDll
            BuildHandle    = $bHandle
        }
    }
    Start-BgA6T207

    Invoke-TestCase -Id 'A6-T2-07' -Name 'Helper DLL cache (-BuildCache, byte load, hash-mismatch fallback, and corrupt DLL repair)' -Body {
        Start-BgA6T207
        $cacheDir = $script:BgA6T207.CacheDir
        $staleHelperDll = $script:BgA6T207.StaleHelperDll

        $bRes = Wait-BgChild -Context $ctx -Handle $script:BgA6T207.BuildHandle
        if ($bRes.ExitCode -ne 0) { throw "broker_helper.ps1 -BuildCache failed: $($bRes.Stderr)" }
        $bObj = ($bRes.Stdout.Trim() -split "`r?`n")[-1] | ConvertFrom-Json
        if (-not $bObj.ok -or -not (Test-Path -LiteralPath $bObj.dllPath -PathType Leaf)) { throw "Invalid -BuildCache output: $($bRes.Stdout)" }
        if (Test-Path -LiteralPath $staleHelperDll) { throw 'Stale helper DLL was not pruned' }

        $modHelperDir = Join-Path $tempRoot 'mod_helper'
        $modCsDir = Join-Path $modHelperDir 'helper'
        New-Item -ItemType Directory -Path $modCsDir -Force | Out-Null
        Copy-Item -LiteralPath $helperPath -Destination (Join-Path $modHelperDir 'broker_helper.ps1') -Force
        Copy-Item -LiteralPath (Join-Path (Split-Path -Parent $helperPath) 'helper_hash.ps1') -Destination (Join-Path $modHelperDir 'helper_hash.ps1') -Force
        Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | ForEach-Object { Copy-Item -LiteralPath $_.FullName -Destination $modCsDir -Force }
        $modProgramCs = Join-Path $modCsDir 'Program.cs'
        $modCs = ([System.IO.File]::ReadAllText($modProgramCs, $Utf8Strict)) + "`nnamespace AgentElevation { public static class HelperProbeMarker { public const int Magic = 7373; } }`n"
        [System.IO.File]::WriteAllText($modProgramCs, $modCs, $Utf8Bom)
        $modHelperPs = Join-Path $modHelperDir 'broker_helper.ps1'

        $helperBatchSpecs = @(
            @{ Label = 'warm'; PsText = ". '$($helperPath -replace "'", "''")'; Initialize-BrokerHelperTypes -CacheDir '$($cacheDir -replace "'", "''")'; `$a1 = [AgentElevation.PreflightNative].Assembly; `$a2 = [AgentElevation.BrokerEngine].Assembly; Write-Output ('SAME=' + (`$a1 -eq `$a2) + '|LOC=' + `$a1.Location + '|MOD=' + `$a1.ManifestModule.ScopeName)"; TimeoutMs = 20000 },
            @{ Label = 'fb';   PsText = ". '$($modHelperPs -replace "'", "''")'; Initialize-BrokerHelperTypes -CacheDir '$($cacheDir -replace "'", "''")'; `$mod = [AgentElevation.PreflightNative].Assembly.ManifestModule.ScopeName; `$t = 'AgentElevation.HelperProbeMarker' -as [type]; `$mg = if (`$null -ne `$t) { `$t::Magic } else { -1 }; Write-Output ('MOD=' + `$mod + '|MAGIC=' + `$mg)"; TimeoutMs = 25000 }
        )
        $helperBatchByLabel = @{}
        foreach ($hr in (Invoke-ChildBatch -Specs $helperBatchSpecs -MaxConcurrency 2)) {
            $helperBatchByLabel[$hr.Label] = $hr
        }

        $warmRes = $helperBatchByLabel['warm']
        if ($warmRes.ExitCode -ne 0 -or $warmRes.Stdout.Trim() -notmatch '^SAME=True\|LOC=\|MOD=AgentElevation\.Helper\.') {
            throw "Expected single precompiled byte-loaded assembly, got exit=$($warmRes.ExitCode) out=$($warmRes.Stdout) err=$($warmRes.Stderr)"
        }
        $fbRes = $helperBatchByLabel['fb']
        if ($fbRes.ExitCode -ne 0 -or $fbRes.Stdout.Trim() -match '^MOD=AgentElevation\.Helper\.' -or $fbRes.Stdout.Trim() -notmatch '\|MAGIC=7373$') {
            throw "Expected in-memory compile fallback on hash mismatch, got exit=$($fbRes.ExitCode) out=$($fbRes.Stdout) err=$($fbRes.Stderr)"
        }

        [System.IO.File]::WriteAllBytes($bObj.dllPath, [byte[]](0x4E, 0x4F, 0x54, 0x41, 0x44, 0x4C, 0x4C, 0x00))
        $repairObj = Build-BrokerHelperCache -CacheDir $cacheDir
        if (-not $repairObj.ok -or $repairObj.cached -or $repairObj.dllPath -ne $bObj.dllPath) {
            throw "Expected corrupt DLL rebuild (cached=false), got: $($repairObj | ConvertTo-Json -Compress)"
        }
        $repairedAsm = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($bObj.dllPath))
        if ($null -eq $repairedAsm.GetType('AgentElevation.PreflightNative', $false) -or $null -eq $repairedAsm.GetType('AgentElevation.BrokerEngine', $false)) {
            throw 'Repaired helper DLL missing AgentElevation.PreflightNative or AgentElevation.BrokerEngine'
        }

        'Verified helper DLL cache (-BuildCache, stale prune, warm byte-load, hash-mismatch fallback, corrupt DLL rebuild)'
    }

    Invoke-RegisteredTestCases -Salt 'Test-PreflightHelperCache'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-PreflightHelperCache.ps1' -JsonReport $JsonReport)
