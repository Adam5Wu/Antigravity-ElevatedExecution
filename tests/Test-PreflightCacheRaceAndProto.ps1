<#
.SYNOPSIS
Area 6 (Helper Cache Race & Runner Protocol): concurrent -BuildCache mutex race and runner.json protocol/completeness checks.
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

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-pf-race-' -UseFixedTemp
$tempRoot = $ctx.TempRoot
$runnerPath = $ctx.RunnerPath
$runnerCsPath = $ctx.RunnerCsPath
$helperPath = $ctx.HelperPath
$currentUserSid = $ctx.CurrentUserSid
$tempTrustedSids = $ctx.TempTrustedSids

if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir) -and (Test-Path -LiteralPath $ctx.EffectiveCacheDir -PathType Container)) {
    $runnerSha16 = (Get-Sha256Hex ([System.IO.File]::ReadAllBytes($runnerCsPath))).Substring(0, 16)
    $runnerCachedDll = Join-Path $ctx.EffectiveCacheDir "AgentElevation.Runner.$runnerSha16.dll"
    if (Test-Path -LiteralPath $runnerCachedDll -PathType Leaf) {
        try { $null = [System.Reflection.Assembly]::Load([System.IO.File]::ReadAllBytes($runnerCachedDll)) } catch { }
    }
}
. $runnerPath
Initialize-RunnerNativeTypes
. $helperPath
Initialize-BrokerHelperTypes -CacheDir $(if (-not [string]::IsNullOrWhiteSpace($ctx.EffectiveCacheDir)) { $ctx.EffectiveCacheDir } else { '' })

try {
    $script:BgRaceCache = $null
    function Start-BgRaceCache {
        if ($null -ne $script:BgRaceCache) { return }
        $raceDir = Join-Path $tempRoot 'race_cache'
        $r1Handle = Start-BgChild -Context $ctx -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $raceDir) -TimeoutMs 30000
        $r2Handle = Start-BgChild -Context $ctx -PsFile $helperPath -PsArgs @('-BuildCache', '-CacheDir', $raceDir) -TimeoutMs 30000
        $script:BgRaceCache = [pscustomobject]@{
            RaceDir     = $raceDir
            RaceHandles = @(
                @{ Label = 'r1'; Handle = $r1Handle },
                @{ Label = 'r2'; Handle = $r2Handle }
            )
        }
    }
    Start-BgRaceCache

    Invoke-TestCase -Id 'A6-T2-11' -Name 'Concurrent helper -BuildCache race & runner.json protocol/completeness/ADS checks => 1204' -Body {
        Start-BgRaceCache
        $raceDir = $script:BgRaceCache.RaceDir

        foreach ($rh in $script:BgRaceCache.RaceHandles) {
            $rr = Wait-BgChild -Context $ctx -Handle $rh.Handle
            if ($rr.ExitCode -ne 0) { throw "Concurrent -BuildCache ($($rh.Label)) failed: $($rr.Stderr) $($rr.Stdout)" }
        }
        $dlls = @(Get-ChildItem -LiteralPath $raceDir -Filter 'AgentElevation.Helper.*.dll')
        if ($dlls.Count -ne 1) { throw "Expected exactly 1 cached helper DLL after concurrent build, got $($dlls.Count): $($dlls.Name -join ', ')" }

        $pDir = Join-Path $tempRoot 'proto_chk'
        New-Item -ItemType Directory -Path $pDir -Force | Out-Null
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($currentUserSid)
        Set-ProtectedAcl -Context $ctx -Path $pDir -Rules @(
            (New-Object System.Security.AccessControl.FileSystemAccessRule($sidMe, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))
        )
        $pRun = Join-Path $pDir 'Invoke-ElevatedRunner.ps1'
        $pCs = Join-Path $pDir 'RunnerNative.cs'
        $pMf = Join-Path $pDir 'runner.json'
        $resetFiles = {
            [System.IO.File]::WriteAllText($pRun, "# runner v2`r`n", $Utf8Bom)
            [System.IO.File]::WriteAllText($pCs, "namespace AgentElevation {}`r`n", $Utf8Bom)
            $rs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun))
            $cs = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))
            [System.IO.File]::WriteAllText($pMf, (@{ protocol = 2; runnerSha256 = $rs; nativeSha256 = $cs } | ConvertTo-Json -Compress), $Utf8NoBom)
        }

        & $resetFiles
        if (-not (Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids).ok) {
            throw 'Baseline proto_chk dir failed unexpectedly'
        }

        $expectedMsg = 'Runner outdated or incomplete: re-run Install-ElevationRunner.ps1'
        Remove-Item -LiteralPath $pMf -Force
        $m1 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m1.ok -or $m1.exitCode -ne 1204 -or $m1.detail -ne $expectedMsg) { throw "Missing runner.json mismatch: $($m1 | ConvertTo-Json -Compress)" }

        & $resetFiles; Remove-Item -LiteralPath $pCs -Force
        $m2 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m2.ok -or $m2.exitCode -ne 1204 -or $m2.detail -ne $expectedMsg) { throw "Missing RunnerNative.cs mismatch: $($m2 | ConvertTo-Json -Compress)" }

        & $resetFiles
        $rs0 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pRun)); $cs0 = Get-Sha256Hex ([System.IO.File]::ReadAllBytes($pCs))
        [System.IO.File]::WriteAllText($pMf, (@{ protocol = 1; runnerSha256 = $rs0; nativeSha256 = $cs0 } | ConvertTo-Json -Compress), $Utf8NoBom)
        $m3 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m3.ok -or $m3.exitCode -ne 1204 -or $m3.detail -ne $expectedMsg) { throw "Wrong protocol mismatch: $($m3 | ConvertTo-Json -Compress)" }

        & $resetFiles; [System.IO.File]::WriteAllText($pRun, "# tampered`r`n", $Utf8Bom)
        $m4 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m4.ok -or $m4.exitCode -ne 1204 -or $m4.detail -ne $expectedMsg) { throw "runnerSha256 mismatch: $($m4 | ConvertTo-Json -Compress)" }

        & $resetFiles; [System.IO.File]::WriteAllText($pCs, "namespace Tampered {}`r`n", $Utf8Bom)
        $m5 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m5.ok -or $m5.exitCode -ne 1204 -or $m5.detail -ne $expectedMsg) { throw "nativeSha256 mismatch: $($m5 | ConvertTo-Json -Compress)" }

        & $resetFiles; Set-Content -LiteralPath $pCs -Stream 'Zone.Identifier' -Value "[ZoneTransfer]`r`nZoneId=3"
        $m6 = Test-RunnerPathSecurity -RunnerPath $pRun -TrustedOwnerSids $tempTrustedSids -TrustedWriteSids $tempTrustedSids
        if ($m6.ok -or $m6.exitCode -ne 1204 -or $m6.detail -notmatch 'Zone\.Identifier') { throw "Zone.Identifier on RunnerNative.cs not rejected: $($m6 | ConvertTo-Json -Compress)" }

        'Verified concurrent -BuildCache race (single DLL) and all 6 runner protocol/completeness checks'
    }

    Invoke-RegisteredTestCases -Salt 'Test-PreflightCacheRaceAndProto'
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-PreflightCacheRaceAndProto.ps1' -JsonReport $JsonReport)
