<#
.SYNOPSIS
Area 2 (part 2): non-elevated installer payload & helper EXE deployment, 3-way multi-file
hash parity, Register-Plugin Mirror-PluginFiles bundling, and standalone release zip verification.
#>
[CmdletBinding()]
param(
    [string]$RepoRoot,
    [string]$AgyNodePath = (Join-Path $env:APPDATA 'Antigravity\bin\agy-node.cmd'),
    [string]$JsonReport,
    [string]$CacheDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $RepoRoot) { $RepoRoot = Split-Path -Parent $PSScriptRoot }

Import-Module (Join-Path $PSScriptRoot 'TestKit.psm1') -Force
. (Join-Path $RepoRoot 'shared\ps\TestEnvResolvers.ps1')
Import-Module (Join-Path $PSScriptRoot 'lib\SecurityTestHelpers.psm1') -Force

$ctx = New-SecurityTestContext -RepoRoot $RepoRoot -AgyNodePath $AgyNodePath -CacheDir $CacheDir -TempPrefix 'ae-pkg-'
$tempRoot = $ctx.TempRoot
$runnerPath = $ctx.RunnerPath
$runnerCsPath = $ctx.RunnerCsPath
$helperPath = $ctx.HelperPath
$helperCsDir = $ctx.HelperCsDir
$installerPath = $ctx.InstallerPath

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
    Invoke-TestCase -Id 'A2-T1-06' -Name 'Installer payload deploy, runner precompiled DLL load, hash-mismatch fallback, idempotency, and Register-Plugin bundling' -Body {
        . $installerPath
        $srcDir = Join-Path $tempRoot 'inst_src'
        $destDir = Join-Path $tempRoot 'inst_dest'
        New-Item -ItemType Directory -Path $srcDir -Force | Out-Null
        Copy-Item -LiteralPath $runnerPath -Destination (Join-Path $srcDir 'Invoke-ElevatedRunner.ps1') -Force
        Copy-Item -LiteralPath $runnerCsPath -Destination (Join-Path $srcDir 'RunnerNative.cs') -Force

        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($ctx.CurrentUserSid)
        Install-HardenedDirectory -Path $destDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $staleDll = Join-Path $destDir 'AgentElevation.Runner.0000000000000000.dll'
        [System.IO.File]::WriteAllBytes($staleDll, [byte[]](0x4D, 0x5A))

        $r1 = Install-RunnerPayload -SourceDir $srcDir -DestDir $destDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid)
        if ($r1.Protocol -ne 2 -or -not (Test-Path -LiteralPath $r1.DllPath -PathType Leaf) -or -not (Test-Path -LiteralPath $r1.ManifestPath -PathType Leaf)) {
            throw 'Install-RunnerPayload missing DLL or runner.json'
        }
        if (Test-Path -LiteralPath $staleDll) { throw 'Install-RunnerPayload did not prune stale runner DLL' }
        if (Test-HasBom ([System.IO.File]::ReadAllBytes($r1.ManifestPath))) { throw 'runner.json must not have UTF-8 BOM' }
        $mfObj = ([System.IO.File]::ReadAllText($r1.ManifestPath, $Utf8Strict)) | ConvertFrom-Json
        if ([int]$mfObj.protocol -ne 2 -or $mfObj.runnerSha256 -cne $r1.RunnerSha256 -or $mfObj.nativeSha256 -cne $r1.NativeSha256) {
            throw "runner.json mismatch: $($mfObj | ConvertTo-Json -Compress)"
        }

        $r2 = Install-RunnerPayload -SourceDir $srcDir -DestDir $destDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid)
        if ($r2.DllPath -ne $r1.DllPath) { throw 'Idempotent rerun produced different DLL path' }

        $destDirHm = Join-Path $tempRoot 'inst_dest_hm'
        $destDirFb = Join-Path $tempRoot 'inst_dest_fb'
        Copy-Item -LiteralPath $destDir -Destination $destDirHm -Recurse -Force
        Copy-Item -LiteralPath $destDir -Destination $destDirFb -Recurse -Force

        $destRunnerLoad = Join-Path $destDir 'Invoke-ElevatedRunner.ps1'
        $destRunnerHm = Join-Path $destDirHm 'Invoke-ElevatedRunner.ps1'
        $destCsHm = Join-Path $destDirHm 'RunnerNative.cs'
        $tamperedCsText = ([System.IO.File]::ReadAllText($destCsHm, $Utf8Strict)) + "`nnamespace AgentElevation { public static class RunnerProbeMarker { public const int Magic = 4242; } }`n"
        [System.IO.File]::WriteAllText($destCsHm, $tamperedCsText, $Utf8Bom)

        $destRunnerFb = Join-Path $destDirFb 'Invoke-ElevatedRunner.ps1'
        Remove-Item -LiteralPath (Join-Path $destDirFb (Split-Path -Leaf $r2.DllPath)) -Force
        [System.IO.File]::WriteAllBytes((Join-Path $destDirFb 'AgentElevation.Runner.deadbeefdeadbeef.dll'), [byte[]](0x00, 0x01, 0x02))

        $batchSpecs = @(
            @{ Label = 'load'; PsText = ". '$($destRunnerLoad -replace "'", "''")'; Initialize-RunnerNativeTypes; `$asm = [AgentElevation.RunnerNative].Assembly; Write-Output ('LOC=' + `$asm.Location + '|MOD=' + `$asm.ManifestModule.ScopeName + '|Q=' + [AgentElevation.RunnerNative]::QuoteCommandLineArg('a b'))"; TimeoutMs = 30000 },
            @{ Label = 'hm';   PsText = ". '$($destRunnerHm -replace "'", "''")'; Initialize-RunnerNativeTypes; `$mod = [AgentElevation.RunnerNative].Assembly.ManifestModule.ScopeName; `$t = 'AgentElevation.RunnerProbeMarker' -as [type]; `$mg = if (`$null -ne `$t) { `$t::Magic } else { -1 }; Write-Output ('MOD=' + `$mod + '|MAGIC=' + `$mg)"; TimeoutMs = 30000 },
            @{ Label = 'fb';   PsText = ". '$($destRunnerFb -replace "'", "''")'; Initialize-RunnerNativeTypes; Write-Output ('MOD=' + [AgentElevation.RunnerNative].Assembly.ManifestModule.ScopeName + '|Q=' + [AgentElevation.RunnerNative]::QuoteCommandLineArg('a b'))"; TimeoutMs = 30000 }
        )
        $batchByLabel = @{}
        foreach ($br in (Invoke-ChildBatch -Specs $batchSpecs -MaxConcurrency 3)) { $batchByLabel[$br.Label] = $br }

        $loadRes = $batchByLabel['load']
        if ($loadRes.ExitCode -ne 0 -or $loadRes.Stdout.Trim() -notmatch '^LOC=\|MOD=AgentElevation\.Runner\..+\|Q="a b"$') {
            throw "Expected byte-array DLL load (empty Location, Runner module), got exit=$($loadRes.ExitCode) out=$($loadRes.Stdout) err=$($loadRes.Stderr)"
        }
        $hmRes = $batchByLabel['hm']
        if ($hmRes.ExitCode -ne 0 -or $hmRes.Stdout.Trim() -match '^MOD=AgentElevation\.Runner\.' -or $hmRes.Stdout.Trim() -notmatch '\|MAGIC=4242$') {
            throw "Expected Add-Type compile from modified .cs bytes instead of old DLL, got exit=$($hmRes.ExitCode) out=$($hmRes.Stdout) err=$($hmRes.Stderr)"
        }
        $fbRes = $batchByLabel['fb']
        if ($fbRes.ExitCode -ne 0 -or $fbRes.Stdout.Trim() -match '^MOD=AgentElevation\.Runner\.' -or $fbRes.Stdout.Trim() -notmatch '\|Q="a b"$') {
            throw "Expected Add-Type fallback module, got exit=$($fbRes.ExitCode) out=$($fbRes.Stdout) err=$($fbRes.Stderr)"
        }

        $regDir = Join-Path $tempRoot 'reg_plugin'
        $regScript = Join-Path $RepoRoot 'Register-Plugin.ps1'
        $null = & $regScript -PluginRoot $regDir 6>$null
        if (-not (Test-Path -LiteralPath (Join-Path $regDir 'sidecars\broker\helper\Program.cs') -PathType Leaf)) {
            throw 'Register-Plugin.ps1 did not bundle sidecars\broker\helper\Program.cs'
        }
        $srcHelperCs = @(Get-ChildItem -LiteralPath $helperCsDir -Filter '*.cs' -File | ForEach-Object { $_.Name })
        foreach ($csName in $srcHelperCs) {
            if (-not (Test-Path -LiteralPath (Join-Path $regDir ("sidecars\broker\helper\$csName")) -PathType Leaf)) {
                throw "Register-Plugin.ps1 missing helper C# file: $csName"
            }
        }
        if (Test-Path -LiteralPath (Join-Path $regDir 'sidecars\broker\BrokerHelper.cs')) {
            throw 'Register-Plugin.ps1 bundled legacy BrokerHelper.cs'
        }
        'Verified non-elevated installer payload, byte-load DLL, hash-mismatch Add-Type fallback, idempotency, and Register-Plugin helper/*.cs bundle'
    }

    Invoke-TestCase -Id 'A2-T1-09' -Name 'Multi-file helper/*.cs <sha16> hash parity across Node (helperProc.mjs), PS (broker_helper.ps1), and Installer (Install-ElevationRunner.ps1)' -Body {
        if (-not $ctx.AgyNodePath -or -not (Test-Path -LiteralPath $ctx.AgyNodePath -PathType Leaf)) { throw "Node/agy-node missing: $($ctx.AgyNodePath)" }
        . $installerPath
        $helperProcUrl = ([System.Uri]::new((Join-Path $RepoRoot 'sidecars\broker\helperProc.mjs'))).AbsoluteUri
        $nodeProbe = @"
import { computeHelperSourceSha16 } from '$helperProcUrl';
process.stdout.write(computeHelperSourceSha16($(($helperCsDir | ConvertTo-Json))));
"@
        $nodeProbeFile = Join-Path $tempRoot 'hash_parity.mjs'
        [System.IO.File]::WriteAllText($nodeProbeFile, $nodeProbe, $Utf8NoBom)
        $nr = Invoke-NodeScript -Context $ctx -ArgumentList @($nodeProbeFile) -TimeoutMs 15000
        $nodeSha16 = $nr.Stdout.Trim()
        if ($nr.ExitCode -ne 0 -or $nodeSha16 -notmatch '^[0-9a-f]{16}$') {
            throw "Node computeHelperSourceSha16 failed: exit=$($nr.ExitCode) out=$nodeSha16 err=$($nr.Stderr)"
        }

        $sharedDllDir = Get-SharedHelperCacheDir -Context $ctx
        $psCache = Join-Path $tempRoot 'parity_ps_cache'
        New-Item -ItemType Directory -Path $psCache -Force | Out-Null
        Get-ChildItem -LiteralPath $sharedDllDir -Filter 'AgentElevation.Helper.*.dll' -File | ForEach-Object {
            Copy-Item -LiteralPath $_.FullName -Destination $psCache -Force
        }
        $psBuild = Build-BrokerHelperCache -CacheDir $psCache -HelperDir $helperCsDir
        if (-not $psBuild.ok -or $psBuild.sha16 -cne $nodeSha16) {
            throw "PS/Node helper sha16 mismatch: PS=$($psBuild.sha16) Node=$nodeSha16"
        }

        $sharedExe = Get-SharedHelperExe -Context $ctx
        $instDir = Join-Path $tempRoot 'parity_inst_dest'
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($ctx.CurrentUserSid)
        Install-HardenedDirectory -Path $instDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        Copy-Item -LiteralPath $sharedExe -Destination $instDir -Force
        $instRes = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid)
        $exeName = Split-Path -Leaf $instRes.ExePath
        if ($exeName -cne "AgentElevation.Helper.$nodeSha16.exe") {
            throw "Installer EXE name mismatch: expected AgentElevation.Helper.$nodeSha16.exe, got $exeName"
        }
        "Exact 3-way multi-file <sha16> parity across Node, PS, and Installer: $nodeSha16"
    }

    Invoke-TestCase -Id 'A2-T1-10' -Name 'Non-elevated Install-HelperExecutable: .exe compile, Test-RawSidAclCompliance, stale .exe pruning, running-EXE lock tolerance, and -WhatIf' -Body {
        . $installerPath
        $sidMe = New-Object System.Security.Principal.SecurityIdentifier($ctx.CurrentUserSid)
        $instDir = Join-Path $tempRoot 'helper_exe_inst'
        Install-HardenedDirectory -Path $instDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $staleExe = Join-Path $instDir 'AgentElevation.Helper.0000000000000000.exe'
        [System.IO.File]::WriteAllBytes($staleExe, [byte[]](0x4D, 0x5A))

        $whatIfDir = Join-Path $tempRoot 'helper_exe_whatif'
        Install-HardenedDirectory -Path $whatIfDir -IncludeUsersReadExecute $true -OwnerSid $sidMe -ExtraWriteSids @($sidMe)
        $null = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $whatIfDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid) -WhatIf
        if (@(Get-ChildItem -LiteralPath $whatIfDir -Filter 'AgentElevation.Helper.*.exe').Count -ne 0) {
            throw 'Install-HelperExecutable -WhatIf created an .exe file'
        }

        $r1 = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid)
        if (-not (Test-Path -LiteralPath $r1.ExePath -PathType Leaf)) { throw "Missing compiled helper EXE: $($r1.ExePath)" }
        if (Test-Path -LiteralPath $staleExe) { throw 'Install-HelperExecutable did not prune stale helper EXE' }
        if (-not (Test-RawSidAclCompliance -Path $r1.ExePath -Mode 'ProgramFilesFile' -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid))) {
            throw 'Test-RawSidAclCompliance returned false on installed helper EXE'
        }

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $r1.ExePath
        $psi.Arguments = '--interactive'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $runningExe = [System.Diagnostics.Process]::Start($psi)
        try {
            Start-Sleep -Milliseconds 300
            if ($runningExe.HasExited) {
                throw "Running helper EXE exited prematurely ($($runningExe.ExitCode)): $($runningExe.StandardError.ReadToEnd())"
            }
            $r2 = Install-HelperExecutable -HelperDir $helperCsDir -DestDir $instDir -OwnerSid $sidMe -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid)
            if ($r2.ExePath -cne $r1.ExePath) { throw 'Idempotent locked rerun returned different ExePath' }
            if (-not (Test-RawSidAclCompliance -Path $r2.ExePath -Mode 'ProgramFilesFile' -AllowedOwnerSids @($ctx.CurrentUserSid) -ExtraTrustedWriteSids @($ctx.CurrentUserSid))) {
                throw 'Test-RawSidAclCompliance failed after locked rerun'
            }
        }
        finally {
            try {
                if (-not $runningExe.HasExited) {
                    $runningExe.StandardInput.WriteLine('{"cmd":"shutdown"}')
                    $runningExe.StandardInput.Close()
                    if (-not $runningExe.WaitForExit(3000)) {
                        $null = & taskkill.exe /F /T /PID $runningExe.Id 2>&1
                        $null = $runningExe.WaitForExit(3000)
                    }
                }
            } catch {}
            $runningExe.Dispose()
        }
        "Verified Install-HelperExecutable compile, ACL compliance, stale pruning, running-EXE lock tolerance, and -WhatIf ($($r1.ExePath))"
    }
}
finally {
    Clear-SecurityTestContext -Context $ctx
}

exit (Complete-TestModule -Module 'Test-InstallerAndPackaging.ps1' -JsonReport $JsonReport)
